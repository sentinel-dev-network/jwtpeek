"""jwtpeek — decode and inspect JWTs offline.

The signature is NEVER verified. This is a debugging lens, not an
authentication library. Stdlib only.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import math
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

__version__ = "0.1.0"
__all__ = ["decode", "status", "explain", "Token", "JWTError", "JWEError", "main"]

MAX_TOKEN_CHARS = 1_000_000
TIME_CLAIMS = ("exp", "nbf", "iat", "auth_time")
# Epoch seconds beyond ~year 2286 are almost certainly milliseconds.
_MS_THRESHOLD = 10_000_000_000


class JWTError(ValueError):
    """Raised when a token cannot be decoded."""


class JWEError(JWTError):
    """Raised for 5-segment (encrypted JWE) tokens. .header holds the readable header."""

    def __init__(self, msg, header=None):
        super().__init__(msg)
        self.header = header or {}


@dataclass
class Token:
    """Decoded (NOT verified) JWT."""

    header: dict
    payload: dict
    signature_b64: str
    warnings: list = field(default_factory=list)


def _b64url_decode(seg):
    seg = seg.strip().rstrip("=")
    # Tolerate emitters that used the standard alphabet.
    seg = seg.replace("+", "-").replace("/", "_")
    if len(seg) % 4 == 1:
        raise JWTError("segment has invalid base64url length")
    pad = -len(seg) % 4
    try:
        return base64.urlsafe_b64decode(seg + "=" * pad)
    except (binascii.Error, ValueError) as exc:
        raise JWTError("segment is not valid base64url: %s" % exc) from None


def _json_segment(seg, what):
    raw = _b64url_decode(seg)
    try:
        obj = json.loads(raw)
    except (UnicodeDecodeError, ValueError):
        raise JWTError("%s is not valid JSON" % what) from None
    if not isinstance(obj, dict):
        raise JWTError("%s is not a JSON object" % what)
    return obj


def _clean(token):
    tok = token.strip()
    if tok[:7].lower() == "bearer ":
        tok = tok[7:]
    return "".join(tok.split())  # drop copy-paste newlines/spaces


def decode(token):
    """Parse a compact JWS/JWT string into a Token. Never verifies the signature."""
    if not isinstance(token, str):
        raise JWTError("token must be a string")
    if len(token) > MAX_TOKEN_CHARS:
        raise JWTError("token too large (>1MB)")
    tok = _clean(token)
    if not tok:
        raise JWTError("empty token")
    parts = tok.split(".")
    if len(parts) == 5:
        try:
            hdr = _json_segment(parts[0], "header")
        except JWTError:
            hdr = {}
        raise JWEError(
            "token is a JWE (5 segments, encrypted) — "
            "payload cannot be inspected without the key",
            header=hdr,
        )
    if len(parts) != 3:
        raise JWTError("expected 3 dot-separated segments, got %d" % len(parts))
    header = _json_segment(parts[0], "header")
    payload = _json_segment(parts[1], "payload")
    warnings = []
    alg = header.get("alg")
    salg = alg.lower() if isinstance(alg, str) else None
    if alg is None:
        warnings.append("header has no 'alg' field")
    elif salg == "none":
        warnings.append("alg is 'none' — token is UNSIGNED")
    if not parts[2] and salg not in (None, "none"):
        warnings.append("signature segment is empty but alg is %r" % alg)
    for claim in TIME_CLAIMS:
        val = payload.get(claim)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and val > _MS_THRESHOLD:
            warnings.append("'%s' looks like milliseconds, not seconds (common bug)" % claim)
    return Token(header=header, payload=payload, signature_b64=parts[2], warnings=warnings)


def _num(payload, claim):
    val = payload.get(claim)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    return float(val)


def status(payload, now=None):
    """Return 'expired' | 'not_yet_valid' | 'active' | 'no_time_claims'.

    RFC 7519 semantics: exp/nbf are epoch SECONDS; now >= exp means expired.
    """
    ts = datetime.now(tz=timezone.utc).timestamp() if now is None else float(now)
    exp = _num(payload, "exp")
    nbf = _num(payload, "nbf")
    if exp is not None and ts >= exp:
        return "expired"
    if nbf is not None and ts < nbf:
        return "not_yet_valid"
    if exp is None and nbf is None:
        return "no_time_claims"
    return "active"


def _rel(seconds):
    s = int(abs(seconds))
    units = (("y", 31_536_000), ("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1))
    parts = []
    for name, size in units:
        if s >= size and len(parts) < 2:
            parts.append("%d%s" % (s // size, name))
            s %= size
    text = " ".join(parts) or "0s"
    return "in " + text if seconds > 0 else text + " ago"


def _iso(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def _report(tok, ts_now):
    lines = ["jwtpeek — decoded WITHOUT signature verification", ""]
    lines.append("header:")
    for key in sorted(tok.header):
        lines.append("  %s = %s" % (key, json.dumps(tok.header[key], ensure_ascii=False)))
    lines.append("payload:")
    for key in sorted(tok.payload):
        val = tok.payload[key]
        line = "  %s = %s" % (key, json.dumps(val, ensure_ascii=False))
        if key in TIME_CLAIMS and isinstance(val, (int, float)) and not isinstance(val, bool):
            iso = _iso(float(val))
            if iso:
                line += "  (%s, %s)" % (iso, _rel(float(val) - ts_now))
            else:
                line += "  (timestamp out of range)"
        lines.append(line)
    lines.append("status: %s" % status(tok.payload, ts_now).upper())
    for warning in tok.warnings:
        lines.append("warning: %s" % warning)
    return "\n".join(lines)


def explain(token, now=None):
    """Human-readable report for a token string."""
    ts_now = datetime.now(tz=timezone.utc).timestamp() if now is None else float(now)
    return _report(decode(token), ts_now)


def _parse_now(text):
    try:
        val = float(text)
    except ValueError:
        val = None
    if val is not None:
        if not math.isfinite(val):
            raise JWTError("--now must be a finite timestamp, got %r" % text)
        return val
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise JWTError("--now must be epoch seconds or ISO 8601, got %r" % text) from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _read_token(arg):
    if arg in (None, "-"):
        return sys.stdin.read()
    return arg


def _times_map(payload):
    out = {}
    for claim in TIME_CLAIMS:
        val = payload.get(claim)
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            out[claim] = _iso(float(val))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="jwtpeek",
        description="Decode and inspect a JWT offline. The signature is NEVER verified.",
    )
    ap.add_argument("token", nargs="?", help="JWT, or '-' / omitted to read from stdin")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    ap.add_argument("--claim", metavar="NAME", help="print one payload claim and exit")
    ap.add_argument("--check", action="store_true",
                    help="exit 3 unless status is active/no_time_claims")
    ap.add_argument("--now", metavar="WHEN",
                    help="epoch seconds or ISO 8601, for reproducible output")
    ap.add_argument("--version", action="version", version="jwtpeek " + __version__)
    args = ap.parse_args(argv)
    try:
        ts_now = _parse_now(args.now) if args.now else datetime.now(tz=timezone.utc).timestamp()
        tok = decode(_read_token(args.token))
    except JWEError as exc:
        print("jwtpeek: %s" % exc, file=sys.stderr)
        if exc.header:
            print("JWE header: " + json.dumps(exc.header, ensure_ascii=False), file=sys.stderr)
        return 1
    except JWTError as exc:
        print("jwtpeek: %s" % exc, file=sys.stderr)
        return 1
    if args.claim is not None:
        if args.claim not in tok.payload:
            print("jwtpeek: claim %r not in payload" % args.claim, file=sys.stderr)
            return 1
        val = tok.payload[args.claim]
        print(val if isinstance(val, str) else json.dumps(val, ensure_ascii=False))
        return 0
    st = status(tok.payload, ts_now)
    if args.json:
        out = {
            "header": tok.header,
            "payload": tok.payload,
            "status": st,
            "warnings": tok.warnings,
            "times": _times_map(tok.payload),
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(_report(tok, ts_now))
    if args.check and st in ("expired", "not_yet_valid"):
        return 3
    return 0
