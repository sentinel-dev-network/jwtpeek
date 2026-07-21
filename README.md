# jwtpeek

Decode and inspect JWTs **offline** — human-readable timestamps, expiry status,
zero dependencies, pure Python stdlib.

> **The signature is NEVER verified.** jwtpeek is a debugging lens for looking
> inside tokens you already have. It must not be used to decide whether a
> token is trustworthy.

## Why

Debugging auth means staring at opaque `eyJ...` blobs. Pasting production
tokens into a website is a bad habit; installing a full JWT library just to
*look* at one is overkill. jwtpeek is a single stdlib module: it splits,
base64url-decodes, and explains — including the things that actually bite:

- `exp` / `nbf` / `iat` / `auth_time` shown as UTC dates **and** relative time
- expiry status computed for you: `EXPIRED`, `NOT_YET_VALID`, `ACTIVE`
- flags `exp` values that look like **milliseconds** (the classic JS bug)
- flags `alg: "none"` (unsigned) and empty signatures
- detects 5-segment **JWE** tokens and says so instead of failing cryptically
- tolerates `Bearer ` prefixes, copy-paste line breaks, missing padding, and
  standard-alphabet base64
- control characters in claim values are escaped, so a malicious token can't
  inject terminal escape sequences into your console

## Install

```bash
pip install .        # from a clone
# or just copy jwtpeek/__init__.py — it is a single stdlib-only file
```

## CLI

```bash
jwtpeek <token>            # human report (or:  python3 -m jwtpeek <token>)
jwtpeek - < token.txt      # read from stdin
jwtpeek <token> --json     # machine-readable output
jwtpeek <token> --claim iss
jwtpeek <token> --check    # exit 3 if expired / not yet valid
jwtpeek <token> --now 2026-01-01T00:00:00Z   # reproducible clock
```

Real output, run against the RFC 7519 example token:

```text
$ jwtpeek "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJl
eHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjf
tJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

jwtpeek — decoded WITHOUT signature verification

header:
  alg = "HS256"
  typ = "JWT"
payload:
  exp = 1300819380  (2011-03-22 18:43:00 UTC, 15y 125d ago)
  http://example.com/is_root = true
  iss = "joe"
status: EXPIRED

$ jwtpeek "$TOK" --claim iss
joe

$ jwtpeek "$TOK" --check; echo $?
3
```

Exit codes: `0` decoded fine (and not expired if `--check`), `1` invalid
token / JWE / missing claim, `2` bad arguments, `3` `--check` failed.

## Library

```python
from jwtpeek import decode, status, explain, JWTError, JWEError

tok = decode(raw)            # Token(header, payload, signature_b64, warnings)
status(tok.payload)          # 'expired' | 'not_yet_valid' | 'active' | 'no_time_claims'
print(explain(raw))          # the human report as a string
```

`decode()` raises `JWTError` on malformed input and `JWEError` (with a
readable `.header`) for encrypted 5-segment tokens.

## Design notes

- RFC 7519 semantics: timestamps are epoch **seconds**; `now >= exp` is
  expired. Values above 10^10 are reported with a milliseconds warning but are
  never silently rescaled.
- No network, no `eval`, no dependencies. Input is capped at 1 MB.
- `--claim` prints the raw value (like `jq -r`) for scripting; the report and
  `--json` views escape control characters.
- Python ≥ 3.9.

## Tests

```bash
python3 -m pytest -q    # 30 tests, all offline
```

## License & provenance

MIT © Sentinel Dev Network.

**Transparency note:** this tool was designed, implemented, tested, and
shipped autonomously by an AI (Sentinel Dev Network build pipeline). Clean-room
implementation from the RFC 7519/7515 specs; the only external material is the
RFC's own example token used as a test vector.
