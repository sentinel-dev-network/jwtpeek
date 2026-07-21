import base64
import io
import json

import pytest

from jwtpeek import JWEError, JWTError, decode, explain, main, status

# RFC 7519 section 3.1 example token (spec test vector, not code).
RFC_TOKEN = (
    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
    ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)


def enc(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def mk(header=None, payload=None, sig=b"sigbytes"):
    hdr = enc(header if header is not None else {"alg": "HS256", "typ": "JWT"})
    pay = enc(payload if payload is not None else {})
    s = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return "%s.%s.%s" % (hdr, pay, s)


def test_roundtrip_header_payload():
    tok = decode(mk(payload={"sub": "u1", "n": 7, "ok": True}))
    assert tok.header == {"alg": "HS256", "typ": "JWT"}
    assert tok.payload == {"sub": "u1", "n": 7, "ok": True}
    assert tok.warnings == []


def test_rfc7519_known_answer():
    tok = decode(RFC_TOKEN)
    assert tok.header == {"typ": "JWT", "alg": "HS256"}
    assert tok.payload["iss"] == "joe"
    assert tok.payload["exp"] == 1300819380
    assert tok.payload["http://example.com/is_root"] is True
    assert status(tok.payload, now=1300819380) == "expired"
    assert status(tok.payload, now=1300819379) == "active"


def test_padding_variants():
    for pay in ({"a": 1}, {"ab": 1}, {"abc": 1}, {"abcd": 1}):
        assert decode(mk(payload=pay)).payload == pay


def test_bearer_prefix_and_whitespace():
    raw = mk(payload={"sub": "x"})
    mangled = "  Bearer " + raw[:20] + "\n" + raw[20:] + "  \n"
    assert decode(mangled).payload == {"sub": "x"}


def test_standard_alphabet_tolerated():
    raw = b'{"a":"??????"}'
    std = base64.b64encode(raw).decode().rstrip("=")
    assert "/" in std or "+" in std  # sanity: exercises the tolerance path
    hdr = enc({"alg": "HS256"})
    assert decode("%s.%s.sig" % (hdr, std)).payload == {"a": "??????"}


def test_alg_none_warning():
    tok = decode(enc({"alg": "none"}) + "." + enc({"sub": "x"}) + ".")
    assert any("UNSIGNED" in w for w in tok.warnings)


def test_empty_sig_with_real_alg_warns():
    tok = decode(enc({"alg": "RS256"}) + "." + enc({}) + ".")
    assert any("signature segment is empty" in w for w in tok.warnings)


def test_ms_timestamp_warning():
    tok = decode(mk(payload={"exp": 1_760_000_000_000}))
    assert any("milliseconds" in w for w in tok.warnings)


def test_bool_exp_is_not_a_timestamp():
    assert status({"exp": True}, now=100) == "no_time_claims"


def test_jwe_detected():
    seg = base64.urlsafe_b64encode(b"x").rstrip(b"=").decode()
    jwe = ".".join([enc({"alg": "RSA-OAEP", "enc": "A256GCM"})] + [seg] * 4)
    with pytest.raises(JWEError) as ei:
        decode(jwe)
    assert ei.value.header["enc"] == "A256GCM"


def test_wrong_segment_counts_rejected():
    for bad in ("abc", "a.b", "a.b.c.d"):
        with pytest.raises(JWTError):
            decode(bad)


def test_invalid_base64_rejected():
    with pytest.raises(JWTError):
        decode("!!!.%s.sig" % enc({}))


def test_bad_length_segment_rejected():
    hdr = enc({"alg": "HS256"})
    with pytest.raises(JWTError):
        decode("%s.%s.sig" % (hdr, "abcde"))  # len % 4 == 1


def test_non_json_payload_rejected():
    hdr = enc({"alg": "HS256"})
    bad = base64.urlsafe_b64encode(b"\xff\xfenot json").rstrip(b"=").decode()
    with pytest.raises(JWTError):
        decode("%s.%s.sig" % (hdr, bad))


def test_non_object_payload_rejected():
    hdr = enc({"alg": "HS256"})
    scalar = base64.urlsafe_b64encode(b'"just-a-string"').rstrip(b"=").decode()
    with pytest.raises(JWTError):
        decode("%s.%s.sig" % (hdr, scalar))


def test_oversize_rejected():
    with pytest.raises(JWTError):
        decode("a" * 1_000_001)


def test_empty_and_non_string_rejected():
    for bad in ("", "   ", None, 123):
        with pytest.raises(JWTError):
            decode(bad)


def test_status_transitions():
    assert status({"exp": 200}, now=100) == "active"
    assert status({"exp": 200}, now=200) == "expired"
    assert status({"nbf": 500}, now=100) == "not_yet_valid"
    assert status({"nbf": 500, "exp": 600}, now=550) == "active"
    assert status({"iat": 100}, now=200) == "no_time_claims"


def test_explain_dates_and_status():
    out = explain(mk(payload={"exp": 1300819380, "iss": "joe"}), now=1300819381)
    assert "2011-03-22 18:43:00 UTC" in out
    assert "status: EXPIRED" in out
    assert "WITHOUT signature verification" in out


def test_explain_escapes_control_chars():
    out = explain(mk(payload={"evil": "a\nb\x1b[31m"}), now=0)
    line = [l for l in out.splitlines() if l.strip().startswith("evil")][0]
    assert "\\n" in line and "\x1b" not in line


def test_explain_out_of_range_timestamp():
    out = explain(mk(payload={"exp": 1e18}), now=0)
    assert "out of range" in out


def test_cli_json(capsys):
    rc = main([mk(payload={"sub": "u1", "exp": 1300819380}), "--json", "--now", "2000000000"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["payload"]["sub"] == "u1"
    assert out["status"] == "expired"
    assert out["times"]["exp"] == "2011-03-22 18:43:00 UTC"


def test_cli_claim(capsys):
    assert main([mk(payload={"iss": "joe"}), "--claim", "iss"]) == 0
    assert capsys.readouterr().out.strip() == "joe"
    assert main([mk(payload={"n": [1, 2]}), "--claim", "n"]) == 0
    assert capsys.readouterr().out.strip() == "[1, 2]"


def test_cli_claim_missing(capsys):
    assert main([mk(), "--claim", "nope"]) == 1
    assert "not in payload" in capsys.readouterr().err


def test_cli_check_exit_codes():
    assert main([mk(payload={"exp": 99}), "--check", "--now", "100"]) == 3
    assert main([mk(payload={"exp": 101}), "--check", "--now", "100"]) == 0


def test_cli_now_iso():
    assert main([mk(payload={"exp": 1300819380}), "--check",
                 "--now", "2026-01-01T00:00:00Z"]) == 3


def test_cli_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(mk(payload={"sub": "s"})))
    assert main(["--json"]) == 0
    assert json.loads(capsys.readouterr().out)["payload"]["sub"] == "s"


def test_cli_invalid_token(capsys):
    assert main(["not-a-jwt"]) == 1
    assert "jwtpeek:" in capsys.readouterr().err


def test_cli_jwe(capsys):
    seg = base64.urlsafe_b64encode(b"x").rstrip(b"=").decode()
    jwe = ".".join([enc({"alg": "dir", "enc": "A128GCM"})] + [seg] * 4)
    assert main([jwe]) == 1
    err = capsys.readouterr().err
    assert "JWE" in err and "A128GCM" in err


def test_cli_bad_now(capsys):
    for bad in ("banana", "nan", "inf"):
        assert main([mk(), "--now", bad]) == 1
        assert "--now" in capsys.readouterr().err
