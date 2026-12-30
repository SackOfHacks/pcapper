"""--secrets: what was only encoded, and what it holds. Web tokens with their
issuer, owner and end, forged ones told; private keys; texts under Base64, hex
and percent signs. No secret is printed, and logons are left to --creds."""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Optional

from ot_talk import CLIENT, DEVICE, T0, save, tcp

from pcapper.reporting import render_secrets_summary
from pcapper.secrets import SecretsSummary, analyze_secrets, decoded, masked, merge_secrets_summaries, tells, web_token
from pcapper.utils import to_serializable


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _token(claims: dict, algorithm: str = "HS256", signature: Optional[bytes] = b"made-up signature of 32 bytes...") -> str:
    head = _b64(json.dumps({"alg": algorithm, "typ": "JWT"}).encode())
    return f"{head}.{_b64(json.dumps(claims).encode())}.{_b64(signature) if signature else ''}"


CLAIMS = {"iss": "https://login.example.com", "sub": "bob", "iat": int(T0) - 60, "exp": int(T0) + 3600, "role": "user"}


def _read(path: Path) -> SecretsSummary:
    return analyze_secrets(path, show_status=False)


def _web(*pairs: tuple[str, str], **kwargs: object) -> list:
    """Requests with their answers in one connection."""
    return tcp(80, [(side, text.encode()) for asked, answered in pairs for side, text in (("c", asked), ("d", answered))], **kwargs)


def _get(token: str, code: int = 200) -> tuple[str, str]:
    return (f"GET /api/me HTTP/1.1\r\nHost: app.example.com\r\nAuthorization: Bearer {token}\r\n\r\n",
            f"HTTP/1.1 {code} X\r\nContent-Length: 0\r\n\r\n")


def test_what_a_web_token_says(tmp_path: Path) -> None:
    late = _token({**CLAIMS, "sub": "carol", "exp": int(T0) - 7200})
    path = save(tmp_path, _web(_get(_token(CLAIMS)), _get(_token(CLAIMS)), _get(late, 401)))
    good, over = _read(path).tokens
    assert (good.algorithm, good.issuer, good.subject, good.expires, good.place, good.count) == (
        "HS256", "https://login.example.com", "bob", T0 + 3600, "Authorization header", 2)
    assert good.answers == {200: 2} and over.answers == {401: 1} and over.packet == 8
    text = render_secrets_summary(_read(path))
    assert "over for 2h" in text and "59m 57s" in text and "--creds" in text
    assert not _read(path).detections


def test_a_token_is_not_given_away(tmp_path: Path) -> None:
    token = _token(CLAIMS)
    summary = _read(save(tmp_path, _web(_get(token))))
    export = json.dumps(to_serializable(summary))
    for piece in token.split("."):
        assert piece not in render_secrets_summary(summary) and piece not in export
    assert "identity" not in export and "signature" not in export


def test_a_token_across_segments_is_read_whole(tmp_path: Path) -> None:
    asked, answered = _get(_token(CLAIMS))
    path = save(tmp_path, tcp(80, [("c", asked[:120].encode()), ("c", asked[120:].encode()), ("d", answered.encode())]))
    assert [row.subject for row in _read(path).tokens] == ["bob"]


def _issued(token: str) -> tuple[str, str]:
    body = json.dumps({"access_token": token})
    return ("POST /login HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 0\r\n\r\n",
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}")


def test_a_token_without_its_signature_is_forged(tmp_path: Path) -> None:
    path = save(tmp_path, _web(_issued(_token(CLAIMS)), _get(_token({**CLAIMS, "role": "admin"}, "none", None))))
    (found,) = _read(path).detections
    assert (found["severity"], found["summary"], found["src"], found["dst"], found["attack"], found["packet"]) == (
        "high", "Web token forged", CLIENT, DEVICE, "T1606", 6)
    assert found["details"] == ('the token for "bob" came back (answered with 200) without its signature and with another role, '
                                "made from the HS256 one in packet 5")
    assert "a web token was forged" in render_secrets_summary(_read(path))


def test_a_forged_token_that_was_refused(tmp_path: Path) -> None:
    path = save(tmp_path, _web(_issued(_token(CLAIMS)), _get(_token({**CLAIMS, "sub": "root", "jti": "1"}), 403),
                               _get(_token({**CLAIMS, "role": "admin"}), 403)))
    (found,) = _read(path).detections  # the token with a number of its own is another one
    assert (found["severity"], found["summary"]) == ("warning", "Web token forged refused")
    assert "came back (answered with 403) with the old signature and with another role" in str(found["details"])


def test_an_unsigned_token_is_a_weakness(tmp_path: Path) -> None:
    (found,) = _read(save(tmp_path, _web(_get(_token(CLAIMS, "none", None))))).detections
    assert (found["severity"], found["summary"]) == ("warning", "Web token without a signature") and "attack" not in found
    assert found["details"] == ('a token for "bob" from https://login.example.com in the Authorization header, which anybody can write himself '
                                "(answered with 200)")


def test_what_looks_like_a_token_is_none() -> None:
    assert web_token("eyJhbGciOiJub25lIn0.bm90IGpzb24.x") is None  # its claims are no JSON
    assert web_token("eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiJib2IifQ.x") is None  # names no algorithm
    sealed = web_token(".".join([_b64(b'{"alg":"RSA-OAEP","enc":"A256GCM"}'), "a2V5", "aXY", "dGV4dA", "dGFn"]))
    assert sealed is not None and sealed.encrypted and sealed.signed


KEY_BODY = "MIIEowIBAAKCAQEAmadeupmadeupmadeupmadeupmadeupmadeupmadeupmade\n" * 3


def test_private_keys(tmp_path: Path) -> None:
    told = "-----BEGIN {}PRIVATE KEY-----\n{}{}-----END {}PRIVATE KEY-----\n"
    path = save(
        tmp_path, tcp(21, [("d", told.format("RSA ", "", KEY_BODY, "RSA ").encode())]),
        tcp(22022, [("c", told.format("RSA ", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n", KEY_BODY, "RSA ").encode())], sport=40_001),
        tcp(80, [("d", b"A key starts with -----BEGIN RSA PRIVATE KEY----- and\nends with -----END RSA PRIVATE KEY-----\n")], sport=40_002))
    summary = _read(path)
    assert [(row.kind, row.protected) for row in summary.keys] == [("RSA", False), ("RSA", True)]
    assert [(row["severity"], row["summary"], row["src"]) for row in summary.detections] == [
        ("high", "Private key in clear text", DEVICE), ("warning", "Private key in clear text", CLIENT)]
    assert summary.detections[0]["details"] == "an RSA key, without a passphrase: whoever listens can use it"
    assert not summary.values and "MIIEow" not in render_secrets_summary(summary)


def test_encoded_texts_with_the_field_they_stood_in(tmp_path: Path) -> None:
    said = base64.b64encode(b'{"host": "PC-7", "user": "bob", "password": "made-up"}').decode()
    twice = base64.b64encode(base64.b64encode(b"the meeting is on friday at nine")).decode()
    plain = binascii.hexlify(b"id=7&task=list all files").decode()
    needless = "".join(f"%{byte:02x}" for byte in b"select name from users")
    path = save(tmp_path,
                tcp(80,
                    [("c", f"GET /gate?d={said}&q=a%20b%3D1 HTTP/1.1\r\nCookie: s={twice}\r\nX-Id: {plain}\r\nX-Q: {needless}\r\n\r\n".encode())]))
    rows = {row.place: (row.encoding, row.text) for row in _read(path).values}
    assert rows == {
        "parameter d": ("Base64", '{"host": "PC-7", "user": "bob", "password": "[REDACTED]"}'),
        "cookie s": ("Base64 in Base64", "the meeting is on friday at nine"),
        "X-Id header": ("hex", "id=7&task=list all files"),
        "X-Q header": ("percent signs", "select name from users"),
    }


def test_what_is_ordinary_or_belongs_to_another_report(tmp_path: Path) -> None:
    secret = base64.b64encode(b"alice:made-up words").decode()
    lines = base64.encodebytes(b"An ordinary letter, that a mail program has encoded line by line for its way. " * 4).decode()
    command = base64.b64encode(b"cmd.exe /c whoami /all").decode()
    path = save(
        tmp_path, tcp(80, [("c", f"GET /getUserAccountInformation/ContentEncodingType HTTP/1.1\r\nAuthorization: Basic {secret}\r\n\r\n".encode())]),
        tcp(25, [("c", b"AUTH LOGIN\r\n"), ("d", b"334 VXNlcm5hbWU6\r\n"), ("c", base64.b64encode(b"alice miller") + b"\r\n"),
                 ("d", b"334 UGFzc3dvcmQ6\r\n"), ("c", base64.b64encode(b"correct horse battery") + b"\r\n"), ("d", b"235 ok\r\n"),
                 ("c", b"Subject: =?utf-8?B?" + base64.b64encode(b"greetings from the sea") + b"?=\r\n" + lines.encode())], sport=40_001),
        tcp(4444, [("c", command.encode() + b"\n")], sport=40_002))
    assert not _read(path).values


def test_what_tells_something() -> None:
    assert all(tells(text) for text in ('{"a": 1}', "user=bob&x=1", "http://evil.example/x", "meet me at nine", "alice:made-up"))
    assert not any(tells(text) for text in ("1SzjSi\n,", "hhy<Qxs7Ska", "yuk3O8iClFy", "MajCFy=#", "aaaaaaaa", "ab cd ef"))
    assert decoded("MaxTempTableSizeInMemory") == ("", "") and decoded("1234567890123456") == ("", "")
    assert masked("alice:made-up") == "alice:[REDACTED]" and masked("token=abc123 a=1") == "token=[REDACTED] a=1"


def test_captures_together(tmp_path: Path) -> None:
    one = _read(save(tmp_path, _web(_get(_token(CLAIMS))), name="a.pcap"))
    two = _read(save(tmp_path, _web(_get(_token(CLAIMS), 403), at=T0 + 500), name="b.pcap"))
    both = merge_secrets_summaries([one, two])
    (token,) = both.tokens
    assert (token.count, token.packet, token.answers, both.total_packets) == (2, 0, {200: 1, 403: 1}, one.total_packets + two.total_packets)
    assert one.tokens[0].answers == {200: 1}  # left as it was


def test_a_capture_without_any(tmp_path: Path) -> None:
    text = render_secrets_summary(_read(save(tmp_path, tcp(80, [("c", b"GET / HTTP/1.1\r\n\r\n")]))))
    assert "no web tokens, private keys or encoded texts in this capture" in text
