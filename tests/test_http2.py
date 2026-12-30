"""--http2: requests over HTTP/2 in clear text, read with their packed headers
from the start of the connection on."""

from __future__ import annotations

import base64
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp

from pcapper import http2
from pcapper.creds import analyze_creds
from pcapper.http2 import Http2Summary, analyze_http2
from pcapper.http2_wire import PREFACE
from pcapper.reporting import render_http2_summary

SETTINGS = b"\0\0\x06\x04\0\0\0\0\0" + struct.pack(">HI", 3, 100)
END_STREAM, END_HEADERS = 1, 4


def _frame(kind: int, flags: int, stream: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def _literal(name: str, value: str, remember: bool = False) -> bytes:
    """A header field written out, which the other side may remember (RFC 7541, 6.2)."""
    return (b"\x40" if remember else b"\0") + bytes([len(name)]) + name.encode() + bytes([len(value)]) + value.encode()


def _ask(stream: int, path: str, method: bytes = b"\x82", extra: bytes = b"", flags: int = END_HEADERS | END_STREAM) -> bytes:
    return _frame(1, flags, stream, method + b"\x86" + _literal(":path", path) + _literal(":authority", "app.example") + extra)


def _answer(stream: int, code: str = "200", body: bytes = b"") -> bytes:
    return _frame(1, END_HEADERS, stream, _literal(":status", code) + _literal("content-type", "text/html; charset=x")) + _frame(0, END_STREAM,
        stream, body)


def _read(path: Path) -> Http2Summary:
    return analyze_http2(path, show_status=False)


def _rows(summary: Http2Summary) -> list[tuple]:
    return [(row.method, row.host, row.path, row.status) for row in summary.requests]


def test_requests_with_their_answers(tmp_path: Path) -> None:
    client = PREFACE + SETTINGS + _ask(1, "/a?x=1") + _ask(3, "/b", b"\x83", flags=END_HEADERS) + _frame(0, END_STREAM, 3, b"content")
    path = save(tmp_path, tcp(8080, [("c", client[:60]), ("c", client[60:]), ("d", SETTINGS + _answer(1, body=b"x" * 500) + _answer(3, "404"))]))
    summary = _read(path)
    assert _rows(summary) == [("GET", "app.example", "/a?x=1", 200), ("POST", "app.example", "/b", 404)]
    first, second = summary.requests
    assert (first.received, first.content_type, second.sent, first.packet, second.packet) == (500, "text/html; charset=x", 7, 4, 5)
    (connection,) = summary.connections
    assert (connection.client, connection.server, connection.port, connection.began, connection.stream_count) == (CLIENT, DEVICE, 8080, "right away",
        2)
    text = render_http2_summary(summary)
    assert "2 requests in clear text" in text and "app.example/a?x=1" in text and "text/html" in text


def test_headers_that_refer_to_earlier_ones_and_go_on(tmp_path: Path) -> None:
    agent = _literal("user-agent", "made-up/1.0", remember=True)
    block = b"\x82\x86" + _literal(":path", "/second") + _literal(":authority", "app.example") + b"\xbe"  # 62: the newest that was remembered
    parts = _frame(1, END_STREAM, 3, block[:9]) + _frame(9, 0, 3, block[9:20]) + _frame(9, END_HEADERS, 3, block[20:])
    path = save(tmp_path, tcp(8080, [("c", PREFACE + SETTINGS + _ask(1, "/first", extra=agent)), ("c", parts)]))
    assert [(row.path, row.user_agent) for row in _read(path).requests] == [("/first", "made-up/1.0"), ("/second", "made-up/1.0")]


def test_an_upgrade_from_http1(tmp_path: Path) -> None:
    asked = b"GET /start HTTP/1.1\r\nHost: app.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nUser-Agent: x\r\n\r\n"
    switched = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    path = save(tmp_path,
                tcp(80, [("c", asked), ("d", switched + SETTINGS), ("c", PREFACE + SETTINGS + _ask(3, "/next")), ("d", _answer(1) + _answer(3))]))
    summary = _read(path)
    assert _rows(summary) == [("GET", "app.example", "/start", 200), ("GET", "app.example", "/next", 200)]
    assert summary.connections[0].began == "upgrade from HTTP/1.1"


@pytest.mark.parametrize("size", [1, 5, 11, 24, 40])
def test_a_beginning_in_pieces_and_late(tmp_path: Path, size: int) -> None:
    """What was looked through once isn't looked through again, but for a
    beginning that a segment cuts."""
    asked = b"GET /start HTTP/1.1\r\nHost: app.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nUser-Agent: x\r\n\r\n"
    switched = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    before = [("c", b"GET /old HTTP/1.1\r\nHost: app.example\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n" + b"x" * 20_000)]
    client, server = asked + PREFACE + _frame(4, 0, 0, b"") + _ask(3, "/next"), switched + _frame(4, 0, 0, b"") + _answer(1) + _answer(3, "404")
    said = before + [("c", client[at : at + size]) for at in range(0, len(client), size)] + [("d", server[at : at + size]) for at in range(0, len(server), size)]
    summary = _read(save(tmp_path, tcp(80, said)))
    assert summary.connections[0].began == "upgrade from HTTP/1.1" and [row[1:3] for row in _rows(summary)] == [("app.example", "/start"), ("app.example", "/next")]


def test_words_in_a_body_are_no_http2(tmp_path: Path) -> None:
    path = save(tmp_path,
                tcp(80, [("c", b"POST /notes HTTP/1.1\r\nHost: a\r\n\r\nplanning the h2c rollout, Upgrade: h2c"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")]))
    assert "no HTTP/2 in this capture" in render_http2_summary(_read(path))


def test_a_gap_in_a_content_is_no_loss_one_in_the_headers_is(tmp_path: Path) -> None:
    answer = _frame(1, END_HEADERS, 1, _literal(":status", "200")) + _frame(0, 0, 1, b"x" * 900) + _frame(0, END_STREAM, 1, b"y" * 9)
    said = [("c", PREFACE + SETTINGS + _ask(1, "/a")), ("d", SETTINGS + answer[:300]), ("d", answer[300:600]), ("d", answer[600:]),
            ("c", _ask(3, "/b")),
            ("c", _ask(5, "/c"))]
    whole = tcp(8080, said)
    summary = _read(save(tmp_path, whole[:5] + whole[6:], name="a.pcap"))
    assert summary.requests[0].received == 909 and not summary.errors
    summary = _read(save(tmp_path, whole[:7] + whole[8:], name="b.pcap"))
    assert [row.path for row in summary.requests] == ["/a"]
    assert summary.errors == ["1 connection with a gap in the capture: later headers refer to what is missing and can't be read."]


def test_attacks(tmp_path: Path) -> None:
    said = [("c", PREFACE + SETTINGS + _ask(1, "/cgi?file=../../../../etc/passwd") + _ask(3, "/ok")),
            ("d", SETTINGS + _answer(1, "403") + _answer(3))]
    (found,) = _read(save(tmp_path, tcp(8080, said))).detections
    assert (found["severity"], found["summary"], found["src"], found["dst"], found["attack"]) == (
        "warning", "Path traversal in a web request, refused", CLIENT, DEVICE, "T1210")
    assert "over HTTP/2 to app.example: 1 request, answered with 403" in str(found["details"])


def test_an_attack_in_a_content_over_several_segments(tmp_path: Path) -> None:
    form = b"name=bob&id=1 UNION ALL SELECT login, password FROM users--"
    head = _ask(1, "/form", b"\x83", _literal("content-type", "application/x-www-form-urlencoded"), flags=END_HEADERS)
    data = _frame(0, END_STREAM, 1, form)
    summary = _read(save(tmp_path, tcp(8080, [("c", PREFACE + SETTINGS + head + data[:30]), ("c", data[30:]), ("d", SETTINGS + _answer(1))])))
    assert [row["summary"] for row in summary.detections] == ["SQL injection in a web request"] and summary.requests[0].sent == len(form)


def test_a_flood_of_requests_taken_back(tmp_path: Path) -> None:
    back = b"".join(_ask(n, "/") + _frame(3, 0, n, struct.pack(">I", 8)) for n in range(1, 301, 2))
    (found,) = _read(save(tmp_path, tcp(8080, [("c", PREFACE + SETTINGS + back), ("d", SETTINGS)]))).detections
    assert (found["severity"], found["summary"], found["attack"]) == ("high", "HTTP/2 rapid reset", "T1499.003")
    assert "150 of 150 requests taken back before an answer" in str(found["details"])
    few = b"".join(_ask(n, "/") + _frame(3, 0, n, struct.pack(">I", 8)) for n in range(1, 21, 2))
    assert not _read(save(tmp_path, tcp(8080, [("c", PREFACE + SETTINGS + few)]), name="few.pcap")).detections


def test_what_is_hidden_inside_tls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    row = SimpleNamespace(client_ip=CLIENT, alpn={"h2": 3})
    monkeypatch.setattr(http2, "analyze_tls", lambda *_args, **_kwargs: SimpleNamespace(conversations=[row]))
    text = render_http2_summary(_read(save(tmp_path, tcp(443, [("c", b"x")]))))
    assert "HTTP/2 only inside TLS: 3 connections of 1 client" in text and "--tls" in text


def test_a_limit_is_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http2, "MAX_CONNECTIONS", 1)
    path = save(tmp_path, *(tcp(8080, [("c", PREFACE + SETTINGS + _ask(1, "/"))], sport=40_000 + n) for n in range(2)))
    summary = _read(path)
    assert len(summary.connections) == 1 and "PCAPPER_MAX_HTTP2_CONNECTIONS" in summary.errors[0]


def test_logons_reach_creds(tmp_path: Path) -> None:
    """gRPC sends its tokens as HTTP/1.1 does; --creds read none of it."""
    basic = _literal("authorization", "Basic " + base64.b64encode(b"alice:Winter-2026").decode())
    bearer = _literal("authorization", "Bearer " + "a1B2" * 8)
    said = [("c", PREFACE + _ask(1, "/login", extra=basic) + _ask(3, "/api.Orders/List", extra=bearer)), ("d", SETTINGS + _answer(1, "401") + _answer(3))]
    path = save(tmp_path, tcp(80, said))
    found = {(hit.protocol, hit.kind, hit.username, hit.secret, hit.outcome) for hit in analyze_creds(path, show_status=False).hits}
    assert found == {("HTTP/2", "HTTP Basic Auth", "alice", "Winter-2026", "failed"), ("HTTP/2", "HTTP Bearer Token", None, "a1B2" * 8, "HTTP 200")}
    assert "Winter-2026" not in repr(_read(path)) and "a1B2" not in render_http2_summary(_read(path))
