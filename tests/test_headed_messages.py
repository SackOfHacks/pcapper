"""Messages with a first line, headers and a body, as winrm.py and voip.py
read them from connections."""

from __future__ import annotations

import re
import time

from pcapper.headed_messages import HeadedMessages, read_message
from pcapper.tcp_order import Directions, Lines

_OPENS = re.compile(rb"HTTP/1\.1 |POST ").match
_HEAD = b"POST /a HTTP/1.1\r\nHost: one\r\n"


def _read(*segments: tuple[int, bytes], acknowledged: int = 0) -> list:
    streams = Directions(lambda: HeadedMessages(_OPENS))
    out = []
    for number, (seq, data) in enumerate(segments):
        out += streams.feed("a", seq, data, 0, number)
    return out + (list(streams.acknowledged("a", acknowledged)) if acknowledged else []) + list(streams.finish())


def test_a_datagram_is_one_message() -> None:
    message = read_message(b"\r\nPOST /a HTTP/1.1\r\nSubject: a very\r\n  long one\r\nVia: x\r\nVia: y\r\n\r\nbody", 7)
    assert message.first_line == "POST /a HTTP/1.1" and message.get("subject") == "a very long one"
    assert message.all("via") == ["x", "y"] and message.get("none", "via") == "x" and message.body == b"body" and message.origin == 7


def test_messages_are_put_together_from_segments() -> None:
    whole = _HEAD + b"Content-Length: 5\r\n\r\nfirst" + _HEAD + b"\r\n" + b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n"
    for size in (1, 7, 64, len(whole)):
        found = _read(*((at, whole[at : at + size]) for at in range(0, len(whole), size)))
        assert [(m.first_line.split()[0], m.body, m.whole) for m in found] == [("POST", b"first", True), ("POST", b"", True),
            ("HTTP/1.1", b"abcde", True)]
    assert found[0].origin == 0


def test_the_end_of_a_head_may_be_cut_anywhere() -> None:
    for end in (b"\r\n\r\n", b"\n\n", b"\r\n\n", b"\n\r\n"):
        whole = b"POST /a HTTP/1.1\r\nContent-Length: 4" + end + b"body"
        for cut in range(1, len(whole) - 1):
            for again in range(cut + 1, min(cut + 6, len(whole))):
                found = _read((0, whole[:cut]), (cut, whole[cut:again]), (again, whole[again:]))
                assert [(m.first_line, m.get("content-length"), m.body, m.whole) for m in found] == [("POST /a HTTP/1.1", "4", b"body", True)]


def test_a_head_that_never_ends_is_read_in_time() -> None:
    """One byte a packet; it was searched from its beginning with each."""
    begin = time.perf_counter()
    assert _read((0, _HEAD), *((len(_HEAD) + at, b"a") for at in range(60_000))) == []
    assert time.perf_counter() - begin < 4


def test_the_order_of_the_packets_does_not_matter() -> None:
    whole = _HEAD + b"Content-Length: 6\r\n\r\nabcdef"
    parts = [(at, whole[at : at + 20]) for at in range(0, len(whole), 20)]
    assert [m.body for m in _read(parts[0], *reversed(parts[1:]))] == [b"abcdef"]


def test_a_gap_leaves_the_message_marked_as_not_whole() -> None:
    whole = _HEAD + b"Content-Length: 30\r\n\r\n" + b"x" * 30
    body_at = len(whole) - 30
    found = _read((0, whole[: body_at + 10]), (body_at + 20, whole[body_at + 20 :]), acknowledged=len(whole))
    assert [(m.first_line, len(m.body), m.whole) for m in found] == [("POST /a HTTP/1.1", 20, False)]


def test_what_is_no_message_is_left_out() -> None:
    assert _read((0, b"\x16\x03\x01 not a message"), (18, b"nor this")) == []


def test_a_message_after_bytes_of_another_kind_is_found() -> None:
    assert [m.first_line for m in _read((0, b"end of a body"), (13, _HEAD + b"\r\n"))] == ["POST /a HTTP/1.1"]


def test_messages_that_have_no_body_in_spite_of_their_headers() -> None:
    size = b"Content-Length: 9\r\n\r\n"
    after = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"
    for code in (b"204 No Content", b"304 Not Modified", b"100 Continue"):
        assert [m.body for m in _read((0, b"HTTP/1.1 " + code + b"\r\n" + size + after))] == [b"", b"ab"]
    asked = iter([True, False])
    streams = Directions(lambda: HeadedMessages(_OPENS, lambda _message: next(asked)))
    assert [m.body for m in streams.feed("a", 0, b"HTTP/1.1 200 OK\r\n" + size + after, 0, 0)] == [b"", b"ab"]


def test_a_syn_tells_which_byte_is_the_first() -> None:
    streams = Directions(lambda: Lines(lambda _line: True))
    assert streams.renews("a", 99) == [] and streams.renews("a", 99) is None  # sent twice
    assert streams.feed("a", 106, b"two\n") == [] and [line for _origin, line in streams.feed("a", 100, b"one a\n")] == [b"one a", b"two"]
    streams.feed("a", 110, b"rest")
    assert [line for _origin, line in streams.renews("a", 5_000)] == [b"rest"]  # what the connection before it left
    assert [line for _origin, line in streams.feed("a", 5_001, b"new\n")] == [b"new"]


def test_a_capture_somebody_made_up_need_not_count_the_syn() -> None:
    streams = Directions(lambda: Lines(lambda _line: True))
    streams.renews("a", 0)
    assert [line for _origin, line in streams.feed("a", 0, b"first\n")] == [b"first"]
