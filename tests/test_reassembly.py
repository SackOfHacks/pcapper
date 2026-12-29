"""One direction of a TCP connection in the order it was sent, whatever order it
was captured in: twice sent bytes once, holes told, and sequence numbers that
start over behind 2**32 in place. Both defects were silent once: a file that was
never carved, and one with a hole that looked whole."""

from __future__ import annotations

import pytest

from pcapper.payloads import Bytes
from pcapper.reassembly import SEQ_MODULO, relative_seq


class TestRelativeSeq:
    def test_forward_distance(self) -> None:
        assert relative_seq(110, 100) == 10

    def test_backward_distance_is_negative(self) -> None:
        # A segment before the origin must sort before it, not 4 GB behind it.
        assert relative_seq(90, 100) == -10

    def test_distance_across_the_wrap_point(self) -> None:
        assert relative_seq(5, SEQ_MODULO - 5) == 10
        assert relative_seq(SEQ_MODULO - 5, 5) == -10

    def test_identity(self) -> None:
        assert relative_seq(1234, 1234) == 0


def _read(segments: list[tuple[int, bytes]], start: int | None = None) -> list[tuple[bytes, bool]]:
    """(bytes, whether they go on where the ones before stopped)."""
    side = Bytes()
    if start is not None:
        side.first = side.expected = start
    parts = [part for number, (seq, data) in enumerate(segments) for part in side.feed(seq % SEQ_MODULO, data, 0, (number, None))]
    return [(part.data, part.joins) for part in parts + side.finish()]


@pytest.mark.parametrize("start", [100, SEQ_MODULO - 6], ids=["low numbers", "numbers that start over"])
class TestOrder:
    def test_in_order_and_out_of_order(self, start: int) -> None:
        segments = [(start, b"AAAA"), (start + 4, b"BBBB"), (start + 8, b"CCCC")]
        whole = [(b"AAAA", False), (b"BBBB", True), (b"CCCC", True)]
        assert _read(segments, start) == whole
        assert _read([segments[1], segments[2], segments[0]], start) == whole

    def test_what_was_sent_twice_counts_once(self, start: int) -> None:
        assert _read([(start, b"AAAA"), (start, b"AAAA"), (start + 2, b"AABB"), (start + 1, b"AA")]) == [(b"AAAA", False), (b"BB", True)]

    def test_a_hole_is_told(self, start: int) -> None:
        assert _read([(start, b"AAAA"), (start + 10, b"BBBB"), (start + 14, b"CC")]) == [(b"AAAA", False), (b"BBBB", False), (b"CC", True)]


def test_nothing_sent() -> None:
    assert _read([]) == [] and _read([(5, b"")]) == []
