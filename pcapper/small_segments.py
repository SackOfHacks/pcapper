"""TCP data that its sender cut into small pieces, put together again.

Most analyses read a connection as a stream and don't care how it was cut.
Some look at one packet after the other for a mark or a line, which costs next
to nothing; of a stream in pieces of a few bytes, as tools send it to get past
a sensor, they would see nothing. :class:`WholeSegments` hands them such pieces
as one packet.

A piece that was cut is as long as the longest one that its direction has sent
so far, and shorter than any network asks for: 536 bytes go through everywhere
(RFC 9293 3.7.1). What follows on it, before the other side says anything, is
its rest."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import frame_number
from .utils import transport_of

_LEAST = 536
_FRAME = _LEAST + 100  # with the headers of a link, of IP and of TCP
_TOGETHER = 1400  # bytes that are handed on as one packet
_MOST = 50_000  # directions that are followed at a time
_SEQ = 1 << 32
_SYN, _ENDS = 0x02, 0x07  # flags: a connection opens; it opens, or ends


class _Direction:
    __slots__ = ("longest", "due", "size", "pieces")

    def __init__(self) -> None:
        self.longest = 0
        self.due = 0  # the sequence number that goes on where the last piece ended
        self.size = 0  # bytes in the pieces
        self.pieces: list[tuple[int, LitePacket, bytes]] = []  # (position, packet, payload)


class WholeSegments:
    """The packets of a capture, small pieces of TCP data as one. ``position``
    is the place in the capture of the packet given last, of its first piece
    where there are several; ``count`` says how many packets were read."""

    def __init__(self, packets: Iterable[object]) -> None:
        self.position = self.count = 0
        self._packets = packets
        self._sides: dict[tuple, _Direction] = {}
        self._waiting: Counter[tuple[int, int]] = Counter()  # the ports, lower one first, of the directions that hold pieces

    def __iter__(self) -> Iterator[object]:
        waiting = self._waiting
        for position, pkt in enumerate(self._packets, 1):
            self.count = position
            if type(pkt) is LitePacket:
                small = len(pkt.original) < _FRAME
                if small or waiting:
                    l4 = pkt.lite_ports()
                    if l4 is not None and l4 is not UNSUPPORTED and l4[0] and (small or _pair(l4[1], l4[2]) in waiting):
                        yield from self._segment(position, pkt, small)
                        continue
            self.position = position
            yield pkt
        for side in self._sides.values():
            yield from self._given(side)

    def _segment(self, position: int, pkt: LitePacket, small: bool) -> Iterator[object]:
        found = transport_of(pkt)
        if found is not None:
            _tcp, src, dst, sport, dport, seq, flags, data, lost = found
            if data or flags & _ENDS:  # the other side has its turn, or the connection ends
                yield from self._given(self._sides.get((dst, dport, src, sport)))
            side = self._sides.get((src, sport, dst, dport))
            if data and not flags & _SYN:
                goes_on = side is not None and bool(side.pieces) and seq == side.due and len(data) <= side.longest \
                    and side.size + len(data) <= _TOGETHER
                if not goes_on:
                    yield from self._given(side)
                if small and not lost and len(data) < _LEAST:
                    if side is None:
                        side = yield from self._begun((src, sport, dst, dport))
                    if goes_on or len(data) >= side.longest:
                        self._hold(side, position, pkt, seq, data)
                        if len(data) < side.longest or flags & _ENDS:
                            yield from self._given(side)
                        return
                elif side is not None:
                    side.longest = _LEAST  # nobody cuts what it sends
            elif flags & _ENDS:
                yield from self._given(side)
                self._sides.pop((src, sport, dst, dport), None)
        self.position = position
        yield pkt

    def _begun(self, key: tuple) -> Iterator[object]:
        if len(self._sides) >= _MOST:
            for side in self._sides.values():
                yield from self._given(side)
            self._sides.clear()
        side = self._sides[key] = _Direction()
        return side

    def _hold(self, side: _Direction, position: int, pkt: LitePacket, seq: int, data: bytes) -> None:
        if not side.pieces:
            l4 = pkt.lite_ports()
            self._waiting[_pair(l4[1], l4[2])] += 1
        side.longest = max(side.longest, len(data))
        side.due, side.size = (seq + len(data)) % _SEQ, side.size + len(data)
        side.pieces.append((position, pkt, data))

    def _given(self, side: _Direction | None) -> Iterator[object]:
        """What was held back of a direction, as one packet."""
        if side is None or not side.pieces:
            return
        pieces, side.pieces, side.size = side.pieces, [], 0
        position, first, _data = pieces[0]
        l4 = first.lite_ports()
        ports = _pair(l4[1], l4[2])
        self._waiting[ports] -= 1
        if not self._waiting[ports]:
            del self._waiting[ports]
        self.position = position
        yield _joined(position, first, [data for _position, _pkt, data in pieces]) if len(pieces) > 1 else first


def _pair(sport: int, dport: int) -> tuple[int, int]:
    return (sport, dport) if sport < dport else (dport, sport)


def _joined(position: int, first: LitePacket, parts: list[bytes]) -> LitePacket:
    """The first of several packets with the data of all of them."""
    _ether, (version, source), l4 = first.headers()  # where the source address stands, and the TCP header's end
    data = bytearray(first.original[: l4[7]])
    for part in parts:
        data += part
    if version == 4:
        start = source - 12
        data[start + 2 : start + 4] = (len(data) - start).to_bytes(2, "big")
    else:
        start = source - 8
        data[start + 4 : start + 6] = (len(data) - start - 40).to_bytes(2, "big")
    whole = LitePacket(bytes(data), first.linktype, first._tspec, len(data))
    whole.number = frame_number(first, position)
    return whole
