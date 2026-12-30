"""One direction of a TCP connection in the order it was sent.

Packets reach a capture out of order, twice, or not at all. :class:`InOrder`
hands its subclass every byte once, in sequence, and tells it where bytes are
missing, so a protocol reader (:mod:`pcapper.smb_wire`,
:mod:`pcapper.ftp_control`) only has to cut messages. It works as the capture
is read and holds no more than the few segments that wait for an earlier one.
:class:`FlowTable` keeps everything instead, for readers that want a stream
whole.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable, Iterator, NamedTuple, Optional

_HELD_SEGMENTS, _HELD_BYTES = 64, 1 << 20  # waiting for one that is missing
_FAR = 1 << 24  # further apart than any window: another connection on the same ports
SEQ = 1 << 32


class InOrder:
    """Subclasses give what the bytes mean: :meth:`take` the next ones,
    :meth:`skip` those that the capture does not hold (with the origin of
    what comes behind them), :meth:`flush` the end."""

    key: Any = None  # the direction, by the name that :class:`Directions` has for it

    def __init__(self) -> None:
        self.first: Optional[int] = None  # sequence number of the first byte seen
        self.expected: Optional[int] = None
        self.held: dict[int, tuple[bytes, int, Any]] = {}  # sequence: segment before its turn
        self.held_bytes = 0

    def take(self, data: bytes, origin: Any) -> list:
        raise NotImplementedError

    def skip(self, missing: int, origin: Any) -> list:
        raise NotImplementedError

    def flush(self) -> list:
        return []

    def feed(self, seq: int, data: bytes, lost: int = 0, origin: Any = None) -> list:
        """``lost`` counts the bytes of the segment that a snaplen cut off,
        ``origin`` is handed on with the bytes (a packet number, a time)."""
        if self.expected is None:
            self.first = self.expected = seq
        ahead = self._ahead(seq)
        if ahead == -1 and self.first == self.expected and len(data) > 1:  # made up: the SYN wasn't counted
            self.first, self.expected, ahead = seq, seq, 0
        if not -_FAR < ahead < _FAR:
            done = self.finish()
            self.first = self.expected = seq
            return done + self._next(seq, data, lost, origin)
        if ahead > 0:
            if seq not in self.held or len(self.held[seq][0]) < len(data):
                self.held_bytes += len(data) - len(self.held.get(seq, (b"",))[0])
                self.held[seq] = (data, lost, origin)
            full = len(self.held) > _HELD_SEGMENTS or self.held_bytes > _HELD_BYTES
            return self._release(missing=True) if full else []
        return self._next(seq, data, lost, origin) + (self._release(missing=False) if self.held else [])

    def acknowledged(self, ack: int) -> list:
        """The other side has every byte before ``ack``: what the held
        segments still wait for there was sent, and the capture lacks it."""
        out: list = []
        while self.held and self._ahead(min(self.held, key=self._ahead)) <= self._ahead(ack) < _FAR:
            out += self._release(missing=True)
        return out

    def finish(self) -> list:
        """The end of the connection or of the capture."""
        out: list = []
        while self.held:
            out += self._release(missing=True)
        return out + self.flush()

    def _ahead(self, seq: int) -> int:
        return (seq - (self.expected or 0) + SEQ // 2) % SEQ - SEQ // 2

    def _release(self, missing: bool) -> list:
        """The held segments whose turn has come; with ``missing``, the one
        they wait for is given up first."""
        out: list = []
        while self.held:
            seq = min(self.held, key=self._ahead)
            ahead = self._ahead(seq)
            if ahead > 0:
                if not missing:
                    break
                missing = False
                out += self.skip(ahead, self.held[seq][2])
                self.expected = seq
            data, lost, origin = self.held.pop(seq)
            self.held_bytes -= len(data)
            out += self._next(seq, data, lost, origin)
        return out

    def _next(self, seq: int, data: bytes, lost: int, origin: Any) -> list:
        seen = -self._ahead(seq)
        if seen >= len(data) + lost:
            return []  # sent again
        lost -= max(0, seen - len(data))
        data = data[seen:]
        self.expected = ((self.expected or 0) + len(data) + lost) % SEQ
        out = self.take(data, origin) if data else []
        return out + self.skip(lost, origin) if lost else out


class Lines(InOrder):
    """One direction cut into lines, each with the origin of its first byte.
    Behind a gap, ``opens`` tells whether a segment starts with a new line."""

    longest = 4096

    def __init__(self, opens: Callable[[bytes], object]) -> None:
        super().__init__()
        self.opens = opens
        self.buffer = bytearray()
        self.origin: Any = None
        self.whole = True  # the buffer starts where a line does

    def take(self, data: bytes, origin: Any) -> list:
        out = []
        if not self.whole and self.opens(data):
            self.whole = True
        *ended, rest = data.split(b"\n")
        for part in ended:
            if self.whole:
                out.append((self.origin if self.buffer else origin, bytes(self.buffer) + part))
            self.buffer.clear()
            self.whole = True
        if rest:
            if not self.buffer:
                self.origin = origin
            self.buffer += rest[: max(0, self.longest - len(self.buffer))]
        return out

    def skip(self, missing: int, origin: Any) -> list:
        self.buffer.clear()
        self.whole = False
        return []

    def flush(self) -> list:
        out = [(self.origin, bytes(self.buffer))] if self.whole and self.buffer else []
        self.buffer.clear()
        self.whole = True
        return out


class Piece(NamedTuple):
    """What :class:`Messages` makes of a direction: a message (``whole``),
    bytes that belong to none, or, without data, a gap in the capture."""

    data: Optional[bytes]
    whole: bool
    key: Any  # the direction
    origin: Any  # of the first byte, or of the one behind the gap


class Messages(InOrder):
    """One direction cut into messages. ``size(data)`` says how long the one
    is that the bytes open with: 0 when they open with none, None when more
    of them are needed to tell. A single byte that belongs to no message is
    left out: TCP's keep-alives carry one."""

    def __init__(self, size: Callable[[bytes], Optional[int]]) -> None:
        super().__init__()
        self.size = size
        self.buffer = bytearray()
        self.origin: Any = None
        self.adrift = False  # the buffer's place in a message is not known
        self.lost = False  # because a part was not captured

    def take(self, data: bytes, origin: Any) -> list[Piece]:
        if self.adrift:
            if not self.size(data):
                return [] if self.lost or len(data) < 2 else [Piece(data, False, self.key, origin)]
            self.adrift = self.lost = False
        if not self.buffer:
            self.origin = origin
        self.buffer += data
        out: list = []
        while self.buffer:
            size = self.size(self.buffer)
            if size == 0:
                # What earlier segments left opens no message (the byte of a
                # keep-alive, say), but this segment may do so alone.
                left = len(self.buffer) - len(data)
                fresh = left > 0 and bool(self.size(data))
                stray = bytes(self.buffer[:left] if fresh else self.buffer)
                if len(stray) > 1:
                    out.append(Piece(stray, False, self.key, self.origin))
                self.origin = origin
                if fresh:
                    del self.buffer[:left]
                    continue
                self.buffer.clear()
                self.adrift = True
            if not size or len(self.buffer) < size:
                break
            out.append(Piece(bytes(self.buffer[:size]), True, self.key, self.origin))
            del self.buffer[:size]
            self.origin = origin
        return out

    def skip(self, missing: int, origin: Any) -> list[Piece]:
        self.buffer.clear()
        self.adrift = self.lost = True
        return [Piece(None, False, self.key, origin)]


class Directions:
    """The readers of all directions of a capture, by the key the caller gives
    each. The one unused for longest makes room when there are too many, so
    what a call returns can belong to another direction, too."""

    def __init__(self, reader: Callable[[], InOrder], most: int = 20_000) -> None:
        self._reader, self._most = reader, most
        self._open: OrderedDict[Any, InOrder] = OrderedDict()
        self.waiting: set[Any] = set()  # the directions that hold segments back

    def __contains__(self, key: Any) -> bool:
        return key in self._open

    def __iter__(self) -> Iterator[Any]:
        return iter(self._open)

    def _begin(self, key: Any) -> InOrder:
        direction = self._open[key] = self._reader()
        direction.key = key
        return direction

    def feed(self, key: Any, seq: int, data: bytes, lost: int = 0, origin: Any = None) -> list:
        out: list = []
        direction = self._open.get(key)
        if direction is None:
            if len(self._open) >= self._most:
                out = self.restart(next(iter(self._open)))
            direction = self._begin(key)
        else:
            self._open.move_to_end(key)
        out += direction.feed(seq, data, lost, origin)
        if direction.held:
            self.waiting.add(key)
        elif self.waiting:
            self.waiting.discard(key)
        return out

    def acknowledged(self, key: Any, ack: int) -> list:
        """The other side has what this direction sent before ``ack``."""
        if key not in self.waiting:
            return []
        out = self._open[key].acknowledged(ack)
        if not self._open[key].held:
            self.waiting.discard(key)
        return out

    def opens(self, key: Any, seq: int) -> bool:
        """Whether a SYN with this sequence number begins a new connection on
        these ports; else it is the one being read, sent or captured twice."""
        direction = self._open.get(key)
        return direction is None or direction.first != (seq + 1) % SEQ

    def renews(self, key: Any, seq: int) -> Optional[list]:
        """A SYN with this sequence number: what the connection before it left,
        None when it belongs to the one being read. From here on it is known
        which byte is the first, even if another segment comes before it."""
        if not self.opens(key, seq):
            return None
        out = self.restart(key)
        self.begins(key, (seq + 1) % SEQ)
        return out

    def begins(self, key: Any, seq: int) -> None:
        """The direction's next byte, known from what the other side has
        acknowledged: its first segment may not be the first to arrive."""
        if key not in self._open and len(self._open) < self._most:
            direction = self._begin(key)
            direction.first = direction.expected = seq

    def due(self, key: Any) -> int:
        """The sequence number that the direction goes on with."""
        direction = self._open.get(key)
        return (direction.expected or 0) if direction else 0

    def begun(self, key: Any) -> bytes:
        """What has come of a message (:class:`Messages`) that is not whole yet."""
        return bytes(getattr(self._open.get(key), "buffer", b""))

    def restart(self, key: Any) -> list:
        """The connection is over."""
        self.waiting.discard(key)
        direction = self._open.pop(key, None)
        return direction.finish() if direction else []

    def finish(self) -> list:
        """What is left at the end of the capture, cut short as it is."""
        out: list = []
        while self._open:
            out += self.restart(next(iter(self._open)))
        return out


class FlowTable:
    """The payload of each direction of every TCP connection in a capture:
    ``(src, dst, sport, dport, n)`` to a list of ``(position, payload,
    packet)``. A position is the sequence number, which here goes on past
    2**32. ``n`` counts the connections that used the same ports one after
    another, from 0 and alike in both directions."""

    def __init__(self) -> None:
        self.flows: dict[tuple, list[tuple[int, bytes, int]]] = {}
        # The position behind the last byte sent, where a FIN or a segment
        # that a snaplen cut shows it: past what the capture holds.
        self.ends: dict[tuple, int] = {}
        self.closed: set[tuple] = set()  # directions that ended with a FIN
        self._ports: dict[tuple, _Ports] = {}

    def knows(self, ends: tuple) -> bool:
        """Whether payload went this way (source, destination, their ports)
        since the last SYN."""
        ports = self._ports.get(ends)
        return ports is not None and any(ends in connection for connection in ports.open)

    def add(self, src: str, dst: str, sport: int, dport: int, seq: int, flags: int, payload: bytes, packet: int,
            lost: int = 0) -> None:
        """One segment, in capture order. ``lost`` counts the bytes of it that
        the capture (or the caller's memory) does not hold."""
        ends = (src, dst, sport, dport)
        ports = self._ports.get(ends)
        if flags & 0x02:
            if ports is not None and ports.opens(ends, (seq + 1) % SEQ, answer=bool(flags & 0x10)):
                ports.open.clear()
            seq = (seq + 1) % SEQ
        if not payload and not (ports and flags & 0x01):
            return
        if ports is None:
            ports = self._ports[ends] = self._ports[(dst, src, dport, sport)] = _Ports()
        direction = ports.direction(ends, seq, new=bool(payload))
        if direction is None:
            return
        direction.at += (seq - direction.last + SEQ // 2) % SEQ - SEQ // 2
        direction.last = seq
        if payload:
            self.flows.setdefault(direction.flow, []).append((direction.at, payload, packet))
        if lost or flags & 0x01:
            end = direction.at + len(payload) + lost
            self.ends[direction.flow] = max(end, self.ends.get(direction.flow, end))
            if flags & 0x01:
                self.closed.add(direction.flow)


class _Direction:
    __slots__ = ("flow", "first", "last", "at")

    def __init__(self, flow: tuple, seq: int) -> None:
        self.flow, self.first, self.last, self.at = flow, seq, seq, seq


class _Ports:
    """The connections of one pair of endpoints, newest first. A SYN ends the
    ones before it. Where the capture lacks the SYN, the jump in the sequence
    numbers tells, and older connections stay open for their own numbers: a
    capture merged from both sides of a firewall that renumbers holds two."""

    __slots__ = ("count", "open")

    def __init__(self) -> None:
        self.count = 0
        self.open: list[dict[tuple, _Direction]] = []

    def opens(self, ends: tuple, first: int, answer: bool) -> bool:
        """Whether a SYN whose data will start at ``first`` begins another
        connection; one that was sent or captured twice does not."""
        known = [connection[ends] for connection in self.open if ends in connection]
        return all(direction.first != first for direction in known) and (bool(known) or not answer)

    def direction(self, ends: tuple, seq: int, new: bool) -> Optional[_Direction]:
        waiting = None  # a connection that only the other side has spoken in
        for connection in self.open:
            direction = connection.get(ends)
            if direction is None:
                waiting = connection if waiting is None else waiting
            elif -_FAR < (seq - direction.last + SEQ // 2) % SEQ - SEQ // 2 < _FAR:
                return direction
        if not new:
            return None
        if waiting is None:
            waiting = {}
            self.open.insert(0, waiting)
            del self.open[4:]
            self.count += 1
        other = next(iter(waiting.values()), None)
        direction = waiting[ends] = _Direction((*ends, other.flow[4] if other else self.count - 1), seq)
        return direction
