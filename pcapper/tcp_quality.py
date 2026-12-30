"""How the TCP connections of a capture fared, segment by segment: what was sent
again and on which side of the capture point it had got lost, what the capture
itself lacks, how long servers took, whose buffer was full, and segments that
somebody else slipped in.

It goes by Wireshark's rules (tcp.analysis), but remembers which bytes went by:
a segment whose bytes did is sent again, however soon it comes, and one that
fills a gap was lost, or overtaken, before it got here. A segment that repeats
the place of another with other content, from another distance, is forged."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Callable, Optional

from .services import port_name
from .transport import sender_serves

FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
_SEQ = 1 << 32
_FAR = 1 << 28  # no gap is that wide: the numbers begin anew
_OVERTAKEN = 0.003  # seconds: Wireshark's limit where the round trip isn't known
_MOST_OPEN = 100_000  # connections followed at a time; older ones are summed up
_MOST_HOLES = 10_000
_RECENT = 20_000  # segments kept to compare a repeated one with
_VAIN = 3  # repeats without a sign of life from the other side
_SOON = 3.0  # seconds between a forged segment and the true one


@dataclass
class TcpWay:
    """What one host sent another at one service, and how it got there."""

    sender: str
    receiver: str
    port: int  # of the service
    service: str
    by_server: bool
    segments: int = 0  # with data
    bytes: int = 0
    again_count: int = 0  # segments sent again
    needless_count: int = 0  # ... though the receiver had confirmed them
    unseen_count: int = 0  # ... whose first copy didn't get as far as the capture point
    reordered_count: int = 0
    missing_count: int = 0  # gaps in the capture: the receiver got what is not in it
    missing_bytes: int = 0
    deserted_count: int = 0  # connections whose receiver fell silent: the last segment was sent again and again, nothing came back
    full_count: int = 0  # how often the receiver's buffer was full
    stalled: float = 0.0  # seconds that it stayed so
    distances: Counter[int] = field(default_factory=Counter)  # TTL -> packets
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ServiceTimes:
    """How a service took its clients. Times are in microseconds, to three digits."""

    server: str
    port: int
    transport: str
    service: str
    clients: set[str] = field(default_factory=set)
    connections: int = 0  # that it answered
    refused_count: int = 0
    silent_count: int = 0  # left without an answer
    cut_count: int = 0  # a reset instead of the first answer
    requests: int = 0
    replies: Counter[int] = field(default_factory=Counter)  # from the end of a request to the first byte of its answer
    handshakes: Counter[int] = field(default_factory=Counter)  # SYN to SYN-ACK
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class Slipped:
    """A segment that its sender didn't send."""

    sender: str  # in whose name
    receiver: str
    port: int  # of the service
    packet: int
    ts: float
    why: str
    true_packet: int = 0  # the one that the sender did send, 0 when there is none for this place
    text: str = ""  # how the forged data begins


def micros(seconds: float) -> int:
    """To three digits: enough for a waiting time, and few enough to count."""
    value = max(0, round(seconds * 1_000_000))
    size = 10 ** max(0, len(str(value)) - 3)
    return round(value / size) * size


def spans(row: object, ts: float) -> None:
    first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
    if first is None or ts < first:
        row.first_seen = ts  # type: ignore[attr-defined]
    if last is None or ts > last:
        row.last_seen = ts  # type: ignore[attr-defined]


def _ahead(a: int, b: int) -> int:
    """How far sequence number ``a`` is ahead of ``b``; negative behind it."""
    return ((a - b + (_SEQ >> 1)) % _SEQ) - (_SEQ >> 1)


class _Side:
    """One end of a connection, by what it sent."""

    __slots__ = ("isn", "next", "at", "ack", "window", "same_acks", "holes", "doubtful", "lost", "full_since", "over", "ended", "distances", "vain",
                 "segments", "bytes", "again", "needless", "unseen", "reordered", "full", "stalled", "first", "last")

    def __init__(self) -> None:
        self.isn: Optional[int] = None
        self.next: Optional[int] = None  # the sequence number it goes on with
        self.at = 0  # the same place, counted on where the numbers begin anew
        self.ack: Optional[int] = None  # what it has of the other side
        self.window = -1
        self.same_acks = 0
        # What did not go by, in its order: [start, end, since, whether the receiver has the bytes], places as in ``at``.
        self.holes: list[list] = []
        self.doubtful: list[list] = []  # those (and filled ones) that no acknowledgement has covered
        self.lost = [0, 0]  # holes and bytes that the receiver has, too many to keep each
        self.full_since: Optional[float] = None
        self.over: Optional[tuple[int, bytes]] = None  # TTL and MAC address of its reset
        self.ended = False  # it sent its FIN: nothing more comes
        self.vain = 0  # segments sent again since the other side was last heard
        self.distances: dict[int, int] = {}  # TTL -> packets
        self.segments = self.bytes = self.again = self.needless = self.unseen = self.reordered = self.full = 0
        self.stalled = 0.0
        self.first: Optional[float] = None
        self.last: Optional[float] = None

    def place(self, seq: int) -> int:
        return self.at + _ahead(seq, self.next or 0)

    def go_on(self, end: int) -> None:
        """Its data reaches up to ``end``, if it doesn't reach further yet."""
        ahead = _ahead(end, self.next or 0)
        if ahead > 0:
            self.next, self.at = end, self.at + ahead

    def begin(self, end: int) -> None:
        """Its data goes on somewhere else."""
        self.next, self.holes, self.doubtful = end, [], []


class _Connection:
    __slots__ = ("serial", "client", "client_port", "server", "port", "sides", "opened", "tries", "answered", "refused", "trip", "asked", "spoke",
                 "odd", "forged", "last")

    def __init__(self, serial: int, client: str, client_port: int, server: str, port: int) -> None:
        self.serial, self.client, self.client_port, self.server, self.port = serial, client, client_port, server, port
        self.sides = (_Side(), _Side())  # the client's and the server's
        self.opened: Optional[float] = None  # its first SYN
        self.tries = 0
        self.answered = self.refused = self.spoke = False
        self.trip = 0.0  # seconds of the handshake
        self.asked: Optional[float] = None  # a request waits since then
        self.odd = 0  # repeated places with other content, from the same distance
        self.forged: list[tuple] = []  # (side, one, other): two segments for one place, from two distances
        self.last = 0.0

    @property
    def outcome(self) -> str:
        """In the words of :attr:`pcapper.transport.Exchange.outcome`."""
        if self.answered:
            return "answered"
        spoke = [bool(side.distances or side.over) for side in self.sides]
        if self.tries:
            return "refused" if self.refused else "answered" if spoke[1] else "silent"
        return "open before" if all(spoke) else "one side only"


class TcpReader:
    def __init__(self, tell: Callable[[str, float], None]) -> None:
        """``tell`` is called with "again", "reset" or "full" as they come by."""
        self.tell = tell
        self.open: dict[tuple[str, int, str, int], tuple[_Connection, int]] = {}
        self.ways: dict[tuple[str, str, int, bool], TcpWay] = {}
        self.services: dict[tuple[str, int], ServiceTimes] = {}
        self.tried: dict[tuple[str, int], list[int]] = {}  # [refused, silent]
        self.slipped: list[Slipped] = []
        self.recent: OrderedDict[tuple[int, int, int], tuple] = OrderedDict()
        self.outcomes: Counter[str] = Counter()
        self.connections = self.made_up = self.opened_again = self.closed_again = self.resets = 0
        self.zero_windows = 0

    def service(self, server: str, port: int) -> ServiceTimes:
        row = self.services.get((server, port))
        if row is None:
            row = self.services[(server, port)] = ServiceTimes(server, port, "TCP", port_name(port, True) or "")
        return row

    # ---- a packet ----

    def segment(self, number: int, ts: float, src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, window: int, size: int,
                data: bytes, start: int, ttl: int, mac: bytes) -> None:
        """A TCP segment with ``size`` bytes of payload, from ``start`` on in ``data``
        (as many of them as the capture holds); ``mac`` is the sender's."""
        key = (src, sport, dst, dport)
        found = self.open.get(key)
        if flags & (SYN | RST) == SYN:
            conn, side = self._syn(key, found, ts, seq, bool(flags & ACK))
            if conn is None:
                return
        elif found is None:
            serves = sender_serves(sport, dport)
            conn, side = self._begin(key, bool(serves) if serves is not None else sport < dport), 0
            side = 0 if conn.client == src and conn.client_port == sport else 1
        else:
            conn, side = found
        me, other = conn.sides[side], conn.sides[1 - side]
        conn.last, other.vain = ts, 0
        if flags & RST:
            self._reset(conn, side, ts, ttl, mac)
            return
        if me.over is not None:
            # Whoever reset a connection has forgotten it, and sends nothing more on it.
            if size and ttl != me.over[0] and mac != me.over[1]:
                self._slip(conn, side, number, ts, f"TTL {ttl} instead of {me.over[0]}, after {src} had closed the connection", 0,
                           data[start:start + size])
            return
        me.distances[ttl] = me.distances.get(ttl, 0) + 1
        if flags & ACK:
            self._acknowledge(conn, me, other, seq, ack, flags, window, size, ts)
        if window == 0 and not flags & (SYN | FIN):
            self.zero_windows += 1
            if me.full_since is None and not other.ended:
                self.tell("full", ts)
                me.full_since = ts
                other.full += 1
        elif me.full_since is not None:
            other.stalled += max(0.0, ts - me.full_since)
            me.full_since = None
        # A lone byte while the receiver's buffer is full only asks whether it still is.
        probe = size == 1 and seq == me.next and other.window == 0
        me.window = window
        if (size or flags & (SYN | FIN)) and not probe:
            again = self._deliver(conn, side, number, ts, seq, flags, size, data, start, ttl)
            if size and again is not None:
                self._talk(conn, side, ts, again)

    def _begin(self, key: tuple[str, int, str, int], serves: bool) -> _Connection:
        src, sport, dst, dport = key
        self.connections += 1
        conn = _Connection(self.connections, dst, dport, src, sport) if serves else _Connection(self.connections, src, sport, dst, dport)
        if len(self.open) > 2 * _MOST_OPEN:
            for old in list(self.open)[:_MOST_OPEN // 5]:
                if old in self.open:
                    self._settle(self.open[old][0])
        self.open[key] = (conn, 1 if serves else 0)
        self.open[(dst, dport, src, sport)] = (conn, 0 if serves else 1)
        return conn

    def _syn(self, key: tuple[str, int, str, int], found: Optional[tuple[_Connection, int]], ts: float, seq: int, answers: bool
             ) -> tuple[Optional[_Connection], int]:
        side = 1 if answers else 0
        if found is not None:
            conn, was = found
            me = conn.sides[was]
            if was == side and me.isn == seq and not any(one.over for one in conn.sides):
                conn.tries += not answers
                self.opened_again += 1
                conn.last = ts
                return None, side
            if was != side or me.isn is not None or me.next not in (None, (seq + 1) % _SEQ) or any(one.over for one in conn.sides):
                self._settle(conn)
                found = None
        conn = found[0] if found is not None else self._begin(key, answers)
        conn.sides[side].isn = seq
        if not answers:
            conn.opened, conn.tries = ts, 1
        else:
            conn.answered = True
            row = self.service(conn.server, conn.port)
            if conn.tries == 1 and conn.opened is not None and ts >= conn.opened:
                row.handshakes[micros(ts - conn.opened)] += 1
            spans(row, ts)
        return conn, side

    def _reset(self, conn: _Connection, side: int, ts: float, ttl: int, mac: bytes) -> None:
        self.resets += 1
        self.tell("reset", ts)
        me = conn.sides[side]
        if me.over is None:
            me.over = (ttl, mac)
            if side == 1 and not conn.answered:
                conn.refused = conn.tries > 0
            elif side == 1 and conn.asked is not None and not conn.spoke and conn.tries:
                self.service(conn.server, conn.port).cut_count += 1

    def _acknowledge(self, conn: _Connection, me: _Side, other: _Side, seq: int, ack: int, flags: int, window: int, size: int, ts: float) -> None:
        if conn.opened is not None and not conn.trip and conn.answered and me is conn.sides[0]:
            conn.trip = max(ts - conn.opened, 1e-6)
        if other.next is None:
            other.next = ack
        else:
            upto = other.place(ack)
            if other.doubtful:
                still = [hole for hole in other.doubtful if hole[1] > upto]
                if len(still) < len(other.doubtful):
                    for hole in other.doubtful:
                        hole[3] = hole[3] or hole[1] <= upto
                    other.doubtful = still
            if 0 < upto - other.at < _FAR:  # the receiver has more than went by here
                self._hole(other, upto, ts, True)
                other.go_on(ack)
        same = ack == me.ack
        if same and not size and window == me.window and window and seq == me.next and not flags & (SYN | FIN):
            me.same_acks += 1
        elif not same:
            me.same_acks = 0
        me.ack = ack

    def _hole(self, side: _Side, end: int, ts: float, has: bool) -> None:
        if len(side.holes) >= _MOST_HOLES:
            start, stop, _since, had = side.holes.pop(0)
            side.lost[0] += had
            side.lost[1] += had * (stop - start)
        hole = [side.at, end, ts, has]
        side.holes.append(hole)
        if not has:
            side.doubtful.append(hole)

    # ---- data ----

    def _deliver(self, conn: _Connection, side: int, number: int, ts: float, seq: int, flags: int, size: int, data: bytes, start: int, ttl: int
                 ) -> Optional[bool]:
        """Whether the segment had been sent before; None when it isn't one of
        the conversation, but keeps the connection alive or is forged."""
        me, other = conn.sides[side], conn.sides[1 - side]
        end = (seq + size + bool(flags & (SYN | FIN))) % _SEQ
        ahead = _ahead(seq, me.next) if me.next is not None else 0
        if me.next is not None and size <= 1 and ahead == -1 and not flags & (SYN | FIN):
            return None
        me.ended = me.ended or bool(flags & FIN)
        if size:
            me.segments += 1
            me.bytes += size
            me.first = ts if me.first is None or ts < me.first else me.first
            me.last = ts if me.last is None or ts > me.last else me.last
        place = (conn.serial, side, seq)
        if me.next is None or abs(ahead) >= _FAR:
            me.begin(end)
        elif ahead >= 0 or (ahead == -1 and size > 1):
            if ahead > 0:
                self._hole(me, me.at + ahead, ts, other.ack is not None and _ahead(other.ack, seq) >= 0)
            me.go_on(end)
        else:
            old = self.recent.get(place) if size else None
            if old is not None and self._forged(conn, side, old, number, ts, data[start:start + size], ttl):
                me.go_on(end)
                return None
            again = self._repeat(conn, me, other, seq, end, ts, size)
            me.go_on(end)
            return again
        if size:
            self.recent[place] = (data, start, size, number, ts, ttl)
            if len(self.recent) > _RECENT:
                self.recent.popitem(last=False)
        return False

    def _repeat(self, conn: _Connection, me: _Side, other: _Side, seq: int, end: int, ts: float, size: int) -> bool:
        """A segment that begins before the highest one seen."""
        if not size:
            self.closed_again += 1
            return True
        start, stop = me.place(seq), me.place(end)
        to = begin = bisect_left(me.holes, [stop])
        while begin and me.holes[begin - 1][1] > start:
            begin -= 1
        filled = me.holes[begin:to]
        if not filled:
            me.again += 1
            me.vain += 1
            me.needless += other.ack is not None and _ahead(other.ack, end) >= 0
            self.tell("again", ts)
            return True
        left = [[*part, *hole[2:]] for hole in filled for part in ((hole[0], start), (stop, hole[1])) if part[0] < part[1]]
        me.holes[begin:to] = left
        me.doubtful += [hole for hole in left if not hole[3]]
        waited, soon = ts - filled[0][2], conn.trip or _OVERTAKEN
        if filled[0][3]:
            if waited < soon:
                return False  # the capture has its packets in another order
            me.needless += 1
        elif waited < soon and not (other.same_acks >= 2 and other.ack == seq):
            me.reordered += 1
            return False
        else:
            me.unseen += 1
        me.again += 1
        self.tell("again", ts)
        return True

    def _forged(self, conn: _Connection, side: int, old: tuple, number: int, ts: float, new: bytes, ttl: int) -> bool:
        """Whether two segments claim one place with different content, sent
        from different distances."""
        data, start, size, first, then, first_ttl = old
        was = data[start:start + size]
        length = min(len(was), len(new))
        if length < 2 or was[:length] == new[:length]:
            return False
        if ttl == first_ttl or not 0 <= ts - then <= _SOON:
            conn.odd += 1
            return False
        conn.forged.append((side, (first, then, first_ttl, was), (number, ts, ttl, new)))
        return True

    def _slip(self, conn: _Connection, side: int, number: int, ts: float, why: str, true: int, text: bytes) -> None:
        ends = (conn.server, conn.client) if side else (conn.client, conn.server)
        self.slipped.append(Slipped(*ends, conn.port, number, ts, why, true, text[:300].decode("latin-1")))

    def _talk(self, conn: _Connection, side: int, ts: float, again: bool) -> None:
        if side == 0:
            # What was sent again may be answered already.
            conn.asked = None if again else ts
            return
        row = self.service(conn.server, conn.port)
        spans(row, ts)
        if conn.asked is not None and ts >= conn.asked:
            row.requests += 1
            row.replies[micros(ts - conn.asked)] += 1
        conn.asked, conn.spoke = None, True

    # ---- the end ----

    def _tell_forged(self, conn: _Connection) -> None:
        for side, one, other in conn.forged:
            usual = conn.sides[side].distances
            forged, true = (one, other) if usual.get(one[2], 0) < usual.get(other[2], 0) else (other, one)
            self._slip(conn, side, forged[0], forged[1],
                       f"TTL {forged[2]} instead of {true[2]}, and packet {true[0]:,} says something else at the same place",
                       true[0], forged[3])

    def _settle(self, conn: _Connection) -> None:
        self._tell_forged(conn)
        self.outcomes[conn.outcome] += 1
        self.open.pop((conn.client, conn.client_port, conn.server, conn.port), None)
        self.open.pop((conn.server, conn.port, conn.client, conn.client_port), None)
        if conn.answered or conn.spoke:
            row = self.service(conn.server, conn.port)
            row.connections += 1
            row.clients.add(conn.client)
        elif conn.tries:
            self.tried.setdefault((conn.server, conn.port), [0, 0])[0 if conn.refused else 1] += 1
        repeats = sum(side.again + side.reordered for side in conn.sides)
        if conn.odd >= 2 and conn.odd * 2 >= repeats:
            self.made_up += 1  # its numbers don't count bytes: made by a script, or altered
            return
        for number, side in enumerate(conn.sides):
            missing = [hole[1] - hole[0] for hole in side.holes if hole[3]]
            deserted = side.vain >= _VAIN
            if deserted:  # nobody there to take them: that is no loss on the way
                side.again -= side.vain
                side.segments -= side.vain
            back = conn.sides[1 - number]
            if back.full_since is not None and not side.ended and not any(one.over for one in conn.sides):
                side.stalled += max(0.0, conn.last - back.full_since)
            if not (side.segments or missing or side.lost[0] or side.full):
                continue
            ends = (conn.server, conn.client) if number else (conn.client, conn.server)
            key = (*ends, conn.port, bool(number))
            way = self.ways.get(key)
            if way is None:
                way = self.ways[key] = TcpWay(*ends, conn.port, port_name(conn.port, True) or "", bool(number))
            way.segments += side.segments
            way.bytes += side.bytes
            way.again_count += side.again
            way.needless_count += side.needless
            way.unseen_count += side.unseen
            way.reordered_count += side.reordered
            way.missing_count += len(missing) + side.lost[0]
            way.missing_bytes += sum(missing) + side.lost[1]
            way.deserted_count += deserted
            way.full_count += side.full
            way.stalled += side.stalled
            way.distances.update(side.distances)
            for ts in (side.first, side.last):
                if ts is not None:
                    spans(way, ts)

    def finish(self) -> None:
        for conn, side in list(self.open.values()):
            if side == 0:
                self._settle(conn)
        for (server, port), (refused, silent) in self.tried.items():
            row = self.services.get((server, port))
            if row is not None:
                row.refused_count += refused
                row.silent_count += silent
