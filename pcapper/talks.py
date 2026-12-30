"""TCP connections followed one by one: who dialled whom, every byte once and in
order, who closed. Telnet, SSH, RDP and VNC read their protocol on top of it.

A connection is followed when it goes to a port that the protocol is at home on
or when its first bytes are the protocol's."""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, List, Optional, Sequence, Tuple

from .ot_ports import on_server_port
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions, InOrder
from .tls_wire import spoken_by
from .transport import sender_serves
from .utils import format_bytes_as_mb as size_of
from .utils import is_public_ip, plural, tcp_ack_of, time_of, transport_of

End = Tuple[str, int]  # address, port
Origin = Tuple[int, Optional[float]]  # a packet's number and time

_OPENING = 256
_OLDER = "not known, it began before the capture"
_KNOCKS = 200_000  # connections begun of which nothing was heard yet
_FRAMES = 64  # kept of each


class _Stream(InOrder):
    """Hands on what comes next, and how much of it is missing."""

    def take(self, data: bytes, origin: Any) -> list:
        return [(self.key, data, 0, origin)]

    def skip(self, missing: int, origin: Any) -> list:
        return [(self.key, b"", missing, origin)]


class _Knock:
    """A connection before anybody says anything: its packets, and the numbers
    that what the two sides send will start with."""

    __slots__ = ("frames", "start", "answer")

    def __init__(self, start: int) -> None:
        self.frames: List[tuple] = []
        self.start = start
        self.answer: Optional[int] = None


class Talk:
    """One connection. The client is who dialled; where the capture lacks that,
    the ports tell. A protocol that knows better calls :meth:`turn`."""

    def __init__(self, client: End, server: End) -> None:
        self.client, self.client_port = client
        self.server, self.server_port = server
        self.dialler: Optional[End] = None  # None: the connection is older than the capture
        self.packet = 0  # the first one
        self.packets = 0  # with something in them
        self.frames = 0  # all of them
        self.sent = self.received = 0  # bytes by the client and by the server, each once
        self.missing = 0  # bytes that the capture lacks
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.closed_by: Optional[End] = None
        self.closed: Optional[float] = None
        self.openings = {client: b"", server: b""}  # what each side says first

    def turn(self) -> None:
        """The server is on the other side."""
        self.client, self.client_port, self.server, self.server_port = self.server, self.server_port, self.client, self.client_port
        self.sent, self.received = self.received, self.sent

    def by_client(self, end: End) -> bool:
        return end == (self.client, self.client_port)

    def seen(self, ts: Optional[float]) -> None:
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)

    def frame(self, end: End, seq: int, flags: int, data: bytes, pkt: object, origin: Origin) -> bool:
        """A packet of ``end`` as it stands in the capture, before anything is
        put in order. False: its data is not to be read."""
        self.frames += 1
        self.packets += bool(data)
        self.seen(origin[1])
        if flags & 0x05 and self.closed_by is None:  # FIN, RST
            self.closed_by, self.closed = end, origin[1]
        return True

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        """What one side sends next."""

    def misses(self, end: End, count: int, origin: Origin) -> None:
        """So many bytes of one side are not in the capture."""

    def over(self) -> None:
        """The end of the connection, or of the capture."""


@dataclass
class OtherService:
    """What was spoken on a protocol's port instead of it."""

    client: str
    server: str
    server_port: int
    spoken: str
    connection_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def seen(row: Any, *times: Optional[float]) -> None:
    """Widen a row's window, which its first_seen and last_seen hold."""
    for ts in times:
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


def finding(severity: str, title: str, talks: Sequence[Talk], details: str, attack: str = "", evidence: Iterable[str] = (),
            origin: Optional[Origin] = None) -> dict:
    """A finding about some connections: who and whom, and the first of them."""
    first = min(talks, key=lambda talk: talk.packet)
    packet, ts = origin or (first.packet, first.first)
    item: dict = {"severity": severity, "summary": title, "details": details, "ts": ts, "packet": packet,
                  "evidence": [f"first in packet {packet:,}", *evidence]}
    for one, many, hosts in (("src", "top_sources", Counter(talk.client for talk in talks)),
                             ("dst", "top_destinations", Counter(talk.server for talk in talks))):
        if len(hosts) == 1:
            item[one] = next(iter(hosts))
        else:
            item[many] = hosts.most_common(12)
    return {**item, "attack": attack} if attack else item


def others_of(talks: Iterable[Talk], port: int, name: str) -> Tuple[List[OtherService], List[dict]]:
    """The connections to ``port`` that aren't ``name``'s: as rows, and as
    findings where they go to a public server, since a firewall lets them
    through under that name."""
    groups: dict[tuple, List[Talk]] = {}
    for talk in talks:
        opening = talk.openings[(talk.client, talk.client_port)] or talk.openings[(talk.server, talk.server_port)]
        if len(opening) > 1:
            spoken = spoken_by(opening)
            if spoken == "unknown" and talk.dialler is None:
                spoken = _OLDER
            groups.setdefault((talk.client, talk.server, talk.server_port, spoken), []).append(talk)
    rows, findings = [], []
    for key, group in groups.items():
        row = OtherService(*key, len(group), sum(talk.sent for talk in group), sum(talk.received for talk in group))
        for talk in group:
            seen(row, talk.first, talk.last)
        rows.append(row)
        if row.server_port == port and row.spoken != _OLDER and is_public_ip(row.server) and not is_public_ip(row.client):
            item = finding(
                "warning" if row.server_bytes and row.client_bytes else "low", f"Something other than {name} on port {port}", group,
                f"{'no protocol known here' if row.spoken == 'unknown' else row.spoken}; {plural(len(group), 'connection')}, "
                f"{size_of(row.client_bytes)} out, {size_of(row.server_bytes)} in", "T1571")
            findings.append({**item, "from": "TLS"} if row.spoken == "TLS" else item)  # --tls judges it wherever it goes
    return sorted(rows, key=lambda row: (-row.client_bytes - row.server_bytes, row.client)), findings


class Reading:
    """The connections of a capture that belong to a protocol."""

    def __init__(self) -> None:
        self.total_packets = 0
        self.talks: List[Any] = []
        # What ``glimpse`` recognized inside connections of other protocols, by
        # their first direction seen: the segment's direction, start and origin.
        self.inside: dict[tuple, List[Tuple[tuple, bytes, Origin]]] = {}
        self.errors: List[str] = []


_TRUSTING = frozenset({513, 514})  # rlogin and rsh: their clients show by a port below 1024 that root lets them


def _goes_home(sport: int, dport: int, home: Iterable[int]) -> bool:
    """Whether a segment belongs to a server on one of these ports."""
    if on_server_port(sport, dport, home):
        return True
    ends = {sport, dport} & _TRUSTING
    return len(ends) == 1 and ends <= frozenset(home) and 512 <= min(sport, dport) and max(sport, dport) < 1024


def _serves(sport: int, dport: int, home: Iterable[int]) -> bool:
    """Whether the sender is the server, by the ports alone."""
    if _goes_home(sport, dport, home):
        return dport not in home
    told = sender_serves(sport, dport)
    return sport < dport if told is None else told


def read_talks(
    path: Path, kind: Callable[[End, End], Talk], home: frozenset[int], opens: Callable[[bytes, int, int], bool], *, limit: int, limit_name: str,
    name: str, packets: Optional[list] = None, meta: Optional[PcapMeta] = None, show_status: bool = True,
    other: Optional[Callable[[tuple, Origin], None]] = None, glimpse: Optional[Callable[[bytes], bool]] = None,
) -> Reading:
    """Every connection of the protocol called ``name``. ``opens(data, sport,
    dport)`` tells whether a side that says nothing else first speaks it.
    ``other`` gets the segments of other transports; ``glimpse`` is asked about
    those of other connections, which may carry the protocol inside."""
    reading = Reading()
    streams = Directions(_Stream, most=1 << 30)
    known: dict[tuple, Optional[Talk]] = {}  # by direction; None: something else
    knocks: OrderedDict[tuple, _Knock] = OrderedDict()  # by the direction of who dialled
    left_out = skipped = 0
    first_error = ""

    def hand_on(pieces: list) -> None:
        for (_src, _sport, _dst, _dport), data, missing, (talk, end, origin) in pieces:
            if missing:
                talk.missing += missing
                talk.misses(end, missing, origin)
            else:
                if len(talk.openings[end]) < _OPENING:
                    talk.openings[end] += data[:_OPENING]
                if talk.by_client(end):
                    talk.sent += len(data)
                else:
                    talk.received += len(data)
                talk.says(end, data, origin)

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        reading.total_packets += 1
        try:
            segment = transport_of(pkt)
            if segment is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, data, lost = segment
            origin = (frame_number(pkt, reading.total_packets), time_of(pkt))
            if not is_tcp:
                if other is not None:
                    other(segment, origin)
                continue
            key, back, end = (src, sport, dst, dport), (dst, dport, src, sport), (src, sport)
            talk = known.get(key)
            if flags & 0x02:
                if talk is not None and streams.opens(key, seq):  # another connection on the same ports
                    hand_on(streams.restart(key) + streams.restart(back))
                    talk.over()
                    talk = None
                if talk is None and not flags & 0x10 and not (key in knocks and knocks[key].start == (seq + 1) % SEQ):
                    known.pop(key, None)
                    known.pop(back, None)
                    if len(knocks) >= _KNOCKS:
                        knocks.popitem(last=False)
                    knocks[key] = _Knock((seq + 1) % SEQ)
            if talk is None and not data and not lost:
                knock = knocks.get(key) or knocks.get(back)
                if knock is not None:
                    if len(knock.frames) < _FRAMES:
                        knock.frames.append((end, seq, flags, b"", pkt, origin))
                    if flags & 0x12 == 0x12:
                        knock.answer = (seq + 1) % SEQ
                    if flags & 0x04:  # refused
                        knocks.pop(key, None)
                        knocks.pop(back, None)
                continue
            if talk is None:
                if key in known:
                    if glimpse is not None and glimpse(data):
                        reading.inside.setdefault(back if back in reading.inside else key, []).append((key, data[:64], origin))
                    continue
                dialled = key if key in knocks else back if back in knocks else None
                at_home = dialled[3] in home if dialled else _goes_home(sport, dport, home)
                if not at_home and not opens(data, sport, dport):
                    known[key] = known[back] = None
                    knocks.pop(key, None)
                    knocks.pop(back, None)
                    continue
                if len(reading.talks) >= limit:
                    left_out += 1
                    known[key] = known[back] = None
                    continue
                knock = knocks.pop(dialled, None) if dialled else None
                from_server = dialled == back if dialled else _serves(sport, dport, home)
                talk = kind((dst, dport), (src, sport)) if from_server else kind((src, sport), (dst, dport))
                talk.packet = origin[0]
                if dialled and knock:
                    talk.dialler = dialled[:2]
                    talk.packet = knock.frames[0][5][0] if knock.frames else talk.packet
                    for frame in knock.frames:
                        talk.frame(*frame)
                    streams.begins(dialled, knock.start)
                    if knock.answer is not None:
                        streams.begins(back if dialled == key else key, knock.answer)
                known[key] = known[back] = talk
                reading.talks.append(talk)
            if streams.waiting and flags & 0x10:
                hand_on(streams.acknowledged(back, tcp_ack_of(pkt) or 0))
            if talk.frame(end, seq, flags, data, pkt, origin) and (data or lost):
                # Made-up segments are all numbered 0: they come in their own order.
                hand_on(streams.feed(key, (seq + (flags >> 1 & 1)) % SEQ if seq else streams.due(key), data, lost, (talk, end, origin)))
        except Exception as exc:  # noqa: BLE001 -- one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    hand_on(streams.finish())
    for talk in reading.talks:
        if known.get((talk.client, talk.client_port, talk.server, talk.server_port)) is talk:
            talk.over()
    if skipped:
        reading.errors.append(f"{plural(skipped, 'packet')} skipped after an error (the first: {first_error}).")
    if left_out:
        reading.errors.append(f"{plural(left_out, f'{name} connection')} beyond the first {limit:,} not read ({limit_name} raises the limit).")
    return reading
