"""How well the network carries a capture's traffic (``--health``): segments
lost on the way and on which side of the capture point, receivers and servers
that can't keep up, requests that stay without an answer, control traffic that
misses its cycle, packets that go in circles or are in the capture twice -- and
segments that somebody slipped into another's connection."""

from __future__ import annotations

import struct
from collections import Counter, OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from .certificates import analyze_certificates
from .cycles import REAL_TIME, Cycle, CycleReader, datagram_beat, frame_beat, segment_beat
from .frame_heads import carried, ip_ends, read_head
from .lite import LitePacket, frame_bytes, is_piece
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rollup import rollup_path
from .services import port_name
from .tcp_quality import ServiceTimes, Slipped, TcpReader, TcpWay, micros, spans
from .transport import sender_serves, size_stats
from .utils import (
    env_int,
    format_bytes_as_mb,
    format_duration,
    innermost,
    is_unicast_host_ip,
    memoize_analysis,
    packet_wirelen,
    plural,
    time_of,
    transport_of,
)

_CONTROL_FRAMES = frozenset({0x8892, 0x88A4, 0x88AB, 0x88BA})
_TUNNELS = frozenset({4, 41, 47})  # IP protocols that carry another packet
_UDP_TUNNELS = frozenset({4789, 6081, 8472})  # VXLAN, Geneve
# UDP services that answer every request.
_ASKED = frozenset({53, 88, 111, 123, 161, 389, 464, 623, 1434, 1645, 1646, 1812, 1813, 2049, 3478, 5094, 9600, 34964})
_RADIUS, _RADIUS_REQUESTS = frozenset({1645, 1646, 1812, 1813}), frozenset({1, 4, 12})
_PATIENCE = 2.0  # seconds at the end of a capture in which an answer may still come
_MOST_ASKED = 50_000

_COPY_AFTER = 0.1  # seconds: later than this the same IP packet doesn't come by a second time
_AT_ONCE = 0.001  # ... where the packets have no numbers
_SIGHTINGS = 60_000
_MOST_COPIES = 4  # more often the sender itself sent it again
_SLICES = 48

# When losses are a problem, as a share of the segments sent.
_LOSSY, _VERY_LOSSY, _FEWEST_LOST = 0.01, 0.05, 5
_DESERTED = 3  # connections
_STALLED = 1.0  # seconds that a full buffer stopped a transfer
_SILENT_SHARE, _FEWEST_SILENT = 0.5, 10
_CUT = 5
_HOLES, _FEWEST_HOLES = 0.01, 10
_COPIED, _FEWEST_COPIES = 0.01, 10
_MISSED_CYCLES = 3  # in a row: a PROFINET device then takes its controller for lost (its watchdog's usual setting)


@dataclass
class TimeSlice:
    start: float
    seconds: float
    packets: int = 0
    bytes: int = 0
    again_count: int = 0
    reset_count: int = 0
    full_count: int = 0


@dataclass
class Circle:
    """A packet that came by again and again with a falling TTL."""

    source: str
    destination: str
    packets: int
    packet: int  # one of them, by its first sighting
    first_ttl: int
    last_ttl: int
    first_seen: Optional[float] = None


@dataclass
class HealthSummary:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    ip_packets: int = 0
    tcp_packets: int = 0
    connections: int = 0  # of TCP
    outcomes: Counter[str] = field(default_factory=Counter)  # of the connections, as --tcp names them
    opened_again_count: int = 0  # SYNs sent again
    closed_again_count: int = 0  # FINs
    reset_count: int = 0
    zero_window_count: int = 0
    made_up_count: int = 0  # connections whose sequence numbers don't count bytes
    ways: list[TcpWay] = field(default_factory=list)
    services: list[ServiceTimes] = field(default_factory=list)
    cycles: list[Cycle] = field(default_factory=list)
    forged: list[Slipped] = field(default_factory=list)
    circles: list[Circle] = field(default_factory=list)
    twice_count: int = 0  # packets that are in the capture a second time
    routed_count: int = 0  # ... those seen before and behind a router
    copied_pairs: Counter[str] = field(default_factory=Counter)
    slices: list[TimeSlice] = field(default_factory=list)  # of one capture
    expired_certificates: int = 0
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


class _Slices:
    """Counts over time. The slices double their length when there are too many."""

    def __init__(self) -> None:
        self.length = 1.0
        self.rows: dict[int, list[int]] = {}

    def add(self, ts: float, what: int, count: int = 1) -> None:
        number = int(ts // self.length)
        row = self.rows.get(number)
        if row is None:
            if len(self.rows) >= 20_000:
                self.length *= 2
                old, self.rows = self.rows, {}
                for place, counts in old.items():
                    into = self.rows.setdefault(place // 2, [0] * 5)
                    for i, value in enumerate(counts):
                        into[i] += value
                number = int(ts // self.length)
            row = self.rows.setdefault(number, [0] * 5)
        row[what] += count

    def told(self) -> list[TimeSlice]:
        """At most ``_SLICES`` of equal length, empty ones among them."""
        if not self.rows:
            return []
        first, last = min(self.rows), max(self.rows)
        step = -(-(last - first + 1) // _SLICES)
        out = [TimeSlice((first + n * step) * self.length, step * self.length) for n in range((last - first) // step + 1)]
        for number, counts in self.rows.items():
            row = out[(number - first) // step]
            row.packets += counts[0]
            row.bytes += counts[1]
            row.again_count += counts[2]
            row.reset_count += counts[3]
            row.full_count += counts[4]
        return out


_KINDS = {"again": 2, "reset": 3, "full": 4}


class _Sightings:
    """Packets that come by more than once: a mirror port copies them on their
    way in and out, a capture on two sides of a router holds both, and in a
    routing loop they return until their TTL is used up."""

    def __init__(self) -> None:
        self.seen: OrderedDict[tuple, list] = OrderedDict()
        self.numbers: dict[bytes, list] = {}  # sender -> [last identification, other packets in a row with the same, the last one]
        self.careless: set[bytes] = set()  # senders that use a number for several packets
        self.twice = self.routed = 0
        self.pairs: Counter[tuple[str, str]] = Counter()
        self.circles: dict[tuple[str, str], Circle] = {}

    def again(self, data: bytes, version: int, at: int, end: int, ends: tuple[str, str], empty: bool, ts: float, number: int) -> bool:
        """Whether this packet was here before. ``empty`` is a TCP segment without data."""
        ttl = data[at + (8 if version == 4 else 7)]
        if version == 4:
            head, body = data[at + 2:at + 8] + data[at + 9:at + 10] + data[at + 12:at + 20], at + 20
        else:
            head, body = data[at + 4:at + 7] + data[at + 8:at + 40], at + 40
        key = (head, hash(data[body:end]))
        patience = _COPY_AFTER if version == 4 and self._numbered(data[at + 12:at + 16], data[at + 4:at + 6], key) else _AT_ONCE
        if empty and patience == _AT_ONCE:
            return False
        old = self.seen.get(key)
        if old is not None and version == 4 and ts - old[0] > _COPY_AFTER:
            self.careless.add(data[at + 12:at + 16])  # the same packet again, long after: it was sent again
        if old is None or not 0 <= ts - old[0] <= patience or (ttl == old[1] and old[4] >= _MOST_COPIES):
            self.seen[key] = [ts, ttl, number, 1, 1]
            self.seen.move_to_end(key)
            while len(self.seen) > _SIGHTINGS:
                self.seen.popitem(last=False)
            return False
        self.twice += 1
        self.pairs[ends] += 1
        if ttl != old[1]:
            self.routed += 1
        else:
            old[4] += 1
        if ttl < old[1]:
            old[3] += 1
            if old[3] >= 4:  # a packet passes a mirror port at most on each side of two routers
                circle = self.circles.get(ends)
                if circle is None:
                    circle = self.circles[ends] = Circle(*ends, 0, old[2], ttl + old[3] - 1, ttl, ts)
                circle.packets += old[3] == 4
                circle.last_ttl = min(circle.last_ttl, ttl)
            old[0], old[1] = ts, ttl
        return True

    def _numbered(self, sender: bytes, name: bytes, key: tuple) -> bool:
        """Whether a sender gives its packets numbers (the identification in
        the IP header) that tell them apart. Tools use the same for all."""
        last = self.numbers.get(sender)
        if last is None or last[0] != name:
            if last is None and len(self.numbers) > _SIGHTINGS:
                self.numbers.clear()
            self.numbers[sender] = [name, 0, key]
        elif last[2] != key:
            last[1], last[2] = last[1] + 1, key
        return name != b"\0\0" and self.numbers[sender][1] < 3 and sender not in self.careless


class _Questions:
    """Requests to UDP services and their answers."""

    def __init__(self) -> None:
        self.waiting: OrderedDict[tuple, float] = OrderedDict()
        self.rows: dict[tuple[str, int], ServiceTimes] = {}
        self.heard: set[str] = set()  # who gets packets in this capture

    def datagram(self, src: str, dst: str, sport: int, dport: int, body: bytes, ts: float) -> None:
        port = dport if dport in _ASKED else sport
        number: object = None
        if port == 53:  # a number, and whether it is an answer
            if len(body) < 4:
                return
            number, answers = body[:2], bool(body[2] & 0x80)
        elif port == 123:
            mode = body[0] & 7 if body else 0
            if mode not in (3, 4):
                return
            answers = mode == 4
        elif port in _RADIUS:
            if len(body) < 2:
                return
            number, answers = body[1], body[0] not in _RADIUS_REQUESTS
        else:
            serves = sender_serves(sport, dport)
            if serves is None:
                return
            answers = serves
        if answers and sport in _ASKED:
            asked = self.waiting.pop((dst, dport, src, sport, number), None)
            if asked is not None and ts >= asked:
                row = self._row(src, sport)
                row.replies[micros(ts - asked)] += 1
                spans(row, ts)
        elif not answers and dport in _ASKED and is_unicast_host_ip(dst):
            row, question = self._row(dst, dport), (src, sport, dst, dport, number)
            row.clients.add(src)
            spans(row, ts)
            if question in self.waiting:
                return  # asked again
            row.requests += 1
            self.waiting[question] = ts
            if len(self.waiting) > _MOST_ASKED:
                self.waiting.popitem(last=False)

    def _row(self, server: str, port: int) -> ServiceTimes:
        row = self.rows.get((server, port))
        if row is None:
            row = self.rows[(server, port)] = ServiceTimes(server, port, "UDP", port_name(port, False) or "")
        return row

    def finish(self, last: Optional[float]) -> list[ServiceTimes]:
        for (_client, _port, server, port, _number), asked in self.waiting.items():
            if last is not None and last - asked < _PATIENCE:
                self.rows[(server, port)].requests -= 1
        # A scan asks thousands of hosts that aren't there: it has a report of its own.
        return [row for row in self.rows.values() if row.replies or (row.requests >= _FEWEST_SILENT and row.clients & self.heard)]


class _Reader:
    def __init__(self) -> None:
        self.slices = _Slices()
        self.tcp = TcpReader(lambda kind, ts: self.slices.add(ts, _KINDS[kind]))
        self.sightings = _Sightings()
        self.questions = _Questions()
        self.cycles = CycleReader(env_int("PCAPPER_MAX_OT_CYCLES", 20_000, minimum=100))
        self.ip_packets = self.tcp_packets = 0

    def packet(self, pkt: object, number: int, ts: float) -> None:
        if is_piece(pkt):  # what it is a part of comes with the packet that completes it
            self.ip_packets += 1
            return
        data, linktype = frame_bytes(pkt, whole=True)
        head = read_head(data, linktype)
        if not head.version:
            if head.ethertype in _CONTROL_FRAMES:
                beat = frame_beat(head.ethertype, data)
                if beat is not None:
                    self.cycles.beat(beat, ts)
            return
        self.ip_packets += 1
        at, version = head.at, head.version
        proto, start = carried(data, head)
        if start < 0:
            return
        ends = ip_ends(data, head)
        total = (data[at + 2] << 8 | data[at + 3]) if version == 4 else (data[at + 4] << 8 | data[at + 5]) + 40
        # A network card that sends large segments leaves the length at 0.
        end = at + total if total > (0 if version == 4 else 40) else packet_wirelen(pkt)
        if proto == 6 and start + 20 <= len(data):
            sport, dport, seq, ack, offset, flags, window = struct.unpack_from(">HHIIBBH", data, start)
            body = start + (offset >> 4) * 4
            size = max(0, end - body)
            if self.sightings.again(data, version, at, end, ends, not size, ts, number):
                return
            self.tcp_packets += 1
            self.questions.heard.add(ends[1])
            self.tcp.segment(number, ts, *ends, sport, dport, seq, ack, flags, window, size, data, body, data[at + (8 if version == 4 else 7)],
                             data[head.sender:head.sender + 6] if head.sender >= 0 else b"")
            if size:
                self._beat(segment_beat(*ends, sport, dport, data[body:end]), ts)
            return
        if self.sightings.again(data, version, at, end, ends, False, ts, number):
            return
        self.questions.heard.add(ends[1])
        if proto == 17 and start + 8 <= len(data):
            sport, dport = struct.unpack_from(">HH", data, start)
            if dport in _UDP_TUNNELS:
                self._inside(pkt, number, ts)
                return
            body = data[start + 8:end]
            if sport in _ASKED or dport in _ASKED:
                self.questions.datagram(*ends, sport, dport, body, ts)
            self._beat(datagram_beat(*ends, sport, dport, body), ts)
        elif proto in _TUNNELS:
            self._inside(pkt, number, ts)

    def _beat(self, beat: object, ts: float) -> None:
        if beat is not None:
            self.cycles.beat(beat, ts)  # type: ignore[arg-type]

    def _inside(self, pkt: object, number: int, ts: float) -> None:
        """What a tunnel carries."""
        found = transport_of(pkt)
        if found is None:
            return
        ether, net, header = innermost(pkt.materialize() if type(pkt) is LitePacket else pkt)
        ttl = int(getattr(net, "ttl", 0) or getattr(net, "hlim", 0) or 0)
        mac = bytes.fromhex(str(ether.src).replace(":", "")) if ether is not None else b""
        tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        self.questions.heard.add(dst)
        if not tcp:
            if sport in _ASKED or dport in _ASKED:
                self.questions.datagram(src, dst, sport, dport, payload, ts)
            self._beat(datagram_beat(src, dst, sport, dport, payload), ts)
            return
        self.tcp_packets += 1
        self.tcp.segment(number, ts, src, dst, sport, dport, seq, int(header.ack or 0), flags, int(header.window), len(payload) + lost, payload, 0, ttl, mac)
        if payload:
            self._beat(segment_beat(src, dst, sport, dport, payload), ts)


def _portion(part: float, whole: float) -> str:
    return f"{100 * part / whole:.1f}%" if part >= whole / 1000 else "less than 0.1%"


def _service(port: int, name: str) -> str:
    return f"port {port}" + (f" ({name})" if name else "")


def _loss_findings(ways: Iterable[TcpWay]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for way in ways:
        share = way.again_count / way.segments if way.segments else 0.0
        if way.again_count >= _FEWEST_LOST and share >= _LOSSY:
            before, needless = way.unseen_count, way.needless_count
            behind = way.again_count - before - needless
            where = [text for count, text in (
                (before, f"{before:,} lost before they got to the capture point"), (behind, f"{behind:,} behind it, or their confirmation was"),
                (needless, f"{needless:,} had arrived already")) if count]
            out.append({
                "severity": "warning" if share >= _VERY_LOSSY and way.again_count >= 2 * _FEWEST_LOST else "low",
                "summary": "Segments lost on the way", "src": way.sender, "dst": way.receiver,
                "ts": way.first_seen,
                "details": f"{_portion(way.again_count, way.segments)} of {plural(way.segments, 'segment')} sent again ({way.again_count:,}), "
                           f"{_service(way.port, way.service)}: {', '.join(where)}",
            })
        if way.deserted_count >= _DESERTED:
            out.append({
                "severity": "low", "summary": "Host falls silent in open connections", "src": way.receiver, "dst": way.sender, "ts": way.first_seen,
                "details": f"{plural(way.deserted_count, 'connection')} on {_service(way.port, way.service)} ended with data sent again and again, "
                           "and nothing came back",
            })
        if way.stalled >= _STALLED and way.full_count >= 2:
            lasted = (way.last_seen or 0.0) - (way.first_seen or 0.0)
            out.append({
                "severity": "warning" if way.stalled >= max(10.0, lasted / 10) else "low", "summary": "Receiver can't keep up", "src": way.receiver,
                "dst": way.sender, "ts": way.first_seen,
                "details": f"its buffer was full {way.full_count:,} times and stopped the transfer for {format_duration(way.stalled)} of "
                           f"{format_duration(max(lasted, way.stalled))}, {_service(way.port, way.service)}",
            })
    return out


def _service_findings(services: Iterable[ServiceTimes]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for row in services:
        answered = sum(row.replies.values())
        client = next(iter(row.clients)) if len(row.clients) == 1 else ""
        where = {"src": row.server, "dst": client, "ts": row.first_seen}
        if row.transport == "UDP":
            silent = row.requests - answered
            if silent >= _FEWEST_SILENT and silent >= _SILENT_SHARE * row.requests:
                out.append({
                    "severity": "warning" if not answered else "low", "summary": "Service leaves requests unanswered", **where,
                    "details": f"{silent:,} of {plural(row.requests, 'request')} from {plural(len(row.clients), 'host')} to "
                               f"{row.service or 'UDP'} on port {row.port} got no answer",
                })
        elif row.cut_count >= _CUT and row.cut_count >= row.connections / 10:
            out.append({
                "severity": "warning", "summary": "Connections cut instead of an answer", **where,
                "details": f"{row.cut_count:,} of {plural(row.connections, 'connection')} to {_service(row.port, row.service)} got a reset for "
                           "their first request: the service fails or refuses it, or something in between cuts it off",
            })
    return out


def _cycle_findings(cycles: Iterable[Cycle]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for row in cycles:
        breaks = [one for one in row.longest if one[0] > (_MISSED_CYCLES + 1) * row.every]
        if row.kind != REAL_TIME or not breaks:
            continue
        count, (longest, since) = row.later_than(_MISSED_CYCLES + 1), breaks[0]
        out.append({
            "severity": "warning", "summary": "Cyclic data interrupted", "src": row.sender, "dst": row.receiver, "ts": since,
            "details": f"{row.protocol} {row.what} comes every {format_duration(row.every)}, but stayed away "
                       f"{plural(max(count, len(breaks)), 'time')}, for up to {format_duration(longest)} ({longest / row.every:,.0f} cycles)",
        })
    return out


def _findings(summary: HealthSummary) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for one in summary.forged:
        out.append({
            "severity": "high", "summary": "Forged segment in a connection", "src": one.sender, "dst": one.receiver, "ts": one.ts, "attack": "T1557",
            "packet": one.packet,
            "details": f"{one.why}: packet {one.packet:,}, in the name of port {one.port}",
            "evidence": [f"packet {one.packet:,} says: {' | '.join(one.text.splitlines()[:3])[:160]}"] if one.text[:8].isprintable() else [],
        })
    for circle in summary.circles:
        out.append({
            "severity": "warning", "summary": "Packets go in circles", "src": circle.source, "dst": circle.destination, "ts": circle.first_seen,
            "packet": circle.packet,
            "details": f"{plural(circle.packets, 'packet')} came by again and again while the TTL fell from {circle.first_ttl} to {circle.last_ttl}: "
                       "two routers send them to each other",
        })
    out += _loss_findings(summary.ways) + _service_findings(summary.services) + _cycle_findings(summary.cycles)
    segments, holes = sum(way.segments for way in summary.ways), sum(way.missing_count for way in summary.ways)
    if holes >= _FEWEST_HOLES and holes >= _HOLES * segments:
        size = format_bytes_as_mb(sum(way.missing_bytes for way in summary.ways))
        out.append({
            "severity": "low", "summary": "Segments missing from the capture", "ts": summary.first_seen,
            "details": f"{plural(holes, 'gap')} ({size}) among {plural(segments, 'segment')} "
                       "that the receivers confirmed: the capture lost them, so its files and counts have holes",
        })
    if summary.twice_count >= _FEWEST_COPIES and summary.twice_count >= _COPIED * summary.total_packets:
        how = "before and behind a router" if summary.routed_count >= summary.twice_count / 2 else "as a mirror port copies them"
        out.append({
            "severity": "low", "summary": "Packets captured twice", "ts": summary.first_seen,
            "details": f"{_portion(summary.twice_count, summary.total_packets)} of the packets ({summary.twice_count:,}) are in the capture "
                       f"a second time, {how}: every other report counts them twice",
        })
    return out


@memoize_analysis
def analyze_health(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> HealthSummary:
    summary = HealthSummary(path=path)
    read = _Reader()
    skipped = 0
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            summary.total_packets += 1
            size = packet_wirelen(pkt)
            summary.total_bytes += size
            ts = time_of(pkt)
            if ts is None:
                continue
            spans(summary, ts)
            read.slices.add(ts, 0)
            read.slices.add(ts, 1, size)
            try:
                read.packet(pkt, frame_number(pkt, summary.total_packets), ts)
            except (IndexError, ValueError, struct.error):  # cut short, or damaged
                skipped += 1
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        summary.errors.append(f"{type(exc).__name__}: {exc}")
    if skipped:
        summary.errors.append(f"{plural(skipped, 'damaged packet')} left out.")
    if read.cycles.full:
        summary.errors.append(f"More than {read.cycles.most:,} repeated control requests: only the first are followed (PCAPPER_MAX_OT_CYCLES).")
    tcp, sightings = read.tcp, read.sightings
    tcp.finish()
    if summary.first_seen is not None and summary.last_seen is not None:
        summary.duration_seconds = summary.last_seen - summary.first_seen
    summary.ip_packets, summary.tcp_packets, summary.connections, summary.outcomes = read.ip_packets, read.tcp_packets, tcp.connections, tcp.outcomes
    summary.opened_again_count, summary.closed_again_count = tcp.opened_again, tcp.closed_again
    summary.reset_count, summary.zero_window_count = tcp.resets, tcp.zero_windows
    summary.made_up_count = tcp.made_up
    summary.ways, summary.forged, summary.circles = list(tcp.ways.values()), tcp.slipped, list(sightings.circles.values())
    summary.services = list(tcp.services.values()) + read.questions.finish(summary.last_seen)
    summary.cycles = read.cycles.cycles()
    summary.twice_count, summary.routed_count = sightings.twice, sightings.routed
    summary.copied_pairs = Counter({f"{src} -> {dst}": count for (src, dst), count in sightings.pairs.most_common(50)})
    summary.slices = read.slices.told()
    summary.expired_certificates = len(analyze_certificates(path, show_status=False, packets=packets, meta=meta).flagged("expired"))
    _order(summary)
    summary.detections = _findings(summary)
    return summary


def _spent(row: ServiceTimes) -> float:
    """Microseconds that the clients waited for a service in all, less the way
    there and back."""
    way = size_stats(row.handshakes)["p50"]
    return sum(max(0.0, waited - way) * times for waited, times in row.replies.items())


def _order(summary: HealthSummary) -> None:
    summary.ways.sort(key=lambda way: (-way.again_count - way.missing_count - way.full_count, -way.segments, way.sender, way.receiver, way.port))
    summary.services.sort(key=lambda row: (-_spent(row), -sum(row.replies.values()), row.server, row.port))
    summary.cycles.sort(key=lambda row: (-(row.longest[0][0] / row.every if row.longest else 0.0), row.protocol, row.sender, row.receiver, row.what))


def _joined(rows: Iterable[object], names: tuple[str, ...], add: dict[str, object]) -> list:
    """Rows of several captures that ``names`` tell to be of one thing, as one:
    counts and sets are added up, times span both."""
    out: dict[tuple, object] = {}
    for row in rows:
        key = tuple(getattr(row, name) for name in names)
        have = out.get(key)
        if have is None:
            own = {name: getattr(row, name) for name in add}  # sets and counters are copied: they grow
            own = {name: type(value)(value) for name, value in own.items() if not isinstance(value, (int, float))}
            out[key] = replace(row, **own)  # type: ignore[type-var]
            continue
        for name in add:
            old, new = getattr(have, name), getattr(row, name)
            setattr(have, name, old | new if isinstance(old, set) else old + new)
        for ts in (row.first_seen, row.last_seen):  # type: ignore[attr-defined]
            if ts is not None:
                spans(have, ts)
    return list(out.values())


def merge_health_summaries(summaries: Iterable[HealthSummary]) -> HealthSummary:
    """Several captures as one, judged over all of them. A course over time is
    each capture's own."""
    items = list(summaries)
    merged = HealthSummary(path=rollup_path(len(items)))
    for name in ("total_packets", "total_bytes", "ip_packets", "tcp_packets", "connections", "opened_again_count", "closed_again_count",
                 "reset_count",
                 "zero_window_count", "made_up_count", "twice_count", "routed_count", "expired_certificates"):
        setattr(merged, name, sum(getattr(item, name) for item in items))
    way_counts = ("segments", "bytes", "again_count", "needless_count", "unseen_count", "reordered_count", "missing_count", "missing_bytes",
                  "deserted_count",
                  "full_count", "stalled", "distances")
    merged.ways = _joined((way for item in items for way in item.ways), ("sender", "receiver", "port", "by_server"), dict.fromkeys(way_counts))
    merged.services = _joined(
        (row for item in items for row in item.services), ("server", "port", "transport"),
        dict.fromkeys(("clients", "connections", "refused_count", "silent_count", "cut_count", "requests", "replies", "handshakes")))
    merged.cycles = _joined((row for item in items for row in item.cycles), ("protocol", "kind", "sender", "receiver", "what"),
                            dict.fromkeys(("frames", "intervals", "longest")))
    for row in merged.cycles:
        row.longest = sorted(row.longest, key=lambda one: -one[0])[:3]
    merged.forged = [one for item in items for one in item.forged]
    merged.circles = [one for item in items for one in item.circles]
    for item in items:
        merged.copied_pairs.update(item.copied_pairs)
        merged.outcomes.update(item.outcomes)
        for ts in (item.first_seen, item.last_seen):
            if ts is not None:
                spans(merged, ts)
    if merged.first_seen is not None and merged.last_seen is not None:
        merged.duration_seconds = merged.last_seen - merged.first_seen
    filled = [item for item in items if item.total_packets]
    if len(filled) == 1:
        merged.slices = filled[0].slices
    merged.errors = list(dict.fromkeys(error for item in items for error in item.errors))
    _order(merged)
    merged.detections = _findings(merged)
    return merged
