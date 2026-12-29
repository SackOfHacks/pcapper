"""Quality of service (``--qos``): which traffic is marked to go first, by whom,
and whether the marks survive the way. A mark is a request; that a network
changed one is proven where the same packet is seen before and behind a router,
or where an ICMP error quotes it as it arrived."""

from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .frame_heads import carried, head_of, ip_ends, mac_ends, traffic_class
from .pcap_cache import PcapMeta, iter_packets
from .rollup import merge_window, rollup_path
from .services import ethertype_name, ip_protocol_name
from .sizes import TO_CLIENT, service_of
from .tcp_quality import spans
from .utils import env_int, memoize_analysis, packet_wirelen, plural, safe_float

# RFC 4594's service classes (EF: RFC 3246, voice admit: RFC 5865, lower effort:
# RFC 8622), and the bits of the older type of service (RFC 1349).
DSCP = {
    0: ("CS0", "no preference"), 1: ("LE", "after everything else"), 8: ("CS1", "background"), 10: ("AF11", "bulk data"), 12: ("AF12", "bulk data"),
    14: ("AF13", "bulk data"), 16: ("CS2", "operation and maintenance"), 18: ("AF21", "transactions"), 20: ("AF22", "transactions"),
    22: ("AF23", "transactions"), 24: ("CS3", "broadcast video"), 26: ("AF31", "streaming"), 28: ("AF32", "streaming"), 30: ("AF33", "streaming"),
    32: ("CS4", "interactive video"), 34: ("AF41", "video conferences"), 36: ("AF42", "video conferences"), 38: ("AF43", "video conferences"),
    40: ("CS5", "signalling"), 44: ("VA", "admitted voice"), 46: ("EF", "voice"), 48: ("CS6", "routing"), 56: ("CS7", "network control"),
    2: ("TOS throughput", "bulk data"), 4: ("TOS low delay", "typing"), 6: ("TOS low delay, throughput", "-"),
}
# IEEE 802.1Q, and what Wi-Fi makes of the same numbers.
_VLAN = {0: "best effort", 1: "background", 2: "excellent effort", 3: "critical applications", 4: "video", 5: "voice", 6: "internetwork control",
         7: "network control"}
_WIFI = {0: "best effort", 1: "background", 2: "background", 3: "best effort", 4: "video", 5: "video", 6: "voice", 7: "voice"}
NONE = "none"

_SEEN = 60_000  # packets remembered to recognise them again
_COPY_AFTER = 0.5  # seconds
_QUOTED_AFTER = 5.0
_ERRORS = frozenset({3, 4, 5, 11, 12})  # ICMP messages that quote a packet


@dataclass
class QosMark:
    kind: str  # DSCP, VLAN priority, Wi-Fi priority
    value: int
    name: str
    meant_for: str
    packets: int = 0
    bytes: int = 0
    senders: Counter[str] = field(default_factory=Counter)


@dataclass
class QosTalk:
    """One service between two hosts, with the marks that each side set."""

    client: str
    server: str
    service: str
    client_marks: Counter[str] = field(default_factory=Counter)
    server_marks: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def is_marked(self) -> bool:
        return any(name != NONE for marks in (self.client_marks, self.server_marks) for name in marks)


@dataclass
class QosChange:
    """A mark that was another one further on."""

    sender: str
    receiver: str
    sent: str
    arrived: str
    where: str  # who tells
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class QosSummary:
    path: Path
    total_packets: int = 0
    ip_packets: int = 0
    marked_packets: int = 0  # by any of the three
    marks: list[QosMark] = field(default_factory=list)
    talks: list[QosTalk] = field(default_factory=list)  # those with a mark
    changes: list[QosChange] = field(default_factory=list)
    # Explicit congestion notification: packets whose sender understands it,
    # and those that a router on the way marked for a full queue.
    able_packets: int = 0
    congested_packets: int = 0
    congested: Counter[str] = field(default_factory=Counter)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def mark_name(value: int) -> str:
    return NONE if not value else DSCP[value][0] if value in DSCP else f"DSCP {value}"


class _Reader:
    def __init__(self, only: Optional[str]) -> None:
        self.only = only
        self.most = env_int("PCAPPER_MAX_QOS_TALKS", 100_000, minimum=100)
        self.full = False
        self.marks: dict[tuple[str, int], QosMark] = {}
        self.talks: dict[tuple[str, str, str], QosTalk] = {}
        self.changes: dict[tuple[str, str, str, str, str], QosChange] = {}
        self.opened: set[tuple[str, int]] = set()
        self.seen: OrderedDict[bytes, tuple[int, int, float, bytes]] = OrderedDict()
        self.ip = self.marked = 0
        self.able: Counter[str] = Counter()  # flow -> packets whose sender understands congestion marks
        self.congested: Counter[str] = Counter()

    def packet(self, pkt: object, size: int, ts: Optional[float]) -> None:
        data, head = head_of(pkt)
        src, dst = ip_ends(data, head) if head.version else ("", "")
        if self.only and self.only not in (src, dst):
            return
        sender, receiver = (src, dst) if src else mac_ends(data, head)
        kind = traffic_class(data, head) if head.version else 0
        for name, value, table in (("VLAN priority", head.vlan_priority, _VLAN), ("Wi-Fi priority", head.wifi_priority, _WIFI)):
            if value > 0:
                self._mark(name, value, str(value), table[value], sender, size)
        if kind >> 2:
            name, purpose = DSCP.get(kind >> 2, (f"DSCP {kind >> 2}", "no standard use"))
            self._mark("DSCP", kind >> 2, name, purpose, sender, size)
        self.marked += kind >> 2 > 0 or head.vlan_priority > 0 or head.wifi_priority > 0
        link = f"VLAN {head.vlan_priority}" if head.vlan_priority > 0 else f"Wi-Fi {head.wifi_priority}" if head.wifi_priority > 0 else ""
        if not head.version:
            if link and sender:
                self._said(sender, receiver, ethertype_name(head.ethertype) if head.ethertype >= 0 else "encrypted Wi-Fi", True, link, ts)
            return
        self.ip += 1
        if kind & 3:
            flow = f"{src} -> {dst}"
            marked = self.congested if kind & 3 == 3 else self.able
            if flow in marked or len(marked) < self.most:
                marked[flow] += 1
            else:
                self.full = True
        proto, at = carried(data, head)
        service, by_server = ip_protocol_name(proto), False
        if proto in (6, 17) and 0 <= at <= len(data) - (14 if proto == 6 else 4):
            sport, dport = data[at] << 8 | data[at + 1], data[at + 2] << 8 | data[at + 3]
            if proto == 6 and data[at + 13] & 0x02 and len(self.opened) < self.most:
                self.opened.add((src, sport) if data[at + 13] & 0x10 else (dst, dport))
            service, way = service_of(proto == 6, src, dst, sport, dport, self.opened)
            by_server = way == TO_CLIENT
        name = mark_name(kind >> 2)
        self._said(dst if by_server else src, src if by_server else dst, service, not by_server, f"{name}, {link}" if link else name, ts)
        if ts is not None and head.version == 4:
            self._travelled(data, head.at, at, proto, kind, src, dst, ts)

    def _mark(self, kind: str, value: int, name: str, purpose: str, sender: str, size: int) -> None:
        row = self.marks.get((kind, value))
        if row is None:
            row = self.marks[(kind, value)] = QosMark(kind, value, name, purpose)
        row.packets += 1
        row.bytes += size
        if sender in row.senders or len(row.senders) < self.most:
            row.senders[sender] += 1
        else:
            self.full = True

    def _said(self, client: str, server: str, service: str, by_client: bool, mark: str, ts: Optional[float]) -> None:
        row = self.talks.get((client, server, service))
        if row is None:
            row = self.talks.get((server, client, service))
            if row is not None and by_client and service != "other TCP":
                by_client = False  # a protocol without client and server: whoever spoke first
        if row is None:
            if len(self.talks) >= self.most:
                self.full = True
                return
            row = self.talks[(client, server, service)] = QosTalk(client, server, service)
        (row.client_marks if by_client else row.server_marks)[mark] += 1
        if ts is not None:
            spans(row, ts)

    def _travelled(self, data: bytes, at: int, behind: int, proto: int, kind: int, src: str, dst: str, ts: float) -> None:
        """Whether this packet was here before with another mark, or is quoted
        with another one than it was sent with."""
        mark, number = kind >> 2, data[at + 4:at + 6]
        if proto == 1 and 0 <= behind <= len(data) - 28 and data[behind] in _ERRORS:
            quoted = data[behind + 8:]
            if quoted[0] >> 4 == 4:
                old = self.seen.get(quoted[2:8] + quoted[9:10] + quoted[12:20])
                if old is not None and 0 <= ts - old[2] <= _QUOTED_AFTER and old[0] != quoted[1] >> 2:
                    ends = tuple(".".join(str(byte) for byte in quoted[i:i + 4]) for i in (12, 16))
                    self._changed(ends[0], ends[1], old[0], quoted[1] >> 2, f"quoted by {src}", ts)
        if number == b"\0\0":
            return  # its sender doesn't number them
        key, ttl, link = data[at + 2:at + 8] + data[at + 9:at + 10] + data[at + 12:at + 20], data[at + 8], data[6:12] if at >= 14 else b""
        old = self.seen.get(key)
        if old is not None and 0 <= ts - old[2] <= _COPY_AFTER:
            if old[0] != mark and ttl != old[1]:
                before, after = (old[0], mark) if ttl < old[1] else (mark, old[0])
                self._changed(src, dst, before, after, f"seen on both sides of a router, TTL {max(ttl, old[1])} and {min(ttl, old[1])}", ts)
            return
        self.seen[key] = (mark, ttl, ts, link)
        self.seen.move_to_end(key)
        if len(self.seen) > _SEEN:
            self.seen.popitem(last=False)

    def _changed(self, sender: str, receiver: str, sent: int, arrived: int, where: str, ts: float) -> None:
        key = (sender, receiver, mark_name(sent), mark_name(arrived), where)
        row = self.changes.get(key)
        if row is None:
            if len(self.changes) >= self.most:
                self.full = True
                return
            row = self.changes[key] = QosChange(*key)
        row.packets += 1
        spans(row, ts)


@memoize_analysis
def analyze_qos(
    path: Path,
    show_status: bool = True,
    filter_ip: Optional[str] = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> QosSummary:
    summary = QosSummary(path=path)
    read = _Reader(filter_ip)
    skipped = 0
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            summary.total_packets += 1
            ts = safe_float(getattr(pkt, "time", None))
            if ts is not None:
                spans(summary, ts)
            try:
                read.packet(pkt, packet_wirelen(pkt), ts)
            except (IndexError, ValueError):  # cut short, or damaged
                skipped += 1
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        summary.errors.append(f"{type(exc).__name__}: {exc}")
    if skipped:
        summary.errors.append(f"{plural(skipped, 'damaged packet')} left out.")
    if read.full:
        summary.errors.append(f"More than {read.most:,} talks or senders: only the first are listed (PCAPPER_MAX_QOS_TALKS).")
    summary.ip_packets, summary.marked_packets = read.ip, read.marked
    # A sender that sets both bits itself, as old software did, isn't told of a queue.
    summary.congested = Counter({flow: count for flow, count in read.congested.items() if read.able[flow] >= count})
    summary.congested_packets = sum(summary.congested.values())
    summary.able_packets = sum(read.able.values()) + summary.congested_packets
    summary.marks, summary.changes = list(read.marks.values()), list(read.changes.values())
    summary.talks = [talk for talk in read.talks.values() if talk.is_marked]
    _order(summary)
    return summary


def _order(summary: QosSummary) -> None:
    summary.marks.sort(key=lambda row: (-row.packets, row.kind, row.value))
    summary.talks.sort(key=lambda row: (-sum(row.client_marks.values()) - sum(row.server_marks.values()), row.client, row.server, row.service))
    summary.changes.sort(key=lambda row: (-row.packets, row.sender, row.receiver, row.where))


def merge_qos_summaries(summaries: Iterable[QosSummary]) -> QosSummary:
    from .rollup import merge_records

    items = list(summaries)
    merged = QosSummary(path=rollup_path(len(items)))
    for name in ("total_packets", "ip_packets", "marked_packets", "able_packets", "congested_packets"):
        setattr(merged, name, sum(getattr(item, name) for item in items))
    marks: dict[tuple[str, int], QosMark] = {}
    for item in items:
        merged.congested.update(item.congested)
        for row in item.marks:
            have = marks.setdefault((row.kind, row.value), QosMark(row.kind, row.value, row.name, row.meant_for))
            have.packets += row.packets
            have.bytes += row.bytes
            have.senders.update(row.senders)
    merged.marks = list(marks.values())
    merged.talks = merge_records([item.talks for item in items])
    merged.changes = merge_records([item.changes for item in items])
    merged.errors = list(dict.fromkeys(error for item in items for error in item.errors))
    merge_window(merged, items)
    _order(merged)
    return merged
