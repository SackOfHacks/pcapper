"""PTP, the time of substations, motion control and telecom networks (IEEE
1588, version 2): which clock a domain follows, whether another one took its
place, how far the time is off, and settings of clocks that were changed."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .goose import ethernet_payload
from .industrial_helpers import IndustrialAnomaly
from .lite import UNSUPPORTED, LitePacket
from .ot_acts import Acts, OtAction, Tally
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .utils import format_duration, memoize_analysis, plural, safe_float, some, transport_of

PTP_ETHERTYPE = 0x88F7
PTP_PORTS = frozenset({319, 320})
_HEADER = 34
MESSAGES = {
    0x0: "Sync", 0x1: "Delay request", 0x2: "Peer delay request", 0x3: "Peer delay response", 0x8: "Follow-up", 0x9: "Delay response",
    0xA: "Peer delay follow-up", 0xB: "Announce", 0xC: "Signaling", 0xD: "Management",
}
_TIME_SOURCES = {0x10: "atomic clock", 0x20: "GPS", 0x30: "radio", 0x40: "PTP", 0x50: "NTP", 0x60: "set by hand", 0x90: "other",
                 0xA0: "internal oscillator"}
_GET, _SET, _RESPONSE, _COMMAND, _ACKNOWLEDGE = range(5)
_SETTINGS = {  # of a management message, by Wireshark's table
    0x0002: "user description", 0x0003: "save settings", 0x0004: "reset settings", 0x0005: "initialize", 0x0007: "reset fault log",
    0x2005: "priority 1", 0x2006: "priority 2", 0x2007: "domain", 0x2008: "slave only", 0x2009: "announce interval", 0x200A: "announce timeout",
    0x200B: "sync interval", 0x200C: "version", 0x200D: "enable port", 0x200E: "disable port", 0x200F: "time", 0x2010: "clock accuracy",
    0x2011: "UTC properties", 0x2012: "traceability", 0x2013: "timescale", 0x2014: "unicast negotiation", 0x2016: "path trace",
    0x2018: "unicast masters", 0x201A: "acceptable masters", 0x201B: "acceptable masters enabled", 0x201D: "alternate master",
    0x201E: "alternate time offset", 0x2021: "alternate time offset", 0x4002: "primary domain", 0x6000: "delay mechanism",
    0x6001: "peer delay interval",
}
_ERRORS = {1: "answer too big", 2: "no such setting", 3: "wrong length", 4: "wrong value", 5: "cannot be set", 6: "not supported",
           0xFFFE: "general error"}
_APART = 1.0  # seconds between the times of two clocks that nobody would call the same


class PtpMessage(NamedTuple):
    kind: int
    domain: int
    flags: int
    sender: str  # its clock, and the port
    number: int
    body: bytes  # behind the header


def parse_ptp(payload: bytes) -> Optional[PtpMessage]:
    """A message of version 2, None when it is none or isn't whole."""
    size = int.from_bytes(payload[2:4], "big")
    if len(payload) < _HEADER or payload[1] & 0x0F != 2 or not _HEADER <= size <= len(payload) or payload[0] & 0x0F not in MESSAGES:
        return None
    return PtpMessage(payload[0] & 0x0F, payload[4], int.from_bytes(payload[6:8], "big"), _port(payload[20:30]),
                      int.from_bytes(payload[30:32], "big"),
                      payload[_HEADER:size])


def _port(data: bytes) -> str:
    return f"{data[:8].hex()}-{int.from_bytes(data[8:10], 'big')}"


@dataclass
class PtpGrandmaster:
    """A clock that is announced as the one to follow."""

    domain: str
    identity: str
    rank: str  # "priority 128, class 6"
    time_source: str
    announcers: Counter[str] = field(default_factory=Counter)
    announce_count: int = 0
    apart: list[float] = field(default_factory=list)  # seconds from the time of the capture, one for each that was announced by
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class PtpClock:
    """A device that speaks PTP, with what it sent."""

    address: str
    identity: str
    domain: str
    role: str
    messages: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class PtpSummary:
    path: Path
    total_packets: int = 0
    ptp_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    grandmasters: list[PtpGrandmaster] = field(default_factory=list)
    clocks: list[PtpClock] = field(default_factory=list)
    actions: list[OtAction] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class _Master:
    """What is known of a grandmaster."""

    def __init__(self, row: PtpGrandmaster, order: tuple, packet: int, by: str) -> None:
        self.row, self.order, self.packet, self.by = row, order, packet, by
        self.grade = order[1]
        self.worse: list[tuple[str, int, Optional[float]]] = []


class _Reader:
    def __init__(self, path: Path) -> None:
        self.out = PtpSummary(path)
        self.masters: dict[int, dict[str, _Master]] = {}
        self.clocks: dict[tuple[str, str, int], PtpClock] = {}
        self.times: dict[tuple[str, int], float] = {}  # how far a sender's time is from that of the capture
        self.offsets: dict[tuple[str, int], int] = {}  # seconds between its time and UTC
        self.follows: dict[tuple[str, int], str] = {}  # the grandmaster it announces
        self.waiting: dict[tuple[str, int, int], tuple[str, str, str, tuple[int, Optional[float]]]] = {}
        self.changes: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}
        self.damaged = self.old = 0

    def read(self, payload: bytes, src: str, dst: str, packet: int, ts: Optional[float]) -> None:
        said = parse_ptp(payload)
        if said is None:
            self.old += len(payload) > 1 and payload[1] & 0x0F == 1
            self.damaged += len(payload) <= 1 or payload[1] & 0x0F != 1
            return
        out = self.out
        out.ptp_packets += 1
        clock = self.clocks.setdefault((src, said.sender, said.domain), PtpClock(src, said.sender, str(said.domain), "", first_seen=ts, last_seen=ts))
        clock.messages[MESSAGES[said.kind]] += 1
        for row in (out, clock):
            if ts is not None:
                row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
        if said.kind == 0xB and len(said.body) >= 30:
            self._announce(said, src, packet, ts)
        elif said.kind in (0x0, 0x8) and len(said.body) >= 10 and ts is not None:
            seconds = int.from_bytes(said.body[:6], "big") + int.from_bytes(said.body[6:10], "big") / 1e9
            if seconds:  # zero in a Sync whose time follows
                self.times.setdefault((said.sender, said.domain), seconds - ts)
        elif said.kind == 0xD and len(said.body) >= 14:
            self._manage(said, src, dst, packet, ts)

    def _announce(self, said: PtpMessage, src: str, packet: int, ts: Optional[float]) -> None:
        body = said.body
        priority, grade, accuracy, variance, second = body[13], body[14], body[15], int.from_bytes(body[16:18], "big"), body[18]
        identity, order = body[19:27].hex(), (priority, grade, accuracy, variance, second, body[19:27])
        if said.flags & 0x0008:  # its time goes by atomic clocks, not by UTC
            self.offsets[said.sender, said.domain] = int.from_bytes(body[10:12], "big", signed=True)
        self.follows[said.sender, said.domain] = identity
        masters = self.masters.setdefault(said.domain, {})
        master = masters.get(identity)
        if master is None:
            row = PtpGrandmaster(str(said.domain), identity, f"priority {priority}, class {grade}",
                                 _TIME_SOURCES.get(body[29], f"source 0x{body[29]:02X}"),
                                 first_seen=ts, last_seen=ts)
            master = masters[identity] = _Master(row, order, packet, src)
        elif grade > master.grade:
            master.worse.append((f"class {master.grade} -> {grade}", packet, ts))
        master.grade = grade
        row = master.row
        row.announce_count += 1
        row.announcers[src] += 1
        if ts is not None:
            row.first_seen, row.last_seen = min(row.first_seen or ts, ts), max(row.last_seen or ts, ts)

    def _manage(self, said: PtpMessage, src: str, dst: str, packet: int, ts: Optional[float]) -> None:
        body, action = said.body, said.body[12] & 0x0F
        kind, number = (int.from_bytes(body[14:16], "big"), int.from_bytes(body[18:20], "big")) if len(body) >= 20 else (0, 0)
        if action in (_SET, _COMMAND):
            value = body[20:18 + int.from_bytes(body[16:18], "big")]
            text = _SETTINGS.get(number, f"setting 0x{number:04X}") + (f": {_value(number, value)}" if value.strip(b"\0")
                or number in (0x2005, 0x2006) else "")
            self.waiting[said.sender, said.number, number] = text, src, dst, (packet, ts)
        elif action in (_RESPONSE, _ACKNOWLEDGE):
            refused = kind == 2  # an error in the place of the setting, whose number stands behind it
            if refused:
                reason, number = number, int.from_bytes(body[20:22], "big")
            request = self.waiting.pop((_port(body[:10]), said.number, number), None)
            if request is not None:
                self._settle(request, src, _ERRORS.get(reason, f"error 0x{reason:04X}") if refused else "")

    def _settle(self, request: tuple[str, str, str, tuple[int, Optional[float]]], device: str, refusal: Optional[str]) -> None:
        text, src, _dst, origin = request
        tally, texts = self.changes.setdefault((src, device), (Tally(), {}))
        tally.add(origin, refusal)
        texts[text] = None

    # ---- the end ----

    def finish(self) -> PtpSummary:
        out, acts = self.out, Acts()
        if not out.ptp_packets:  # the ports alone prove nothing
            return out
        for request in self.waiting.values():
            self._settle(request, request[2], None)
        for (src, device), (tally, texts) in self.changes.items():
            acts.tell(src, device, tally, "HIGH", "PTP clock settings changed", "Clock settings changed", some(texts), "T0836")
        out.actions, out.anomalies = acts.in_order(), acts.anomalies
        for (sender, domain), identity in self.follows.items():
            if (sender, domain) in self.times:
                self.masters[domain][identity].row.apart.append(self.times[sender, domain] - self.offsets.get((sender, domain), 0))
        for domain, masters in sorted(self.masters.items()):
            self._elected(domain, sorted(masters.values(), key=lambda master: master.packet))
        for clock in self.clocks.values():
            sent = clock.messages
            clock.role = "master" if sent["Announce"] or sent["Sync"] else "follows a master" if sent["Delay request"] else (
                "asks and answers its neighbours" if sent["Peer delay request"] else "management" if sent["Management"] else "-")
        out.grandmasters = [master.row for masters in self.masters.values() for master in masters.values()]
        out.clocks = sorted(self.clocks.values(), key=lambda row: (row.role != "master", -sum(row.messages.values()), row.address))
        if self.damaged:
            out.errors.append(f"{plural(self.damaged, 'message')} on the ports of PTP not read: cut short, or not PTP.")
        if self.old:
            out.errors.append(f"{plural(self.old, 'message')} of PTP version 1 not read.")
        if out.first_seen is not None and out.last_seen is not None:
            out.duration_seconds = out.last_seen - out.first_seen
        return out

    def _elected(self, domain: int, masters: list[_Master]) -> None:
        """A domain has one grandmaster: the best by its rank."""
        for master in masters:
            if master.worse:
                text, packet, ts = master.worse[0]
                self._note("MEDIUM", "PTP grandmaster became less accurate", f"domain {domain}: {text}", "", master.by, packet, ts)
        for old, new in zip(masters, masters[1:]):
            goes_on = (old.row.last_seen or 0.0) > (new.row.first_seen or 0.0)
            apart = abs(new.row.apart[0] - old.row.apart[0]) if new.row.apart and old.row.apart else 0.0
            wins = new.order < old.order
            title = "PTP grandmaster replaced" if not goes_on else "PTP grandmaster taken over" if wins else "Second PTP grandmaster in a domain"
            jumps = f"; its time is {format_duration(apart)} apart" if apart >= _APART else ""
            self._note("HIGH" if jumps and (wins or not goes_on) else "MEDIUM", title,
                       f"domain {domain}: {new.row.identity} ({new.row.rank}, {new.row.time_source}) after {old.row.identity} ({old.row.rank}, "
                       f"{old.row.time_source}){jumps}", new.by, old.by if old.by != new.by else "", new.packet, new.row.first_seen,
                       "T0848" if wins and goes_on or jumps else "")

    def _note(self, severity: str, title: str, text: str, src: str, dst: str, packet: int, ts: Optional[float], attack: str = "") -> None:
        self.out.anomalies.append(IndustrialAnomaly(severity, title, text, src, dst, ts or 0.0, attack=attack, evidence=[f"packet {packet}"]))


def _value(number: int, value: bytes) -> str:
    if number == 0x200F and len(value) >= 10:
        from .utils import format_ts

        return format_ts(float(int.from_bytes(value[:6], "big")))
    return str(value[0]) if number in (0x2005, 0x2006, 0x2007, 0x2008) else f"0x{value[:8].hex().upper()}"


def _keep(record: LitePacket) -> bool:
    if record.lite_ether(PTP_ETHERTYPE) is not None:
        return True
    l4 = record.lite_l4()
    return l4 is UNSUPPORTED or l4 is not None and not l4[0] and (l4[1] in PTP_PORTS or l4[2] in PTP_PORTS)


@memoize_analysis
def analyze_ptp(path: Path, show_status: bool = True, packets: Optional[list[object]] = None, meta: Optional[PcapMeta] = None) -> PtpSummary:
    reader, stats, counted = _Reader(path), PassStats(), 0
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_keep, stats=stats):
        counted += 1
        found: Any = ethernet_payload(pkt, PTP_ETHERTYPE)
        if found is None:
            segment = transport_of(pkt)
            if segment is None or segment[0] or not PTP_PORTS & {segment[3], segment[4]}:
                continue
            found = segment[1], segment[2], segment[7]
        src, dst, payload = found
        reader.read(payload, src, dst, frame_number(pkt, stats.position(counted)), safe_float(getattr(pkt, "time", None)))
    reader.out.total_packets = stats.packets if stats.active else counted
    return reader.finish()
