"""What --baseline records of the traffic itself, in one pass over a capture: who
talks to whom on which service, how much and in which rhythm, the industrial
protocols right on Ethernet, and the MAC addresses behind each address. Hosts,
services, commands and values come from their own analyses."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .frame_heads import Head, carried, head_of, ip_ends, mac_ends
from .ot_ports import COAP_PORTS, OT_PORT_PROTOCOLS, PTP_PORTS
from .pcap_cache import PcapMeta, iter_packets
from .services import ETHERTYPE_PROTOCOLS, ip_protocol_name, port_name
from .transport import sender_serves
from .utils import env_int, ip_object, is_unicast_host_ip, memoize_analysis, packet_wirelen, plural, safe_float

IOT_PORTS = {1883: "MQTT", 8883: "MQTT over TLS", 5683: "CoAP", 5684: "CoAP over DTLS"}
_OT_PORTS = {port: name for port, name in OT_PORT_PROTOCOLS.items() if port not in PTP_PORTS | COAP_PORTS}
LAYER2 = {**ETHERTYPE_PROTOCOLS, 0x88AB: "POWERLINK", 0x88CD: "SERCOS III"}
MAX_FLOWS = env_int("PCAPPER_MAX_BASELINE_FLOWS", 200_000, minimum=1)
# Enough for a stable median on a day of polls every few seconds.
_MOST_INTERVALS = 20_000
_BURST = 0.005  # seconds: requests closer together are one poll, such as a write and its read-back
_ARP = b"\x00\x01\x08\x00\x06\x04"  # how ARP for IPv4 on Ethernet begins
_ECHO = {(1, 8): True, (1, 0): False, (58, 128): True, (58, 129): False}  # asks or answers


@dataclass
class FlowStats:
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    requests: int = 0  # packets of the client that carry data
    answers: int = 0  # packets of the server that take or answer something
    refusals: int = 0  # its resets
    certain: bool = False  # who the client is: it opened the connection, or the ports tell
    client_port: int = 0  # else the client's own port, which may be the service's
    intervals: list[float] = field(default_factory=list)  # between requests
    last_request: Optional[float] = None

    def add(self, ts: Optional[float], size: int) -> None:
        self.packets += 1
        self.bytes += size
        if ts is not None:
            self.first_seen = ts if self.first_seen is None or ts < self.first_seen else self.first_seen
            self.last_seen = ts if self.last_seen is None or ts > self.last_seen else self.last_seen

    def request(self, ts: Optional[float]) -> None:
        self.requests += 1
        last = self.last_request
        if ts is None:
            return
        if last is not None and ts >= last:
            if ts - last < _BURST:
                return
            if len(self.intervals) < _MOST_INTERVALS:
                self.intervals.append(ts - last)
        self.last_request = ts


@dataclass
class Binding:
    """An address as sent from one MAC address."""

    frames: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TrafficProfile:
    path: Path
    total_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    flows: dict[tuple[str, str, str, int], FlowStats] = field(default_factory=dict)  # by client, server, transport, port
    l2_flows: dict[tuple[str, str, str], FlowStats] = field(default_factory=dict)  # by source, destination, protocol
    ip_macs: dict[tuple[str, str], Binding] = field(default_factory=dict)  # by address and MAC address
    errors: list[str] = field(default_factory=list)

    @property
    def duration_seconds(self) -> float:
        return max(0.0, self.last_seen - self.first_seen) if self.first_seen is not None and self.last_seen is not None else 0.0


def classify_port(port: int, transport: str = "TCP") -> tuple[str, str]:
    """(protocol, "OT", "IoT" or "IT") of a service's port."""
    if port in IOT_PORTS:
        return IOT_PORTS[port], "IoT"
    if port in _OT_PORTS:
        return _OT_PORTS[port], "OT"
    return port_name(port, transport == "TCP") or "", "IT"


def passing(address: str) -> bool:
    """Broadcast, multicast, link-local or none: what comes and goes on every
    network, and says nothing about a host."""
    found = ip_object(address)
    return found is None or found.is_link_local or found.is_loopback or not is_unicast_host_ip(address)


class _Reader:
    def __init__(self, profile: TrafficProfile) -> None:
        self.profile = profile
        self.asks: dict[tuple, bool] = {}  # (is TCP, address, port, address, port) of a direction: its sender is the client
        self.certain: set[tuple] = set()
        self.dropped = 0

    def frame(self, pkt: object, ts: Optional[float]) -> None:
        data, head = head_of(pkt)
        size = packet_wirelen(pkt)
        if head.version:
            src, dst = ip_ends(data, head)
            sender = mac_ends(data, head)[0]
            if sender:
                self._bound(src, sender, ts)
            self._packet(data, head, src, dst, ts, size)
        elif head.ethertype == 0x0806:
            at = data.find(_ARP, 12, 60)
            if at >= 0 and at + 18 <= len(data):
                self._bound(".".join(map(str, data[at + 14:at + 18])), ":".join(f"{byte:02x}" for byte in data[at + 8:at + 14]), ts)
        elif head.ethertype in LAYER2:
            source, destination = mac_ends(data, head)
            if source:
                stats = self.profile.l2_flows.setdefault((source, destination, LAYER2[head.ethertype]), FlowStats())
                stats.add(ts, size)
                stats.request(ts)

    def _bound(self, address: str, mac: str, ts: Optional[float]) -> None:
        one = self.profile.ip_macs.get((address, mac))
        if one is None:
            if not is_unicast_host_ip(address) or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00" or len(self.profile.ip_macs) >= MAX_FLOWS:
                return
            one = self.profile.ip_macs[(address, mac)] = Binding(0, ts, ts)
        one.frames += 1
        if ts is not None:
            one.first_seen = ts if one.first_seen is None or ts < one.first_seen else one.first_seen
            one.last_seen = ts if one.last_seen is None or ts > one.last_seen else one.last_seen

    def _packet(self, data: bytes, head: Head, src: str, dst: str, ts: Optional[float], size: int) -> None:
        number, at = carried(data, head)
        if at < 0:
            return  # a later fragment: the first one stands for the packet
        if number not in (6, 17):
            asks = _ECHO.get((number, data[at])) if number in (1, 58) and at < len(data) else True if number not in (1, 2, 58) else None
            if asks is not None and not passing(src) and not passing(dst):
                name = "ICMP" if number in (1, 58) else ip_protocol_name(number)
                self._count((src, dst, name, 0) if asks else (dst, src, name, 0), asks, ts, size, 1, True)
            return
        tcp = number == 6
        if at + (20 if tcp else 8) > len(data):
            return
        sport, dport = data[at] << 8 | data[at + 1], data[at + 2] << 8 | data[at + 3]
        flags = data[at + 13] if tcp else 0
        group = passing(dst)
        if group:  # only a request goes to all; what a device tells everybody is named by its own port
            asks, certain = True, True
            port = sport if classify_port(dport)[1] == "IT" and classify_port(sport)[1] != "IT" else dport
        else:
            asks, certain = self._client_sent(tcp, src, sport, dst, dport, flags)
            port = dport if asks else sport
        if (group or passing(src)) and classify_port(port)[1] == "IT":
            return
        if tcp:
            total = data[head.at + 2] << 8 | data[head.at + 3] if head.version == 4 else 40 + (data[head.at + 4] << 8 | data[head.at + 5])
            carries = max(0, (head.at + total if total > (0 if head.version == 4 else 40) else len(data)) - at - (data[at + 12] >> 4) * 4)
        else:
            carries = max(0, (data[at + 4] << 8 | data[at + 5]) - 8)
        # A server takes a connection by its SYN with ACK, and answers with data; a reset is a refusal.
        says = 1 if carries or not tcp or asks or flags & 0x12 == 0x12 else -1 if flags & 0x04 else 0
        self._count((src, dst, "TCP" if tcp else "UDP", port) if asks else (dst, src, "TCP" if tcp else "UDP", port), asks, ts, size,
                    says if not asks else int(carries > 0), certain, 0 if certain else sport if asks else dport)

    def _client_sent(self, tcp: bool, src: str, sport: int, dst: str, dport: int, flags: int) -> tuple[bool, bool]:
        """(whether the client sent this packet, whether that is certain)."""
        key = (tcp, src, sport, dst, dport)
        opens = tcp and bool(flags & 0x02)
        if not opens and key in self.asks:
            return self.asks[key], key in self.certain
        serves = bool(flags & 0x10) if opens else sender_serves(sport, dport)
        certain = serves is not None
        if serves is None and sport != dport:  # the same choice in every capture, whoever speaks first there
            serves = sport < dport
        if len(self.asks) >= 2 * MAX_FLOWS:
            self.asks.clear()
            self.certain.clear()
        back = (tcp, dst, dport, src, sport)
        self.asks[key], self.asks[back] = not serves, bool(serves)  # who speaks first asks, when nothing tells
        if certain:
            self.certain.update((key, back))
        return not serves, certain

    def _count(self, key: tuple[str, str, str, int], asks: bool, ts: Optional[float], size: int, says: int, certain: bool,
               client_port: int = 0) -> None:
        flows = self.profile.flows
        stats = flows.get(key)
        if stats is None:
            if len(flows) >= MAX_FLOWS:
                self.dropped += 1
                return
            stats = flows[key] = FlowStats()
        stats.add(ts, size)
        stats.certain, stats.client_port = stats.certain or certain, stats.client_port or client_port
        if asks:
            if says:
                stats.request(ts)
        elif says > 0:
            stats.answers += 1
        elif says < 0:
            stats.refusals += 1


@memoize_analysis
def analyze_baseline_profile(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> TrafficProfile:
    profile = TrafficProfile(path=path)
    reader = _Reader(profile)
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        ts = safe_float(getattr(pkt, "time", None))
        profile.total_packets += 1
        if ts is not None:
            profile.first_seen = ts if profile.first_seen is None or ts < profile.first_seen else profile.first_seen
            profile.last_seen = ts if profile.last_seen is None or ts > profile.last_seen else profile.last_seen
        reader.frame(pkt, ts)
    if reader.dropped:
        profile.errors.append(f"{plural(reader.dropped, 'packet')} of conversations beyond the first {MAX_FLOWS:,} are left out "
                              "(PCAPPER_MAX_BASELINE_FLOWS).")
    return profile


def interval_stats(intervals: list[float]) -> tuple[Optional[float], Optional[float]]:
    """(median interval, jitter): the jitter is the median deviation from it as
    a share of it, 0 for clockwork. None below five intervals."""
    if len(intervals) < 5:
        return None, None

    def median(values: list[float]) -> float:
        values = sorted(values)
        middle = len(values) // 2
        return values[middle] if len(values) % 2 else (values[middle - 1] + values[middle]) / 2

    usual = median(intervals)
    return usual, median([abs(value - usual) for value in intervals]) / usual if usual > 0 else None
