"""UDP as the transport sees it: who talks to whom, on which ports, and the
one attack only this layer shows (reflection). Scans come from the scan
analysis, tunnels in DNS from the DNS one."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import iter_packets
from .scan import scans_over
from .services import port_name
from .transport import Exchange, exchanges, searchers, size_buckets, size_stats
from .utils import (
    limit_note,
    env_int,
    extract_packet_endpoints,
    format_bytes_as_mb,
    format_duration,
    is_public_ip,
    memoize_analysis,
    packet_length,
    plural,
    safe_float,
)

try:
    from scapy.layers.inet import IP, UDP  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    UDP = None  # type: ignore


@dataclass(frozen=True)
class UdpConversation:
    """One direction between two sockets."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class UdpSummary:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    udp_packets: int = 0
    udp_bytes: int = 0
    udp_payload_bytes: int = 0
    conversations: list[UdpConversation] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)
    client_bytes: Counter[str] = field(default_factory=Counter)
    server_counts: Counter[str] = field(default_factory=Counter)
    server_bytes: Counter[str] = field(default_factory=Counter)
    port_counts: Counter[int] = field(default_factory=Counter)
    port_destinations: dict[int, Counter[str]] = field(default_factory=dict)
    packet_size_hist: Counter[str] = field(default_factory=Counter)
    payload_size_hist: Counter[str] = field(default_factory=Counter)
    packet_size_stats: dict[str, float] = field(default_factory=dict)
    payload_size_stats: dict[str, float] = field(default_factory=dict)
    zero_payload_packets: int = 0
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


MAX_UDP_FLOWS = env_int("PCAPPER_MAX_UDP_FLOWS", 50000, minimum=1)
# Services whose answers are larger than what was asked: chargen, DNS, NTP,
# SNMP, LDAP, SSDP, mDNS and memcached.
_AMPLIFIERS = frozenset({19, 53, 123, 161, 389, 1900, 5353, 11211})


def _udp_fields(udp_layer: object) -> tuple[int, int, int]:
    """``(sport, dport, payload_len)`` of a dissected packet's UDP layer."""
    sport = int(getattr(udp_layer, "sport", 0))
    dport = int(getattr(udp_layer, "dport", 0))
    # Use the UDP header length field (datagram len - 8B header) rather
    # than len(bytes(udp.payload)): scapy folds Ethernet padding into the
    # payload on sub-60-byte frames, which inflated byte counts and made
    # the empty-payload (payload_len==0) check never match.
    payload_len = 0
    try:
        udp_len = int(getattr(udp_layer, "len", 0) or 0)
        if udp_len >= 8:
            payload_len = udp_len - 8
        else:
            payload_len = len(bytes(udp_layer.payload))
    except Exception:
        payload_len = 0
    return sport, dport, payload_len


def _lite_udp_fields(
    record: LitePacket, l4: object
) -> Optional[tuple[int, int, int]]:
    """``_udp_fields`` of a record whose only transport layer is UDP, its
    payload read from its bytes; None when only scapy can answer (dissect it).
    """
    if l4 is UNSUPPORTED:
        return None
    data = record.original
    udp_len = (data[l4[7] - 4] << 8) | data[l4[7] - 3]  # UDP header: body - 8
    if udp_len < 8:
        return None  # payload length taken from the payload layer: ask scapy
    return (l4[1], l4[2], udp_len - 8)


def _reflections(talks: Iterable[Exchange]) -> list[dict[str, object]]:
    """Answers used as a weapon: a flood of them at a host that never asked, or
    a server that sends an address on the internet far more than it is asked."""
    out: list[dict[str, object]] = []
    unasked: dict[tuple[str, int], list[Exchange]] = defaultdict(list)
    for talk in talks:
        if talk.server_port not in _AMPLIFIERS or talk.first_seen is None or talk.last_seen is None:
            continue
        if not talk.sent_packets:
            unasked[(talk.client, talk.server_port)].append(talk)
            continue
        seconds = max(talk.last_seen - talk.first_seen, 1.0)
        if is_public_ip(talk.client) and talk.received >= 1_000_000 and talk.received >= 10 * talk.sent and talk.received_packets / seconds >= 50:
            out.append({
                "severity": "high", "summary": "Server used for amplification", "src": talk.server, "dst": talk.client, "ts": talk.first_seen,
                "attack": "T1498.002",
                "details": f"{port_name(talk.server_port, False)}: {format_bytes_as_mb(talk.sent)} asked, {format_bytes_as_mb(talk.received)} "
                           f"answered in {format_duration(seconds)}; the asking address may be forged, and the target",
            })
    for (victim, port), answers in unasked.items():
        start, end = min(a.first_seen for a in answers), max(a.last_seen for a in answers)  # type: ignore[type-var]
        count, servers = sum(a.received_packets for a in answers), Counter({a.server: a.received_packets for a in answers})
        if count >= 1000 and len(servers) >= 10 and count / max(end - start, 1.0) >= 100:  # type: ignore[operator]
            out.append({
                "severity": "high", "summary": "Flood of answers never asked for", "dst": victim, "ts": start, "attack": "T1498.002",
                "top_sources": servers.most_common(5),
                "details": f"{count:,} {port_name(port, False)} answers ({format_bytes_as_mb(sum(a.received for a in answers))}) from "
                           f"{plural(len(servers), 'server')} in {format_duration(end - start)}: they were asked in its name",  # type: ignore[operator]
            })
    return out


@memoize_analysis
def analyze_udp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> UdpSummary:
    if UDP is None:
        return UdpSummary(path=path, errors=["Scapy IP layers unavailable; install scapy for UDP analysis."])

    errors: list[str] = []
    total_packets = total_bytes = udp_packets = udp_bytes = payload_bytes = 0
    ways: dict[tuple, list] = {}  # packets, bytes, first, last
    packet_sizes: Counter[int] = Counter()
    payload_sizes: Counter[int] = Counter()
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    skipped_packets = skipped_flows = 0
    first_skip_error: str | None = None

    # From disk, lite records: a datagram's header is read from its bytes
    # (_lite_udp_fields) and it is never dissected.
    for pkt in iter_packets(
        path, packets=packets, meta=meta, show_status=show_status, lite=True
    ):
        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len
        fields = None
        if type(pkt) is LitePacket:
            l4 = pkt.lite_l4()
            if l4 is None or (l4 is not UNSUPPORTED and l4[0]):
                continue  # no UDP layer anywhere: getlayer(UDP) is None
            fields = _lite_udp_fields(pkt, l4)
            if fields is None:
                pkt = pkt.materialize()
        if fields is None:
            udp_layer = pkt.getlayer(UDP)
            if udp_layer is None:
                continue
        try:
            ts = safe_float(getattr(pkt, "time", None))
            src_ip, dst_ip = extract_packet_endpoints(pkt)
            udp_packets += 1
            udp_bytes += pkt_len
            # The report window spans UDP traffic, not every packet in scope.
            if ts is not None:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                last_seen = ts if last_seen is None or ts > last_seen else last_seen
            sport, dport, payload_len = fields if fields is not None else _udp_fields(udp_layer)
            key = (src_ip or "-", sport, dst_ip or "-", dport)
            way = ways.get(key)
            if way is None:
                if len(ways) >= MAX_UDP_FLOWS:
                    skipped_flows += 1
                    continue
                way = ways[key] = [0, 0, ts, ts]
            way[0] += 1
            way[1] += pkt_len
            if ts is not None:
                way[2] = ts if way[2] is None or ts < way[2] else way[2]
                way[3] = ts if way[3] is None or ts > way[3] else way[3]
            payload_bytes += payload_len
            packet_sizes[pkt_len] += 1
            payload_sizes[payload_len] += 1
        except Exception as exc:  # noqa: BLE001 -- one malformed datagram must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{plural(skipped_packets, 'UDP packet')} skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if skipped_flows:
        errors.append(
            limit_note(MAX_UDP_FLOWS, "UDP flows (each direction is one)", "PCAPPER_MAX_UDP_FLOWS",
                       f"{plural(skipped_flows, 'packet')} of later ones left out")
        )

    conversations = [UdpConversation(src, dst, sport, dport, *way) for (src, sport, dst, dport), way in ways.items()]
    client_counts: Counter[str] = Counter()
    client_bytes: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_bytes: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    port_destinations: dict[int, Counter[str]] = {}
    scans, scan_errors = scans_over(("UDP",), path, packets, meta)
    talks = exchanges(conversations, searchers(scans))
    for talk in talks:
        size = talk.sent + talk.received
        client_counts[talk.client] += talk.packets
        client_bytes[talk.client] += size
        server_counts[talk.server] += talk.packets
        server_bytes[talk.server] += size
        port_counts[talk.server_port] += talk.packets
        port_destinations.setdefault(talk.server_port, Counter())[talk.server] += talk.packets

    return UdpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        udp_packets=udp_packets,
        udp_bytes=udp_bytes,
        udp_payload_bytes=payload_bytes,
        conversations=sorted(conversations, key=lambda c: c.packets, reverse=True),
        client_counts=client_counts,
        client_bytes=client_bytes,
        server_counts=server_counts,
        server_bytes=server_bytes,
        port_counts=port_counts,
        port_destinations=port_destinations,
        packet_size_hist=size_buckets(packet_sizes),
        payload_size_hist=size_buckets(payload_sizes),
        packet_size_stats=size_stats(packet_sizes),
        payload_size_stats=size_stats(payload_sizes),
        zero_payload_packets=payload_sizes[0],
        detections=scans + _reflections(talks),
        errors=errors + [error for error in scan_errors if error not in errors],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=max(0.0, last_seen - first_seen) if first_seen is not None and last_seen is not None else None,
    )
