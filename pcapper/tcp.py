"""TCP as the transport sees it: who connects to whom, how the connections
ended, and what only this layer shows (a flood, a dead service retried).
Scans come from the scan analysis."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import iter_packets
from .scan import scans_over
from .transport import Exchange, exchanges, searchers, size_buckets, size_stats
from .utils import (
    env_int,
    extract_packet_endpoints,
    format_duration,
    innermost,
    ip_object,
    is_private_ip,
    is_public_ip,
    limit_note,
    memoize_analysis,
    packet_length,
    plural,
    time_of,
)

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore


@dataclass(frozen=True)
class TcpConversation:
    """One direction of a connection."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    packets: int
    bytes: int
    syn: int
    syn_ack: int
    rst: int
    fin: int
    ack: int
    first_seen: Optional[float]
    last_seen: Optional[float]


@dataclass(frozen=True)
class TcpSummary:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    tcp_bytes: int = 0
    tcp_payload_bytes: int = 0
    conversations: list[TcpConversation] = field(default_factory=list)
    # how the servers took the connections (Exchange.outcome)
    outcomes: Counter[str] = field(default_factory=Counter)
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
    # by sender
    syn_counts: Counter[str] = field(default_factory=Counter)
    rst_counts: Counter[str] = field(default_factory=Counter)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


MAX_TCP_FLOWS = env_int("PCAPPER_MAX_TCP_FLOWS", 50000, minimum=1)
# A flood: this many connections to one service, never finished, a second.
_FLOOD_TRIES, _FLOOD_RATE = 200, 100
# A service retried in vain: SYNs of one client, and the share left unanswered.
_RETRIED_SYNS = 50
_TWICE = 0.05  # seconds


def _tcp_fields(net: object, tcp_layer: object) -> tuple[int, int, int, int]:
    """``(sport, dport, flags, payload_len)`` of a dissected packet's TCP
    layer and the IP layer that carries it, ``flags`` as an int."""
    sport = int(getattr(tcp_layer, "sport", 0))
    dport = int(getattr(tcp_layer, "dport", 0))
    flags = getattr(tcp_layer, "flags", 0)
    flags_val = int(flags)
    # Derive the true TCP segment data length from the IP length fields.
    # bytes(tcp_layer.payload) is wrong for small frames: scapy attaches
    # Ethernet padding (frames are padded to the 60-byte minimum) as a
    # Padding layer under TCP, so a data-less scan packet (NULL/FIN/Xmas/
    # ACK) reports a non-zero payload and the `payload_len == 0` scan
    # checks silently never fire. IP header math is immune to padding.
    payload_len = 0
    try:
        ip4 = net if type(net) is IP else None
        if ip4 is not None and getattr(ip4, "ihl", None):
            payload_len = max(
                0,
                int(getattr(ip4, "len", 0))
                - int(ip4.ihl) * 4
                - int(getattr(tcp_layer, "dataofs", 5)) * 4,
            )
        else:
            ip6 = net if type(net) is IPv6 else None
            if ip6 is not None and getattr(ip6, "plen", None) is not None:
                extension_header_bytes = 0
                layer = getattr(tcp_layer, "underlayer", None)
                while layer is not None and layer is not ip6:
                    payload_layer = getattr(layer, "payload", None)
                    extension_header_bytes += max(
                        0,
                        len(bytes(layer))
                        - (
                            len(bytes(payload_layer))
                            if payload_layer is not None
                            else 0
                        ),
                    )
                    layer = getattr(layer, "underlayer", None)
                payload_len = max(
                    0,
                    int(ip6.plen)
                    - extension_header_bytes
                    - int(getattr(tcp_layer, "dataofs", 5)) * 4,
                )
            else:
                payload_len = len(bytes(tcp_layer.payload))
    except Exception:
        try:
            payload_len = len(bytes(tcp_layer.payload))
        except Exception:
            payload_len = 0
    return sport, dport, flags_val, payload_len


def _lite_tcp_fields(
    record: LitePacket, l4: object
) -> Optional[tuple[int, int, int, int]]:
    """``_tcp_fields`` of a record whose first transport layer is TCP, right
    behind an IPv4 (no options) or IPv6 header (``l4``: its
    ``lite_ports()``), read from its bytes; None when only scapy can answer
    (dissect it).

    Only that TCP header and the IP header before it are read -- the payload
    length comes from the IP header, as there -- and they are what
    :func:`.utils.innermost` returns whatever scapy builds from the
    payload, so a payload it dissects further (SMB, LDAP, TLS ...) needs no
    dissection either.
    """
    if l4 is UNSUPPORTED or l4 is None or not l4[0]:
        return None
    kind, off = record.headers()[1]  # IPv4/IPv6 source address offset
    data = record.original
    tcp = off + 8 if kind == 4 else off + 32
    hlen = (data[tcp + 12] >> 4) * 4
    if kind == 4:
        payload_len = max(0, ((data[off - 10] << 8) | data[off - 9]) - 20 - hlen)
    else:  # IPv6: TCP follows it directly, no extension header between
        payload_len = max(0, ((data[off - 4] << 8) | data[off - 3]) - hlen)
    return l4[1], l4[2], l4[4], payload_len


def _add_way(ways: dict[tuple, list], key: tuple, flags: int, size: int, ts: Optional[float]) -> None:
    """One packet of a direction: packets, bytes, SYN, SYN-ACK, RST, FIN, ACK, first, last."""
    way = ways.get(key)
    if way is None:
        way = ways[key] = [0, 0, 0, 0, 0, 0, 0, ts, ts]
    way[0] += 1
    way[1] += size
    if flags & 0x02:
        way[3 if flags & 0x10 else 2] += 1
    if flags & 0x04:
        way[4] += 1
    if flags & 0x01:
        way[5] += 1
    if flags & 0x10:
        way[6] += 1
    if ts is not None:
        way[7] = ts if way[7] is None or ts < way[7] else way[7]
        way[8] = ts if way[8] is None or ts > way[8] else way[8]


def _span(tries: Iterable[Exchange]) -> tuple[Optional[float], float]:
    """(start, seconds) of several connections."""
    firsts = [t.first_seen for t in tries if t.first_seen is not None]
    lasts = [t.last_seen for t in tries if t.last_seen is not None]
    return (min(firsts), max(lasts) - min(firsts)) if firsts and lasts else (None, 0.0)


class _Unlisted:
    """SYNs to one service beyond the most connections that are listed."""

    __slots__ = ("count", "last", "sources")

    def __init__(self) -> None:
        self.count = 0
        self.last: Optional[float] = None
        self.sources: Counter[str] = Counter()

    def add(self, src: str, ts: Optional[float]) -> None:
        self.count += 1
        self.last = ts if ts is not None else self.last
        if src in self.sources or len(self.sources) < MAX_TCP_FLOWS:
            self.sources[src] += 1


def _floods(tried: dict[tuple[str, int], list[Exchange]], unlisted: dict[tuple[str, int], _Unlisted]) -> list[dict[str, object]]:
    """Services that get connections faster than any client opens them, none finished."""
    out: list[dict[str, object]] = []
    for (server, port), tries in tried.items():
        open_only = [t for t in tries if not t.finished]
        if len(open_only) < max(_FLOOD_TRIES, 0.8 * len(tries)):
            continue
        start, seconds = _span(open_only)
        sources = Counter(t.client for t in open_only)
        total, answered = len(open_only), f"{sum(1 for t in open_only if t.syn_ack):,} answered"
        more = unlisted.get((server, port))
        if more is not None:
            answered += f" of the first {total:,}"
            # So many that their ports come round: each SYN is a new one.
            total, seconds = sum(t.syn for t in open_only) + more.count, max(seconds, (more.last or 0.0) - (start or 0.0))
            sources.update(more.sources)
        rate = total / max(seconds, 1.0)
        if rate < _FLOOD_RATE:
            continue
        out.append({
            "severity": "high", "summary": "SYN flood", "dst": server, "ts": start, "attack": "T1499.001",
            "src": next(iter(sources)) if len(sources) == 1 else "", "top_sources": sources.most_common(5) if len(sources) > 1 else [],
            "details": f"port {port} got {total:,} connections never finished in {format_duration(seconds)} ({rate:,.0f} a second) from "
                       f"{plural(len(sources), 'address', 'addresses')}, {answered}",
        })
    return out


def _retried(tried: dict[tuple[str, int], list[Exchange]], scanners: set[str]) -> list[dict[str, object]]:
    """Closed or silent services that a client asks again and again."""
    by_client: dict[str, list[tuple[int, str, int, bool, Optional[float], float]]] = defaultdict(list)
    for (server, port), tries in tried.items():
        asked: dict[str, list[Exchange]] = defaultdict(list)
        for t in tries:
            asked[t.client].append(t)
        for client, own in asked.items():
            syns = sum(t.syn for t in own)
            if client in scanners or syns < _RETRIED_SYNS or sum(1 for t in own if t.outcome == "answered") > len(own) / 10:
                continue
            start, seconds = _span(own)
            if syns / max(seconds, 1.0) < _FLOOD_RATE:
                by_client[client].append((syns, server, port, any(t.refusals for t in own), start, seconds))
    out: list[dict[str, object]] = []
    for client, rows in by_client.items():
        rows.sort(key=lambda row: -row[0])
        outward = is_private_ip(client) and any(is_public_ip(row[1]) for row in rows)
        why = "" if not outward else "; spam bots try mail servers like this" if all(row[2] == 25 for row in rows) else \
            "; malware whose server is gone does this, or a program set up wrong"
        out.append({
            "type": "tcp_retries", "severity": "warning" if outward else "low", "summary": "Closed or silent service retried",
            "src": client, "dst": rows[0][1] if len(rows) == 1 else "",
            "top_destinations": [(server, syns) for syns, server, *_rest in rows],
            "ts": min((row[4] for row in rows if row[4] is not None), default=None),
            "details": ", ".join(
                f"{server}:{port} " + (f"refused {syns:,} SYNs" if refused else f"left {syns:,} SYNs unanswered") + f" in {format_duration(seconds)}"
                for syns, server, port, refused, _start, seconds in rows[:5]) + why,
        })
    return out


@memoize_analysis
def analyze_tcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> TcpSummary:
    if TCP is None:
        return TcpSummary(path=path, errors=["Scapy IP layers unavailable; install scapy for TCP analysis."])

    errors: list[str] = []
    total_packets = total_bytes = tcp_packets = tcp_bytes = payload_bytes = 0
    ways: dict[tuple, list] = {}
    packet_sizes: Counter[int] = Counter()
    payload_sizes: Counter[int] = Counter()
    syn_counts: Counter[str] = Counter()
    rst_counts: Counter[str] = Counter()
    land: dict[tuple[str, int], list] = {}  # packets, first seen
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    last_syn: dict[tuple, float] = {}
    skipped_packets = skipped_flows = 0
    unlisted: dict[tuple[str, int], _Unlisted] = {}  # by service
    first_skip_error: str | None = None

    # From disk, lite records: a plain TCP segment's header fields are read
    # from its bytes (_lite_tcp_fields) and it is never dissected.
    for pkt in iter_packets(
        path, packets=packets, meta=meta, show_status=show_status, lite=True
    ):
        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len
        fields = None
        if type(pkt) is LitePacket:
            # lite_ports(), not lite_l4(): only the first TCP layer is read
            # (_lite_tcp_fields). A UDP tuple is still the record's only
            # transport layer, and None means none at all.
            l4 = pkt.lite_ports()
            if l4 is None or (l4 is not UNSUPPORTED and not l4[0]):
                continue  # no TCP layer anywhere
            fields = _lite_tcp_fields(pkt, l4)
            if fields is None:
                pkt = pkt.materialize()
        if fields is None:
            _ether, net, tcp_layer = innermost(pkt)
            if type(tcp_layer) is not TCP:
                continue
        try:
            ts = time_of(pkt)
            src_ip, dst_ip = extract_packet_endpoints(pkt)
            src, dst = src_ip or "-", dst_ip or "-"
            tcp_packets += 1
            tcp_bytes += pkt_len
            # The report window spans TCP traffic, not every packet in scope.
            if ts is not None:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                last_seen = ts if last_seen is None or ts > last_seen else last_seen
            sport, dport, flags, payload_len = fields if fields is not None else _tcp_fields(net, tcp_layer)

            key = (src, sport, dst, dport)
            if key not in ways and len(ways) >= MAX_TCP_FLOWS:
                skipped_flows += 1
                if flags & 0x12 == 0x02 and ((dst, dport) in unlisted or len(unlisted) < MAX_TCP_FLOWS):
                    unlisted.setdefault((dst, dport), _Unlisted()).add(src, ts)
                continue
            tried_at = last_syn.get(key) if flags & 0x12 == 0x02 else None
            # A mirrored port shows every packet twice: no program tries again that soon.
            twice = tried_at is not None and ts is not None and 0 <= ts - tried_at < _TWICE
            _add_way(ways, key, flags & ~0x02 if twice else flags, pkt_len, ts)
            if flags & 0x12 == 0x02 and ts is not None:
                last_syn[key] = ts
            if flags & 0x12 == 0x02:
                syn_counts[src] += 1
                if src == dst and sport == dport and src_ip:
                    land.setdefault((src, sport), [0, ts])[0] += 1
            if flags & 0x04:
                rst_counts[src] += 1
            payload_bytes += payload_len
            packet_sizes[pkt_len] += 1
            payload_sizes[payload_len] += 1
        except Exception as exc:  # noqa: BLE001 -- one malformed segment must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{plural(skipped_packets, 'TCP segment')} skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if skipped_flows:
        errors.append(
            limit_note(MAX_TCP_FLOWS, "TCP flows (each direction is one)", "PCAPPER_MAX_TCP_FLOWS",
                       f"{plural(skipped_flows, 'segment')} of later ones left out")
        )

    conversations = [
        TcpConversation(src, dst, sport, dport, *way) for (src, sport, dst, dport), way in ways.items()
    ]
    client_counts: Counter[str] = Counter()
    client_bytes: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_bytes: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    port_destinations: dict[int, Counter[str]] = {}
    outcomes: Counter[str] = Counter()
    tried: dict[tuple[str, int], list[Exchange]] = defaultdict(list)
    scans, scan_errors = scans_over(("TCP",), path, packets, meta)
    scanners = searchers(scans)
    for exchange in exchanges(conversations, scanners):
        size = exchange.sent + exchange.received
        client_counts[exchange.client] += exchange.packets
        client_bytes[exchange.client] += size
        server_counts[exchange.server] += exchange.packets
        server_bytes[exchange.server] += size
        port_counts[exchange.server_port] += exchange.packets
        port_destinations.setdefault(exchange.server_port, Counter())[exchange.server] += exchange.packets
        outcomes[exchange.outcome] += 1
        if exchange.syn:
            tried[(exchange.server, exchange.server_port)].append(exchange)

    detections = scans + _floods(tried, unlisted) + _retried(tried, scanners)
    for (host, port), (count, ts) in land.items():
        address = ip_object(host)
        if address is not None and not address.is_loopback:
            detections.append({
                "severity": "high", "summary": "LAND attack", "dst": host, "ts": ts, "attack": "T1499.004",
                "details": f"{plural(count, 'SYN')} from port {port} of {host} to itself: old TCP stacks hang on it",
            })

    return TcpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        tcp_packets=tcp_packets,
        tcp_bytes=tcp_bytes,
        tcp_payload_bytes=payload_bytes,
        conversations=sorted(conversations, key=lambda c: c.packets, reverse=True),
        outcomes=outcomes,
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
        syn_counts=syn_counts,
        rst_counts=rst_counts,
        detections=detections,
        errors=errors + [error for error in scan_errors if error not in errors],
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=max(0.0, last_seen - first_seen) if first_seen is not None and last_seen is not None else None,
    )
