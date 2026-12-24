from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .files import analyze_files
from .http import analyze_http
from .lite import UNSUPPORTED, LitePacket
from .ot_ports import OT_PORT_PROTOCOLS, foreign_service_reply
from .pcap_cache import iter_packets
from .progress import run_with_busy_status
from .services import analyze_services
from .utils import (
    extract_packet_endpoints,
    format_duration,
    format_ts,
    is_private_ip,
    is_public_ip,
    env_int,
    memoize_analysis,
    packet_length,
    safe_float,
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
    total_packets: int
    total_bytes: int
    tcp_packets: int
    tcp_bytes: int
    tcp_payload_bytes: int
    conversations: list[TcpConversation]
    client_counts: Counter[str]
    client_bytes: Counter[str]
    server_counts: Counter[str]
    server_bytes: Counter[str]
    port_counts: Counter[int]
    port_destinations: dict[int, Counter[str]]
    endpoint_packets: Counter[str]
    endpoint_bytes: Counter[str]
    packet_size_hist: Counter[str]
    payload_size_hist: Counter[str]
    packet_size_stats: dict[str, float]
    payload_size_stats: dict[str, float]
    zero_payload_packets: int
    syn_counts: Counter[str]
    rst_counts: Counter[str]
    retrans_timeseries: list[int]
    http_requests: int
    http_responses: int
    http_methods: Counter[str]
    http_statuses: Counter[str]
    http_urls: Counter[str]
    http_user_agents: Counter[str]
    http_files: Counter[str]
    file_artifacts: Counter[str]
    services: list[dict[str, object]]
    detections: list[dict[str, object]]
    artifacts: list[str]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    analyst_verdict: str = ""
    analyst_confidence: str = "low"
    analyst_reasons: list[str] = field(default_factory=list)
    deterministic_checks: dict[str, list[str]] = field(default_factory=dict)
    session_integrity_profiles: list[dict[str, object]] = field(default_factory=list)
    recon_profiles: list[dict[str, object]] = field(default_factory=list)
    teardown_profiles: list[dict[str, object]] = field(default_factory=list)
    cadence_profiles: list[dict[str, object]] = field(default_factory=list)
    lateral_movement_profiles: list[dict[str, object]] = field(default_factory=list)
    egress_outlier_profiles: list[dict[str, object]] = field(default_factory=list)
    role_drift_profiles: list[dict[str, object]] = field(default_factory=list)
    transport_abuse_profiles: list[dict[str, object]] = field(default_factory=list)
    corroborated_findings: list[dict[str, object]] = field(default_factory=list)
    false_positive_context: list[str] = field(default_factory=list)


PACKET_BUCKETS = [
    (64, "<=64"),
    (128, "65-128"),
    (256, "129-256"),
    (512, "257-512"),
    (1024, "513-1024"),
    (1500, "1025-1500"),
    (9000, "1501-9000"),
]
MAX_TCP_FLOWS = env_int("PCAPPER_MAX_TCP_FLOWS", 50000, minimum=1)


def _bucketize(size: int) -> str:
    for ceiling, label in PACKET_BUCKETS:
        if size <= ceiling:
            return label
    return ">9000"


def _append_sample(samples: list[int], value: int, max_len: int = 50000) -> None:
    samples.append(value)
    if len(samples) > max_len:
        del samples[::2]


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_vals) - 1)))
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return float(sorted_vals[idx])


def _stats_from_samples(samples: list[int]) -> dict[str, float]:
    if not samples:
        return {"min": 0.0, "max": 0.0, "avg": 0.0, "p50": 0.0, "p95": 0.0}
    sorted_vals = sorted(samples)
    total = sum(sorted_vals)
    return {
        "min": float(sorted_vals[0]),
        "max": float(sorted_vals[-1]),
        "avg": total / max(len(sorted_vals), 1),
        "p50": _percentile(sorted_vals, 50.0),
        "p95": _percentile(sorted_vals, 95.0),
    }


def _is_internal_ot_flow(src_ip: str, dst_ip: str, sport: int, dport: int) -> bool:
    """A flow between two private hosts with an OT service (ot_ports) on the
    server side: the destination port (unless the source is another service
    answering a client whose ephemeral port equals an OT port), or the source
    port of a reply to an ephemeral port."""
    if not (is_private_ip(src_ip) and is_private_ip(dst_ip)):
        return False
    if dport in OT_PORT_PROTOCOLS:
        return not foreign_service_reply(sport, {dport})
    return sport in OT_PORT_PROTOCOLS and dport >= 32768


def _is_likely_tcp_responder_packet(sport: int, dport: int) -> bool:
    """Port-only fallback for flows whose handshake was not captured: a
    well-known/registered source port talking to an ephemeral one."""
    if sport <= 1024 and dport > 1024:
        return True
    if dport <= 1024 and sport > 1024:
        return False
    return sport <= 49151 < dport


def _build_tcp_enrichment(
    detections: list[dict[str, object]],
    outbound_flow_bytes: Counter[tuple[str, str]],
) -> dict[str, object]:
    """Verdict, confidence and check buckets derived from the thresholded detections."""
    checks: dict[str, list[str]] = defaultdict(list)

    # Map the analyzer's already-thresholded detections to triage categories
    # (reusing validated detections keeps false positives low).
    for det in detections:
        if str(det.get("severity", "info")).lower() == "info":
            continue
        summary_text = str(det.get("summary", ""))
        blob = summary_text.lower()
        ev = summary_text + (f" — {det.get('details','')}" if det.get("details") else "")
        if any(
            t in blob
            for t in (
                "port scan",
                "port sweep",
                "probing",
                "without syn-ack",
                "syn flood",
                "null scan",
                "fin scan",
                "xmas scan",
                "ack scan",
                "land attack",
            )
        ):
            checks["handshake_asymmetry_or_recon"].append(ev)
        if "host sweep" in blob:
            checks["lateral_movement_surface"].append(ev)
        if "rst" in blob:
            checks["rst_teardown_abuse"].append(ev)
        if any(t in blob for t in ("retransmission", "zero-window", "small-window")):
            checks["transport_window_or_retrans_abuse"].append(ev)
        if "beacon" in blob or "periodic" in blob or "cadence" in blob:
            checks["tcp_periodic_cadence"].append(ev)

    # Egress exfil outlier: a large sustained outbound transfer to a public host.
    # Conservative threshold so ordinary downloads/uploads don't fire.
    for (src, dst), nbytes in (outbound_flow_bytes or {}).items():
        if nbytes >= 100 * 1024 * 1024 and is_public_ip(str(dst)):
            checks["egress_exfil_outlier"].append(
                f"{src} -> {dst}: {nbytes / (1024 * 1024):.0f} MB outbound to public host"
            )

    score = 0
    reasons: list[str] = []
    if checks.get("egress_exfil_outlier"):
        score += 3
        reasons.append("Large outbound transfer to a public host (possible exfiltration)")
    if checks.get("lateral_movement_surface"):
        score += 2
        reasons.append("Host-sweep / lateral-movement surface observed")
    if checks.get("handshake_asymmetry_or_recon"):
        score += 2
        reasons.append("TCP reconnaissance (port scan / sweep / SYN probing)")
    if checks.get("tcp_periodic_cadence"):
        score += 2
        reasons.append("Periodic TCP cadence (possible beaconing)")
    if checks.get("rst_teardown_abuse"):
        score += 1
        reasons.append("Elevated RST/teardown activity")
    high_ct = sum(
        1
        for d in detections
        if str(d.get("severity", "")).lower() in {"high", "critical"}
    )
    if high_ct:
        reasons.append(f"High-severity TCP detections: {high_ct}")

    if score >= 6:
        verdict = "YES - high-confidence malicious TCP behavior (exfil / scanning / lateral movement) is present."
        confidence = "high"
    elif score >= 4:
        verdict = "LIKELY - suspicious TCP behavior with attack indicators is present."
        confidence = "medium"
    elif score >= 2:
        verdict = "POSSIBLE - notable TCP behavior (recon/teardown) observed; corroboration recommended."
        confidence = "low"
    elif score >= 1:
        verdict = "LOW SIGNAL - minor TCP anomalies present but not strongly corroborated."
        confidence = "low"
    else:
        verdict = ""
        confidence = "low"
    if not reasons and verdict:
        reasons.append("TCP anomaly heuristics crossed threshold")


    return {
        "analyst_verdict": verdict,
        "analyst_confidence": confidence,
        "analyst_reasons": reasons,
        "deterministic_checks": {k: list(dict.fromkeys(v)) for k, v in checks.items()},
    }


def _tcp_fields(pkt: object, tcp_layer: object) -> tuple[int, int, int, int, int, int]:
    """``(sport, dport, flags, seq, window, payload_len)`` of a dissected
    packet's TCP layer, ``flags`` as an int."""
    sport = int(getattr(tcp_layer, "sport", 0))
    dport = int(getattr(tcp_layer, "dport", 0))
    flags = getattr(tcp_layer, "flags", 0)
    flags_val = int(flags)
    seq = int(getattr(tcp_layer, "seq", 0))
    window = int(getattr(tcp_layer, "window", 0))
    # Derive the true TCP segment data length from the IP length fields.
    # bytes(tcp_layer.payload) is wrong for small frames: scapy attaches
    # Ethernet padding (frames are padded to the 60-byte minimum) as a
    # Padding layer under TCP, so a data-less scan packet (NULL/FIN/Xmas/
    # ACK) reports a non-zero payload and the `payload_len == 0` scan
    # checks silently never fire. IP header math is immune to padding.
    payload_len = 0
    try:
        ip4 = pkt.getlayer(IP) if IP is not None else None
        if ip4 is not None and getattr(ip4, "ihl", None):
            payload_len = max(
                0,
                int(getattr(ip4, "len", 0))
                - int(ip4.ihl) * 4
                - int(getattr(tcp_layer, "dataofs", 5)) * 4,
            )
        else:
            ip6 = pkt.getlayer(IPv6) if IPv6 is not None else None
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
    return sport, dport, flags_val, seq, window, payload_len


def _lite_tcp_fields(
    record: LitePacket, l4: object
) -> Optional[tuple[int, int, int, int, int, int]]:
    """``_tcp_fields`` of a record whose first transport layer is TCP, right
    behind an IPv4 (no options) or IPv6 header (``l4``: its
    ``lite_ports()``), read from its bytes; None when only scapy can answer
    (dissect it).

    Only that TCP header and the IP header before it are read -- the payload
    length comes from the IP header, as there -- and they are what
    ``getlayer(TCP)``/``getlayer(IP)`` return whatever scapy builds from the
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
    window = (data[tcp + 14] << 8) | data[tcp + 15]
    return (l4[1], l4[2], l4[4], l4[3], window, payload_len)


@memoize_analysis
def analyze_tcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> TcpSummary:
    errors: list[str] = []
    if IP is None and IPv6 is None:
        errors.append("Scapy IP layers unavailable; install scapy for TCP analysis.")
        return TcpSummary(
            path=path,
            total_packets=0,
            total_bytes=0,
            tcp_packets=0,
            tcp_bytes=0,
            tcp_payload_bytes=0,
            conversations=[],
            client_counts=Counter(),
            client_bytes=Counter(),
            server_counts=Counter(),
            server_bytes=Counter(),
            port_counts=Counter(),
            port_destinations=defaultdict(Counter),
            endpoint_packets=Counter(),
            endpoint_bytes=Counter(),
            packet_size_hist=Counter(),
            payload_size_hist=Counter(),
            packet_size_stats={},
            payload_size_stats={},
            zero_payload_packets=0,
            syn_counts=Counter(),
            rst_counts=Counter(),
            retrans_timeseries=[],
            http_requests=0,
            http_responses=0,
            http_methods=Counter(),
            http_statuses=Counter(),
            http_urls=Counter(),
            http_user_agents=Counter(),
            http_files=Counter(),
            file_artifacts=Counter(),
            services=[],
            detections=[],
            artifacts=[],
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    total_bytes = 0
    tcp_packets = 0
    tcp_bytes = 0
    tcp_payload_bytes = 0
    conversations: dict[tuple[str, str, int, int], dict[str, object]] = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "syn": 0,
            "syn_ack": 0,
            "rst": 0,
            "fin": 0,
            "ack": 0,
            "first_seen": None,
            "last_seen": None,
        }
    )

    client_counts: Counter[str] = Counter()
    client_bytes: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    server_bytes: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    port_destinations: dict[int, Counter[str]] = defaultdict(Counter)
    endpoint_packets: Counter[str] = Counter()
    endpoint_bytes: Counter[str] = Counter()
    packet_size_hist: Counter[str] = Counter()
    payload_size_hist: Counter[str] = Counter()
    zero_payload_packets = 0
    packet_size_samples: list[int] = []
    payload_size_samples: list[int] = []
    syn_counts: Counter[str] = Counter()
    rst_counts: Counter[str] = Counter()
    # (ip, port) pairs that have answered with SYN-ACK or been sent a SYN:
    # the services. Every later segment of those flows is attributed to the
    # flow's client/server roles rather than to whichever side sent it.
    known_services: set[tuple[str, int]] = set()
    syn_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    syn_triplet_span: dict[tuple[str, str, int], list[float]] = {}  # first, last SYN
    # RSTs a server sent to a client from a port: (client, server, port), the
    # SYN triplet's key -- a refused connection, where silence is a dead host.
    rst_reply_counts: Counter[tuple[str, str, int]] = Counter()
    syn_ack_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    syn_ack_service_counts: Counter[tuple[str, int]] = Counter()
    null_scan_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    fin_scan_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    xmas_scan_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    ack_probe_triplet_counts: Counter[tuple[str, str, int]] = Counter()
    # Bare ACKs per 4-tuple, and the 4-tuples (either direction) that carried
    # a handshake or data: an ACK probe is a bare ACK to a session that never was.
    bare_ack_flows: Counter[tuple[str, int, str, int]] = Counter()
    live_flows: set[tuple[str, int, str, int]] = set()
    land_attack_packets = 0
    retrans_counts: Counter[str] = Counter()
    zero_window_counts: Counter[str] = Counter()
    small_window_counts: Counter[str] = Counter()
    flow_seq_seen: dict[tuple[str, str, int, int], set[int]] = defaultdict(set)
    retrans_bins: Counter[int] = Counter()
    outbound_flow_bytes: Counter[tuple[str, str]] = Counter()
    beacon_trackers: dict[tuple[str, str, int, int], dict[str, object]] = defaultdict(
        lambda: {
            "last_ts": None,
            "intervals": [],
            "payloads": [],
            "count": 0,
        }
    )

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    skipped_packets = 0
    first_skip_error: str | None = None
    skipped_flows = 0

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
                continue  # no TCP layer anywhere: getlayer(TCP) is None
            fields = _lite_tcp_fields(pkt, l4)
            if fields is None:
                pkt = pkt.materialize()
        if fields is None:
            tcp_layer = pkt.getlayer(TCP) if TCP is not None else None
            if tcp_layer is None:
                continue
        try:
            ts = safe_float(getattr(pkt, "time", None))
            src_ip, dst_ip = extract_packet_endpoints(pkt)

            tcp_packets += 1
            tcp_bytes += pkt_len
            # The report window spans TCP traffic, not every packet in scope.
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts
            sport, dport, flags_val, seq, window, payload_len = (
                fields if fields is not None else _tcp_fields(pkt, tcp_layer)
            )

            is_syn = bool(flags_val & 0x02) and not (flags_val & 0x10)
            is_syn_ack = flags_val & 0x12 == 0x12
            # Per-sender counters (who sent the SYN/RST, who retransmitted or
            # advertised a zero window) stay keyed by the packet's source.
            sender_key = src_ip or "-"
            src_key = src_ip or "-"
            dst_key = dst_ip or "-"
            convo_key = (src_key, dst_key, sport, dport)
            if convo_key not in conversations and len(conversations) >= MAX_TCP_FLOWS:
                skipped_flows += 1
                continue

            # Flow roles: learned from the handshake, port heuristic otherwise.
            # Attributing every packet's source as the "client" made each busy
            # server a top client and each client's ephemeral port a top port.
            if is_syn:
                known_services.add((dst_key, dport))
            elif is_syn_ack:
                known_services.add((src_key, sport))
            if (dst_key, dport) in known_services:
                responder = False
            elif (src_key, sport) in known_services:
                responder = True
            else:
                responder = _is_likely_tcp_responder_packet(sport, dport)
            if responder:
                client_key, server_key, server_port = dst_key, src_key, sport
            else:
                client_key, server_key, server_port = src_key, dst_key, dport
            client_counts[client_key] += 1
            server_counts[server_key] += 1
            client_bytes[client_key] += pkt_len
            server_bytes[server_key] += pkt_len
            endpoint_packets[client_key] += 1
            endpoint_packets[server_key] += 1
            endpoint_bytes[client_key] += pkt_len
            endpoint_bytes[server_key] += pkt_len
            port_counts[server_port] += 1
            if server_key != "-":
                port_destinations[server_port][server_key] += 1

            convo = conversations[convo_key]
            convo["packets"] = int(convo["packets"]) + 1
            convo["bytes"] = int(convo["bytes"]) + pkt_len

            # A retransmission is a *data* segment (or SYN/FIN) whose sequence
            # number was already seen on the flow. Pure ACKs do not consume
            # sequence space, so the data segment that follows one legitimately
            # shares its seq — counting those made every flow look lossy.
            if payload_len > 0 or flags_val & 0x03:
                seq_set = flow_seq_seen[convo_key]
                if seq in seq_set:
                    retrans_counts[sender_key] += 1
                    if ts is not None:
                        retrans_bins[int(ts // 60)] += 1
                else:
                    seq_set.add(seq)
                    if len(seq_set) > 5000:
                        seq_set.clear()

            if window == 0:
                zero_window_counts[sender_key] += 1
            elif window < 1024:
                small_window_counts[sender_key] += 1
            # A SYN-ACK also carries the SYN bit; it must not count as a SYN
            # from the server, or every busy service reads as a port scanner
            # of its clients' ephemeral ports.
            if is_syn:
                convo["syn"] = int(convo["syn"]) + 1
                syn_counts[sender_key] += 1
                if src_ip and dst_ip:
                    syn_triplet_counts[(src_ip, dst_ip, dport)] += 1
                    if ts is not None:
                        span = syn_triplet_span.setdefault((src_ip, dst_ip, dport), [ts, ts])
                        span[0], span[1] = min(span[0], ts), max(span[1], ts)
            if is_syn_ack:
                convo["syn_ack"] = int(convo["syn_ack"]) + 1
                if src_ip and dst_ip:
                    syn_ack_triplet_counts[(dst_ip, src_ip, sport)] += 1
                    syn_ack_service_counts[(src_ip, sport)] += 1
            if flags_val & 0x04:
                convo["rst"] = int(convo["rst"]) + 1
                rst_counts[sender_key] += 1
                if src_ip and dst_ip:
                    rst_reply_counts[(dst_ip, src_ip, sport)] += 1
            if flags_val & 0x01:
                convo["fin"] = int(convo["fin"]) + 1
            if flags_val & 0x10:
                convo["ack"] = int(convo["ack"]) + 1

            # Common TCP scan/flood indicators.
            if src_ip and dst_ip:
                triplet_key = (src_ip, dst_ip, dport)
                if flags_val == 0:
                    null_scan_triplet_counts[triplet_key] += 1
                elif flags_val == 0x01 and payload_len == 0:
                    fin_scan_triplet_counts[triplet_key] += 1
                elif (
                    (flags_val & 0x29) == 0x29
                    and (flags_val & 0x16) == 0
                    and payload_len == 0
                ):
                    xmas_scan_triplet_counts[triplet_key] += 1
                elif flags_val == 0x10 and payload_len == 0:
                    bare_ack_flows[(src_ip, sport, dst_ip, dport)] += 1
                if (flags_val & 0x02) or payload_len > 0:
                    live_flows.add((src_ip, sport, dst_ip, dport))
                    live_flows.add((dst_ip, dport, src_ip, sport))
                if src_ip == dst_ip and sport == dport and (flags_val & 0x02):
                    land_attack_packets += 1

            tcp_payload_bytes += payload_len
            packet_size_hist[_bucketize(pkt_len)] += 1
            payload_size_hist[_bucketize(payload_len)] += 1
            _append_sample(packet_size_samples, pkt_len)
            _append_sample(payload_size_samples, payload_len)
            if payload_len == 0:
                zero_payload_packets += 1

            if src_ip and dst_ip and is_private_ip(src_ip) and is_public_ip(dst_ip):
                outbound_flow_bytes[(src_ip, dst_ip)] += pkt_len

            tracker = beacon_trackers[convo_key]
            tracker["count"] = int(tracker["count"]) + 1
            if ts is not None:
                last_ts = tracker["last_ts"]
                if isinstance(last_ts, float):
                    interval = ts - last_ts
                    if interval > 0:
                        intervals = tracker["intervals"]
                        if len(intervals) < 25:
                            intervals.append(interval)
                tracker["last_ts"] = ts
            payloads = tracker["payloads"]
            if len(payloads) < 25:
                payloads.append(payload_len)

            if ts is not None:
                if convo["first_seen"] is None or ts < convo["first_seen"]:
                    convo["first_seen"] = ts
                if convo["last_seen"] is None or ts > convo["last_seen"]:
                    convo["last_seen"] = ts
        except Exception as exc:  # noqa: BLE001 — one malformed segment must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{skipped_packets} TCP segment(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if skipped_flows:
        errors.append(
            f"TCP flow tracking cap reached; {skipped_flows} segment(s) from "
            "additional flows were omitted from flow analysis."
        )

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    conversation_rows: list[TcpConversation] = []
    for (src_ip, dst_ip, sport, dport), data in conversations.items():
        conversation_rows.append(
            TcpConversation(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=sport,
                dst_port=dport,
                packets=int(data["packets"]),
                bytes=int(data["bytes"]),
                syn=int(data["syn"]),
                syn_ack=int(data["syn_ack"]),
                rst=int(data["rst"]),
                fin=int(data["fin"]),
                ack=int(data["ack"]),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
            )
        )

    def _busy(desc: str, func, *args, **kwargs):
        return run_with_busy_status(
            path, show_status, f"TCP: {desc}", func, *args, **kwargs
        )

    http_summary = _busy(
        "HTTP", analyze_http, path, show_status=False, packets=packets, meta=meta
    )
    file_summary = _busy(
        "Files", analyze_files, path, show_status=False, packets=packets, meta=meta
    )
    services_summary = _busy(
        "Services", analyze_services, path, show_status=False, packets=packets, meta=meta
    )

    detections: list[dict[str, object]] = []
    if tcp_packets and (sum(rst_counts.values()) / max(tcp_packets, 1)) > 0.2:
        detections.append(
            {
                "severity": "warning",
                "summary": "High TCP RST rate",
                "details": f"RST packets: {sum(rst_counts.values())} of {tcp_packets}",
            }
        )

    syn_only = sum(syn_counts.values()) - sum(int(c.syn_ack) for c in conversation_rows)
    # The SYNs a dead or blocked service explains are the retried-connection
    # finding's (below); what is left is a scan, or blocking, worth a look.
    retried_syns = sum(
        n for key, n in syn_triplet_counts.items()
        if n >= 50 and syn_ack_triplet_counts.get(key, 0) / max(n, 1) <= 0.1
    )
    if syn_only - retried_syns > 50:
        detections.append(
            {
                "severity": "warning",
                "summary": "High SYN without SYN-ACK",
                "details": f"Potential scan or blocked services (SYN-only: {syn_only - retried_syns}"
                + (f", besides {retried_syns} retrying dead services" if retried_syns else "") + ").",
            }
        )

    # Directional initiator view for scan/probing determinations.
    syn_src_to_ports: dict[str, set[int]] = defaultdict(set)
    syn_src_to_dsts: dict[str, set[str]] = defaultdict(set)
    syn_src_dst_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    syn_src_port_dsts: dict[tuple[str, int], set[str]] = defaultdict(set)
    for (src_ip, dst_ip, dport), syn_count in syn_triplet_counts.items():
        if syn_count <= 0:
            continue
        syn_src_to_ports[src_ip].add(dport)
        syn_src_to_dsts[src_ip].add(dst_ip)
        syn_src_dst_ports[(src_ip, dst_ip)].add(dport)
        syn_src_port_dsts[(src_ip, dport)].add(dst_ip)

    # SYN flood indicator (including distributed sources) by target service.
    syn_target_counts: Counter[tuple[str, int]] = Counter()
    syn_ack_target_counts: Counter[tuple[str, int]] = Counter()
    for (src_ip, dst_ip, dport), count in syn_triplet_counts.items():
        syn_target_counts[(dst_ip, dport)] += int(count)
    syn_ack_target_counts.update(syn_ack_service_counts)
    # A flood is a rate, or many sources (distributed): one client retrying
    # a dead service 363 times in 17 minutes was a "SYN flood" (T1498).
    syn_target_sources: dict[tuple[str, int], set[str]] = {}
    syn_target_span: dict[tuple[str, int], list[float]] = {}
    for (src_ip, dst_ip, dport), _count in syn_triplet_counts.items():
        syn_target_sources.setdefault((dst_ip, dport), set()).add(src_ip)
        span = syn_triplet_span.get((src_ip, dst_ip, dport))
        if span:
            target_span = syn_target_span.setdefault((dst_ip, dport), [span[0], span[1]])
            target_span[0], target_span[1] = min(target_span[0], span[0]), max(target_span[1], span[1])
    syn_flood_hits: list[str] = []
    for (dst_ip, dport), syn_total in syn_target_counts.items():
        if syn_total < 200:
            continue
        syn_ack_total = syn_ack_target_counts.get((dst_ip, dport), 0)
        ack_ratio = syn_ack_total / max(syn_total, 1)
        if ack_ratio > 0.2:
            continue
        first, last = syn_target_span.get((dst_ip, dport), [0.0, 0.0])
        rate = syn_total / max(last - first, 1.0)
        sources = len(syn_target_sources.get((dst_ip, dport), ()))
        if rate < 100 and sources < 20:
            continue  # retries of a dead service: the rule above
        syn_flood_hits.append(
            f"{dst_ip}:{dport} SYN={syn_total} SYN-ACK={syn_ack_total} ({ack_ratio:.1%}), "
            f"{rate:.0f}/s from {sources} source(s)"
        )
    if syn_flood_hits:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP SYN flood",
                "details": "; ".join(syn_flood_hits[:5]),
                "mitre": "T1498.001",
            }
        )

    total_retrans = sum(retrans_counts.values())
    if total_retrans > 100:
        top_retrans = ", ".join(
            f"{ip}({count})" for ip, count in retrans_counts.most_common(5)
        )
        detections.append(
            {
                "severity": "info",  # the network's health, not an attack
                "summary": "TCP retransmission spikes",
                "details": f"Total retransmissions: {total_retrans}. Top sources: {top_retrans}",
            }
        )

    total_zero_window = sum(zero_window_counts.values())
    if total_zero_window > 20:
        top_zero = ", ".join(
            f"{ip}({count})" for ip, count in zero_window_counts.most_common(5)
        )
        detections.append(
            {
                "severity": "info",
                "summary": "TCP zero-window events",
                "details": f"Total zero-window packets: {total_zero_window}. Top sources: {top_zero}",
            }
        )

    total_small_window = sum(small_window_counts.values())
    if total_small_window > 100:
        top_small = ", ".join(
            f"{ip}({count})" for ip, count in small_window_counts.most_common(5)
        )
        detections.append(
            {
                "severity": "info",
                "summary": "TCP small-window anomalies",
                "details": f"Total small-window packets: {total_small_window}. Top sources: {top_small}",
            }
        )

    broad_scans = []
    for src_ip, ports in syn_src_to_ports.items():
        if len(ports) >= 50 and len(syn_src_to_dsts.get(src_ip, set())) >= 5:
            broad_scans.append(src_ip)
    if broad_scans:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP port scan activity",
                "details": ", ".join(broad_scans[:5]),
            }
        )

    port_sweep_rows: list[tuple[str, str, int]] = []
    scanner_candidates = {
        src_ip
        for src_ip, ports in syn_src_to_ports.items()
        if len(ports) >= 50 or len(syn_src_to_dsts.get(src_ip, set())) >= 5
    }
    for (src_ip, dst_ip), ports in syn_src_dst_ports.items():
        if len(ports) >= 50 and src_ip in scanner_candidates:
            port_sweep_rows.append((src_ip, dst_ip, len(ports)))
    port_sweeps = [
        f"{src_ip} -> {dst_ip} ({port_count} ports)"
        for src_ip, dst_ip, port_count in sorted(
            port_sweep_rows, key=lambda item: (-item[2], item[0], item[1])
        )
    ]
    if port_sweeps:
        sweep_sources = Counter(src for src, _dst, _count in port_sweep_rows)
        sweep_dsts = Counter(dst for _src, dst, _count in port_sweep_rows)
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP port sweep",
                "details": (
                    f"{len(port_sweep_rows)} src->dst pair(s) reached >=50 destination ports from "
                    f"{len(sweep_sources)} scanner source(s)."
                ),
                "top_sources": sweep_sources.most_common(5),
                "top_destinations": sweep_dsts.most_common(5),
                "evidence": port_sweeps[:12],
            }
        )

    # A single client opening SYNs to many hosts on the same port is a host
    # sweep — but on ordinary web ports that pattern is indistinguishable from
    # normal browsing. The discriminator is handshake completion: browsers
    # complete the TLS/HTTP handshake (SYN-ACK returned) while a scanner mostly
    # leaves SYNs unanswered. So for web ports only flag when the established
    # ratio is low; on non-web ports a 50+ host fanout is suspicious regardless.
    _WEB_SWEEP_PORTS = {80, 443, 8000, 8080, 8443}
    host_sweeps = []
    for (src_ip, dport), dsts in syn_src_port_dsts.items():
        if len(dsts) < 50:
            continue
        if dport in _WEB_SWEEP_PORTS:
            established = sum(
                1
                for d in dsts
                if syn_ack_triplet_counts.get((src_ip, d, dport), 0) > 0
            )
            if established / max(len(dsts), 1) > 0.5:
                continue  # most handshakes completed -> normal browsing, not a sweep
        host_sweeps.append(f"{src_ip} -> *:{dport} ({len(dsts)} hosts)")
    if host_sweeps:
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential TCP host sweep",
                "details": ", ".join(host_sweeps[:5]),
            }
        )

    # High SYN count with almost no SYN-ACK means connections are not
    # establishing — that is connection probing/half-open scanning (or a dead
    # service / SYN flood), NOT credential brute-force, which requires
    # completed handshakes before any login attempt. Labeling it "brute-force"
    # mischaracterizes the activity (e.g. an OT host sweeping EtherNet/IP
    # devices on 44818 is recon, not a credential attack).
    # One service that never answers is either flooded (a rate: hundreds of
    # SYNs a second) or dead/blocked and being retried -- by malware whose C2
    # is gone or filtered, more often than not. Probing and sweeping are many
    # ports or hosts, the rules above and below.
    floods: list[str] = []
    retried: list[tuple[str, str, int, int, float]] = []
    for key, syn_count in syn_triplet_counts.items():
        if syn_count < 50:
            continue
        syn_ack = syn_ack_triplet_counts.get(key, 0)
        if syn_ack / max(syn_count, 1) > 0.1:
            continue
        src_ip, dst_ip, dport = key
        first, last = syn_triplet_span.get(key, [0.0, 0.0])
        seconds = max(0.0, last - first)
        if syn_count / max(seconds, 1.0) >= 100:
            floods.append(f"{src_ip} -> {dst_ip}:{dport} ({syn_count} SYN in {seconds:.1f}s)")
        else:
            retried.append((src_ip, dst_ip, dport, syn_count, seconds))
    if floods:
        detections.append(
            {
                "severity": "high",
                "summary": "SYN flood (unanswered SYNs at a high rate)",
                "details": ", ".join(floods[:5]),
                "mitre": "T1498.001",
            }
        )
    if retried:
        retried.sort(key=lambda item: -item[3])
        src_ip, dst_ip, dport, syn_count, seconds = retried[0]
        outward = is_private_ip(src_ip) and is_public_ip(dst_ip)
        def _answer(s_ip: str, d_ip: str, port: int) -> str:
            refused = rst_reply_counts.get((s_ip, d_ip, port), 0)
            return f"refused with {refused} RST" if refused else "no reply"

        detections.append(
            {
                "severity": "warning",
                "summary": "Connections retried to a closed or silent service",
                "details": ", ".join(
                    f"{s_ip} -> {d_ip}:{port} ({n} SYN, {_answer(s_ip, d_ip, port)}, over {secs / 60:.0f}m)"
                    for s_ip, d_ip, port, n, secs in retried[:5]
                ) + (": a dead or blocked destination retried -- malware whose server is gone or "
                     "filtered, or an application misconfigured; look the destination up" if outward else
                     ": a closed or filtered service retried"),
                "top_sources": [(src_ip, syn_count)],
                "top_destinations": [(dst_ip, syn_count)],
            }
        )

    def _scan_source_hits(
        triplet_counts: Counter[tuple[str, str, int]],
        *,
        min_packets: int,
        min_targets: int,
    ) -> list[str]:
        by_src_packets: Counter[str] = Counter()
        by_src_targets: dict[str, set[tuple[str, int]]] = defaultdict(set)
        for (src_ip, dst_ip, dport), count in triplet_counts.items():
            by_src_packets[src_ip] += int(count)
            by_src_targets[src_ip].add((dst_ip, dport))
        hits: list[str] = []
        for src_ip, pkt_count in by_src_packets.most_common():
            targets = len(by_src_targets.get(src_ip, set()))
            if pkt_count >= min_packets and targets >= min_targets:
                hits.append(f"{src_ip} packets={pkt_count} targets={targets}")
        return hits

    null_scan_hits = _scan_source_hits(
        null_scan_triplet_counts, min_packets=40, min_targets=15
    )
    if null_scan_hits:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP NULL scan activity",
                "details": "; ".join(null_scan_hits[:5]),
            }
        )

    fin_scan_hits = _scan_source_hits(
        fin_scan_triplet_counts, min_packets=40, min_targets=15
    )
    if fin_scan_hits:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP FIN scan activity",
                "details": "; ".join(fin_scan_hits[:5]),
            }
        )

    xmas_scan_hits = _scan_source_hits(
        xmas_scan_triplet_counts, min_packets=30, min_targets=10
    )
    if xmas_scan_hits:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP Xmas scan activity",
                "details": "; ".join(xmas_scan_hits[:5]),
            }
        )

    for (a_src, a_sport, a_dst, a_dport), n in bare_ack_flows.items():
        if (a_src, a_sport, a_dst, a_dport) not in live_flows:
            ack_probe_triplet_counts[(a_src, a_dst, a_dport)] += n
    ack_probe_hits = _scan_source_hits(
        ack_probe_triplet_counts, min_packets=80, min_targets=20
    )
    if ack_probe_hits:
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential TCP ACK scan/probe activity",
                "details": "; ".join(ack_probe_hits[:5]),
            }
        )

    if land_attack_packets > 0:
        detections.append(
            {
                "severity": "high",
                "summary": "Potential TCP LAND attack pattern",
                "details": f"Observed {land_attack_packets} packet(s) with identical src/dst IP and port.",
            }
        )

    zero_ratio = zero_payload_packets / max(tcp_packets, 1)
    if tcp_packets >= 500 and zero_ratio >= 0.7:
        detections.append(
            {
                "severity": "warning",
                "summary": "High rate of empty TCP payloads",
                "details": f"{zero_payload_packets}/{tcp_packets} TCP packets have zero-length payloads.",
            }
        )

    beacon_hits = []
    ot_poll_hits = []
    for (src_ip, dst_ip, sport, dport), tracker in beacon_trackers.items():
        intervals = tracker.get("intervals") or []
        payloads = tracker.get("payloads") or []
        if len(intervals) < 6:
            continue
        mean_interval = sum(intervals) / max(len(intervals), 1)
        if mean_interval <= 1.0:
            continue
        variance = sum((val - mean_interval) ** 2 for val in intervals) / max(
            len(intervals), 1
        )
        std_dev = math.sqrt(variance)
        cv = std_dev / mean_interval if mean_interval > 0 else 1.0
        if cv >= 0.2:
            continue
        payload_mean = sum(payloads) / max(len(payloads), 1) if payloads else 0
        if payload_mean > 1024:
            continue
        hit = f"{src_ip}:{sport} -> {dst_ip}:{dport} ({mean_interval:.2f}s avg)"
        (ot_poll_hits if _is_internal_ot_flow(src_ip, dst_ip, sport, dport) else beacon_hits).append(hit)
    if beacon_hits:
        detections.append(
            {
                "severity": "high",
                "summary": "Possible TCP beaconing",
                "details": ", ".join(beacon_hits[:5]),
            }
        )
    # Internal-only periodicity on an OT service port is HMI/SCADA polling,
    # the verdict the beacon analysis and the threat engine reach for the
    # same flows (internal_periodicity "ot_baseline", never a C2 technique).
    # It was HIGH "possible beaconing" here while they called it baseline.
    if ot_poll_hits:
        detections.append(
            {
                "severity": "info",
                "summary": "Periodic internal OT polling (likely baseline)",
                "details": ", ".join(ot_poll_hits[:5])
                + " [internal-only cyclic polling on an OT service port; verify the "
                "(src,dst,port) tuples against a process baseline]",
                "internal_periodicity": "ot_baseline",
                "confidence": "low",
            }
        )

    if outbound_flow_bytes:
        top_outbound = outbound_flow_bytes.most_common(1)[0]
        if top_outbound[1] >= 10_000_000:
            flow_src, flow_dst = top_outbound[0]
            flow_bytes = int(top_outbound[1])
            flow_conversations = [
                convo
                for convo in conversation_rows
                if convo.src_ip == flow_src and convo.dst_ip == flow_dst
            ]
            flow_packets = sum(convo.packets for convo in flow_conversations)
            flow_port_counts: Counter[int] = Counter(
                convo.dst_port for convo in flow_conversations
            )

            flow_first_values = [
                float(convo.first_seen)
                for convo in flow_conversations
                if convo.first_seen is not None
            ]
            flow_last_values = [
                float(convo.last_seen)
                for convo in flow_conversations
                if convo.last_seen is not None
            ]
            flow_first_seen = min(flow_first_values) if flow_first_values else None
            flow_last_seen = max(flow_last_values) if flow_last_values else None
            flow_duration = None
            if flow_first_seen is not None and flow_last_seen is not None:
                flow_duration = max(0.0, flow_last_seen - flow_first_seen)

            evidence: list[str] = []
            if flow_port_counts:
                top_ports = ", ".join(
                    f"{port}({count})"
                    for port, count in flow_port_counts.most_common(8)
                )
                evidence.append(f"ports={top_ports}")
            if flow_first_seen is not None and flow_last_seen is not None:
                evidence.append(
                    f"window={format_ts(flow_first_seen)}->{format_ts(flow_last_seen)} "
                    f"duration={format_duration(flow_duration)}"
                )

            http_flow_downloads = [
                entry
                for entry in getattr(http_summary, "downloads", [])
                if str(entry.get("src", "")) == flow_src
                and str(entry.get("dst", "")) == flow_dst
            ]
            for entry in http_flow_downloads[:6]:
                filename = str(entry.get("filename", "-") or "-")
                content_type = str(entry.get("content_type", "-") or "-")
                size_value = entry.get("size")
                size_text = (
                    str(size_value)
                    if isinstance(size_value, int) and size_value >= 0
                    else "-"
                )
                evidence.append(
                    f"http_download {filename} size={size_text} ctype={content_type}"
                )

            file_flow_artifacts = [
                artifact
                for artifact in getattr(file_summary, "artifacts", [])
                if str(getattr(artifact, "src_ip", "")) == flow_src
                and str(getattr(artifact, "dst_ip", "")) == flow_dst
            ]
            for artifact in file_flow_artifacts[:6]:
                filename = str(getattr(artifact, "filename", "-") or "-")
                file_type = str(getattr(artifact, "file_type", "UNKNOWN") or "UNKNOWN")
                protocol = str(getattr(artifact, "protocol", "-") or "-")
                size_bytes = getattr(artifact, "size_bytes", None)
                size_text = (
                    str(size_bytes)
                    if isinstance(size_bytes, int) and size_bytes >= 0
                    else "-"
                )
                evidence.append(
                    f"file_artifact {protocol} {filename} type={file_type} size={size_text}"
                )

            detections.append(
                {
                    "severity": "high",
                    "summary": "Large outbound TCP transfer",
                    "details": f"{flow_src} -> {flow_dst} sent {flow_bytes} bytes.",
                    "top_sources": [(flow_src, flow_packets or 1)],
                    "top_destinations": [(flow_dst, flow_packets or 1)],
                    "transfer_src": flow_src,
                    "transfer_dst": flow_dst,
                    "transfer_bytes": flow_bytes,
                    "transfer_packets": flow_packets,
                    "transfer_ports": flow_port_counts.most_common(10),
                    "transfer_first_seen": flow_first_seen,
                    "transfer_last_seen": flow_last_seen,
                    "transfer_duration": flow_duration,
                    "evidence": evidence[:10],
                }
            )

    artifacts: list[str] = []
    for ip, count in client_counts.most_common(5):
        artifacts.append(f"Client: {ip} ({count})")
    for ip, count in server_counts.most_common(5):
        artifacts.append(f"Server: {ip} ({count})")
    for port, count in port_counts.most_common(5):
        artifacts.append(f"Port: {port} ({count})")

    file_artifacts = Counter()
    for art in getattr(file_summary, "artifacts", []) or []:
        name = getattr(art, "filename", None)
        if name:
            file_artifacts[str(name)] += 1

    _CLIENT_LIST_LIMIT = 2000
    service_rows = []
    # This protocol's ten busiest services. (The first ten assets of any
    # protocol, by IP string, could leave none of these in the table.)
    own_assets = [a for a in getattr(services_summary, "assets", []) if a.protocol.upper() == "TCP"]
    own_assets.sort(key=lambda a: (-int(a.packets or 0), str(a.ip), int(a.port or 0)))
    for asset in own_assets[:10]:
        clients_preview = ", ".join(sorted(asset.clients)[:5]) if asset.clients else "-"
        service_rows.append(
            {
                "service": asset.service_name,
                "port": asset.port,
                "count": asset.packets,
                "proto": asset.protocol,
                "endpoint": asset.ip,
                "clients": clients_preview,
                "client_count": len(asset.clients),
                # Every client (to 2,000): a rollup counts the ones the captures
                # share once; the preview above shows five.
                "client_list": sorted(asset.clients)[:_CLIENT_LIST_LIMIT],
            }
        )

    context = _build_tcp_enrichment(detections, outbound_flow_bytes)

    return TcpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        tcp_packets=tcp_packets,
        tcp_bytes=tcp_bytes,
        tcp_payload_bytes=tcp_payload_bytes,
        conversations=sorted(conversation_rows, key=lambda c: c.packets, reverse=True),
        client_counts=client_counts,
        client_bytes=client_bytes,
        server_counts=server_counts,
        server_bytes=server_bytes,
        port_counts=port_counts,
        port_destinations=port_destinations,
        endpoint_packets=endpoint_packets,
        endpoint_bytes=endpoint_bytes,
        packet_size_hist=packet_size_hist,
        payload_size_hist=payload_size_hist,
        packet_size_stats=_stats_from_samples(packet_size_samples),
        payload_size_stats=_stats_from_samples(payload_size_samples),
        zero_payload_packets=zero_payload_packets,
        syn_counts=syn_counts,
        rst_counts=rst_counts,
        retrans_timeseries=[count for _, count in sorted(retrans_bins.items())],
        http_requests=http_summary.total_requests,
        http_responses=http_summary.total_responses,
        http_methods=http_summary.method_counts,
        http_statuses=http_summary.status_counts,
        http_urls=http_summary.url_counts,
        http_user_agents=http_summary.user_agents,
        http_files=http_summary.file_artifacts,
        file_artifacts=file_artifacts,
        services=service_rows,
        detections=detections,
        artifacts=artifacts,
        errors=errors
        + http_summary.errors
        + file_summary.errors
        + services_summary.errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        analyst_verdict=str(context.get("analyst_verdict", "")),
        analyst_confidence=str(context.get("analyst_confidence", "low")),
        analyst_reasons=[
            str(v) for v in list(context.get("analyst_reasons", []) or [])
        ],
        deterministic_checks={
            str(key): [str(v) for v in list(values or [])]
            for key, values in dict(
                context.get("deterministic_checks", {}) or {}
            ).items()
        },
        session_integrity_profiles=list(
            context.get("session_integrity_profiles", []) or []
        ),
        recon_profiles=list(context.get("recon_profiles", []) or []),
        teardown_profiles=list(context.get("teardown_profiles", []) or []),
        cadence_profiles=list(context.get("cadence_profiles", []) or []),
        lateral_movement_profiles=list(
            context.get("lateral_movement_profiles", []) or []
        ),
        egress_outlier_profiles=list(context.get("egress_outlier_profiles", []) or []),
        role_drift_profiles=list(context.get("role_drift_profiles", []) or []),
        transport_abuse_profiles=list(
            context.get("transport_abuse_profiles", []) or []
        ),
        corroborated_findings=list(context.get("corroborated_findings", []) or []),
        false_positive_context=[
            str(v) for v in list(context.get("false_positive_context", []) or [])
        ],
    )
