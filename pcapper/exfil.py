from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .dns import analyze_dns
from .files import analyze_files
from .http import analyze_http
from .lite import UNSUPPORTED, LitePacket
from .ot_ports import OT_PORT_PROTOCOLS, PTP_PORTS
from .pcap_cache import iter_packets
from .progress import run_with_busy_status
from .utils import (
    dns_questions,
    extract_packet_endpoints,
    format_bytes_as_mb,
    format_duration,
    is_private_ip,
    is_public_ip,
    memoize_analysis,
    packet_length,
    safe_float,
    shannon_entropy,
)

try:
    from scapy.layers.dns import DNS  # type: ignore
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    ICMP = None  # type: ignore
    IPv6 = None  # type: ignore
    DNS = None  # type: ignore

_EXTENSIONLESS_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,}")
_IP_PROTO_ICMP = 1
# WebSocket upgrade handshakes kept as evidence; only a handful are shown.
_MAX_WEBSOCKET_HANDSHAKES = 200


@dataclass(frozen=True)
class ExfilSummary:
    path: Path
    total_packets: int
    total_bytes: int
    outbound_bytes: int
    outbound_flows: list[dict[str, object]]
    internal_flows: list[dict[str, object]]
    ot_flows: list[dict[str, object]]
    top_external_dsts: Counter[str]
    dns_tunnel_suspects: list[dict[str, object]]
    http_post_suspects: list[dict[str, object]]
    file_artifacts: list[dict[str, object]]
    file_exfil_suspects: list[dict[str, object]]
    protocol_exfil_checks: dict[str, list[str]]
    deterministic_checks: dict[str, list[str]]
    threat_hypotheses: list[dict[str, object]]
    benign_context: list[str]
    detections: list[dict[str, object]]
    artifacts: list[str]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    vals = sorted(values)
    mid = len(vals) // 2
    if len(vals) % 2 == 0:
        return (vals[mid - 1] + vals[mid]) / 2.0
    return vals[mid]


def _mad(values: list[float], center: float) -> float:
    if not values:
        return 0.0
    deviations = [abs(v - center) for v in values]
    return _median(deviations)


# OT/ICS (and IoT CoAP) control-protocol ports: the registry's, less PTP. PTP
# is timing, not control: its steady sync messages are no data movement on a
# control port.
OT_PORTS = frozenset(OT_PORT_PROTOCOLS) - PTP_PORTS

FILE_TRANSFER_PORTS = {
    20,
    21,
    22,
    69,
    80,
    443,
    445,
    139,
    2049,
    111,
    2121,
    990,
    989,
}

EMAIL_PORTS = {25, 465, 587, 110, 143, 993, 995}

REMOTE_MGMT_PORTS = {22, 23, 135, 139, 445, 3389, 5900, 5938, 5985, 5986}

SUSPICIOUS_EXFIL_EXTS = {
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".csv",
    ".sql",
    ".bak",
    ".db",
    ".sqlite",
    ".dump",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".pcap",
    ".pcapng",
    ".log",
    ".cfg",
    ".conf",
    ".ini",
}

SUSPICIOUS_FILE_TYPES = {
    "EXE/DLL",
    "ELF",
    "ZIP/Office",
    "PDF",
    "DICOM",
}


@memoize_analysis
def analyze_exfil(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> ExfilSummary:
    errors: list[str] = []
    if IP is None and IPv6 is None:
        errors.append("Scapy IP layers unavailable; install scapy for exfil analysis.")
        return ExfilSummary(
            path=path,
            total_packets=0,
            total_bytes=0,
            outbound_bytes=0,
            outbound_flows=[],
            internal_flows=[],
            ot_flows=[],
            top_external_dsts=Counter(),
            dns_tunnel_suspects=[],
            http_post_suspects=[],
            file_artifacts=[],
            file_exfil_suspects=[],
            protocol_exfil_checks={
                "dns": [],
                "http_https": [],
                "icmp": [],
                "ftp": [],
                "smtp": [],
                "websockets": [],
                "ntp": [],
            },
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
            detections=[],
            artifacts=[],
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    total_bytes = 0
    outbound_bytes = 0
    outbound_flow_bytes: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    # The replies on the same flows (internal, public, proto, service port).
    inbound_flow_bytes: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    outbound_flow_packets: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    outbound_flow_first: dict[tuple[str, str, str, Optional[int]], float] = {}
    outbound_flow_last: dict[tuple[str, str, str, Optional[int]], float] = {}
    outbound_port_bytes: Counter[tuple[str, int]] = Counter()
    external_dsts: Counter[str] = Counter()
    internal_flow_bytes: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    internal_flow_packets: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    internal_flow_first: dict[tuple[str, str, str, Optional[int]], float] = {}
    internal_flow_last: dict[tuple[str, str, str, Optional[int]], float] = {}
    ot_flow_bytes: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    ot_flow_packets: Counter[tuple[str, str, str, Optional[int]]] = Counter()
    ot_flow_first: dict[tuple[str, str, str, Optional[int]], float] = {}
    ot_flow_last: dict[tuple[str, str, str, Optional[int]], float] = {}
    remote_mgmt_bytes: Counter[tuple[str, str, str, Optional[int]]] = Counter()

    dns_query_counts: Counter[str] = Counter()
    dns_unique_queries: dict[str, set[str]] = defaultdict(set)
    dns_long_queries: Counter[str] = Counter()
    # Running entropy sums per source (the average is all that is used).
    dns_entropy_total_by_src: dict[str, float] = defaultdict(float)
    dns_max_label_by_src: Counter[str] = Counter()

    icmp_outbound_packets = 0
    icmp_outbound_bytes = 0
    icmp_large_payload_packets = 0
    icmp_dst_counts: Counter[str] = Counter()

    ntp_outbound_packets = 0
    ntp_outbound_bytes = 0
    ntp_dst_counts: Counter[str] = Counter()

    websocket_handshakes: list[dict[str, object]] = []

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    skipped_packets = 0
    first_skip_error: str | None = None

    # Read from disk, records come lite: what is read of a TCP/UDP packet (most
    # of a large capture) is in its bytes; the rest is dissected.
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len
        try:
            ts = safe_float(getattr(pkt, "time", None))

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            proto = "IP"
            src_port: Optional[int] = None
            dst_port: Optional[int] = None
            # Private -> public is the exfil direction every check below keys on;
            # decide it once (both helpers are cached).
            outbound = bool(src_ip and dst_ip and is_private_ip(src_ip) and is_public_ip(dst_ip))

            if type(pkt) is LitePacket:
                # The record's only TCP/UDP header gives the ports. Dissected:
                # what the parser cannot answer, a packet with neither header
                # leaving the network (the ICMP check), a UDP payload scapy
                # dissects (the DNS check) and a TCP one the WebSocket check
                # reads. A Raw payload holds no DNS layer.
                l4 = pkt.lite_l4()
                want_payload = outbound and len(websocket_handshakes) < _MAX_WEBSOCKET_HANDSHAKES
                if (
                    l4 is UNSUPPORTED
                    or (l4 is None and outbound)
                    or (l4 is not None and l4[5] < 0 and (not l4[0] or want_payload))
                ):
                    pkt = pkt.materialize()
                else:
                    # The scapy path below, step for step, on the record's bytes.
                    tcp_seen = False
                    if l4 is not None:
                        proto = "TCP" if l4[0] else "UDP"
                        src_port = l4[1]
                        dst_port = l4[2]
                        tcp_seen = l4[0]
                    if tcp_seen and want_payload:
                        # bytes(tcp_layer.payload): the record from the payload's
                        # start on (Ethernet padding included)
                        payload = pkt.original[l4[7] :]
                        if payload:
                            marker = payload[:2048].decode("latin-1", errors="ignore").lower()
                            if "upgrade: websocket" in marker or "sec-websocket-key" in marker:
                                websocket_handshakes.append(
                                    {
                                        "src": src_ip,
                                        "dst": dst_ip,
                                        "dst_port": dst_port,
                                        "bytes": pkt_len,
                                        "marker": "upgrade"
                                        if "upgrade: websocket" in marker
                                        else "sec-websocket-key",
                                    }
                                )

                    if outbound:
                        if src_port == 123 or dst_port == 123:
                            ntp_outbound_packets += 1
                            ntp_outbound_bytes += pkt_len
                            ntp_dst_counts[dst_ip] += pkt_len

                    if src_ip and dst_ip and ts is not None:
                        if first_seen is None or ts < first_seen:
                            first_seen = ts
                        if last_seen is None or ts > last_seen:
                            last_seen = ts

                    if not src_ip or not dst_ip:
                        continue

                    if outbound:
                        flow_key = (src_ip, dst_ip, proto, dst_port)
                        outbound_bytes += pkt_len
                        outbound_flow_bytes[flow_key] += pkt_len
                        outbound_flow_packets[flow_key] += 1
                        if ts is not None:
                            if flow_key not in outbound_flow_first:
                                outbound_flow_first[flow_key] = ts
                            outbound_flow_last[flow_key] = ts
                        external_dsts[dst_ip] += pkt_len
                        if dst_port is not None and dst_port > 0:
                            outbound_port_bytes[(proto, dst_port)] += pkt_len
                    elif is_public_ip(src_ip) and is_private_ip(dst_ip):
                        inbound_flow_bytes[(dst_ip, src_ip, proto, src_port)] += pkt_len

                    if is_private_ip(src_ip) and is_private_ip(dst_ip):
                        flow_key = (src_ip, dst_ip, proto, dst_port)
                        internal_flow_bytes[flow_key] += pkt_len
                        internal_flow_packets[flow_key] += 1
                        if ts is not None:
                            if flow_key not in internal_flow_first:
                                internal_flow_first[flow_key] = ts
                            internal_flow_last[flow_key] = ts

                    ot_port = None
                    if src_port in OT_PORTS:
                        ot_port = src_port
                    elif dst_port in OT_PORTS:
                        ot_port = dst_port
                    if ot_port:
                        flow_key = (src_ip, dst_ip, proto, ot_port)
                        ot_flow_bytes[flow_key] += pkt_len
                        ot_flow_packets[flow_key] += 1
                        if ts is not None:
                            if flow_key not in ot_flow_first:
                                ot_flow_first[flow_key] = ts
                            ot_flow_last[flow_key] = ts

                    if dst_port in REMOTE_MGMT_PORTS or src_port in REMOTE_MGMT_PORTS:
                        flow_key = (src_ip, dst_ip, proto, dst_port or src_port)
                        remote_mgmt_bytes[flow_key] += pkt_len
                    continue

            tcp_layer = pkt.getlayer(TCP) if TCP is not None else None
            udp_layer = None
            if tcp_layer is not None:
                proto = "TCP"
                src_port = int(getattr(tcp_layer, "sport", 0) or 0)
                dst_port = int(getattr(tcp_layer, "dport", 0) or 0)
                if outbound and len(websocket_handshakes) < _MAX_WEBSOCKET_HANDSHAKES:
                    try:
                        payload = bytes(getattr(tcp_layer, "payload", b""))
                    except Exception:
                        payload = b""
                    if payload:
                        marker = payload[:2048].decode("latin-1", errors="ignore").lower()
                        if "upgrade: websocket" in marker or "sec-websocket-key" in marker:
                            websocket_handshakes.append(
                                {
                                    "src": src_ip,
                                    "dst": dst_ip,
                                    "dst_port": dst_port,
                                    "bytes": pkt_len,
                                    "marker": "upgrade"
                                    if "upgrade: websocket" in marker
                                    else "sec-websocket-key",
                                }
                            )
            else:
                udp_layer = pkt.getlayer(UDP) if UDP is not None else None
                if udp_layer is not None:
                    proto = "UDP"
                    src_port = int(getattr(udp_layer, "sport", 0) or 0)
                    dst_port = int(getattr(udp_layer, "dport", 0) or 0)

            if outbound:
                if src_port == 123 or dst_port == 123:
                    ntp_outbound_packets += 1
                    ntp_outbound_bytes += pkt_len
                    ntp_dst_counts[dst_ip] += pkt_len

                if tcp_layer is None and udp_layer is None:
                    is_icmp = False
                    icmp_payload_len = 0
                    ip_layer = pkt.getlayer(IP) if IP is not None else None
                    if ip_layer is not None and int(getattr(ip_layer, "proto", 0) or 0) == _IP_PROTO_ICMP:
                        is_icmp = True
                    icmp_layer = pkt.getlayer(ICMP) if ICMP is not None else None
                    if icmp_layer is not None:
                        is_icmp = True
                        try:
                            icmp_payload_len = len(bytes(getattr(icmp_layer, "payload", b"")))
                        except Exception:
                            icmp_payload_len = 0
                    if is_icmp:
                        icmp_outbound_packets += 1
                        icmp_outbound_bytes += pkt_len
                        icmp_dst_counts[dst_ip] += pkt_len
                        if icmp_payload_len >= 128:
                            icmp_large_payload_packets += 1

            if src_ip and dst_ip and ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            if not src_ip or not dst_ip:
                continue

            if outbound:
                flow_key = (src_ip, dst_ip, proto, dst_port)
                outbound_bytes += pkt_len
                outbound_flow_bytes[flow_key] += pkt_len
                outbound_flow_packets[flow_key] += 1
                if ts is not None:
                    if flow_key not in outbound_flow_first:
                        outbound_flow_first[flow_key] = ts
                    outbound_flow_last[flow_key] = ts
                external_dsts[dst_ip] += pkt_len
                if dst_port is not None and dst_port > 0:
                    outbound_port_bytes[(proto, dst_port)] += pkt_len
            elif is_public_ip(src_ip) and is_private_ip(dst_ip):
                inbound_flow_bytes[(dst_ip, src_ip, proto, src_port)] += pkt_len

            if is_private_ip(src_ip) and is_private_ip(dst_ip):
                flow_key = (src_ip, dst_ip, proto, dst_port)
                internal_flow_bytes[flow_key] += pkt_len
                internal_flow_packets[flow_key] += 1
                if ts is not None:
                    if flow_key not in internal_flow_first:
                        internal_flow_first[flow_key] = ts
                    internal_flow_last[flow_key] = ts

            ot_port = None
            if src_port in OT_PORTS:
                ot_port = src_port
            elif dst_port in OT_PORTS:
                ot_port = dst_port
            if ot_port:
                flow_key = (src_ip, dst_ip, proto, ot_port)
                ot_flow_bytes[flow_key] += pkt_len
                ot_flow_packets[flow_key] += 1
                if ts is not None:
                    if flow_key not in ot_flow_first:
                        ot_flow_first[flow_key] = ts
                    ot_flow_last[flow_key] = ts

            if dst_port in REMOTE_MGMT_PORTS or src_port in REMOTE_MGMT_PORTS:
                flow_key = (src_ip, dst_ip, proto, dst_port or src_port)
                remote_mgmt_bytes[flow_key] += pkt_len

            dns_layer = udp_layer.getlayer(DNS) if udp_layer is not None and DNS is not None else None
            if dns_layer is not None and getattr(dns_layer, "qr", 0) == 0:
                questions = dns_questions(dns_layer)
                qname = questions[0][0] if questions else None
                if qname:
                    dns_query_counts[src_ip] += 1
                    dns_unique_queries[src_ip].add(qname)
                    if len(qname) >= 50:
                        dns_long_queries[src_ip] += 1
                    dns_entropy_total_by_src[src_ip] += shannon_entropy(qname)
                    max_label = max(
                        (len(label) for label in qname.split(".") if label),
                        default=0,
                    )
                    if max_label > dns_max_label_by_src[src_ip]:
                        dns_max_label_by_src[src_ip] = max_label
        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{skipped_packets} packet(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    def _build_flow_list(
        counter_bytes: Counter[tuple[str, str, str, Optional[int]]],
        counter_packets: Counter[tuple[str, str, str, Optional[int]]],
        first_map: dict[tuple[str, str, str, Optional[int]], float],
        last_map: dict[tuple[str, str, str, Optional[int]], float],
        limit: int = 15,
    ) -> list[dict[str, object]]:
        rows: list[dict[str, object]] = []
        for (src, dst, proto, dst_port), bytes_sent in counter_bytes.most_common(limit):
            duration = 0.0
            if (src, dst, proto, dst_port) in last_map:
                duration = max(
                    0.0,
                    last_map.get((src, dst, proto, dst_port), 0.0)
                    - first_map.get((src, dst, proto, dst_port), 0.0),
                )
            rows.append(
                {
                    "src": src,
                    "dst": dst,
                    "proto": proto,
                    "dst_port": dst_port,
                    "bytes": bytes_sent,
                    "packets": counter_packets.get((src, dst, proto, dst_port), 0),
                    "duration_seconds": duration,
                    "in_bytes": inbound_flow_bytes.get((src, dst, proto, dst_port), 0),
                }
            )
        return rows

    outbound_flows = _build_flow_list(
        outbound_flow_bytes,
        outbound_flow_packets,
        outbound_flow_first,
        outbound_flow_last,
        limit=15,
    )
    internal_flows = _build_flow_list(
        internal_flow_bytes,
        internal_flow_packets,
        internal_flow_first,
        internal_flow_last,
        limit=15,
    )
    ot_flows = _build_flow_list(
        ot_flow_bytes,
        ot_flow_packets,
        ot_flow_first,
        ot_flow_last,
        limit=15,
    )

    for bucket in (outbound_flows, internal_flows, ot_flows):
        for item in bucket:
            packets_count = int(item.get("packets", 0) or 0)
            bytes_sent = int(item.get("bytes", 0) or 0)
            duration = float(item.get("duration_seconds", 0.0) or 0.0)
            item["avg_packet_bytes"] = (
                (bytes_sent / packets_count) if packets_count > 0 else 0.0
            )
            item["bytes_per_second"] = (bytes_sent / duration) if duration > 0 else 0.0

    def _busy(desc: str, func, *args, **kwargs):
        return run_with_busy_status(
            path, show_status, f"Exfil: {desc}", func, *args, **kwargs
        )

    http_summary = _busy(
        "HTTP", analyze_http, path, show_status=False, packets=packets, meta=meta
    )
    dns_summary = _busy(
        "DNS", analyze_dns, path, show_status=False, packets=packets, meta=meta
    )
    file_summary = _busy("Files", analyze_files, path, show_status=False)

    def _discover_http_post_exfil(
        post_payloads: list[dict[str, object]],
    ) -> list[dict[str, object]]:
        suspects: list[dict[str, object]] = []
        post_aggregates: dict[tuple[str, str, str], dict[str, object]] = {}
        suspicious_content_markers = (
            "octet-stream",
            "application/zip",
            "application/gzip",
            "x-zip",
            "application/x-7z",
            "application/x-rar",
            "multipart/form-data",
        )
        for item in post_payloads:
            src = str(item.get("src", "-"))
            dst = str(item.get("dst", "-"))
            host = str(item.get("host", "-"))
            uri = str(item.get("uri", "-"))
            content_type = str(item.get("content_type", "-"))
            try:
                size = int(item.get("bytes", 0))
            except Exception:
                size = 0
            packet_id = item.get("packet")
            sample = str(item.get("sample", "") or "").strip()
            agg_key = (src, dst, host)
            aggregate = post_aggregates.setdefault(
                agg_key,
                {
                    "bytes": 0,
                    "requests": 0,
                    "max_single": 0,
                    "sizes": [],
                    "uris": set(),
                    "content_types": set(),
                    "packets": set(),
                    "samples": [],
                },
            )
            aggregate["bytes"] = int(aggregate.get("bytes", 0)) + max(size, 0)
            aggregate["requests"] = int(aggregate.get("requests", 0)) + 1
            aggregate["max_single"] = max(int(aggregate.get("max_single", 0)), size)
            sizes = aggregate.get("sizes")
            if isinstance(sizes, list):
                sizes.append(max(size, 0))
            uris = aggregate.get("uris")
            if isinstance(uris, set):
                uris.add(uri)
            cts = aggregate.get("content_types")
            if isinstance(cts, set) and content_type and content_type != "-":
                cts.add(content_type)
            packets = aggregate.get("packets")
            if isinstance(packets, set) and isinstance(packet_id, int):
                packets.add(packet_id)
            samples = aggregate.get("samples")
            if isinstance(samples, list) and sample:
                if len(samples) < 3:
                    samples.append(sample[:120])
            if size >= 1_000_000:
                single_risk_score = 2
                single_reasons = [f"single_post_body={format_bytes_as_mb(size)}"]
                if content_type and any(
                    marker in content_type.lower()
                    for marker in suspicious_content_markers
                ):
                    single_risk_score += 1
                    single_reasons.append(f"content_type={content_type}")
                flagged = dict(item)
                flagged["mode"] = "single"
                flagged["requests"] = 1
                flagged["risk_score"] = single_risk_score
                flagged["risk_reasons"] = single_reasons
                flagged["packet_examples"] = (
                    str(packet_id) if isinstance(packet_id, int) else "-"
                )
                suspects.append(flagged)

        for (src, dst, host), aggregate in post_aggregates.items():
            total_post_bytes = int(aggregate.get("bytes", 0))
            request_count = int(aggregate.get("requests", 0))
            sizes = [
                float(v)
                for v in (aggregate.get("sizes") or [])
                if isinstance(v, (int, float))
            ]
            median_size = _median(sizes) if sizes else 0.0
            mad_size = _mad(sizes, median_size) if sizes else 0.0
            size_stability = 1.0
            if median_size > 0:
                size_stability = max(0.0, 1.0 - min(1.0, mad_size / median_size))

            risk_score = 0
            risk_reasons: list[str] = []
            if total_post_bytes >= 3_000_000:
                risk_score += 2
                risk_reasons.append(
                    f"aggregate_post_volume={format_bytes_as_mb(total_post_bytes)}"
                )
            if request_count >= 15 and total_post_bytes >= 1_500_000:
                risk_score += 1
                risk_reasons.append(f"high_request_count={request_count}")
            if size_stability >= 0.85 and request_count >= 10:
                risk_score += 1
                risk_reasons.append(f"stable_payload_sizes={size_stability:.2f}")

            content_types = sorted(
                str(value) for value in (aggregate.get("content_types") or set())
            )
            if any(
                any(marker in value.lower() for marker in suspicious_content_markers)
                for value in content_types
            ):
                risk_score += 1
                risk_reasons.append("suspicious_content_type")

            if risk_score >= 2:
                uris = sorted(str(uri) for uri in (aggregate.get("uris") or set()))
                packet_examples = sorted(
                    int(v)
                    for v in (aggregate.get("packets") or set())
                    if isinstance(v, int)
                )
                sample_values = [
                    str(v) for v in (aggregate.get("samples") or []) if str(v).strip()
                ]
                suspects.append(
                    {
                        "src": src,
                        "dst": dst,
                        "host": host,
                        "uri": ", ".join(uris[:3]) if uris else "-",
                        "bytes": total_post_bytes,
                        "content_type": ", ".join(content_types[:3])
                        if content_types
                        else "-",
                        "requests": request_count,
                        "mode": "aggregate",
                        "median_size": median_size,
                        "mad_size": mad_size,
                        "size_stability": size_stability,
                        "risk_score": risk_score,
                        "risk_reasons": risk_reasons,
                        "packet_examples": ",".join(str(v) for v in packet_examples[:5])
                        if packet_examples
                        else "-",
                        "sample": " | ".join(sample_values[:2])
                        if sample_values
                        else "-",
                    }
                )

        suspects.sort(
            key=lambda item: (
                int(item.get("risk_score", 0) or 0),
                int(item.get("bytes", 0) or 0),
                int(item.get("requests", 0) or 0),
            ),
            reverse=True,
        )
        return suspects

    http_post_suspects = _discover_http_post_exfil(http_summary.post_payloads)

    dns_tunnel_suspects: list[dict[str, object]] = []
    for src_ip, total in dns_query_counts.items():
        unique = len(dns_unique_queries.get(src_ip, set()))
        long_q = dns_long_queries.get(src_ip, 0)
        avg_entropy = dns_entropy_total_by_src.get(src_ip, 0.0) / max(total, 1)
        max_label = int(dns_max_label_by_src.get(src_ip, 0))
        if (
            total >= 20
            and unique / max(total, 1) >= 0.75
            and (long_q >= 8 or avg_entropy >= 3.6 or max_label >= 35)
        ):
            dns_tunnel_suspects.append(
                {
                    "src": src_ip,
                    "total": total,
                    "unique": unique,
                    "long": long_q,
                    "avg_entropy": round(avg_entropy, 2),
                    "max_label": max_label,
                }
            )

    file_artifacts: list[dict[str, object]] = []
    file_exfil_suspects: list[dict[str, object]] = []

    def _looks_like_extensionless_token(value: str) -> bool:
        candidate = str(value or "").strip()
        if not candidate or "." in candidate:
            return False
        return len(candidate) >= 24 and _EXTENSIONLESS_TOKEN_RE.fullmatch(candidate) is not None

    for art in getattr(file_summary, "artifacts", []) or []:
        name = getattr(art, "filename", None)
        size = getattr(art, "size_bytes", None)
        if name:
            file_artifacts.append(
                {
                    "filename": str(name),
                    "size": int(size) if isinstance(size, int) else None,
                    "note": getattr(art, "note", None),
                }
            )
        src_ip = getattr(art, "src_ip", None)
        dst_ip = getattr(art, "dst_ip", None)
        proto = str(getattr(art, "protocol", "") or "-")
        packet_index = getattr(art, "packet_index", None)
        size_val = int(size) if isinstance(size, int) else 0
        ext = ""
        if name and "." in str(name):
            ext = "." + str(name).lower().rsplit(".", 1)[-1]
        if src_ip and dst_ip:
            src_private = is_private_ip(str(src_ip))
            dst_public = is_public_ip(str(dst_ip))
            is_ot_proto = proto.upper() in {
                "ENIP",
                "S7",
                "MODBUS",
                "DNP3",
                "MMS",
                "IEC104",
                "OPC",
                "OPC UA",
                "BACNET",
            }
            is_file_proto = proto.upper() in {
                "HTTP",
                "HTTPS/SSL",
                "FTP",
                "TFTP",
                "SMB",
                "NFS",
                "SMTP",
                "IMAP",
                "POP3",
                "ENIP",
            }
            file_type = str(getattr(art, "file_type", "") or "")
            note = str(getattr(art, "note", "") or "")
            risk_score = 0
            risk_reasons: list[str] = []

            if size_val >= 500_000:
                risk_score += 1
                risk_reasons.append(f"size>={format_bytes_as_mb(500_000)}")
            if size_val >= 2_000_000:
                risk_score += 1
                risk_reasons.append(f"size>={format_bytes_as_mb(2_000_000)}")
            if dst_public:
                risk_score += 2
                risk_reasons.append("private_to_public")
            if ext and ext in SUSPICIOUS_EXFIL_EXTS:
                risk_score += 1
                risk_reasons.append(f"suspicious_ext={ext}")
            ctype = str(getattr(art, "content_type", "") or "").lower()
            if _looks_like_extensionless_token(str(name or "")) and ctype in {
                "application/octet-stream",
                "application/x-shockwave-flash",
            }:
                risk_score += 1
                risk_reasons.append("extensionless_high_entropy_filename")
            if file_type in SUSPICIOUS_FILE_TYPES:
                risk_score += 1
                risk_reasons.append(f"file_type={file_type}")
            if is_file_proto:
                risk_score += 1
                risk_reasons.append(f"file_proto={proto}")
            if "upload" in note.lower() or "post" in note.lower():
                risk_score += 1
                risk_reasons.append("upload_semantics")

            if (
                src_private
                and risk_score >= 3
                and (dst_public or is_ot_proto or is_file_proto)
            ):
                file_exfil_suspects.append(
                    {
                        "src": str(src_ip),
                        "dst": str(dst_ip),
                        "protocol": proto,
                        "filename": str(name) if name else "-",
                        "size": size_val,
                        "packet": packet_index,
                        "note": getattr(art, "note", None),
                        "file_type": getattr(art, "file_type", None),
                        "flagged_ext": ext if ext in SUSPICIOUS_EXFIL_EXTS else None,
                        "risk_score": risk_score,
                        "risk_reasons": risk_reasons,
                    }
                )

    file_exfil_suspects.sort(
        key=lambda item: (
            int(item.get("risk_score", 0) or 0),
            int(item.get("size", 0) or 0),
        ),
        reverse=True,
    )

    # Deterministic protocol check evidence for analysts and hunters.
    protocol_exfil_checks: dict[str, list[str]] = {
        "dns": [],
        "http_https": [],
        "icmp": [],
        "ftp": [],
        "smtp": [],
        "websockets": [],
        "ntp": [],
    }

    for item in dns_tunnel_suspects[:6]:
        protocol_exfil_checks["dns"].append(
            f"{item['src']} unique={item['unique']}/{item['total']} long={item['long']} entropy={item['avg_entropy']} max_label={item['max_label']}"
        )

    for item in http_post_suspects[:8]:
        risk_score = int(item.get("risk_score", 0) or 0)
        packet_examples = str(
            item.get("packet_examples", item.get("packet", "-")) or "-"
        )
        reason_values = item.get("risk_reasons", [])
        reason_text = (
            ",".join(str(v) for v in reason_values[:2])
            if isinstance(reason_values, list) and reason_values
            else "-"
        )
        protocol_exfil_checks["http_https"].append(
            f"POST {item.get('src')}->{item.get('dst')} host={item.get('host')} bytes={format_bytes_as_mb(int(item.get('bytes', 0) or 0))} req={item.get('requests', 1)} risk={risk_score} packets={packet_examples} why={reason_text}"
        )
    for flow in outbound_flows:
        dport = flow.get("dst_port")
        if (
            dport in {80, 443, 8080, 8443}
            and int(flow.get("bytes", 0) or 0) >= 2_000_000
        ):
            protocol_exfil_checks["http_https"].append(
                f"Flow {flow.get('src')}->{flow.get('dst')} TCP/{dport} bytes={format_bytes_as_mb(int(flow.get('bytes', 0) or 0))}"
            )
            if len(protocol_exfil_checks["http_https"]) >= 10:
                break

    if icmp_outbound_bytes >= 1_000_000 or icmp_large_payload_packets >= 10:
        protocol_exfil_checks["icmp"].append(
            f"Outbound ICMP bytes={format_bytes_as_mb(icmp_outbound_bytes)} packets={icmp_outbound_packets} large_payload_packets={icmp_large_payload_packets}"
        )
        for dst, bytes_sent in icmp_dst_counts.most_common(3):
            protocol_exfil_checks["icmp"].append(
                f"dst={dst} bytes={format_bytes_as_mb(bytes_sent)}"
            )

    ftp_bytes = sum(
        bytes_sent
        for (_proto, port), bytes_sent in outbound_port_bytes.items()
        if port in {20, 21, 989, 990, 2121}
    )
    if ftp_bytes >= 1_000_000:
        protocol_exfil_checks["ftp"].append(
            f"Outbound FTP-channel bytes={format_bytes_as_mb(ftp_bytes)}"
        )
    for item in file_exfil_suspects[:8]:
        if str(item.get("protocol", "")).upper() == "FTP":
            protocol_exfil_checks["ftp"].append(
                f"File {item.get('filename')} {item.get('src')}->{item.get('dst')} size={format_bytes_as_mb(int(item.get('size', 0) or 0))}"
            )

    smtp_bytes_check = sum(
        bytes_sent
        for (_proto, port), bytes_sent in outbound_port_bytes.items()
        if port in EMAIL_PORTS
    )
    if smtp_bytes_check >= 1_000_000:
        protocol_exfil_checks["smtp"].append(
            f"Outbound SMTP-channel bytes={format_bytes_as_mb(smtp_bytes_check)}"
        )
    for item in file_exfil_suspects[:8]:
        if str(item.get("protocol", "")).upper() in {"SMTP", "IMAP", "POP3"}:
            protocol_exfil_checks["smtp"].append(
                f"File {item.get('filename')} {item.get('src')}->{item.get('dst')} size={format_bytes_as_mb(int(item.get('size', 0) or 0))}"
            )

    for item in websocket_handshakes[:10]:
        protocol_exfil_checks["websockets"].append(
            f"Handshake {item.get('src')}->{item.get('dst')} TCP/{item.get('dst_port')} marker={item.get('marker')}"
        )
    for flow in outbound_flows:
        dport = flow.get("dst_port")
        if (
            dport in {80, 443}
            and int(flow.get("bytes", 0) or 0) >= 2_000_000
            and websocket_handshakes
        ):
            protocol_exfil_checks["websockets"].append(
                f"Potential WS data channel {flow.get('src')}->{flow.get('dst')} TCP/{dport} bytes={format_bytes_as_mb(int(flow.get('bytes', 0) or 0))}"
            )
            break

    if ntp_outbound_bytes >= 500_000 or ntp_outbound_packets >= 200:
        protocol_exfil_checks["ntp"].append(
            f"Outbound NTP bytes={format_bytes_as_mb(ntp_outbound_bytes)} packets={ntp_outbound_packets}"
        )
        for dst, bytes_sent in ntp_dst_counts.most_common(3):
            protocol_exfil_checks["ntp"].append(
                f"dst={dst} bytes={format_bytes_as_mb(bytes_sent)}"
            )

    exfil_signal_score = 0
    exfil_signal_reasons: list[str] = []

    def _add_signal(points: int, reason: str) -> None:
        nonlocal exfil_signal_score
        exfil_signal_score += points
        exfil_signal_reasons.append(reason)

    detections: list[dict[str, object]] = []
    if outbound_flows:
        top_flow = outbound_flows[0]
        if int(top_flow.get("bytes", 0)) >= 5_000_000:
            flow_proto = str(top_flow.get("proto", "IP"))
            flow_port = top_flow.get("dst_port")
            flow_port_text = (
                str(flow_port) if isinstance(flow_port, int) and flow_port > 0 else "-"
            )
            detections.append(
                {
                    "severity": "high",
                    "summary": "Large outbound data transfer",
                    "details": f"{top_flow.get('src')} -> {top_flow.get('dst')} ({flow_proto}/{flow_port_text}) sent {format_bytes_as_mb(int(top_flow.get('bytes', 0)))}",
                    "evidence": [
                        f"packets={int(top_flow.get('packets', 0))}",
                        f"duration={format_duration(float(top_flow.get('duration_seconds', 0.0)))}",
                        f"throughput={format_bytes_as_mb(int(top_flow.get('bytes_per_second', 0.0) * 60))}/min",
                    ],
                }
            )
            _add_signal(
                2,
                f"single_large_outbound_flow={format_bytes_as_mb(int(top_flow.get('bytes', 0)))}",
            )

    if total_bytes >= 2_000_000:
        outbound_ratio = outbound_bytes / max(total_bytes, 1)
        if outbound_ratio >= 0.60:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Outbound-heavy traffic profile",
                    "details": f"Outbound traffic is {outbound_ratio * 100:.1f}% of observed bytes ({format_bytes_as_mb(outbound_bytes)} / {format_bytes_as_mb(total_bytes)}).",
                }
            )
            _add_signal(1, f"outbound_ratio={outbound_ratio * 100:.1f}%")

    if external_dsts and outbound_bytes >= 3_000_000:
        top_dst, top_dst_bytes = external_dsts.most_common(1)[0]
        dst_share = top_dst_bytes / max(outbound_bytes, 1)
        if dst_share >= 0.70:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Exfiltration concentrated to single external destination",
                    "details": f"{top_dst} received {dst_share * 100:.1f}% of outbound bytes ({format_bytes_as_mb(top_dst_bytes)}).",
                }
            )
            _add_signal(1, f"single_external_dst_share={dst_share * 100:.1f}%")

    internal_candidates = []
    for flow in internal_flows:
        bytes_val = int(flow.get("bytes", 0) or 0)
        port_val = flow.get("dst_port")
        if bytes_val >= 10_000_000:
            internal_candidates.append(flow)
            continue
        if bytes_val >= 1_000_000 and (
            port_val in OT_PORTS
            or port_val in FILE_TRANSFER_PORTS
            or port_val in REMOTE_MGMT_PORTS
        ):
            internal_candidates.append(flow)
    if internal_candidates:
        detections.append(
            {
                "severity": "warning",
                "summary": "Large internal data transfers",
                "details": "; ".join(
                    f"{flow.get('src')}->{flow.get('dst')} {flow.get('proto')}/{flow.get('dst_port') or '-'} "
                    f"{format_bytes_as_mb(int(flow.get('bytes', 0) or 0))}"
                    for flow in internal_candidates[:6]
                ),
                "evidence": [
                    f"{flow.get('src')}->{flow.get('dst')} bytes={format_bytes_as_mb(int(flow.get('bytes', 0) or 0))} "
                    f"dur={format_duration(float(flow.get('duration_seconds', 0.0) or 0.0))}"
                    for flow in internal_candidates[:8]
                ],
            }
        )
        _add_signal(1, f"large_internal_transfers={len(internal_candidates)}")

    ot_candidates = [
        flow for flow in ot_flows if int(flow.get("bytes", 0) or 0) >= 1_000_000
    ]
    if ot_candidates:
        external_ot = [
            flow
            for flow in ot_candidates
            if is_public_ip(str(flow.get("src", "")))
            or is_public_ip(str(flow.get("dst", "")))
        ]
        severity = "critical" if external_ot else "warning"
        detections.append(
            {
                "severity": severity,
                "summary": "OT/ICS data movement on control ports",
                "details": "; ".join(
                    f"{flow.get('src')}->{flow.get('dst')} {flow.get('proto')}/{flow.get('dst_port') or '-'} "
                    f"{format_bytes_as_mb(int(flow.get('bytes', 0) or 0))}"
                    for flow in ot_candidates[:6]
                ),
                "evidence": [
                    f"{flow.get('src')}->{flow.get('dst')} bytes={format_bytes_as_mb(int(flow.get('bytes', 0) or 0))} "
                    f"dur={format_duration(float(flow.get('duration_seconds', 0.0) or 0.0))}"
                    for flow in ot_candidates[:8]
                ],
            }
        )
        _add_signal(
            2 if external_ot else 1, f"ot_port_data_movement={len(ot_candidates)}"
        )

    mgmt_suspects = [
        (src, dst, proto, port, bytes_sent)
        for (src, dst, proto, port), bytes_sent in remote_mgmt_bytes.most_common(8)
        if bytes_sent >= 1_000_000
    ]
    if mgmt_suspects:
        detections.append(
            {
                "severity": "warning",
                "summary": "High-volume transfers over management ports",
                "details": "; ".join(
                    f"{src}->{dst} {proto}/{port or '-'} {format_bytes_as_mb(bytes_sent)}"
                    for src, dst, proto, port, bytes_sent in mgmt_suspects[:6]
                ),
            }
        )
        _add_signal(1, f"mgmt_port_bulk_transfers={len(mgmt_suspects)}")

    if dns_tunnel_suspects:
        detections.append(
            {
                "severity": "high",
                "summary": "Possible DNS tunneling",
                "details": ", ".join(
                    f"{item['src']}({item['unique']}/{item['total']},H={item['avg_entropy']},L={item['max_label']})"
                    for item in dns_tunnel_suspects[:5]
                ),
                "evidence": [
                    f"{item['src']} unique_ratio={item['unique'] / max(item['total'], 1):.2f} long={item['long']} entropy={item['avg_entropy']} max_label={item['max_label']}"
                    for item in dns_tunnel_suspects[:8]
                ],
            }
        )
        _add_signal(2, f"dns_tunnel_indicators={len(dns_tunnel_suspects)}")

    if http_post_suspects:
        aggregate_count = sum(
            1
            for item in http_post_suspects
            if str(item.get("mode", "single")) == "aggregate"
        )
        largest_http_post = max(
            (int(item.get("bytes", 0) or 0) for item in http_post_suspects), default=0
        )
        highest_risk = max(
            (int(item.get("risk_score", 0) or 0) for item in http_post_suspects),
            default=0,
        )
        detections.append(
            {
                "severity": "warning",
                "summary": "Large HTTP POST payloads",
                "details": f"{len(http_post_suspects)} suspicious POST channel(s); {aggregate_count} cumulative high-volume stream(s); highest risk={highest_risk}.",
                "evidence": [
                    f"{item.get('src')}->{item.get('dst')} host={item.get('host')} bytes={format_bytes_as_mb(int(item.get('bytes', 0)))} requests={item.get('requests', 1)} mode={item.get('mode', 'single')} risk={int(item.get('risk_score', 0) or 0)} packets={item.get('packet_examples', item.get('packet', '-'))}"
                    for item in http_post_suspects[:8]
                ],
            }
        )
        _add_signal(
            2 if largest_http_post >= 5_000_000 else 1,
            f"http_post_channels={len(http_post_suspects)}",
        )

    if file_exfil_suspects:
        high_risk_files = [
            item
            for item in file_exfil_suspects
            if int(item.get("risk_score", 0) or 0) >= 5
        ]
        detections.append(
            {
                "severity": "warning",
                "summary": "Suspicious file transfer volume",
                "details": "; ".join(
                    f"{item.get('src')}->{item.get('dst')} {item.get('protocol')} {item.get('filename')} "
                    f"{format_bytes_as_mb(int(item.get('size', 0) or 0))}"
                    for item in file_exfil_suspects[:6]
                ),
                "evidence": [
                    f"pkt={item.get('packet', '-')}, {item.get('src')}->{item.get('dst')} "
                    f"{item.get('protocol')} size={format_bytes_as_mb(int(item.get('size', 0) or 0))} "
                    f"type={item.get('file_type') or '-'} risk={item.get('risk_score', 0)}"
                    for item in file_exfil_suspects[:8]
                ],
            }
        )
        _add_signal(
            2 if high_risk_files else 1,
            f"file_exfil_suspects={len(file_exfil_suspects)}",
        )

    common_outbound_ports = {
        20,
        21,
        22,
        25,
        53,
        80,
        110,
        123,
        143,
        443,
        465,
        587,
        993,
        995,
        3306,
        3389,
        5060,
        8080,
        8443,
    }
    uncommon_channels = [
        (proto, port, bytes_sent)
        for (proto, port), bytes_sent in outbound_port_bytes.items()
        if port not in common_outbound_ports and bytes_sent >= 1_000_000
    ]
    uncommon_channels.sort(key=lambda row: row[2], reverse=True)
    if uncommon_channels:
        detections.append(
            {
                "severity": "warning",
                "summary": "High-volume outbound traffic on uncommon ports",
                "details": ", ".join(
                    f"{proto}/{port}={format_bytes_as_mb(bytes_sent)}"
                    for proto, port, bytes_sent in uncommon_channels[:6]
                ),
            }
        )
        _add_signal(1, f"uncommon_high_volume_channels={len(uncommon_channels)}")

    txt_queries = int(dns_summary.type_counts.get("TXT", 0))
    if dns_summary.query_packets and txt_queries:
        txt_ratio = txt_queries / max(dns_summary.query_packets, 1)
        if txt_ratio >= 0.2 and txt_queries >= 20:
            protocol_exfil_checks["dns"].append(
                f"TXT ratio {txt_ratio * 100:.1f}% ({txt_queries}/{dns_summary.query_packets})"
            )
            detections.append(
                {
                    "severity": "warning",
                    "summary": "High DNS TXT query volume",
                    "details": f"TXT queries are {txt_ratio * 100:.1f}% of DNS requests ({txt_queries}/{dns_summary.query_packets}).",
                }
            )
            _add_signal(1, f"dns_txt_ratio={txt_ratio * 100:.1f}%")

    email_bytes = sum(
        bytes_sent
        for (_proto, port), bytes_sent in outbound_port_bytes.items()
        if port in EMAIL_PORTS
    )
    if email_bytes >= 2_000_000:
        detections.append(
            {
                "severity": "warning",
                "summary": "High-volume outbound email traffic",
                "details": f"Outbound email ports carried {format_bytes_as_mb(email_bytes)}.",
            }
        )
        _add_signal(1, f"high_volume_email={format_bytes_as_mb(email_bytes)}")

    if exfil_signal_score >= 3:
        if exfil_signal_score >= 7:
            verdict_severity = "high"
            verdict_text = "Yes - exfiltration activity is likely occurring."
        elif exfil_signal_score >= 5:
            verdict_severity = "warning"
            verdict_text = "Likely exfiltration activity observed with multiple corroborating indicators."
        else:
            verdict_severity = "warning"
            verdict_text = "Potential exfiltration activity observed; additional corroboration recommended."
        detections.insert(
            0,
            {
                "severity": verdict_severity,
                "summary": "Exfiltration verdict",
                "details": f"{verdict_text} Confidence score={exfil_signal_score} based on {len(exfil_signal_reasons)} signal(s).",
                "evidence": exfil_signal_reasons[:10],
                "confidence_score": exfil_signal_score,
            },
        )
    else:
        detections.insert(
            0,
            {
                "severity": "info",
                "summary": "Exfiltration verdict",
                "details": "No strong exfiltration signal from current heuristics.",
                "evidence": exfil_signal_reasons[:10],
                "confidence_score": exfil_signal_score,
                # An absence claim: -summarize keeps it only when every capture
                # makes it, never beside another capture's positive verdict.
                "absence": True,
            },
        )

    if dns_summary.qname_counts:
        top_dns = ", ".join(
            f"{host}({count})"
            for host, count in dns_summary.qname_counts.most_common(5)
        )
        detections.append(
            {
                "severity": "info",
                "summary": "Top DNS query hosts",
                "details": top_dns,
            }
        )

    deterministic_checks: dict[str, list[str]] = {
        "dns_tunnel_indicators": [],
        "http_post_exfil_channels": [],
        "ot_control_channel_exfil": [],
        "management_port_bulk_transfer": [],
        "uncommon_egress_channels": [],
        "internal_staging_then_external_exfil": [],
        "file_exfiltration_candidates": [],
        "stealth_low_rate_long_lived_egress": [],
    }

    for item in dns_tunnel_suspects[:12]:
        deterministic_checks["dns_tunnel_indicators"].append(
            f"{item['src']} unique={item['unique']}/{item['total']} long={item['long']} entropy={item['avg_entropy']} max_label={item['max_label']}"
        )

    for item in http_post_suspects[:12]:
        deterministic_checks["http_post_exfil_channels"].append(
            f"{item.get('src')}->{item.get('dst')} host={item.get('host')} uri={item.get('uri')} "
            f"bytes={format_bytes_as_mb(int(item.get('bytes', 0) or 0))} req={int(item.get('requests', 0) or 0)} "
            f"risk={int(item.get('risk_score', 0) or 0)} packets={item.get('packet_examples', item.get('packet', '-'))}"
        )

    for flow in ot_flows[:12]:
        src_text = str(flow.get("src", ""))
        dst_text = str(flow.get("dst", ""))
        if is_public_ip(src_text) or is_public_ip(dst_text):
            deterministic_checks["ot_control_channel_exfil"].append(
                f"{src_text}->{dst_text} {flow.get('proto')}/{flow.get('dst_port') or '-'} "
                f"bytes={format_bytes_as_mb(int(flow.get('bytes', 0) or 0))}"
            )

    for src, dst, proto, port, bytes_sent in mgmt_suspects[:12]:
        deterministic_checks["management_port_bulk_transfer"].append(
            f"{src}->{dst} {proto}/{port or '-'} bytes={format_bytes_as_mb(int(bytes_sent))}"
        )

    for proto, port, bytes_sent in uncommon_channels[:12]:
        deterministic_checks["uncommon_egress_channels"].append(
            f"{proto}/{port} bytes={format_bytes_as_mb(int(bytes_sent))}"
        )

    internal_by_src: dict[str, int] = defaultdict(int)
    for flow in internal_candidates:
        src_text = str(flow.get("src", ""))
        internal_by_src[src_text] += int(flow.get("bytes", 0) or 0)
    outbound_by_src: dict[str, int] = defaultdict(int)
    for flow in outbound_flows:
        src_text = str(flow.get("src", ""))
        outbound_by_src[src_text] += int(flow.get("bytes", 0) or 0)
    for src_text, internal_bytes in sorted(
        internal_by_src.items(), key=lambda row: row[1], reverse=True
    ):
        outbound_bytes_src = int(outbound_by_src.get(src_text, 0) or 0)
        if internal_bytes >= 5_000_000 and outbound_bytes_src >= 3_000_000:
            deterministic_checks["internal_staging_then_external_exfil"].append(
                f"{src_text} internal={format_bytes_as_mb(internal_bytes)} external={format_bytes_as_mb(outbound_bytes_src)}"
            )

    for item in file_exfil_suspects[:16]:
        deterministic_checks["file_exfiltration_candidates"].append(
            f"pkt={item.get('packet', '-')} {item.get('src')}->{item.get('dst')} {item.get('protocol')} "
            f"file={item.get('filename')} size={format_bytes_as_mb(int(item.get('size', 0) or 0))} "
            f"risk={int(item.get('risk_score', 0) or 0)}"
        )

    for flow in outbound_flows[:24]:
        duration_val = float(flow.get("duration_seconds", 0.0) or 0.0)
        bytes_val = int(flow.get("bytes", 0) or 0)
        rate_val = float(flow.get("bytes_per_second", 0.0) or 0.0)
        if duration_val >= 3600 and bytes_val >= 1_000_000 and 0 < rate_val <= 800:
            deterministic_checks["stealth_low_rate_long_lived_egress"].append(
                f"{flow.get('src')}->{flow.get('dst')} {flow.get('proto')}/{flow.get('dst_port') or '-'} "
                f"duration={format_duration(duration_val)} bytes={format_bytes_as_mb(bytes_val)} "
                f"rate={format_bytes_as_mb(int(rate_val * 60))}/min"
            )

    threat_hypotheses: list[dict[str, object]] = []
    if (
        deterministic_checks["dns_tunnel_indicators"]
        and deterministic_checks["http_post_exfil_channels"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Dual-channel exfiltration (DNS tunnel plus HTTP POST staging/exfil) likely in use",
                "confidence": "high",
                "evidence": len(deterministic_checks["dns_tunnel_indicators"])
                + len(deterministic_checks["http_post_exfil_channels"]),
            }
        )
    if (
        deterministic_checks["internal_staging_then_external_exfil"]
        and deterministic_checks["file_exfiltration_candidates"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Internal staging followed by external bulk transfer suggests collection-and-exfil workflow",
                "confidence": "high",
                "evidence": len(
                    deterministic_checks["internal_staging_then_external_exfil"]
                )
                + len(deterministic_checks["file_exfiltration_candidates"]),
            }
        )
    if deterministic_checks["ot_control_channel_exfil"]:
        threat_hypotheses.append(
            {
                "hypothesis": "OT/ICS control-channel data movement to public space may indicate process-intelligence leakage",
                "confidence": "high",
                "evidence": len(deterministic_checks["ot_control_channel_exfil"]),
            }
        )
    if (
        deterministic_checks["stealth_low_rate_long_lived_egress"]
        and deterministic_checks["uncommon_egress_channels"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Low-and-slow egress over uncommon channels is consistent with covert exfiltration",
                "confidence": "medium",
                "evidence": len(
                    deterministic_checks["stealth_low_rate_long_lived_egress"]
                )
                + len(deterministic_checks["uncommon_egress_channels"]),
            }
        )

    benign_context: list[str] = []
    if not deterministic_checks["dns_tunnel_indicators"]:
        benign_context.append(
            "No high-confidence DNS tunneling indicator crossed threshold"
        )
    if not deterministic_checks["http_post_exfil_channels"]:
        benign_context.append(
            "No strong high-volume HTTP POST exfil channel identified"
        )
    if not deterministic_checks["ot_control_channel_exfil"]:
        benign_context.append(
            "No public-facing OT/ICS control-port exfil flow observed"
        )
    if not deterministic_checks["stealth_low_rate_long_lived_egress"]:
        benign_context.append(
            "No sustained low-rate long-lived egress pattern was reconstructed"
        )

    artifacts: list[str] = []
    for dst, bytes_sent in external_dsts.most_common(5):
        artifacts.append(f"External dst: {dst} ({format_bytes_as_mb(bytes_sent)})")
    for (proto, port), bytes_sent in outbound_port_bytes.most_common(5):
        artifacts.append(
            f"Outbound channel: {proto}/{port} ({format_bytes_as_mb(bytes_sent)})"
        )
    for host, count in http_summary.host_counts.most_common(5):
        artifacts.append(f"HTTP host: {host} ({count})")
    for item in dns_tunnel_suspects[:5]:
        artifacts.append(
            f"DNS suspect: {item['src']} unique={item['unique']}/{item['total']} entropy={item['avg_entropy']}"
        )
    for flow in ot_flows[:3]:
        artifacts.append(
            f"OT flow: {flow.get('src')}->{flow.get('dst')} {flow.get('proto')}/{flow.get('dst_port') or '-'} ({format_bytes_as_mb(int(flow.get('bytes', 0) or 0))})"
        )
    for item in file_exfil_suspects[:3]:
        artifacts.append(
            f"File transfer: {item.get('src')}->{item.get('dst')} {item.get('protocol')} {item.get('filename')} ({format_bytes_as_mb(int(item.get('size', 0) or 0))})"
        )

    return ExfilSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        outbound_bytes=outbound_bytes,
        outbound_flows=outbound_flows,
        internal_flows=internal_flows,
        ot_flows=ot_flows,
        top_external_dsts=external_dsts,
        dns_tunnel_suspects=dns_tunnel_suspects,
        http_post_suspects=http_post_suspects,
        file_artifacts=file_artifacts,
        file_exfil_suspects=file_exfil_suspects,
        protocol_exfil_checks=protocol_exfil_checks,
        deterministic_checks=deterministic_checks,
        threat_hypotheses=threat_hypotheses,
        benign_context=benign_context,
        detections=detections,
        artifacts=artifacts,
        errors=errors + http_summary.errors + dns_summary.errors + file_summary.errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
