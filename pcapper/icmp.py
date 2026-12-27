from __future__ import annotations

from .textscan import SuffixedRun
from .utils import is_private_ip as _is_private_ip, packet_length
from .utils import is_public_ip as _is_public_ip
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import memoize_analysis, ranked_slice, safe_float, shannon_entropy

try:
    from scapy.layers.inet import ICMP, IP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    ICMP = None  # type: ignore
    IPv6 = None  # type: ignore

_IP_PROTO_ICMP = 1
_IPV6_NH_ICMPV6 = 58

# Filenames worth surfacing from an ICMP payload (covert-channel carriers and
# staged tooling). Compiled once; this runs inside the per-packet loop.
_PAYLOAD_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|jpg|jpeg|png|gif|bmp|tiff)",
    re.IGNORECASE,
)


def _icmpv6_layer(ip6_layer: object) -> object | None:
    """The ICMPv6 message under an IPv6 header, skipping extension headers.

    scapy models each ICMPv6 message type as its own class; they all carry
    ``type``/``code``, which is all this analyzer reads, so the class does
    not matter — only that it is an ICMPv6 message.
    """
    layer = getattr(ip6_layer, "payload", None)
    while layer is not None:
        name = type(layer).__name__
        if name.startswith("ICMPv6"):
            return layer
        if not name.startswith("IPv6ExtHdr"):
            return None
        layer = getattr(layer, "payload", None)
    return None


def _lite_not_icmp(record: LitePacket) -> bool:
    """True when the record holds no ICMP/ICMPv6 message, read from its
    headers: an IPv4 header whose protocol is not ICMP, an IPv6 one whose
    next header is TCP, UDP or none, ARP, or a non-IP frame -- each read to
    its end, with no IP/IPv6 layer scapy could dissect below it. ICMP,
    ICMPv6 and what the parser cannot read are dissected."""
    l3 = record.headers()[1]
    if l3 is UNSUPPORTED or record.lite_l4() is UNSUPPORTED:
        return False
    if l3 is None or l3[0] == 1:
        return True
    if l3[0] == 4:
        return record.original[l3[1] - 3] != _IP_PROTO_ICMP
    return record.original[l3[1] - 2] != _IPV6_NH_ICMPV6


def _preview_text(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data)


@dataclass(frozen=True)
class IcmpSummary:
    path: Path
    total_packets: int
    total_bytes: int
    ipv4_packets: int
    ipv6_packets: int
    type_counts: Counter[str]
    code_counts: Counter[str]
    src_ip_counts: Counter[str]
    dst_ip_counts: Counter[str]
    src_ips: set[str]
    dst_ips: set[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    avg_payload_bytes: float
    max_payload_bytes: int
    payload_size_variants: int
    payload_summaries: list[dict[str, object]]
    detections: list[dict[str, str]]
    conversations: list[dict[str, object]]
    sessions: list[dict[str, object]]
    request_counts: Counter[str]
    response_counts: Counter[str]
    artifacts: list[str]
    observed_users: Counter[str]
    files_discovered: list[str]
    errors: list[str]
    analyst_verdict: str = ""
    analyst_confidence: str = "low"
    analyst_reasons: list[str] = field(default_factory=list)
    deterministic_checks: dict[str, list[str]] = field(default_factory=dict)
    asymmetry_profiles: list[dict[str, object]] = field(default_factory=list)
    recon_profiles: list[dict[str, object]] = field(default_factory=list)
    control_plane_profiles: list[dict[str, object]] = field(default_factory=list)
    fragmentation_profiles: list[dict[str, object]] = field(default_factory=list)
    cadence_profiles: list[dict[str, object]] = field(default_factory=list)
    tunneling_profiles: list[dict[str, object]] = field(default_factory=list)
    zone_profiles: list[dict[str, object]] = field(default_factory=list)
    ot_boundary_profiles: list[dict[str, object]] = field(default_factory=list)
    role_drift_profiles: list[dict[str, object]] = field(default_factory=list)
    corroborated_findings: list[dict[str, object]] = field(default_factory=list)
    false_positive_context: list[str] = field(default_factory=list)
    payload_digests: int = 0  # distinct payloads (payload_summaries keeps the top and the bottom 10)


def _build_icmp_enrichment(
    *,
    total_packets: int,
    duration_seconds: Optional[float],
    type_counts: Counter[str],
    src_ip_counts: Counter[str],
    dst_ip_counts: Counter[str],
    conversations: list[dict[str, object]],
    sessions: list[dict[str, object]],
    payload_summaries: list[dict[str, object]],
    detections: list[dict[str, str]],
) -> dict[str, object]:
    """Derive ICMP triage signals (deterministic checks + analyst verdict) from
    the detections. Drives the verdict-first output and risk matrix so an ICMP
    sweep / tunnel / flood is surfaced as a triage call, not just a raw stat dump.
    """
    _ = (total_packets, type_counts, src_ip_counts, conversations, payload_summaries)
    checks: dict[str, list[str]] = defaultdict(list)

    # Map each detection to a deterministic-check category by intent.
    for det in detections:
        sev = str(det.get("severity", "info")).lower()
        if sev == "info":
            continue
        summary_text = str(det.get("summary", ""))
        dtype = str(det.get("type", "")).lower()
        blob = f"{dtype} {summary_text}".lower()
        evidence = summary_text or dtype
        if "sweep" in blob or "without replies" in blob or "unreachable volume" in blob:
            checks["icmp_recon_sweep_behavior"].append(evidence)
        if any(
            tok in blob
            for tok in ("tunnel", "covert", "high-entropy", "large icmp", "payload variab", "payload anomal", "large icmp payload")
        ):
            checks["icmp_tunneling_signal"].append(evidence)
        if "redirect" in blob or "router advert" in blob or "control-plane" in blob:
            checks["icmp_control_plane_abuse"].append(evidence)
        if "flood" in blob or "high icmp rate" in blob:
            checks["icmp_recon_sweep_behavior"].append(evidence)

    # ICMP crossing the internet boundary: echo/redirect/timestamp/etc. to or
    # from a PUBLIC IP is unusual for internal hosts and is the egress path for
    # ICMP covert channels / C2 and external host-discovery. Surface the
    # external peers and volume explicitly (the detection-text checks above do
    # not capture this).
    boundary_pairs: list[tuple[str, str, int]] = []
    for conv in conversations:
        src = str(conv.get("src", "") or "")
        dst = str(conv.get("dst", "") or "")
        if not src or not dst:
            continue
        # A genuine internet-boundary crossing is internal(private) <-> public;
        # public<->public transit is not this host's exposure.
        crosses = (_is_public_ip(src) and _is_private_ip(dst)) or (
            _is_public_ip(dst) and _is_private_ip(src)
        )
        if crosses:
            pkts = int(conv.get("packets", 0) or 0) or (
                int(conv.get("requests", 0) or 0) + int(conv.get("replies", 0) or 0)
            )
            boundary_pairs.append((src, dst, pkts))
    for src, dst, pkts in sorted(
        boundary_pairs, key=lambda row: row[2], reverse=True
    )[:8]:
        checks["icmp_zone_boundary_exposure"].append(
            f"{src} <-> {dst} ({pkts} ICMP pkts crossing the internet boundary)"
        )

    # Verdict: synthesize the categories into a triage call. Covert-channel /
    # exfil (tunneling) and control-plane abuse (ICMP redirect = MITM) are the
    # high-consequence findings; recon sweeps are leads; floods are availability.
    score = 0
    reasons: list[str] = []
    for det in detections:
        sev = str(det.get("severity", "info")).lower()
        score += {"critical": 3, "high": 2, "warning": 1}.get(sev, 0)
    if checks.get("icmp_tunneling_signal"):
        score += 2
        reasons.append(
            "ICMP covert-channel / tunneling indicators (possible C2 or exfiltration over ICMP)"
        )
    if checks.get("icmp_control_plane_abuse"):
        score += 2
        reasons.append("ICMP control-plane abuse (e.g. Redirect — possible MITM)")
    if checks.get("icmp_recon_sweep_behavior"):
        score += 1
        reasons.append("ICMP reconnaissance / host-discovery sweep observed")
    high_ct = sum(
        1 for d in detections if str(d.get("severity", "")).lower() in {"high", "critical"}
    )
    if high_ct:
        reasons.append(f"High-severity ICMP detections: {high_ct}")

    if score >= 6:
        verdict = "YES - high-confidence malicious ICMP activity (covert channel / control-plane abuse) is present."
        confidence = "high"
    elif score >= 4:
        verdict = "LIKELY - suspicious ICMP activity with covert-channel or abuse indicators is present."
        confidence = "medium"
    elif score >= 2:
        verdict = "POSSIBLE - notable ICMP behavior (recon/large-payload) observed; corroboration recommended."
        confidence = "low"
    elif score >= 1:
        verdict = "LOW SIGNAL - minor ICMP anomalies present but not strongly corroborated."
        confidence = "low"
    else:
        verdict = ""
        confidence = "low"
    if not reasons and verdict:
        reasons.append("ICMP anomaly heuristics crossed threshold")

    return {
        "analyst_verdict": verdict,
        "analyst_confidence": confidence,
        "analyst_reasons": reasons,
        "deterministic_checks": {k: list(dict.fromkeys(v)) for k, v in checks.items()},
    }

def _empty_summary(path: Path, errors: list[str]) -> IcmpSummary:
    return IcmpSummary(
        path=path,
        total_packets=0,
        total_bytes=0,
        ipv4_packets=0,
        ipv6_packets=0,
        type_counts=Counter(),
        code_counts=Counter(),
        src_ip_counts=Counter(),
        dst_ip_counts=Counter(),
        src_ips=set(),
        dst_ips=set(),
        first_seen=None,
        last_seen=None,
        duration_seconds=None,
        avg_payload_bytes=0.0,
        max_payload_bytes=0,
        payload_size_variants=0,
        payload_summaries=[],
        detections=[],
        conversations=[],
        sessions=[],
        request_counts=Counter(),
        response_counts=Counter(),
        artifacts=[],
        observed_users=Counter(),
        files_discovered=[],
        errors=errors,
    )


@memoize_analysis
def analyze_icmp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> IcmpSummary:
    errors: list[str] = []
    if IP is None and IPv6 is None:
        return _empty_summary(
            path, ["Scapy IP layers unavailable; install scapy for ICMP analysis."]
        )

    total_packets = 0
    total_bytes = 0
    ipv4_packets = 0
    ipv6_packets = 0
    type_counts: Counter[str] = Counter()
    code_counts: Counter[str] = Counter()
    src_ip_counts: Counter[str] = Counter()
    dst_ip_counts: Counter[str] = Counter()
    src_ips: set[str] = set()
    dst_ips: set[str] = set()
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    payload_total = 0
    payload_max = 0
    payload_sizes: Counter[int] = Counter()
    payload_counts: Counter[str] = Counter()
    payload_meta: dict[str, dict[str, object]] = {}
    conversations: dict[tuple[str, str, str], dict[str, object]] = {}
    sessions: dict[tuple[str, str, int], dict[str, object]] = {}
    request_counts: Counter[str] = Counter()
    response_counts: Counter[str] = Counter()
    artifacts: set[str] = set()
    files_discovered: set[str] = set()
    observed_users: Counter[str] = Counter()

    for pkt in iter_packets(
        path, packets=packets, meta=meta, show_status=show_status, lite=True
    ):
        if type(pkt) is LitePacket:
            # Only ICMP/ICMPv6 records are read; the rest are told apart by
            # their protocol fields and never dissected.
            if _lite_not_icmp(pkt):
                continue
            pkt = pkt.materialize()
        src: Optional[str] = None
        dst: Optional[str] = None
        ts = safe_float(getattr(pkt, "time", None))

        # Cheap test first: the IP protocol / IPv6 next-header field says
        # whether this is ICMP at all. Only then walk to the ICMP layer.
        # The old code ran up to seven getlayer() walks per packet before
        # this test, on every non-ICMP packet in the capture.
        ip_layer = pkt.getlayer(IP) if IP is not None else None  # type: ignore[arg-type]
        ip6_layer = None
        is_icmpv4 = ip_layer is not None and getattr(ip_layer, "proto", None) == _IP_PROTO_ICMP
        if not is_icmpv4:
            ip6_layer = pkt.getlayer(IPv6) if IPv6 is not None else None  # type: ignore[arg-type]
        icmp6_layer = _icmpv6_layer(ip6_layer) if ip6_layer is not None else None
        is_icmpv6 = ip6_layer is not None and (
            getattr(ip6_layer, "nh", None) == _IPV6_NH_ICMPV6
            or icmp6_layer is not None
        )
        if not is_icmpv4 and not is_icmpv6:
            continue

        total_packets += 1
        pkt_len = packet_length(pkt)
        total_bytes += pkt_len

        if is_icmpv4:
            ipv4_packets += 1
            icmp_layer = ip_layer.getlayer(ICMP) if ICMP is not None else None
            try:
                if icmp_layer is not None:
                    payload_bytes = bytes(icmp_layer.payload)
                else:
                    # Header present but scapy did not dissect an ICMP layer
                    # (truncated capture): read type/code from the bytes.
                    payload_bytes = bytes(ip_layer.payload)
                payload_len = len(payload_bytes)
            except Exception:
                payload_bytes = b""
                payload_len = 0
            if icmp_layer is not None:
                icmp_type = getattr(icmp_layer, "type", None)
                icmp_code = getattr(icmp_layer, "code", None)
            else:
                icmp_type = payload_bytes[0] if len(payload_bytes) >= 1 else None
                icmp_code = payload_bytes[1] if len(payload_bytes) >= 2 else None
            if icmp_type is not None:
                type_counts[f"icmpv4:{icmp_type}"] += 1
                if icmp_type == 8:
                    request_counts["ICMPv4 Echo"] += 1
                elif icmp_type == 0:
                    response_counts["ICMPv4 Echo Reply"] += 1
                elif icmp_type == 3:
                    response_counts["ICMPv4 Destination Unreachable"] += 1
                elif icmp_type == 11:
                    response_counts["ICMPv4 Time Exceeded"] += 1
            if icmp_code is not None:
                code_counts[f"icmpv4:{icmp_type}:{icmp_code}"] += 1
            if ip_layer is not None:
                if getattr(ip_layer, "src", None):
                    src = str(ip_layer.src)
                    src_ips.add(src)
                    src_ip_counts[src] += 1
                if getattr(ip_layer, "dst", None):
                    dst = str(ip_layer.dst)
                    dst_ips.add(dst)
                    dst_ip_counts[dst] += 1

            if icmp_type in (0, 8):
                icmp_id = getattr(icmp_layer, "id", None)
                if icmp_id is not None and src and dst:
                    session_src, session_dst = (
                        (src, dst) if icmp_type == 8 else (dst, src)
                    )
                    sess_key = (session_src, session_dst, int(icmp_id))
                    sess = sessions.setdefault(
                        sess_key,
                        {
                            "src": session_src,
                            "dst": session_dst,
                            "id": int(icmp_id),
                            "requests": 0,
                            "replies": 0,
                            "first_seen": None,
                            "last_seen": None,
                            "packets": 0,
                        },
                    )
                    sess["packets"] += 1
                    if icmp_type == 8:
                        sess["requests"] += 1
                    else:
                        sess["replies"] += 1
                    if ts is not None:
                        if sess["first_seen"] is None or ts < sess["first_seen"]:
                            sess["first_seen"] = ts
                        if sess["last_seen"] is None or ts > sess["last_seen"]:
                            sess["last_seen"] = ts

        if is_icmpv6:
            ipv6_packets += 1
            try:
                payload_bytes = bytes(
                    icmp6_layer.payload if icmp6_layer is not None else ip6_layer.payload
                )
                payload_len = len(payload_bytes)
            except Exception:
                payload_bytes = b""
                payload_len = 0
            icmp6_type = getattr(icmp6_layer, "type", None) if icmp6_layer is not None else None
            icmp6_code = getattr(icmp6_layer, "code", None) if icmp6_layer is not None else None
            if icmp6_type is None:
                # Header says ICMPv6 but no message layer was dissected:
                # type/code are the first two bytes after the IPv6 header.
                try:
                    raw_bytes = bytes(ip6_layer.payload)
                    icmp6_type = raw_bytes[0] if len(raw_bytes) >= 1 else None
                    icmp6_code = raw_bytes[1] if len(raw_bytes) >= 2 else None
                    payload_bytes = raw_bytes
                    payload_len = len(raw_bytes)
                except Exception:
                    pass
            if icmp6_type is not None:
                type_counts[f"icmpv6:{icmp6_type}"] += 1
                if icmp6_type == 128:
                    request_counts["ICMPv6 Echo"] += 1
                elif icmp6_type == 129:
                    response_counts["ICMPv6 Echo Reply"] += 1
                elif icmp6_type == 1:
                    response_counts["ICMPv6 Destination Unreachable"] += 1
                elif icmp6_type == 3:
                    response_counts["ICMPv6 Time Exceeded"] += 1
            if icmp6_code is not None:
                code_counts[f"icmpv6:{icmp6_type}:{icmp6_code}"] += 1
            if ip6_layer is not None:
                if getattr(ip6_layer, "src", None):
                    src = str(ip6_layer.src)
                    src_ips.add(src)
                    src_ip_counts[src] += 1
                if getattr(ip6_layer, "dst", None):
                    dst = str(ip6_layer.dst)
                    dst_ips.add(dst)
                    dst_ip_counts[dst] += 1

            if icmp6_type in (128, 129):
                icmp_id = (
                    getattr(icmp6_layer, "id", None)
                    if icmp6_layer is not None
                    else None
                )
                if icmp_id is not None and src and dst:
                    session_src, session_dst = (
                        (src, dst) if icmp6_type == 128 else (dst, src)
                    )
                    sess_key = (session_src, session_dst, int(icmp_id))
                    sess = sessions.setdefault(
                        sess_key,
                        {
                            "src": session_src,
                            "dst": session_dst,
                            "id": int(icmp_id),
                            "requests": 0,
                            "replies": 0,
                            "first_seen": None,
                            "last_seen": None,
                            "packets": 0,
                        },
                    )
                    sess["packets"] += 1
                    if icmp6_type == 128:
                        sess["requests"] += 1
                    else:
                        sess["replies"] += 1
                    if ts is not None:
                        if sess["first_seen"] is None or ts < sess["first_seen"]:
                            sess["first_seen"] = ts
                        if sess["last_seen"] is None or ts > sess["last_seen"]:
                            sess["last_seen"] = ts

        payload_total += payload_len
        payload_max = max(payload_max, payload_len)
        payload_sizes[payload_len] += 1

        if payload_len > 0:
            digest = payload_bytes[:64].hex()
            payload_counts[digest] += 1
            entry = payload_meta.setdefault(
                digest,
                {
                    "size": payload_len,
                    "sources": Counter(),
                    "destinations": Counter(),
                    "samples": payload_bytes[:64],
                },
            )
            if src:
                entry["sources"][src] += 1  # type: ignore[index]
            if dst:
                entry["destinations"][dst] += 1  # type: ignore[index]

            # Artifact extraction
            try:
                text = "".join(
                    chr(b) if 32 <= b <= 126 else " " for b in payload_bytes[:128]
                )
                for token in text.split():
                    if len(token) >= 4:
                        artifacts.add(token)
                        if token.lower().startswith(
                            ("user=", "username=", "login=")
                        ):
                            observed_users[token] += 1
                for name in _PAYLOAD_FILENAME_RE.findall(text):
                    files_discovered.add(name)
            except Exception:
                pass

        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts

        if src and dst:
            convo_key = (src, dst, "icmpv4" if is_icmpv4 else "icmpv6")
            convo = conversations.setdefault(
                convo_key,
                {
                    "src": src,
                    "dst": dst,
                    "protocol": "icmpv4" if is_icmpv4 else "icmpv6",
                    "packets": 0,
                    "bytes": 0,
                    "first_seen": None,
                    "last_seen": None,
                },
            )
            convo["packets"] += 1
            convo["bytes"] += pkt_len
            if ts is not None:
                if convo["first_seen"] is None or ts < convo["first_seen"]:
                    convo["first_seen"] = ts
                if convo["last_seen"] is None or ts > convo["last_seen"]:
                    convo["last_seen"] = ts

    detections: list[dict[str, str]] = []
    duration_seconds: Optional[float] = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    avg_payload = (payload_total / total_packets) if total_packets else 0.0
    payload_variants = len(payload_sizes)
    payload_summaries: list[dict[str, object]] = []

    for digest, count in ranked_slice(payload_counts.most_common(), 200):
        meta = payload_meta.get(digest, {})
        sample_bytes = meta.get("samples", b"")
        if isinstance(sample_bytes, bytearray):
            sample_bytes = bytes(sample_bytes)
        if not isinstance(sample_bytes, (bytes, bytearray)):
            sample_bytes = b""

        size = int(meta.get("size", 0))
        sources = meta.get("sources", Counter())
        destinations = meta.get("destinations", Counter())
        top_src = sources.most_common(3) if isinstance(sources, Counter) else []
        top_dst = (
            destinations.most_common(3) if isinstance(destinations, Counter) else []
        )

        payload_summaries.append(
            {
                "payload_hex": bytes(sample_bytes).hex(),
                "payload_preview": _preview_text(bytes(sample_bytes)[:64]),
                "count": count,
                "size": size,
                "entropy": shannon_entropy(bytes(sample_bytes)),
                "top_sources": top_src,
                "top_destinations": top_dst,
            }
        )

    if total_packets == 0:
        detections.append(
            {
                "type": "no_icmp",
                "severity": "info",
                "summary": "No ICMP traffic detected",
                "details": "ICMP/ICMPv6 not observed in capture.",
                "absence": True,
            }
        )
    else:
        # A flood is a *sustained* high rate; guard against tiny/short captures
        # where dividing by a near-zero duration yields a meaningless pkt/s.
        if duration_seconds and duration_seconds >= 1.0 and total_packets >= 500:
            pps = total_packets / duration_seconds
            if pps > 5000:
                detections.append(
                    {
                        "type": "icmp_flood",
                        "severity": "critical",
                        "summary": f"ICMP flood suspected ({pps:.1f} pkt/s)",
                        "details": "High ICMP packet rate suggests DoS/DDoS or test traffic.",
                        "packet_count": total_packets,
                        "unique_sources": len(src_ip_counts),
                        "unique_destinations": len(dst_ip_counts),
                        "top_sources": src_ip_counts.most_common(3),
                        "top_destinations": dst_ip_counts.most_common(3),
                    }
                )
            elif pps > 1000:
                detections.append(
                    {
                        "type": "icmp_high_rate",
                        "severity": "warning",
                        "summary": f"High ICMP rate observed ({pps:.1f} pkt/s)",
                        "details": "Investigate bursty ICMP activity for flooding or scanning.",
                        "packet_count": total_packets,
                        "unique_sources": len(src_ip_counts),
                        "unique_destinations": len(dst_ip_counts),
                        "top_sources": src_ip_counts.most_common(3),
                        "top_destinations": dst_ip_counts.most_common(3),
                    }
                )

        # Destination Unreachable is type 3 in ICMPv4 and type 1 in ICMPv6.
        # Match exact keys -- a suffix test on ":3"/":1" wrongly folds in
        # ICMPv6 Time Exceeded (type 3) and any other protocol code 1/3.
        unreachable_count = type_counts.get("icmpv4:3", 0) + type_counts.get(
            "icmpv6:1", 0
        )
        if unreachable_count > 1000:
            detections.append(
                {
                    "type": "icmp_unreachable_volume",
                    "severity": "warning",
                    "summary": f"High ICMP unreachable volume ({unreachable_count} packets)",
                    "details": "Potential scanning, routing issues, or blocked services.",
                    "packet_count": unreachable_count,
                    "unique_sources": len(src_ip_counts),
                    "unique_destinations": len(dst_ip_counts),
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        echo_request = type_counts.get("icmpv4:8", 0) + type_counts.get("icmpv6:128", 0)
        echo_reply = type_counts.get("icmpv4:0", 0) + type_counts.get("icmpv6:129", 0)
        if echo_request > 0 and echo_reply == 0:
            detections.append(
                {
                    "type": "icmp_echo_no_reply",
                    "severity": "info",
                    "summary": "ICMP echo requests observed without replies",
                    "details": "Potential filtering or one-way traffic capture.",
                    "packet_count": echo_request,
                    "unique_sources": len(src_ip_counts),
                    "unique_destinations": len(dst_ip_counts),
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        if payload_variants > 20 and avg_payload > 100:
            detections.append(
                {
                    "type": "icmp_tunneling_suspected",
                    "severity": "warning",
                    "summary": "ICMP payload variability suggests tunneling",
                    "details": f"Observed {payload_variants} payload sizes with avg {avg_payload:.1f} bytes.",
                    "packet_count": total_packets,
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        if payload_max >= 1400:
            detections.append(
                {
                    "type": "icmp_large_payload",
                    "severity": "warning",
                    "summary": "Large ICMP payloads observed",
                    "details": f"Max payload size {payload_max} bytes.",
                    "packet_count": total_packets,
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        high_entropy_payloads = [
            p for p in payload_summaries if p.get("entropy", 0) >= 7.0
        ]
        if high_entropy_payloads:
            detections.append(
                {
                    "type": "icmp_high_entropy",
                    "severity": "warning",
                    "summary": "High-entropy ICMP payloads detected",
                    "details": f"{len(high_entropy_payloads)} payload(s) show high entropy (possible covert/exfil).",
                }
            )

        if echo_request > 200 and avg_payload > 200:
            detections.append(
                {
                    "type": "icmp_tunnel_indicator",
                    "severity": "warning",
                    "summary": "Possible ICMP tunneling behavior",
                    "details": f"High echo volume with elevated payload size (avg {avg_payload:.1f} bytes).",
                    "packet_count": echo_request,
                    "unique_sources": len(src_ip_counts),
                    "unique_destinations": len(dst_ip_counts),
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        if payload_max > 1000 or payload_variants > 60:
            detections.append(
                {
                    "type": "icmp_payload_anomaly",
                    "severity": "warning",
                    "summary": "ICMP payload anomalies observed",
                    "details": "Large or highly variable payload sizes can indicate covert channels.",
                    "packet_count": total_packets,
                    "unique_sources": len(src_ip_counts),
                    "unique_destinations": len(dst_ip_counts),
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

        if src_ip_counts:
            top_src, top_src_count = src_ip_counts.most_common(1)[0]
            unique_dsts = len(dst_ip_counts)
            if unique_dsts > 50 and top_src_count > 50:
                detections.append(
                    {
                        "type": "icmp_sweep",
                        "severity": "warning",
                        "summary": "Potential ICMP sweep detected",
                        "details": f"Source {top_src} contacted {unique_dsts} unique destinations.",
                        "packet_count": top_src_count,
                        "unique_sources": len(src_ip_counts),
                        "unique_destinations": unique_dsts,
                        "top_sources": src_ip_counts.most_common(3),
                        "top_destinations": dst_ip_counts.most_common(3),
                    }
                )

        if dst_ip_counts:
            top_dst, top_dst_count = dst_ip_counts.most_common(1)[0]
            if (
                total_packets > 0
                and (top_dst_count / total_packets) > 0.7
                and top_dst_count > 500
            ):
                detections.append(
                    {
                        "type": "icmp_targeted_flood",
                        "severity": "warning",
                        "summary": "ICMP traffic concentrated on a single target",
                        "details": f"Destination {top_dst} received {top_dst_count} ICMP packets.",
                        "packet_count": top_dst_count,
                        "unique_sources": len(src_ip_counts),
                        "unique_destinations": len(dst_ip_counts),
                        "top_sources": src_ip_counts.most_common(3),
                        "top_destinations": dst_ip_counts.most_common(3),
                    }
                )

        if avg_payload > 500 and total_packets > 100:
            detections.append(
                {
                    "type": "icmp_exfiltration",
                    "severity": "warning",
                    "summary": "Potential ICMP data exfiltration",
                    "details": "Large average payload sizes over ICMP traffic.",
                    "packet_count": total_packets,
                    "unique_sources": len(src_ip_counts),
                    "unique_destinations": len(dst_ip_counts),
                    "top_sources": src_ip_counts.most_common(3),
                    "top_destinations": dst_ip_counts.most_common(3),
                }
            )

    context = _build_icmp_enrichment(
        total_packets=total_packets,
        duration_seconds=duration_seconds,
        type_counts=type_counts,
        src_ip_counts=src_ip_counts,
        dst_ip_counts=dst_ip_counts,
        conversations=list(conversations.values()),
        sessions=list(sessions.values()),
        payload_summaries=payload_summaries,
        detections=detections,
    )

    return IcmpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        ipv4_packets=ipv4_packets,
        ipv6_packets=ipv6_packets,
        type_counts=type_counts,
        code_counts=code_counts,
        src_ip_counts=src_ip_counts,
        dst_ip_counts=dst_ip_counts,
        src_ips=src_ips,
        dst_ips=dst_ips,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        avg_payload_bytes=avg_payload,
        max_payload_bytes=payload_max,
        payload_size_variants=payload_variants,
        payload_summaries=payload_summaries,
        payload_digests=len(payload_counts),
        detections=detections,
        conversations=list(conversations.values()),
        sessions=list(sessions.values()),
        request_counts=request_counts,
        response_counts=response_counts,
        artifacts=sorted(artifacts),
        observed_users=observed_users,
        files_discovered=sorted(files_discovered),
        errors=errors,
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
        asymmetry_profiles=list(context.get("asymmetry_profiles", []) or []),
        recon_profiles=list(context.get("recon_profiles", []) or []),
        control_plane_profiles=list(context.get("control_plane_profiles", []) or []),
        fragmentation_profiles=list(context.get("fragmentation_profiles", []) or []),
        cadence_profiles=list(context.get("cadence_profiles", []) or []),
        tunneling_profiles=list(context.get("tunneling_profiles", []) or []),
        zone_profiles=list(context.get("zone_profiles", []) or []),
        ot_boundary_profiles=list(context.get("ot_boundary_profiles", []) or []),
        role_drift_profiles=list(context.get("role_drift_profiles", []) or []),
        corroborated_findings=list(context.get("corroborated_findings", []) or []),
        false_positive_context=[
            str(v) for v in list(context.get("false_positive_context", []) or [])
        ],
    )
