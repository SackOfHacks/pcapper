from __future__ import annotations


import math
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import iter_packets
from .textscan import SuffixedRun
from .utils import is_private_ip as _is_private_ipv4, memoize_analysis, safe_float

try:
    from scapy.layers.l2 import ARP  # type: ignore
except Exception:
    ARP = None  # type: ignore


_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|jpg|jpeg|png|gif|iso|img|tar|gz|7z|rar)",
    re.IGNORECASE,
)
_PRINTABLE_RUN_RE = re.compile(r"[ -~]{6,}")

_VIRTUAL_MAC_PREFIXES = (
    "00:00:5e:00:01",  # VRRP
    "00:00:5e:00:02",  # CARP
    "00:00:0c:07:ac",  # HSRP
)
_OPCODE_NAMES = {
    1: "Request",
    2: "Reply",
    3: "RARP Request",
    4: "RARP Reply",
    8: "InARP Request",
    9: "InARP Reply",
}
_ZERO_MAC = "00:00:00:00:00:00"
_BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
# Outstanding requests remembered per (requester, target) for reply-latency
# measurement; a sweep that never gets answers must not grow without bound.
_MAX_PENDING_REQUESTS_PER_PAIR = 64


@dataclass
class ArpConversation:
    src_ip: str
    dst_ip: str
    src_mac: str
    dst_mac: str
    opcode: str
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ArpSession:
    client_ip: str
    server_ip: str
    requests: int = 0
    replies: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ArpArtifact:
    kind: str
    detail: str
    src: str
    dst: str
    ts: float


@dataclass
class ArpAnomaly:
    severity: str
    title: str
    description: str
    src: str
    dst: str
    ts: float


@dataclass
class ArpSummary:
    path: Path
    duration: float = 0.0
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None
    total_packets: int = 0
    arp_packets: int = 0
    arp_requests: int = 0
    arp_replies: int = 0
    gratuitous_arp: int = 0
    arp_probes: int = 0
    unsolicited_replies: int = 0
    src_ips: Counter[str] = field(default_factory=Counter)
    dst_ips: Counter[str] = field(default_factory=Counter)
    src_macs: Counter[str] = field(default_factory=Counter)
    dst_macs: Counter[str] = field(default_factory=Counter)
    opcode_counts: Counter[str] = field(default_factory=Counter)
    response_codes: Counter[str] = field(default_factory=Counter)
    request_summary: Counter[str] = field(default_factory=Counter)
    server_details: Counter[str] = field(default_factory=Counter)
    client_details: Counter[str] = field(default_factory=Counter)
    client_versions: Counter[str] = field(default_factory=Counter)
    server_versions: Counter[str] = field(default_factory=Counter)
    plaintext_observed: Counter[str] = field(default_factory=Counter)
    files_discovered: list[str] = field(default_factory=list)
    conversations: list[ArpConversation] = field(default_factory=list)
    sessions: list[ArpSession] = field(default_factory=list)
    artifacts: list[ArpArtifact] = field(default_factory=list)
    timeline: list[ArpArtifact] = field(default_factory=list)
    anomalies: list[ArpAnomaly] = field(default_factory=list)
    threats: Counter[str] = field(default_factory=Counter)
    benign_indicators: Counter[str] = field(default_factory=Counter)
    risk_factors: Counter[str] = field(default_factory=Counter)
    gateway_ip: str = ""
    gateway_mac_candidates: Counter[str] = field(default_factory=Counter)
    victim_conflicts: dict[str, Counter[str]] = field(default_factory=dict)
    proxy_arp_candidates: list[dict[str, object]] = field(default_factory=list)
    pps_by_source: dict[str, float] = field(default_factory=dict)
    reply_latency_summary: dict[str, float] = field(default_factory=dict)
    deterministic_checks: dict[str, list[str]] = field(default_factory=dict)
    rate_peaks: dict[str, float] = field(default_factory=dict)
    anomalies_dropped: int = 0
    errors: list[str] = field(default_factory=list)


def _opcode_name(op: int) -> str:
    return _OPCODE_NAMES.get(op, f"Opcode {op}")


def _version_label(hwtype: int, ptype: int) -> str:
    if hwtype == 1 and ptype == 0x0800:
        return "Ethernet/IPv4"
    if hwtype == 1 and ptype == 0x86DD:
        return "Ethernet/IPv6"
    return f"hw={hwtype},ptype=0x{ptype:04x}"


def _extract_trailer_strings(arp_layer: object) -> list[str]:
    """Printable runs in the bytes that follow the 28-byte ARP body.

    A minimum-size Ethernet frame pads an ARP with 18 bytes; scapy exposes
    them as ``Padding`` (never ``Raw``). Real padding is zeros, so anything
    printable here is either driver buffer leakage (Etherleak,
    CVE-2003-0001) or data deliberately hidden in a frame no IDS parses.
    """
    trailer = getattr(arp_layer, "payload", None)
    if trailer is None:
        return []
    try:
        trailer_bytes = bytes(trailer)
    except Exception:
        return []
    if not trailer_bytes or not trailer_bytes.strip(b"\x00"):
        return []
    text = trailer_bytes.decode("latin-1", errors="ignore")
    tokens = []
    for token in _PRINTABLE_RUN_RE.findall(text):
        cleaned = " ".join(token.split())
        if cleaned:
            tokens.append(cleaned[:96])
    return tokens


def _lite_no_arp(record: LitePacket) -> bool:
    """True when the record has no ARP layer, read from its headers: an
    IPv4/IPv6 packet or a non-IP frame the parser read to its end, with
    nothing scapy could dissect below it. ARP, ICMPv6 (an ND option can carry
    a whole packet) and what the parser cannot read are dissected."""
    l3 = record.headers()[1]
    if l3 is UNSUPPORTED or record.lite_l4() is UNSUPPORTED:
        return False
    if l3 is None:
        return True
    if l3[0] == 1:
        return False
    return l3[0] == 4 or record.original[l3[1] - 2] != 58  # IPv6 next header


def _extract_filenames(strings: list[str]) -> set[str]:
    found: set[str] = set()
    for item in strings:
        found.update(_FILENAME_RE.findall(item))
    return found


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    svals = sorted(values)
    mid = len(svals) // 2
    if len(svals) % 2 == 0:
        return (svals[mid - 1] + svals[mid]) / 2.0
    return svals[mid]


def _mad(values: list[float], center: float) -> float:
    if not values:
        return 0.0
    return _median([abs(v - center) for v in values])


def _percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile (``fraction`` in 0..1) of a non-empty list."""
    ordered = sorted(values)
    index = math.ceil(len(ordered) * fraction) - 1
    return ordered[max(0, min(len(ordered) - 1, index))]


def _is_virtual_mac(mac: str) -> bool:
    lower = (mac or "").lower()
    return any(lower.startswith(prefix) for prefix in _VIRTUAL_MAC_PREFIXES)


@memoize_analysis
def analyze_arp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> ArpSummary:
    if ARP is None:
        return ArpSummary(path=path, errors=["Scapy unavailable (ARP layer missing)"])

    summary = ArpSummary(path=path)
    start_ts: Optional[float] = None
    end_ts: Optional[float] = None

    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    mac_to_ips: dict[str, set[str]] = defaultdict(set)
    request_targets: dict[str, set[str]] = defaultdict(set)
    request_times: dict[tuple[str, str], deque[float]] = defaultdict(
        lambda: deque(maxlen=_MAX_PENDING_REQUESTS_PER_PAIR)
    )
    reply_latencies_by_responder: dict[str, list[float]] = defaultdict(list)
    unsolicited_by_src_ip: Counter[str] = Counter()
    unsolicited_by_src_mac: Counter[str] = Counter()
    unsolicited_to_broadcast_by_src_mac: Counter[str] = Counter()
    probes_by_src_mac: Counter[str] = Counter()
    probe_targets_by_src_mac: dict[str, set[str]] = defaultdict(set)
    ip_mac_reply_timeline: dict[str, list[tuple[float, str]]] = defaultdict(list)
    reply_dst_targets_by_mac: dict[str, set[str]] = defaultdict(set)
    reply_dst_targets_by_ip: dict[str, set[str]] = defaultdict(set)
    replies_by_ip_mac: dict[str, Counter[str]] = defaultdict(Counter)
    arp_packets_by_second: Counter[int] = Counter()
    conversations: dict[tuple[str, str, str, str, str], ArpConversation] = {}
    sessions: dict[tuple[str, str], ArpSession] = {}
    src_first_seen: dict[str, float] = {}
    mac_first_seen: dict[str, float] = {}
    files: set[str] = set()
    plain: Counter[str] = Counter()
    deterministic_checks: dict[str, list[str]] = {
        "gateway_integrity": [],
        "duplicate_ip_ownership": [],
        "poisoning_pair_pattern": [],
        "unsolicited_reply_abuse": [],
        "arp_recon_sweep": [],
        "arp_storm_flood": [],
        "proxy_arp_misuse": [],
        "recon_to_poison_progression": [],
        "rapid_gateway_mac_flip": [],
        "probe_spray": [],
        "broadcast_unsolicited_reply": [],
        "timing_automation_signal": [],
        "likely_benign_failover": [],
    }

    skipped_packets = 0
    first_skip_error: str | None = None

    def _process(pkt: object) -> None:
        nonlocal start_ts, end_ts
        arp_layer = pkt.getlayer(ARP)  # type: ignore[attr-defined]
        if arp_layer is None:
            return

        summary.arp_packets += 1
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            if start_ts is None or ts < start_ts:
                start_ts = ts
            if end_ts is None or ts > end_ts:
                end_ts = ts
            arp_packets_by_second[int(ts)] += 1

        op = int(getattr(arp_layer, "op", 0) or 0)
        opcode_name = _opcode_name(op)
        src_ip = str(getattr(arp_layer, "psrc", "0.0.0.0") or "0.0.0.0")
        dst_ip = str(getattr(arp_layer, "pdst", "0.0.0.0") or "0.0.0.0")
        src_mac = str(getattr(arp_layer, "hwsrc", _ZERO_MAC) or _ZERO_MAC)
        dst_mac = str(getattr(arp_layer, "hwdst", _ZERO_MAC) or _ZERO_MAC)
        hwtype = int(getattr(arp_layer, "hwtype", 0) or 0)
        ptype = int(getattr(arp_layer, "ptype", 0) or 0)
        version = _version_label(hwtype, ptype)


        summary.src_ips[src_ip] += 1
        summary.dst_ips[dst_ip] += 1
        summary.src_macs[src_mac] += 1
        summary.dst_macs[dst_mac] += 1
        summary.opcode_counts[opcode_name] += 1
        if ts is not None:
            if src_ip not in src_first_seen:
                src_first_seen[src_ip] = ts
            if src_mac not in mac_first_seen:
                mac_first_seen[src_mac] = ts

        key = (src_ip, dst_ip, src_mac, dst_mac, opcode_name)
        convo = conversations.get(key)
        if convo is None:
            convo = ArpConversation(
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_mac=src_mac,
                dst_mac=dst_mac,
                opcode=opcode_name,
            )
            conversations[key] = convo
        convo.packets += 1
        if ts is not None:
            if convo.first_seen is None or ts < convo.first_seen:
                convo.first_seen = ts
            if convo.last_seen is None or ts > convo.last_seen:
                convo.last_seen = ts

        # An ARP probe (RFC 5227) is sent from 0.0.0.0 before the sender owns
        # an address: it claims nothing, so two devices probing are not an
        # IP/MAC conflict.
        if src_ip != "0.0.0.0":
            ip_to_macs[src_ip].add(src_mac)
            mac_to_ips[src_mac].add(src_ip)
        if op == 2:
            replies_by_ip_mac[src_ip][src_mac] += 1
            reply_dst_targets_by_mac[src_mac].add(dst_ip)
            reply_dst_targets_by_ip[src_ip].add(dst_ip)

        if op == 1:
            summary.arp_requests += 1
            summary.request_summary["Request"] += 1
            summary.client_details[src_ip] += 1
            summary.client_versions[version] += 1
            if dst_ip != "0.0.0.0":
                request_targets[src_ip].add(dst_ip)
                if ts is not None:
                    request_times[(src_ip, dst_ip)].append(ts)
            if src_ip == dst_ip:
                summary.gratuitous_arp += 1
                summary.request_summary["Gratuitous Request"] += 1
            if src_ip == "0.0.0.0":
                summary.arp_probes += 1
                summary.request_summary["Probe"] += 1
                probes_by_src_mac[src_mac] += 1
                if dst_ip != "0.0.0.0":
                    probe_targets_by_src_mac[src_mac].add(dst_ip)
        elif op == 2:
            summary.arp_replies += 1
            summary.response_codes["Reply"] += 1
            summary.server_details[src_ip] += 1
            summary.server_versions[version] += 1
            if src_ip == dst_ip:
                summary.gratuitous_arp += 1
                summary.response_codes["Gratuitous Reply"] += 1
            pending = request_times.get((dst_ip, src_ip))
            if pending:
                req_ts = pending.popleft()
                if ts is not None and ts >= req_ts:
                    reply_latencies_by_responder[src_ip].append(ts - req_ts)
            else:
                summary.unsolicited_replies += 1
                unsolicited_by_src_ip[src_ip] += 1
                unsolicited_by_src_mac[src_mac] += 1
                summary.response_codes["Unsolicited Reply"] += 1
                if dst_mac.lower() == _BROADCAST_MAC:
                    unsolicited_to_broadcast_by_src_mac[src_mac] += 1
            if ts is not None:
                # Only MAC *changes* matter to the gateway-flip check, so
                # store the run-length sequence instead of every reply.
                timeline = ip_mac_reply_timeline[src_ip]
                if not timeline or timeline[-1][1] != src_mac:
                    timeline.append((ts, src_mac))
        else:
            summary.response_codes[opcode_name] += 1

        if op == 1:
            session_key = (src_ip, dst_ip)
        elif op == 2:
            session_key = (dst_ip, src_ip)
        else:
            session_key = (dst_ip, src_ip)
        session = sessions.get(session_key)
        if session is None:
            session = ArpSession(client_ip=session_key[0], server_ip=session_key[1])
            sessions[session_key] = session
        if op == 1:
            session.requests += 1
        elif op == 2:
            session.replies += 1
        if ts is not None:
            if session.first_seen is None or ts < session.first_seen:
                session.first_seen = ts
            if session.last_seen is None or ts > session.last_seen:
                session.last_seen = ts

        strings = _extract_trailer_strings(arp_layer)
        for token in strings:
            plain[token] += 1
        files.update(_extract_filenames(strings))

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            summary.total_packets += 1
            if type(pkt) is LitePacket:
                # Only ARP frames are read: a record whose headers show no
                # ARP layer is never dissected.
                if _lite_no_arp(pkt):
                    continue
                pkt = pkt.materialize()
            try:
                _process(pkt)
            except Exception as exc:  # noqa: BLE001 — one malformed frame must not end the pass
                skipped_packets += 1
                if first_skip_error is None:
                    first_skip_error = f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        summary.errors.append(f"Error reading pcap: {type(exc).__name__}: {exc}")
    if skipped_packets:
        summary.errors.append(
            f"{skipped_packets} ARP frame(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )

    if start_ts is not None and end_ts is not None:
        summary.duration = max(0.0, end_ts - start_ts)
        summary.first_seen, summary.last_seen = start_ts, end_ts

    summary.plaintext_observed = Counter({k: v for k, v in plain.most_common(25)})
    summary.files_discovered = sorted(files)[:50]
    summary.conversations = sorted(
        conversations.values(), key=lambda item: item.packets, reverse=True
    )
    summary.sessions = sorted(
        sessions.values(),
        key=lambda item: (item.requests + item.replies),
        reverse=True,
    )

    if summary.duration > 0:
        summary.pps_by_source = {
            src: (count / summary.duration)
            for src, count in summary.client_details.items()
            if count > 0
        }

    latency_values = [
        v for values in reply_latencies_by_responder.values() for v in values if v >= 0
    ]
    if latency_values:
        summary.reply_latency_summary = {
            "median_s": _median(latency_values),
            "p95_s": _percentile(latency_values, 0.95),
            "samples": float(len(latency_values)),
        }
    if arp_packets_by_second:
        peak_second, peak_count = arp_packets_by_second.most_common(1)[0]
        avg_rate = (
            (summary.arp_packets / summary.duration)
            if summary.duration > 0
            else float(peak_count)
        )
        summary.rate_peaks = {
            "peak_pps": float(peak_count),
            "avg_pps": float(avg_rate),
            "peak_second": float(peak_second),
        }

    if summary.server_details:
        gateway_scores: Counter[str] = Counter()
        for ip_value, count in summary.server_details.items():
            if ip_value == "0.0.0.0":
                continue
            weight = int(count)
            if _is_private_ipv4(ip_value):
                weight += 5
            weight += min(20, len(reply_dst_targets_by_ip.get(ip_value, set())))
            gateway_scores[ip_value] += weight
        gateway_guess = ""
        if gateway_scores:
            gateway_guess, _score = gateway_scores.most_common(1)[0]
        if gateway_guess and gateway_guess != "0.0.0.0":
            summary.gateway_ip = gateway_guess
            summary.gateway_mac_candidates = Counter(
                replies_by_ip_mac.get(gateway_guess, Counter())
            )

    max_anomalies = 200

    def _add_anomaly(item: ArpAnomaly) -> None:
        if len(summary.anomalies) >= max_anomalies:
            summary.anomalies_dropped += 1
            return
        summary.anomalies.append(item)

    target_counts = [len(v) for v in request_targets.values() if v]
    target_center = _median([float(v) for v in target_counts]) if target_counts else 0.0
    target_spread = (
        _mad([float(v) for v in target_counts], target_center) if target_counts else 0.0
    )
    if target_spread <= 0.0:
        target_spread = max(2.0, target_center * 0.25)
    sweep_threshold = max(16, int(math.ceil(target_center + (4.0 * target_spread))))
    # Keep sweep threshold bounded so single-source scans remain detectable.
    sweep_threshold = min(sweep_threshold, 128)
    unsolicited_threshold = max(10, int(summary.arp_packets * 0.05))
    gratuitous_threshold = max(10, int(summary.arp_replies * 0.15))
    arp_ratio = (
        (summary.arp_packets / summary.total_packets) if summary.total_packets else 0.0
    )

    for ip_value, macs in ip_to_macs.items():
        if len(macs) > 1:
            summary.threats["ARP Spoofing"] += 1
            if _is_virtual_mac(next(iter(macs), "")):
                summary.benign_indicators["Virtual IP failover MAC pattern"] += 1
                deterministic_checks["likely_benign_failover"].append(
                    f"{ip_value} multi-mac includes virtual MAC prefix ({', '.join(sorted(macs)[:4])})"
                )
            summary.risk_factors["IP claimed by multiple MAC addresses"] += 1
            summary.victim_conflicts[ip_value] = Counter(
                replies_by_ip_mac.get(ip_value, Counter())
            )
            deterministic_checks["duplicate_ip_ownership"].append(
                f"{ip_value} claimed by {len(macs)} MACs ({', '.join(sorted(macs)[:4])})"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="HIGH",
                    title="ARP IP/MAC Conflict",
                    description=f"IP {ip_value} observed with multiple MACs: {', '.join(sorted(macs))}",
                    src=ip_value,
                    dst="-",
                    ts=src_first_seen.get(ip_value, start_ts or 0.0),
                )
            )

    gateway = summary.gateway_ip
    for mac_value, ips in mac_to_ips.items():
        claimed = {ip for ip in ips if ip and ip != "0.0.0.0"}
        if gateway and gateway in claimed and len(claimed) >= 2 and not _is_virtual_mac(mac_value):
            # The gateway's address and a host's on one MAC: a poisoner
            # answering for the gateway with its own card (T1557.002).
            others = sorted(claimed - {gateway})
            summary.threats["ARP Spoofing"] += 1
            summary.risk_factors["Gateway IP claimed by a host's MAC"] += 1
            deterministic_checks["gateway_integrity"].append(
                f"{mac_value} claims the gateway {gateway} and {', '.join(others[:4])}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="HIGH",
                    title="Gateway claimed by a host's MAC (ARP poisoning)",
                    description=(
                        f"MAC {mac_value} claims the gateway {gateway} and also {', '.join(others[:4])}: "
                        "a host answering for the gateway, the man-in-the-middle position (T1557.002). "
                        "Proxy ARP on the gateway itself looks alike -- check which device owns the MAC."
                    ),
                    src=mac_value,
                    dst=gateway,
                    ts=mac_first_seen.get(mac_value, start_ts or 0.0),
                )
            )
            continue
        if len(ips) >= 8:
            summary.threats["Address Impersonation"] += 1
            summary.risk_factors["Single MAC claims many IPs"] += 1
            _add_anomaly(
                ArpAnomaly(
                    severity="MEDIUM",
                    title="MAC Claims Many IPs",
                    description=f"MAC {mac_value} claimed {len(ips)} unique IPs.",
                    src=mac_value,
                    dst="-",
                    ts=mac_first_seen.get(mac_value, start_ts or 0.0),
                )
            )

    # Segment-hub awareness: a default gateway, domain controller, or DNS/DHCP
    # server ARP-resolves every host it serves, so it always looks like a wide
    # "ARP sweep." The tell is role — a hub is itself ARP-resolved by (almost)
    # the whole segment, whereas a -sn/-PR recon scanner is not resolved by
    # anyone. Invert request_targets to count how many distinct hosts resolve
    # each IP, and don't call a hub's routine cache-maintenance ARP a sweep.
    resolvers_by_ip: dict[str, set[str]] = defaultdict(set)
    for _requester, _tgts in request_targets.items():
        for _tgt in _tgts:
            resolvers_by_ip[_tgt].add(_requester)
    distinct_arp_requesters = len(request_targets)

    def _is_segment_hub(ip_value: str) -> bool:
        resolved_by = len(resolvers_by_ip.get(ip_value, ()))
        return (
            distinct_arp_requesters >= 4
            and resolved_by >= 6
            and resolved_by >= 0.4 * distinct_arp_requesters
        )

    for src_ip, targets in request_targets.items():
        if len(targets) >= sweep_threshold:
            if _is_segment_hub(src_ip):
                # Gateway/DC/DNS hub resolving the segment — routine ARP cache
                # maintenance, not reconnaissance. A fast (rate-outlier) ARP
                # storm from any host, hub or not, is still caught by the pps
                # and burst checks below.
                summary.benign_indicators[
                    "Segment hub ARP resolution (gateway/DC/DNS)"
                ] += 1
                deterministic_checks["likely_benign_failover"].append(
                    f"{src_ip} resolves {len(targets)} hosts but is itself ARP-resolved "
                    f"by {len(resolvers_by_ip.get(src_ip, ()))}/{distinct_arp_requesters} "
                    "segment hosts (gateway/DC/DNS hub, not recon)"
                )
                continue
            summary.threats["ARP Sweep"] += 1
            summary.risk_factors["Broad ARP target sweep"] += 1
            deterministic_checks["arp_recon_sweep"].append(
                f"{src_ip} requested {len(targets)} distinct ARP targets"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="MEDIUM",
                    title="ARP Sweep Activity",
                    description=f"Source {src_ip} requested {len(targets)} distinct ARP targets.",
                    src=src_ip,
                    dst="-",
                    ts=src_first_seen.get(src_ip, start_ts or 0.0),
                )
            )

    if summary.unsolicited_replies >= unsolicited_threshold:
        summary.threats["Poisoning Indicators"] += 1
        summary.risk_factors["High unsolicited ARP reply volume"] += 1
        deterministic_checks["unsolicited_reply_abuse"].append(
            f"unsolicited ARP replies={summary.unsolicited_replies} threshold={unsolicited_threshold}"
        )
        _add_anomaly(
            ArpAnomaly(
                severity="HIGH",
                title="High Unsolicited ARP Replies",
                description=f"Observed {summary.unsolicited_replies} unsolicited ARP replies.",
                src="-",
                dst="-",
                ts=start_ts or 0.0,
            )
        )

    # A high ARP *ratio* is not a flood — on a quiet or OT/DCS segment ARP
    # legitimately dominates a low-volume capture (few IP flows). A flood/storm
    # is a *rate* phenomenon, so require the ARP rate to actually be elevated,
    # not just its share of a slow capture.
    _avg_arp_pps = float(summary.rate_peaks.get("avg_pps", 0.0) or 0.0)
    _peak_arp_pps = float(summary.rate_peaks.get("peak_pps", 0.0) or 0.0)
    if (
        summary.total_packets
        and summary.arp_packets >= 150
        and arp_ratio >= 0.35
        and (_avg_arp_pps >= 5.0 or _peak_arp_pps >= 50.0)
    ):
        summary.threats["Layer2 Flooding"] += 1
        summary.risk_factors["High ARP traffic ratio"] += 1
        deterministic_checks["arp_storm_flood"].append(
            f"arp traffic ratio={arp_ratio:.1%} avg={_avg_arp_pps:.1f}pps peak={_peak_arp_pps:.0f}pps"
        )
        # A storm is a rate -- Wireshark's is 30 requests in 100 ms; a sweep's
        # share of a quiet capture is the sweep's finding again.
        storm = _peak_arp_pps >= 300.0
        _add_anomaly(
            ArpAnomaly(
                severity="MEDIUM" if storm else "INFO",
                title="ARP storm" if storm else "High ARP Traffic Share",
                description=(
                    f"ARP traffic ratio is {arp_ratio:.1%} of capture "
                    f"at {_avg_arp_pps:.1f}pps avg ({_peak_arp_pps:.0f}pps peak)"
                    + ("." if storm else ": a sweep's or a quiet capture's share, not a storm.")
                ),
                src="-",
                dst="-",
                ts=start_ts or 0.0,
            )
        )

    if summary.gratuitous_arp >= gratuitous_threshold:
        summary.threats["Failover/Poisoning Signal"] += 1
        summary.risk_factors["Excess gratuitous ARP"] += 1
        deterministic_checks["gateway_integrity"].append(
            f"gratuitous ARP frames elevated ({summary.gratuitous_arp}) threshold={gratuitous_threshold}"
        )
        _add_anomaly(
            ArpAnomaly(
                severity="MEDIUM",
                title="Excess Gratuitous ARP",
                description=f"Observed {summary.gratuitous_arp} gratuitous ARP frames.",
                src="-",
                dst="-",
                ts=start_ts or 0.0,
            )
        )

    if summary.gateway_ip and len(summary.gateway_mac_candidates) > 1:
        top = ", ".join(
            f"{mac}({count})"
            for mac, count in summary.gateway_mac_candidates.most_common(4)
        )
        severity = (
            "MEDIUM"
            if any(_is_virtual_mac(mac) for mac in summary.gateway_mac_candidates)
            else "HIGH"
        )
        if severity == "MEDIUM":
            summary.benign_indicators[
                "Gateway MAC changed with virtual MAC prefix"
            ] += 1
            deterministic_checks["likely_benign_failover"].append(
                f"gateway {summary.gateway_ip} MAC change includes virtual prefix ({top})"
            )
        summary.threats["Gateway ARP Integrity Risk"] += 1
        summary.risk_factors["Gateway IP mapped to multiple MACs"] += 1
        deterministic_checks["gateway_integrity"].append(
            f"gateway {summary.gateway_ip} mapped to multiple MACs ({top})"
        )
        _add_anomaly(
            ArpAnomaly(
                severity=severity,
                title="Gateway ARP MAC Flip",
                description=f"Gateway {summary.gateway_ip} observed with multiple MACs: {top}",
                src=summary.gateway_ip,
                dst="-",
                ts=src_first_seen.get(summary.gateway_ip, start_ts or 0.0),
            )
        )

    suspect_pairs: list[tuple[str, list[str], int]] = []
    gateway_set = {summary.gateway_ip} if summary.gateway_ip else set()
    high_value_ips = set(gateway_set)
    for ip_value, count in summary.server_details.most_common(6):
        if count >= 5 and ip_value != "0.0.0.0":
            high_value_ips.add(ip_value)
    for mac_value, ips in mac_to_ips.items():
        overlap = sorted(set(ips) & high_value_ips)
        if len(overlap) >= 2 and unsolicited_by_src_mac.get(mac_value, 0) >= 5:
            suspect_pairs.append(
                (mac_value, overlap, int(unsolicited_by_src_mac[mac_value]))
            )
    if suspect_pairs:
        suspect_pairs.sort(key=lambda row: row[2], reverse=True)
        detail = ", ".join(
            f"{mac} ips={';'.join(ips)} unsolicited={count}"
            for mac, ips, count in suspect_pairs[:4]
        )
        summary.threats["ARP Poisoning Pair Pattern"] += len(suspect_pairs)
        summary.risk_factors["One MAC claims multiple high-value IPs"] += 1
        deterministic_checks["poisoning_pair_pattern"].append(detail)
        _add_anomaly(
            ArpAnomaly(
                severity="HIGH",
                title="Poisoning Pair Pattern",
                description=detail,
                src="-",
                dst="-",
                ts=start_ts or 0.0,
            )
        )

    if summary.pps_by_source:
        pps_values = list(summary.pps_by_source.values())
        center = _median(pps_values)
        spread = _mad(pps_values, center)
        if spread <= 0:
            spread = max(0.1, center * 0.25)
        outliers = [
            (src, pps)
            for src, pps in summary.pps_by_source.items()
            if pps > center + (4.0 * spread) and pps >= 10.0
        ]
        if outliers:
            outliers.sort(key=lambda row: row[1], reverse=True)
            text = ", ".join(f"{src}={pps:.1f}pps" for src, pps in outliers[:6])
            summary.threats["ARP Flood Source"] += len(outliers)
            summary.risk_factors["Source ARP pps outlier"] += 1
            deterministic_checks["arp_storm_flood"].append(
                f"pps outlier vs median {center:.2f}pps: {text}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="HIGH",
                    title="ARP Broadcast/Request Storm",
                    description=f"Per-source ARP rates outlier (median={center:.2f}pps): {text}",
                    src="-",
                    dst="-",
                    ts=start_ts or 0.0,
                )
            )

    for responder_ip, latencies in reply_latencies_by_responder.items():
        if len(latencies) < 10:
            continue
        med = _median(latencies)
        if med < 0.001 and summary.unsolicited_replies >= max(
            5, unsolicited_threshold // 2
        ):
            summary.threats["Automated ARP Response Pattern"] += 1
            summary.risk_factors[
                "Near-zero ARP reply latency with unsolicited replies"
            ] += 1
            deterministic_checks["timing_automation_signal"].append(
                f"{responder_ip} median_reply_ms={med * 1000.0:.2f} samples={len(latencies)}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="MEDIUM",
                    title="ARP Reply Timing Anomaly",
                    description=f"Responder {responder_ip} median ARP reply latency is {med * 1000:.2f} ms over {len(latencies)} samples.",
                    src=responder_ip,
                    dst="-",
                    ts=src_first_seen.get(responder_ip, start_ts or 0.0),
                )
            )
            break

    for mac_value, dst_set in reply_dst_targets_by_mac.items():
        claimed_ips = mac_to_ips.get(mac_value, set())
        if len(dst_set) >= 8 and len(claimed_ips) >= 3:
            candidate = {
                "mac": mac_value,
                "dst_targets": len(dst_set),
                "claimed_ips": len(claimed_ips),
            }
            summary.proxy_arp_candidates.append(candidate)
    if summary.proxy_arp_candidates:
        summary.proxy_arp_candidates = sorted(
            summary.proxy_arp_candidates,
            key=lambda item: (
                int(item.get("dst_targets", 0)),
                int(item.get("claimed_ips", 0)),
            ),
            reverse=True,
        )
        top = summary.proxy_arp_candidates[0]
        summary.threats["Proxy ARP-like Behavior"] += len(summary.proxy_arp_candidates)
        summary.risk_factors["Responder MAC handles many destination ARP targets"] += 1
        deterministic_checks["proxy_arp_misuse"].append(
            f"{top.get('mac')} targets={top.get('dst_targets')} claimed_ips={top.get('claimed_ips')}"
        )
        _add_anomaly(
            ArpAnomaly(
                severity="MEDIUM",
                title="Proxy ARP-like Responder",
                description=(
                    f"MAC {top.get('mac')} replied across many targets "
                    f"(targets={top.get('dst_targets')}, claimed_ips={top.get('claimed_ips')})."
                ),
                src=str(top.get("mac", "-")),
                dst="-",
                ts=mac_first_seen.get(str(top.get("mac", "")), start_ts or 0.0),
            )
        )

    for src_ip, targets in request_targets.items():
        if (
            len(targets) >= sweep_threshold
            and unsolicited_by_src_ip.get(src_ip, 0) >= 5
        ):
            summary.threats["Recon + Poisoning Sequence"] += 1
            summary.risk_factors["ARP sweep followed by unsolicited replies"] += 1
            deterministic_checks["recon_to_poison_progression"].append(
                f"{src_ip} sweep_targets={len(targets)} unsolicited={unsolicited_by_src_ip.get(src_ip, 0)}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="HIGH",
                    title="Recon-to-Poisoning Progression",
                    description=(
                        f"Source {src_ip} swept {len(targets)} targets and later emitted "
                        f"{unsolicited_by_src_ip.get(src_ip, 0)} unsolicited replies."
                    ),
                    src=src_ip,
                    dst="-",
                    ts=src_first_seen.get(src_ip, start_ts or 0.0),
                )
            )

    for mac, count in probes_by_src_mac.items():
        target_count = len(probe_targets_by_src_mac.get(mac, set()))
        if count >= 20 and target_count >= 16:
            summary.threats["Probe Spray Activity"] += 1
            summary.risk_factors["High-volume ARP probe spray"] += 1
            deterministic_checks["probe_spray"].append(
                f"{mac} probes={count} unique_probe_targets={target_count}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="MEDIUM",
                    title="ARP Probe Spray",
                    description=f"MAC {mac} sent {count} ARP probes across {target_count} targets.",
                    src=mac,
                    dst="-",
                    ts=mac_first_seen.get(mac, start_ts or 0.0),
                )
            )

    for mac, count in unsolicited_to_broadcast_by_src_mac.items():
        if count >= 5:
            summary.threats["Broadcast ARP Reply Abuse"] += 1
            summary.risk_factors["Unsolicited broadcast ARP replies"] += 1
            deterministic_checks["broadcast_unsolicited_reply"].append(
                f"{mac} unsolicited_replies_to_broadcast={count}"
            )
            _add_anomaly(
                ArpAnomaly(
                    severity="HIGH",
                    title="Broadcast Unsolicited ARP Replies",
                    description=f"MAC {mac} sent {count} unsolicited replies to broadcast destination.",
                    src=mac,
                    dst="ff:ff:ff:ff:ff:ff",
                    ts=mac_first_seen.get(mac, start_ts or 0.0),
                )
            )

    if summary.gateway_ip:
        gateway_events = sorted(
            ip_mac_reply_timeline.get(summary.gateway_ip, []), key=lambda item: item[0]
        )
        if len(gateway_events) >= 4:
            last_mac = ""
            flips = 0
            window_starts: list[float] = []
            for event_ts, event_mac in gateway_events:
                if event_mac != last_mac and last_mac:
                    flips += 1
                    window_starts.append(event_ts)
                last_mac = event_mac
            if flips >= 3:
                spread = (
                    (window_starts[-1] - window_starts[0])
                    if len(window_starts) >= 2
                    else summary.duration
                )
                if spread <= 300:
                    summary.threats["Rapid Gateway MAC Flip"] += 1
                    summary.risk_factors[
                        "Gateway MAC changed repeatedly in short window"
                    ] += 1
                    deterministic_checks["rapid_gateway_mac_flip"].append(
                        f"gateway={summary.gateway_ip} flips={flips} window_s={spread:.1f}"
                    )
                    _add_anomaly(
                        ArpAnomaly(
                            severity="HIGH",
                            title="Rapid Gateway MAC Flips",
                            description=(
                                f"Gateway {summary.gateway_ip} changed responding MAC {flips} times "
                                f"within {spread:.1f}s."
                            ),
                            src=summary.gateway_ip,
                            dst="-",
                            ts=src_first_seen.get(summary.gateway_ip, start_ts or 0.0),
                        )
                    )

    peak_pps = float(summary.rate_peaks.get("peak_pps", 0.0) or 0.0)
    avg_pps = float(summary.rate_peaks.get("avg_pps", 0.0) or 0.0)
    if peak_pps >= 120.0 and peak_pps >= max(4.0 * max(avg_pps, 1.0), 120.0):
        summary.threats["ARP Burst Storm"] += 1
        summary.risk_factors["Extreme per-second ARP burst"] += 1
        deterministic_checks["arp_storm_flood"].append(
            f"peak_pps={peak_pps:.1f} avg_pps={avg_pps:.1f}"
        )
        _add_anomaly(
            ArpAnomaly(
                severity="HIGH",
                title="Extreme ARP Burst",
                description=f"Peak ARP rate {peak_pps:.1f}pps (avg {avg_pps:.1f}pps).",
                src="-",
                dst="-",
                ts=float(
                    summary.rate_peaks.get("peak_second", start_ts or 0.0)
                    or (start_ts or 0.0)
                ),
            )
        )

    external_arp_claims = [
        ip_value
        for ip_value in summary.src_ips
        if ip_value not in {"0.0.0.0", "255.255.255.255"}
        and not _is_private_ipv4(ip_value)
    ]
    if external_arp_claims:
        summary.benign_indicators[
            "Non-private ARP source claims (possible SPAN/misconfig/noise)"
        ] += len(external_arp_claims)
        deterministic_checks["likely_benign_failover"].append(
            f"non-private ARP source IPs seen ({len(external_arp_claims)}): {', '.join(sorted(external_arp_claims)[:5])}"
        )

    summary.deterministic_checks = {
        key: list(dict.fromkeys(values))
        for key, values in deterministic_checks.items()
        if values
    }

    for item in summary.anomalies[:120]:
        summary.timeline.append(
            ArpArtifact(
                kind="timeline",
                detail=f"[{item.severity}] {item.title}: {item.description}",
                src=item.src,
                dst=item.dst,
                ts=item.ts,
            )
        )

    for threat_name, count in summary.threats.items():
        summary.artifacts.append(
            ArpArtifact(
                kind="threat",
                detail=f"{threat_name}: {count}",
                src="-",
                dst="-",
                ts=end_ts or start_ts or 0.0,
            )
        )

    if summary.files_discovered:
        for name in summary.files_discovered[:10]:
            summary.artifacts.append(
                ArpArtifact(
                    kind="file",
                    detail=name,
                    src="-",
                    dst="-",
                    ts=end_ts or start_ts or 0.0,
                )
            )

    return summary


def merge_arp_summaries(summaries: Iterable[ArpSummary]) -> ArpSummary:
    summary_list = list(summaries)
    if not summary_list:
        return ArpSummary(path=Path("ALL_PCAPS"))

    merged = ArpSummary(path=Path("ALL_PCAPS"))
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    seen_check_values: dict[str, set[str]] = defaultdict(set)
    gateway_macs: dict[str, Counter[str]] = {}

    for item in summary_list:
        merged.duration += float(item.duration or 0.0)
        merged.total_packets += int(item.total_packets or 0)
        merged.arp_packets += int(item.arp_packets or 0)
        merged.arp_requests += int(item.arp_requests or 0)
        merged.arp_replies += int(item.arp_replies or 0)
        merged.gratuitous_arp += int(item.gratuitous_arp or 0)
        merged.arp_probes += int(item.arp_probes or 0)
        merged.unsolicited_replies += int(item.unsolicited_replies or 0)
        merged.anomalies_dropped += int(getattr(item, "anomalies_dropped", 0) or 0)

        merged.src_ips.update(item.src_ips)
        merged.dst_ips.update(item.dst_ips)
        merged.src_macs.update(item.src_macs)
        merged.dst_macs.update(item.dst_macs)
        merged.opcode_counts.update(item.opcode_counts)
        merged.response_codes.update(item.response_codes)
        merged.request_summary.update(item.request_summary)
        merged.server_details.update(item.server_details)
        merged.client_details.update(item.client_details)
        merged.client_versions.update(item.client_versions)
        merged.server_versions.update(item.server_versions)
        merged.plaintext_observed.update(item.plaintext_observed)
        merged.threats.update(item.threats)
        merged.benign_indicators.update(item.benign_indicators)
        merged.risk_factors.update(item.risk_factors)

        for key, value in (item.victim_conflicts or {}).items():
            merged.victim_conflicts.setdefault(key, Counter()).update(value)

        merged.proxy_arp_candidates.extend(item.proxy_arp_candidates)
        merged.files_discovered.extend(item.files_discovered)
        merged.errors.extend(item.errors)

        for src, pps in (item.pps_by_source or {}).items():
            merged.pps_by_source[src] = max(
                float(merged.pps_by_source.get(src, 0.0)), float(pps)
            )
        for key, value in (item.rate_peaks or {}).items():
            merged.rate_peaks[key] = max(
                float(merged.rate_peaks.get(key, 0.0)), float(value)
            )

        if item.reply_latency_summary:
            existing_samples = float(
                merged.reply_latency_summary.get("samples", 0.0) or 0.0
            )
            new_samples = float(item.reply_latency_summary.get("samples", 0.0) or 0.0)
            if new_samples > existing_samples:
                merged.reply_latency_summary = dict(item.reply_latency_summary)

        if item.gateway_ip and item.gateway_ip != "0.0.0.0":
            gateway_macs.setdefault(item.gateway_ip, Counter()).update(item.gateway_mac_candidates)

        for check_key, values in (item.deterministic_checks or {}).items():
            for value in values or []:
                text = str(value).strip()
                if not text or text in seen_check_values[check_key]:
                    continue
                seen_check_values[check_key].add(text)
                deterministic_checks[check_key].append(text)

    # A row or string seen in several captures is listed once, its counts added.
    from .rollup import merge_records

    merged.conversations = merge_records([list(item.conversations or []) for item in summary_list])
    merged.sessions = merge_records([list(item.sessions or []) for item in summary_list])
    merged.artifacts = merge_records([list(item.artifacts or []) for item in summary_list])
    merged.timeline = merge_records([list(item.timeline or []) for item in summary_list])
    merged.anomalies = merge_records([list(item.anomalies or []) for item in summary_list])

    merged.conversations = sorted(
        merged.conversations, key=lambda row: row.packets, reverse=True
    )[:500]
    merged.sessions = sorted(
        merged.sessions, key=lambda row: (row.requests + row.replies), reverse=True
    )[:500]
    merged.anomalies = sorted(
        merged.anomalies,
        key=lambda row: (
            {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(row.severity, 9),
            row.ts,
        ),
    )[:500]
    merged.timeline = sorted(merged.timeline, key=lambda row: row.ts)[:500]
    merged.artifacts = merged.artifacts[:500]
    merged.proxy_arp_candidates = sorted(
        merged.proxy_arp_candidates,
        key=lambda row: (
            int(row.get("dst_targets", 0)),
            int(row.get("claimed_ips", 0)),
        ),
        reverse=True,
    )[:200]
    merged.files_discovered = sorted(set(merged.files_discovered))[:200]
    merged.deterministic_checks = {
        key: values[:120] for key, values in deterministic_checks.items()
    }
    # Captures from several segments have several gateways. The rollup names
    # the one with the most ARP evidence (ties: the lowest address), with its
    # own MACs only: pooling another gateway's MACs would read as the gateway
    # mapping changing -- a poisoning signal that never happened.
    if gateway_macs:
        merged.gateway_ip = min(gateway_macs, key=lambda ip: (-sum(gateway_macs[ip].values()), ip))
        merged.gateway_mac_candidates = Counter(gateway_macs[merged.gateway_ip])

    from .rollup import merge_window

    merge_window(merged, summary_list)
    return merged
