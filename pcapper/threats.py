from __future__ import annotations


from .utils import is_private_ip as _is_private_ip
from .utils import is_public_ip as _is_public_ip
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

from .aim import analyze_aim
from .arp import analyze_arp
from .netbios import analyze_netbios, collect_netbios_host_intel
from .bacnet import analyze_bacnet
from .beacon import analyze_beacons
from .remote_access import analyze_remote_access
from .carving import analyze_carving
from .certificates import analyze_certificates
from .cip import analyze_cip
from .coap import analyze_coap
from .control_loop import build_control_loop_summary
from .creds import analyze_creds, credential_severity
from .crimson import analyze_crimson
from .csp import analyze_csp
from .df1 import analyze_df1
from .dhcp import analyze_dhcp
from .dnp3 import analyze_dnp3
from .dns import analyze_dns
from .encrypted_dns import analyze_encrypted_dns
from .enip import analyze_enip
from .ethercat import analyze_ethercat
from .exfil import analyze_exfil
from .files import analyze_files
from .fins import analyze_fins
from .goose import analyze_goose
from .hart import analyze_hart
from .honeywell import analyze_honeywell
from .http import analyze_http
from .iccp import analyze_iccp
from .icmp import analyze_icmp
from .iec104 import analyze_iec104
from .kerberos import analyze_kerberos
from .ldap import analyze_ldap
from .lldp_dcp import analyze_lldp_dcp
from .melsec import analyze_melsec
from .mms import analyze_mms
from .modbus import analyze_modbus
from .modicon import analyze_modicon
from .mqtt import analyze_mqtt
from .niagara import analyze_niagara
from .ntlm import analyze_ntlm
from .ntp import NTP_PORT, analyze_ntp
from .obfuscation import analyze_obfuscation
from .codesys import analyze_codesys
from .opc import analyze_opc
from .opc_classic import analyze_opc_classic
from .ot_commands import control_command_counts, worst_command_severity
from .ot_ports import OT_PORT_PROTOCOLS
from .ot_risk import compute_ot_risk_posture, dedupe_findings
from .capture_parts import capture_parts
from .ot_extra import OT_EXTRA
from .port_heuristics import auto_decode
from .port_overrides import is_standard as is_standard_port
from .port_overrides import overrides as port_overrides_for
from .fifo_feed import FeedRegistry, FifoFeed, can_feed, start_part_feeds
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, capture_hashes, forget_part_hooks, get_forced_packet_view, iter_packets
from .pccc import analyze_pccc
from .pcworx import analyze_pcworx
from .powershell import analyze_powershell
from .prconos import analyze_prconos
from .progress import run_with_busy_status
from .profinet import analyze_profinet
from .ptp import analyze_ptp
from .quic import analyze_quic
from .rdp import analyze_rdp
from .rpc import analyze_rpc
from .s7 import analyze_s7
from .safety import SAFETY_PORTS
from .smb import analyze_smb
from .snmp import analyze_snmp
from .socks import analyze_socks
from .ssdp import _looks_like_ssdp, analyze_ssdp
from .ftp import analyze_ftp
from .nfs import analyze_nfs
from .malware import analyze_malware
from .email import analyze_email
from .safety import analyze_safety
from .telnet import analyze_telnet
from .vnc import analyze_vnc
from .voip import analyze_voip
from .routing import analyze_routing
from .srtp import analyze_srtp
from .synchrophasor import analyze_synchrophasor
from .bsap import analyze_bsap
from .genisys import analyze_genisys
from .iec101_103 import analyze_iec101_103
from .ssh import analyze_ssh
from .sv import analyze_sv
from .syslog import analyze_syslog
from .hypothesis import annotate as _annotate_hypothesis
from .skeptical import apply_skeptical_filter
from .tcp import analyze_tcp
from .teamviewer import _EPHEMERAL_MIN as TEAMVIEWER_EPHEMERAL_MIN
from .teamviewer import TEAMVIEWER_HINT_RE, TEAMVIEWER_PORTS, analyze_teamviewer
from .tls import analyze_tls
from .udp import analyze_udp
from .utils import (
    fan_out,
    call_with_packet_view,
    is_gzip_file,
    open_capture_file,
    counter_inc,
    dns_questions,
    env_int,
    executable_path_warnings,
    extract_packet_endpoints,
    format_ts,
    memoize_analysis,
    packet_length,
    safe_float,
    setdict_add,
    shannon_entropy,
)
from .vlan import analyze_vlans
from .vpn import analyze_vpn
from .winrm import analyze_winrm
from .wlan import analyze_wlan
from .wmic import analyze_wmic
from .yokogawa import analyze_yokogawa

ENIP_PORTS = {44818, 2222, 2221}
DNP3_PORT = 20000
ENIP_COMMAND_SET = {
    0x0001,
    0x0004,
    0x0063,
    0x0064,
    0x0065,
    0x0066,
    0x0067,
    0x0068,
    0x0069,
    0x006A,
    0x006B,
    0x006C,
    0x006D,
    0x006F,
    0x0070,
}
CIP_SERVICE_CODE_SET = {
    0x01,
    0x02,
    0x03,
    0x04,
    0x05,
    0x06,
    0x07,
    0x08,
    0x09,
    0x0A,
    0x0E,
    0x0F,
    0x10,
    0x11,
    0x12,
    0x13,
    0x4B,
    0x4C,
    0x4D,
    0x4E,
    0x4F,
    0x50,
    0x51,
    0x52,
    0x54,
    0x55,
    0x5C,
    0x73,
    0x74,
    0x75,
    0x91,
}

# OT service ports, derived from the shared registry (ot_ports, which the
# host and timeline views read too), so a port registered there -- every
# table-driven analyzer's (ADS/AMS, KNXnet/IP, ROC Plus ...) -- is an OT port
# here and in --compromised. A hand-kept copy lacked eleven of them: ADS
# polling every 30 s was HIGH beaconing while identical Modbus polling was
# baseline.
# Ports the registry does not list.
_OT_PORTS_OUTSIDE_REGISTRY: dict[int, str] = {1883: "MQTT", 8883: "MQTT-TLS"}
# Where this engine names a registry port differently. The labels key the
# strict wire-format check of public flows (_STRICT_VALIDATED_PROTOS: a
# public flow on 2222 is not held to the EtherNet/IP check) and match the
# analyzer labels the per-protocol packet counts are added to.
_OT_PORT_LABELS: dict[int, str] = {
    102: "S7/MMS/ICCP",
    319: "PTP",
    320: "PTP",
    2222: "CIP/ENIP-IO",
    34962: "Profinet",
    34963: "Profinet",
    34964: "Profinet",
    44818: "EtherNet/IP",
}
OT_PORTS: dict[int, str] = {
    **{port: _OT_PORT_LABELS.get(port, label) for port, label in OT_PORT_PROTOCOLS.items()},
    **_OT_PORTS_OUTSIDE_REGISTRY,
}

try:
    from scapy.layers.dns import DNS, DNSQR  # type: ignore
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore
    DNS = None  # type: ignore
    DNSQR = None  # type: ignore
    Raw = None  # type: ignore


@dataclass(frozen=True)
class ThreatSummary:
    path: Path
    detections: list[dict[str, object]]
    errors: list[str]
    total_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration: Optional[float] = None
    ot_protocol_counts: dict[str, int] = None  # type: ignore[assignment]
    public_ot_pairs: list[tuple[str, str, str]] = None  # type: ignore[assignment]
    ot_peer_internal: list[tuple[str, int]] = None  # type: ignore[assignment]
    ot_peer_external: list[tuple[str, int]] = None  # type: ignore[assignment]
    ot_risk_score: int = 0
    ot_risk_findings: list[str] = None  # type: ignore[assignment]
    storyline: list[str] = None  # type: ignore[assignment]
    suricata_metadata: dict[str, object] = None  # type: ignore[assignment]
    suricata_checks: dict[str, list[str]] = None  # type: ignore[assignment]
    suricata_event_counts: dict[str, int] = None  # type: ignore[assignment]
    deterministic_checks: dict[str, list[str]] = None  # type: ignore[assignment]
    threat_hypotheses: list[dict[str, object]] = None  # type: ignore[assignment]
    benign_context: list[str] = None  # type: ignore[assignment]


def _top_peers(counter: Counter, limit: int = 10) -> list[tuple[str, int]]:
    """Busiest OT peers, ties by address: the same list for a capture and for
    a -summarize merge (Counter.most_common breaks ties by insertion order)."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit]


def merge_threats_summaries(summaries: list[ThreatSummary]) -> ThreatSummary:
    if not summaries:
        return ThreatSummary(
            path=Path("ALL_PCAPS"),
            detections=[],
            errors=[],
            total_packets=0,
            first_seen=None,
            last_seen=None,
            duration=None,
            ot_protocol_counts={},
            public_ot_pairs=[],
            ot_peer_internal=[],
            ot_peer_external=[],
            ot_risk_score=0,
            ot_risk_findings=[],
            storyline=[],
            suricata_metadata={},
            suricata_checks={},
            suricata_event_counts={},
            deterministic_checks={},
            threat_hypotheses=[],
            benign_context=[],
        )

    merged_detections: list[dict[str, object]] = []
    merged_errors: list[str] = []
    total_packets = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    ot_protocol_counts: Counter[str] = Counter()
    public_ot_pairs: list[tuple[str, str, str]] = []
    ot_peer_internal: Counter[str] = Counter()
    ot_peer_external: Counter[str] = Counter()
    risk_scores: list[int] = []
    risk_findings: list[str] = []
    suricata_event_counts: Counter[str] = Counter()
    suricata_checks: dict[str, list[str]] = defaultdict(list)
    suricata_pcaps_scanned = 0
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    threat_hypotheses: list[dict[str, object]] = []
    for summary in summaries:
        merged_errors.extend(summary.errors)
        total_packets += summary.total_packets
        if summary.first_seen is not None:
            first_seen = (
                summary.first_seen
                if first_seen is None
                else min(first_seen, summary.first_seen)
            )
        if summary.last_seen is not None:
            last_seen = (
                summary.last_seen
                if last_seen is None
                else max(last_seen, summary.last_seen)
            )
        ot_protocol_counts.update(summary.ot_protocol_counts or {})
        if summary.public_ot_pairs:
            public_ot_pairs.extend(summary.public_ot_pairs)
        if summary.ot_peer_internal:
            ot_peer_internal.update(dict(summary.ot_peer_internal))
        if summary.ot_peer_external:
            ot_peer_external.update(dict(summary.ot_peer_external))
        if summary.ot_risk_score:
            risk_scores.append(summary.ot_risk_score)
        if summary.ot_risk_findings:
            risk_findings.extend(summary.ot_risk_findings)
        if summary.suricata_event_counts:
            suricata_event_counts.update(summary.suricata_event_counts)
        if summary.suricata_checks:
            for key, values in summary.suricata_checks.items():
                for value in values:
                    suricata_checks[key].append(value)
        if summary.suricata_metadata and summary.suricata_metadata.get("engine"):
            suricata_pcaps_scanned += 1
        if summary.deterministic_checks:
            for key, values in summary.deterministic_checks.items():
                for value in values:
                    deterministic_checks[str(key)].append(str(value))
        if summary.threat_hypotheses:
            for item in summary.threat_hypotheses:
                if isinstance(item, dict):
                    threat_hypotheses.append(dict(item))

    # A finding several captures report is one finding (its counts added).
    from .rollup import merge_records

    merged_detections = merge_records([list(summary.detections or []) for summary in summaries])

    deduped_errors = list(dict.fromkeys(e for e in merged_errors if e))
    duration = None
    if first_seen is not None and last_seen is not None:
        duration = max(0.0, last_seen - first_seen)

    merged_suricata_checks: dict[str, list[str]] = {}
    for key, values in suricata_checks.items():
        deduped = []
        seen: set[str] = set()
        for value in values:
            sval = str(value)
            if sval in seen:
                continue
            seen.add(sval)
            deduped.append(sval)
            if len(deduped) >= 20:
                break
        merged_suricata_checks[key] = deduped

    merged_suricata_metadata: dict[str, object] = {}
    if suricata_pcaps_scanned:
        merged_suricata_metadata = {
            "engine": "Suricata",
            "pcaps_scanned": suricata_pcaps_scanned,
            "mode": "rollup",
        }

    merged_det_checks: dict[str, list[str]] = {}
    for key, values in deterministic_checks.items():
        deduped = []
        seen: set[str] = set()
        for value in values:
            if value in seen:
                continue
            seen.add(value)
            deduped.append(value)
            if len(deduped) >= 20:
                break
        merged_det_checks[key] = deduped

    deduped_hypotheses: list[dict[str, object]] = []
    seen_hypothesis: set[tuple[str, str, str]] = set()
    for item in threat_hypotheses:
        hypo = str(item.get("hypothesis", "")).strip()
        conf = str(item.get("confidence", "")).strip()
        ev = str(item.get("evidence", "")).strip()
        key = (hypo, conf, ev)
        if not hypo or key in seen_hypothesis:
            continue
        seen_hypothesis.add(key)
        deduped_hypotheses.append(
            {"hypothesis": hypo, "confidence": conf, "evidence": ev}
        )
        if len(deduped_hypotheses) >= 20:
            break

    # Benign claims hold for the merge only when every capture makes them: a
    # quiet capture's "no credential abuse burst" next to another capture's
    # credential abuse was a contradiction.
    from .rollup import merge_benign_claims

    deduped_benign = _dedupe_evidence(merge_benign_claims([list(s.benign_context or []) for s in summaries]), limit=10)
    merged_risk_findings = _dedupe_evidence(risk_findings, limit=6)
    merged_risk_score = max(risk_scores) if risk_scores else 0
    # One story of the merged detections, told as for one capture: the
    # captures' stories concatenated and cut at six lines lost their middle.
    merged_storyline = [] if not any(s.storyline for s in summaries) else _threats_storyline(
        merged_detections,
        dict(ot_protocol_counts),
        merged_risk_score,
        merged_risk_findings,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
    )

    return ThreatSummary(
        path=Path("ALL_PCAPS"),
        detections=merged_detections,
        errors=deduped_errors,
        total_packets=total_packets,
        first_seen=first_seen,
        last_seen=last_seen,
        duration=duration,
        ot_protocol_counts=dict(ot_protocol_counts),
        public_ot_pairs=public_ot_pairs,
        ot_peer_internal=_top_peers(ot_peer_internal),
        ot_peer_external=_top_peers(ot_peer_external),
        ot_risk_score=merged_risk_score,
        ot_risk_findings=merged_risk_findings,
        storyline=merged_storyline,
        suricata_metadata=merged_suricata_metadata,
        suricata_checks=merged_suricata_checks,
        suricata_event_counts=dict(suricata_event_counts),
        deterministic_checks=merged_det_checks,
        threat_hypotheses=deduped_hypotheses,
        benign_context=deduped_benign,
    )


def _normalize_severity(value: object) -> str:
    text = str(value).upper()
    if text == "CRITICAL":
        return "critical"
    if text == "HIGH":
        return "high"
    if text in {"MEDIUM", "WARN", "WARNING"}:
        return "warning"
    return "info"


def _suricata_alert_severity(value: object) -> str:
    numeric = None
    try:
        numeric = int(value)
    except Exception:
        numeric = None
    if numeric is not None:
        if numeric <= 1:
            return "critical"
        if numeric == 2:
            return "high"
        if numeric == 3:
            return "warning"
        return "info"
    return _normalize_severity(value)


def _suricata_tactic(signature: str, category: str) -> tuple[str, str]:
    blob = f"{signature} {category}".lower()
    if any(
        token in blob for token in ("scan", "recon", "enumeration", "sweep", "probe")
    ):
        return "Reconnaissance", "TA0043"
    if any(
        token in blob
        for token in ("brute", "credential", "auth", "password", "ntlm", "kerberos")
    ):
        return "Credential Access", "TA0006"
    if any(token in blob for token in ("c2", "command", "beacon", "trojan", "botnet")):
        return "Command & Control", "TA0011"
    if any(token in blob for token in ("lateral", "smb", "rdp", "winrm", "ssh")):
        return "Lateral Movement", "TA0008"
    if any(token in blob for token in ("exfil", "dns tunnel", "tunnel", "data theft")):
        return "Exfiltration", "TA0010"
    if any(token in blob for token in ("dos", "flood", "impact", "destruction")):
        return "Impact", "TA0040"
    return "Other", "-"


def _suricata_confidence(
    severity: str,
    count: int,
    uniq_sources: int,
    uniq_destinations: int,
    correlated_hits: int,
) -> str:
    points = 0
    if severity == "critical":
        points += 4
    elif severity == "high":
        points += 3
    elif severity == "warning":
        points += 2
    else:
        points += 1
    if count >= 5:
        points += 2
    elif count >= 2:
        points += 1
    if uniq_sources >= 2:
        points += 1
    if uniq_destinations >= 2:
        points += 1
    if correlated_hits >= 2:
        points += 2
    elif correlated_hits == 1:
        points += 1
    if points >= 8:
        return "high"
    if points >= 5:
        return "medium"
    return "low"


def _parse_suricata_eve_alerts(
    eve_path: Path,
    eve_types: set[str] | None = None,
    only_sid: set[str] | None = None,
    suppress_sid: set[str] | None = None,
) -> tuple[list[dict[str, object]], list[str], dict[str, object]]:
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    if not eve_path.exists():
        return detections, errors, {}

    signature_counts: Counter[str] = Counter()
    signature_sources: dict[str, Counter[str]] = defaultdict(Counter)
    signature_destinations: dict[str, Counter[str]] = defaultdict(Counter)
    signature_evidence: dict[str, list[tuple[str, str]]] = defaultdict(list)
    signature_sid: dict[str, str] = {}
    signature_category: dict[str, str] = {}
    signature_severity: dict[str, str] = {}
    signature_correlated: Counter[str] = Counter()
    signature_tactic: dict[str, tuple[str, str]] = {}

    event_counts: Counter[str] = Counter()
    raw_event_counts: Counter[str] = Counter()
    dns_queries: Counter[str] = Counter()
    http_hosts: Counter[str] = Counter()
    tls_sni: Counter[str] = Counter()
    file_names: Counter[str] = Counter()
    anomaly_counts: Counter[str] = Counter()
    eve_lines = 0

    severity_rank = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    total_alerts = 0

    try:
        with eve_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                if eve_lines >= SURICATA_EVE_MAX_LINES:
                    errors.append(
                        "Suricata: eve.json line budget reached "
                        f"({SURICATA_EVE_MAX_LINES}); remaining events skipped."
                    )
                    break
                if len(raw_line.encode("utf-8", errors="ignore")) > SURICATA_EVE_MAX_LINE_BYTES:
                    errors.append(
                        f"Suricata: eve.json line {line_number} exceeds "
                        f"{SURICATA_EVE_MAX_LINE_BYTES} bytes; skipped."
                    )
                    continue
                line = raw_line.strip()
                if not line:
                    continue
                eve_lines += 1
                try:
                    event = json.loads(line)
                except Exception:
                    errors.append(
                        f"Suricata: failed to parse eve.json line {line_number}"
                    )
                    continue

                event_type = str(event.get("event_type", "")).lower()
                if event_type:
                    raw_event_counts[event_type] += 1

                if eve_types and event_type and event_type not in eve_types:
                    continue

                if event_type:
                    event_counts[event_type] += 1

                if event_type == "dns":
                    dns_obj = event.get("dns")
                    if isinstance(dns_obj, dict):
                        rrname = (
                            str(
                                dns_obj.get("rrname", "")
                                or dns_obj.get("query", "")
                                or ""
                            )
                            .strip()
                            .lower()
                        )
                        if rrname:
                            dns_queries[rrname] += 1
                    continue

                if event_type == "http":
                    http_obj = event.get("http")
                    if isinstance(http_obj, dict):
                        host = str(http_obj.get("hostname", "") or "").strip().lower()
                        if host:
                            http_hosts[host] += 1
                    continue

                if event_type == "tls":
                    tls_obj = event.get("tls")
                    if isinstance(tls_obj, dict):
                        sni_value = str(tls_obj.get("sni", "") or "").strip().lower()
                        if sni_value:
                            tls_sni[sni_value] += 1
                    continue

                if event_type == "fileinfo":
                    file_obj = event.get("fileinfo")
                    if isinstance(file_obj, dict):
                        file_name = str(
                            file_obj.get("filename", "")
                            or file_obj.get("magic", "")
                            or ""
                        ).strip()
                        if file_name:
                            file_names[file_name] += 1
                    continue

                if event_type == "anomaly":
                    an_obj = event.get("anomaly")
                    if isinstance(an_obj, dict):
                        an_name = (
                            str(
                                an_obj.get("type", "")
                                or an_obj.get("event", "")
                                or "anomaly"
                            )
                            .strip()
                            .lower()
                        )
                    else:
                        an_name = "anomaly"
                    anomaly_counts[an_name] += 1
                    continue

                if event_type != "alert":
                    continue

                alert = event.get("alert")
                if not isinstance(alert, dict):
                    continue

                sid = str(alert.get("signature_id", "") or "").strip()
                if only_sid and sid not in only_sid:
                    continue
                if suppress_sid and sid and sid in suppress_sid:
                    continue

                signature = str(alert.get("signature", "")).strip() or "Suricata alert"
                severity = _suricata_alert_severity(alert.get("severity", "info"))
                src_ip = str(event.get("src_ip", "") or "")
                dst_ip = str(event.get("dest_ip", "") or "")
                protocol = str(event.get("proto", "") or "")
                action = str(alert.get("action", "") or "")
                category = str(alert.get("category", "") or "").strip()
                correlated_hits = 0
                for token in ("dns", "http", "tls", "file", "anomaly"):
                    if token in signature.lower() or token in category.lower():
                        correlated_hits += 1

                total_alerts += 1
                signature_counts[signature] += 1
                if src_ip:
                    signature_sources[signature][src_ip] += 1
                if dst_ip:
                    signature_destinations[signature][dst_ip] += 1
                if (
                    signature not in signature_sid
                    and alert.get("signature_id") is not None
                ):
                    signature_sid[signature] = str(alert.get("signature_id"))
                if signature not in signature_category and alert.get("category"):
                    signature_category[signature] = str(alert.get("category"))
                signature_correlated[signature] += correlated_hits
                if signature not in signature_tactic:
                    signature_tactic[signature] = _suricata_tactic(signature, category)
                if signature not in signature_severity or severity_rank.get(
                    severity, 99
                ) < severity_rank.get(signature_severity[signature], 99):
                    signature_severity[signature] = severity

                evidence_entry = " ".join(
                    part
                    for part in [
                        f"src={src_ip}" if src_ip else "",
                        f"dst={dst_ip}" if dst_ip else "",
                        f"proto={protocol}" if protocol else "",
                        f"action={action}" if action else "",
                    ]
                    if part
                )
                if evidence_entry:
                    # The five earliest (by event time), not the first five
                    # in the file: Suricata's threads write events in an
                    # order that differs from run to run.
                    kept = signature_evidence[signature]
                    candidate = (str(event.get("timestamp", "") or ""), evidence_entry)
                    if len(kept) < 5:
                        kept.append(candidate)
                    else:
                        latest = max(kept)
                        if candidate < latest:
                            kept[kept.index(latest)] = candidate
    except Exception as exc:
        errors.append(
            f"Suricata: failed to read eve.json ({type(exc).__name__}: {exc})"
        )
        return detections, errors, {}

    if not total_alerts:
        checks: dict[str, list[str]] = {
            "ids_alert_presence": ["No Suricata alert events matched current filters."],
            "engine_health": [f"eve_lines={eve_lines}"]
            if eve_lines
            else ["No eve lines read."],
        }
        stats: dict[str, object] = {
            "event_counts": dict(event_counts),
            "raw_event_counts": dict(raw_event_counts),
            "checks": checks,
            "top_sources": [],
            "top_destinations": [],
            "top_signatures": [],
            "eve_lines": eve_lines,
            "dns_queries": dns_queries.most_common(8),
            "http_hosts": http_hosts.most_common(8),
            "tls_sni": tls_sni.most_common(8),
            "file_names": file_names.most_common(8),
        }
        return detections, errors, stats

    detections.append(
        {
            "source": "Suricata",
            "severity": "high" if total_alerts >= 10 else "warning",
            "summary": "Suricata IDS alerts observed",
            "details": f"{total_alerts} alert event(s) across {len(signature_counts)} signature(s).",
            "confidence": "high" if total_alerts >= 10 else "medium",
            "evidence": _dedupe_evidence(
                [f"{sig}({count})" for sig, count in signature_counts.most_common(10)],
                limit=10,
            ),
        }
    )

    for signature, count in signature_counts.most_common(12):
        sid = signature_sid.get(signature)
        category = signature_category.get(signature)
        tactic_name, tactic_id = signature_tactic.get(signature, ("Other", "-"))
        uniq_src = len(signature_sources.get(signature, Counter()))
        uniq_dst = len(signature_destinations.get(signature, Counter()))
        confidence = _suricata_confidence(
            signature_severity.get(signature, "warning"),
            int(count),
            uniq_src,
            uniq_dst,
            int(signature_correlated.get(signature, 0)),
        )
        details_bits = [f"{count} hit(s)"]
        if sid:
            details_bits.append(f"sid={sid}")
        if category:
            details_bits.append(f"category={category}")
        details_bits.append(
            f"tactic={tactic_name}{f'({tactic_id})' if tactic_id != '-' else ''}"
        )
        details_bits.append(f"confidence={confidence}")
        detections.append(
            {
                "source": "Suricata",
                "severity": signature_severity.get(signature, "warning"),
                "summary": f"IDS alert: {signature}",
                "details": ", ".join(details_bits),
                "confidence": confidence,
                "sid": sid or "-",
                "category": category or "-",
                "tactic": tactic_name,
                "top_sources": signature_sources.get(signature, Counter()).most_common(
                    5
                ),
                "top_destinations": signature_destinations.get(
                    signature, Counter()
                ).most_common(5),
                "evidence": _dedupe_evidence(
                    [entry for _when, entry in sorted(signature_evidence.get(signature, []))], limit=5
                ),
            }
        )

    if dns_queries:
        detections.append(
            {
                "source": "Suricata",
                "severity": "info",
                "summary": "Suricata DNS telemetry",
                "details": f"{sum(dns_queries.values())} DNS event(s) in eve.",
                "evidence": _dedupe_evidence(
                    [f"{name}({count})" for name, count in dns_queries.most_common(8)],
                    limit=8,
                ),
            }
        )
    if http_hosts:
        detections.append(
            {
                "source": "Suricata",
                "severity": "info",
                "summary": "Suricata HTTP telemetry",
                "details": f"{sum(http_hosts.values())} HTTP event(s) in eve.",
                "evidence": _dedupe_evidence(
                    [f"{name}({count})" for name, count in http_hosts.most_common(8)],
                    limit=8,
                ),
            }
        )
    if tls_sni:
        detections.append(
            {
                "source": "Suricata",
                "severity": "info",
                "summary": "Suricata TLS telemetry",
                "details": f"{sum(tls_sni.values())} TLS event(s) in eve.",
                "evidence": _dedupe_evidence(
                    [f"{name}({count})" for name, count in tls_sni.most_common(8)],
                    limit=8,
                ),
            }
        )
    if file_names:
        detections.append(
            {
                "source": "Suricata",
                "severity": "warning" if sum(file_names.values()) >= 5 else "info",
                "summary": "Suricata file artifact telemetry",
                "details": f"{sum(file_names.values())} file-related event(s) in eve.",
                "evidence": _dedupe_evidence(
                    [f"{name}({count})" for name, count in file_names.most_common(8)],
                    limit=8,
                ),
            }
        )

    checks: dict[str, list[str]] = {
        "ids_alert_presence": [
            f"alerts={total_alerts}, signatures={len(signature_counts)}"
        ],
        "high_severity_alerts": [],
        "multi_host_fanout": [],
        "dns_suspicious_activity": [],
        "http_c2_upload_activity": [],
        "tls_sni_anomaly": [],
        "file_transfer_artifacts": [],
        "engine_health": [],
    }

    high_alert_count = sum(
        int(count)
        for sig_name, count in signature_counts.items()
        if signature_severity.get(sig_name) in {"critical", "high"}
    )
    if high_alert_count:
        checks["high_severity_alerts"].append(
            f"high_or_critical_alerts={high_alert_count}"
        )
    top_fanout = []
    for sig_name, src_counter in signature_sources.items():
        if (
            len(src_counter) >= 2
            or len(signature_destinations.get(sig_name, Counter())) >= 2
        ):
            top_fanout.append(
                (
                    sig_name,
                    len(src_counter),
                    len(signature_destinations.get(sig_name, Counter())),
                )
            )
    for sig_name, src_cnt, dst_cnt in sorted(
        top_fanout, key=lambda item: (-item[1], -item[2], item[0])
    )[:8]:
        checks["multi_host_fanout"].append(f"{sig_name} src={src_cnt} dst={dst_cnt}")
    if dns_queries:
        checks["dns_suspicious_activity"].extend(
            [f"{name}({count})" for name, count in dns_queries.most_common(6)]
        )
    if http_hosts:
        checks["http_c2_upload_activity"].extend(
            [f"{name}({count})" for name, count in http_hosts.most_common(6)]
        )
    if tls_sni:
        checks["tls_sni_anomaly"].extend(
            [f"{name}({count})" for name, count in tls_sni.most_common(6)]
        )
    if file_names:
        checks["file_transfer_artifacts"].extend(
            [f"{name}({count})" for name, count in file_names.most_common(6)]
        )
    checks["engine_health"].append(f"eve_lines={eve_lines}")
    checks["engine_health"].append(f"parsed_event_types_effective={len(event_counts)}")
    checks["engine_health"].append(f"parsed_event_types_raw={len(raw_event_counts)}")

    stats: dict[str, object] = {
        "event_counts": dict(event_counts),
        "raw_event_counts": dict(raw_event_counts),
        "checks": checks,
        "top_sources": Counter(
            {
                key: int(value)
                for key, value in _flatten_counter_map(signature_sources).items()
            }
        ).most_common(10),
        "top_destinations": Counter(
            {
                key: int(value)
                for key, value in _flatten_counter_map(signature_destinations).items()
            }
        ).most_common(10),
        "top_signatures": signature_counts.most_common(10),
        "eve_lines": eve_lines,
        "dns_queries": dns_queries.most_common(8),
        "http_hosts": http_hosts.most_common(8),
        "tls_sni": tls_sni.most_common(8),
        "file_names": file_names.most_common(8),
        "anomalies": anomaly_counts.most_common(8),
    }

    return detections, errors, stats


def _flatten_counter_map(values: dict[str, Counter[str]]) -> Counter[str]:
    flattened: Counter[str] = Counter()
    for counter in values.values():
        flattened.update(counter)
    return flattened


def _env_timeout_seconds(name: str, default: float) -> float:
    raw = os.getenv(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except Exception:
        return default
    return value if value > 0 else default


SURICATA_VERSION_TIMEOUT_SECONDS = _env_timeout_seconds(
    "PCAPPER_SURICATA_VERSION_TIMEOUT", 8.0
)
SURICATA_SCAN_TIMEOUT_SECONDS = _env_timeout_seconds(
    "PCAPPER_SURICATA_SCAN_TIMEOUT", 900.0
)
SURICATA_EVE_MAX_LINES = env_int("PCAPPER_SURICATA_EVE_MAX_LINES", 1_000_000, minimum=1)
SURICATA_EVE_MAX_LINE_BYTES = env_int(
    "PCAPPER_SURICATA_EVE_MAX_LINE_BYTES", 1_000_000, minimum=1024
)


def _merge_suricata_stats(base: dict, extra: dict) -> dict:
    """Sum the numeric leaves of two Suricata stats dicts (lists concatenate)."""
    merged = dict(base)
    for key, value in extra.items():
        current = merged.get(key)
        if isinstance(current, dict) and isinstance(value, dict):
            merged[key] = _merge_suricata_stats(current, value)
        elif isinstance(current, bool) or isinstance(value, bool):
            merged[key] = bool(current) or bool(value)
        elif isinstance(current, (int, float)) and isinstance(value, (int, float)):
            merged[key] = current + value
        elif isinstance(current, list) and isinstance(value, list):
            merged[key] = current + value
        elif key not in merged:
            merged[key] = value
    return merged


def _run_suricata_scan(
    path: Path,
    rules_path: Path | None = None,
    config_path: Path | None = None,
    eve_types: set[str] | None = None,
    suppress_sid: set[str] | None = None,
    only_sid: set[str] | None = None,
):
    """Suricata over a capture; a joined split capture is scanned part by part.

    Suricata reads one pcap per run, so each part gets its own run and the
    alerts, checks and stats are combined. Flows that cross a part boundary
    are seen by Suricata as two flows (one per part).
    """
    parts = capture_parts(path)
    if len(parts) == 1:
        return _run_suricata_scan_file(
            path, rules_path, config_path, eve_types, suppress_sid, only_sid
        )
    detections: list[dict[str, object]] = []
    errors: list[str] = []
    metadata: dict[str, object] = {}
    checks: dict[str, list[str]] = {}
    stats: dict[str, object] = {}
    for index, part in enumerate(parts):
        part_detections, part_errors, part_meta, part_checks, part_stats = (
            _run_suricata_scan_file(
                part, rules_path, config_path, eve_types, suppress_sid, only_sid, report_hash=False
            )
        )
        detections.extend(part_detections)
        errors.extend(f"part {index:03d}: {err}" for err in part_errors)
        if not metadata:
            metadata = dict(part_meta)
        else:
            metadata["scan_seconds"] = round(
                float(metadata.get("scan_seconds", 0) or 0)
                + float(part_meta.get("scan_seconds", 0) or 0),
                3,
            )
        for key, values in (part_checks or {}).items():
            checks.setdefault(key, []).extend(values)
        stats = _merge_suricata_stats(stats, part_stats or {})
    metadata["parts"] = len(parts)
    # Same digest the base summary reports for a joined capture: the parts'
    # bytes in order.
    metadata["pcap_sha256"] = capture_hashes(path)[0] or "-"
    return detections, errors, metadata, checks, stats


# Suricata runs started on a copy of the run's read (pcapper.fifo_feed), by
# (capture, rules, config), until the --suricata step takes theirs.
_SURICATA_FEEDS = FeedRegistry()


def _suricata_binary() -> str | None:
    configured_bin = os.environ.get("PCAPPER_SURICATA_BIN", "").strip()
    suricata_bin = str(Path(configured_bin).expanduser()) if configured_bin else shutil.which("suricata")
    if suricata_bin and configured_bin and not Path(suricata_bin).is_file():
        return None
    return suricata_bin


def _feed_key(path: Path, rules_path: Path | None, config_path: Path | None) -> tuple:
    from .pcap_cache import _path_key

    return (str(_path_key(path)), str(rules_path or ""), str(config_path or ""))


def start_suricata_feed(path: Path, rules_path: Path | None = None, config_path: Path | None = None) -> bool:
    """Start Suricata on a copy of the read the run makes of ``path`` -- one
    Suricata per part of a split capture, as Suricata scans them, each started
    when the read nears its part. Off unless PCAPPER_SURICATA_FEED=1:
    Suricata's results depend on the pace it is fed at -- fed slower than it
    reads a file (a run whose own analyses set the pace), it raises fewer
    alerts (asprox_24hr fed at 1 MB/s: 4,580 alerts, from the file 4,698).
    True
    when the feeds are set up."""
    suricata_bin = _suricata_binary()
    if os.environ.get("PCAPPER_SURICATA_FEED", "0") != "1" or not suricata_bin:
        return False

    def _command(source: str, workdir: Path) -> list[str]:
        (workdir / "out").mkdir()
        command = [suricata_bin, "-r", source, "-l", str(workdir / "out")]
        if config_path is not None:
            command.extend(["-c", str(config_path)])
        if rules_path is not None:
            command.extend(["-S", str(rules_path)])
        return command

    def _start(file: Path) -> None:
        key = _feed_key(file, rules_path, config_path)
        if key in _SURICATA_FEEDS or not can_feed(file):
            return
        try:
            _SURICATA_FEEDS.add(key, FifoFeed(file, _command, timeout=SURICATA_SCAN_TIMEOUT_SECONDS, name="suricata"))
        except Exception:  # noqa: BLE001 - Suricata then reads the file itself
            return

    start_part_feeds(path, _start)
    return True


def discard_suricata_feeds(path: Path | None = None) -> None:
    """Stop the feeds no Suricata step took up (one capture's, or all)."""
    if path is None:
        _SURICATA_FEEDS.discard()
        return
    for part in capture_parts(path):
        _SURICATA_FEEDS.discard(_feed_key(part, None, None)[0])
    forget_part_hooks(path)


# Free space an inflated copy of a capture leaves on the temporary disk.
_INFLATE_DISK_RESERVE = 1 << 30
_INFLATE_CHECK_BYTES = 64 << 20


def _inflate_to(path: Path, target: Path) -> None:
    """Write the inflated bytes of a gzip-compressed capture to ``target``,
    stopping before the disk is full: gzip packs up to 1,000 to 1, so a few MB
    of capture can ask for all of it."""
    with open_capture_file(path) as source, open(target, "wb") as out:
        written = next_check = 0
        while chunk := source.read(1 << 20):
            due = written >= next_check
            if due:  # reads may be short: a threshold, not a multiple
                next_check = written + _INFLATE_CHECK_BYTES
            if due and shutil.disk_usage(target.parent).free < _INFLATE_DISK_RESERVE:
                raise OSError(
                    f"{path.name} inflates to more than the temporary disk can hold "
                    f"(stopped after {written >> 20} MB)"
                )
            out.write(chunk)
            written += len(chunk)


def _run_suricata_scan_file(
    path: Path,
    rules_path: Path | None = None,
    config_path: Path | None = None,
    eve_types: set[str] | None = None,
    suppress_sid: set[str] | None = None,
    only_sid: set[str] | None = None,
    report_hash: bool = True,
) -> tuple[
    list[dict[str, object]],
    list[str],
    dict[str, object],
    dict[str, list[str]],
    dict[str, object],
]:
    configured_bin = os.environ.get("PCAPPER_SURICATA_BIN", "").strip()
    suricata_bin = (
        str(Path(configured_bin).expanduser())
        if configured_bin
        else shutil.which("suricata")
    )
    if suricata_bin and configured_bin and not Path(suricata_bin).is_file():
        suricata_bin = None
    if not suricata_bin:
        return [], ["Suricata binary not found (PATH or PCAPPER_SURICATA_BIN)."], {}, {}, {}

    errors: list[str] = []
    metadata: dict[str, object] = {
        "engine": "Suricata",
        "binary": suricata_bin,
        "pcap_sha256": "-",  # filled in once the scan is done (see below)
    }
    for warning in executable_path_warnings(Path(suricata_bin)):
        errors.append(f"Suricata trust warning: {warning}")
    checks: dict[str, list[str]] = {}
    stats: dict[str, object] = {}

    version_text = "-"
    for cmd in ([suricata_bin, "--build-info"], [suricata_bin, "-V"]):
        try:
            version_run = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=SURICATA_VERSION_TIMEOUT_SECONDS,
            )
            candidate = (version_run.stdout or version_run.stderr or "").strip()
            if candidate:
                version_text = candidate.splitlines()[0].strip()
                break
        except subprocess.TimeoutExpired:
            version_text = f"timeout>{SURICATA_VERSION_TIMEOUT_SECONDS:.1f}s"
            continue
        except Exception:
            continue
    metadata["version"] = version_text

    used_feed: FifoFeed | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="pcapper-suricata-") as tmpdir:
            output_dir = Path(tmpdir)
            command = [suricata_bin, "-r", str(path), "-l", str(output_dir)]
            if config_path is not None:
                command.extend(["-c", str(config_path)])
            if rules_path is not None:
                command.extend(["-S", str(rules_path)])
            redacted_command = [
                Path(suricata_bin).name,
                "-r",
                path.name,
                "-l",
                "<tmpdir>",
            ]
            if config_path is not None:
                redacted_command.extend(["-c", config_path.name])
            if rules_path is not None:
                redacted_command.extend(["-S", rules_path.name])
            metadata["command"] = " ".join(redacted_command)
            if config_path is not None:
                metadata["config"] = config_path.name
            if rules_path is not None:
                metadata["rules"] = rules_path.name
                try:
                    age_days = max(
                        0.0, (time.time() - rules_path.stat().st_mtime) / 86400.0
                    )
                    metadata["rules_age_days"] = round(age_days, 2)
                except Exception:
                    metadata["rules_age_days"] = "-"

            started = time.monotonic()
            feed = _SURICATA_FEEDS.take(_feed_key(path, rules_path, config_path))
            fed = None
            if feed is not None:
                fed = feed.result()  # Suricata ran on a copy of the run's read
                if fed is not None:
                    output_dir = feed.workdir / "out"
                    used_feed = feed
            if fed is not None:
                result = subprocess.CompletedProcess(command, fed[0], fed[1], fed[2])
                scan_seconds = fed[3]
            else:
                if is_gzip_file(path):
                    # Suricata reads no gzip: it scans an inflated copy.
                    inflated = output_dir / "capture.inflated"
                    _inflate_to(path, inflated)
                    command[2] = str(inflated)
                result = subprocess.run(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                    timeout=SURICATA_SCAN_TIMEOUT_SECONDS,
                )
                scan_seconds = time.monotonic() - started
            metadata["scan_seconds"] = round(max(0.0, scan_seconds), 3)
            metadata["exit_code"] = int(result.returncode)

            if result.returncode != 0:
                err = (result.stderr or result.stdout or "").strip()
                if err:
                    err = err.splitlines()[-1]
                errors.append(
                    f"Suricata scan failed (exit {result.returncode})"
                    + (f": {err}" if err else "")
                )
                return [], errors, metadata, checks, stats

            eve_path = output_dir / "eve.json"
            if not eve_path.exists():
                errors.append("Suricata scan completed but eve.json was not produced.")
                return [], errors, metadata, checks, stats

            detections, parse_errors, parse_stats = _parse_suricata_eve_alerts(
                eve_path,
                eve_types=eve_types,
                only_sid=only_sid,
                suppress_sid=suppress_sid,
            )
            errors.extend(parse_errors)
            stats = parse_stats
            checks = (
                parse_stats.get("checks", {}) if isinstance(parse_stats, dict) else {}
            )
            metadata["eve_lines"] = (
                int(parse_stats.get("eve_lines", 0) or 0)
                if isinstance(parse_stats, dict)
                else 0
            )
            metadata["event_types"] = (
                len(parse_stats.get("event_counts", {}) or {})
                if isinstance(parse_stats, dict)
                else 0
            )
            metadata["event_types_raw"] = (
                len(parse_stats.get("raw_event_counts", {}) or {})
                if isinstance(parse_stats, dict)
                else 0
            )
            return detections, errors, metadata, checks, stats
    except subprocess.TimeoutExpired:
        metadata["scan_seconds"] = round(SURICATA_SCAN_TIMEOUT_SECONDS, 3)
        errors.append(
            f"Suricata scan timed out after {SURICATA_SCAN_TIMEOUT_SECONDS:.1f}s"
        )
        return [], errors, metadata, checks, stats
    except Exception as exc:
        errors.append(f"Suricata scan failed: {type(exc).__name__}: {exc}")
        return [], errors, metadata, checks, stats
    finally:
        if used_feed is not None:
            used_feed.close()  # its work directory: the FIFO and the eve.json read above
        # After the scan: hashed by the read that fed Suricata (or the run's
        # own read). A part of a split capture reports none of its own: the
        # joined capture's hash replaces it.
        if report_hash:
            metadata["pcap_sha256"] = capture_hashes(path)[0] or "-"


def analyze_suricata(
    path: Path,
    show_status: bool = True,
    rules_path: Path | None = None,
    config_path: Path | None = None,
    eve_types: set[str] | None = None,
    suppress_sid: set[str] | None = None,
    only_sid: set[str] | None = None,
    strict: bool = False,
) -> ThreatSummary:
    del show_status  # kept for interface compatibility with other analyzers
    detections, errors, metadata, checks, stats = _run_suricata_scan(
        path,
        rules_path=rules_path,
        config_path=config_path,
        eve_types=eve_types,
        suppress_sid=suppress_sid,
        only_sid=only_sid,
    )
    if not detections and not errors:
        detections = [
            {
                "source": "Suricata",
                "severity": "info",
                "summary": "Suricata scan completed",
                "details": "No IDS alerts were generated for this capture.",
            }
        ]
    if strict and errors:
        detections.insert(
            0,
            {
                "source": "Suricata",
                "severity": "critical",
                "summary": "Suricata strict mode failed",
                "details": f"Strict mode enabled and {len(errors)} scan/health error(s) occurred.",
            },
        )

    event_counts = stats.get("event_counts", {}) if isinstance(stats, dict) else {}
    return ThreatSummary(
        path=path,
        detections=detections,
        errors=errors,
        total_packets=0,
        first_seen=None,
        last_seen=None,
        duration=None,
        ot_protocol_counts={},
        public_ot_pairs=[],
        ot_peer_internal=[],
        ot_peer_external=[],
        ot_risk_score=0,
        ot_risk_findings=[],
        storyline=[],
        suricata_metadata=metadata,
        suricata_checks=checks,
        suricata_event_counts=event_counts,
        deterministic_checks={},
        threat_hypotheses=[],
        benign_context=[],
    )


_SEVERITY_RANK = {"critical": 4, "high": 3, "warning": 2, "medium": 2, "low": 1, "info": 0}


def _append_ot_anomalies(
    detections: list[dict[str, object]],
    source: str,
    anomalies: list[object],
) -> None:
    # Aggregate by finding TYPE (title) rather than emitting one detection per
    # anomaly. A write-heavy OT capture produces dozens of e.g. "Suspicious CIP
    # Service" anomalies (one per service/target); surfacing them as dozens of
    # separate critical/high detections inflates the threat count and floods the
    # triage view. One detection per type — with the occurrence count and top
    # sources/destinations — is what an analyst needs; they drill into the
    # protocol view (--enip/--cip) for the per-event detail.
    grouped: dict[str, dict[str, object]] = {}
    order: list[str] = []
    for anomaly in anomalies:
        title = str(getattr(anomaly, "title", "OT Anomaly"))
        description = str(getattr(anomaly, "description", ""))
        src = str(getattr(anomaly, "src", "") or "")
        dst = str(getattr(anomaly, "dst", "") or "")
        sev = _normalize_severity(getattr(anomaly, "severity", "info"))
        grp = grouped.get(title)
        if grp is None:
            grp = {
                "severity": sev,
                "count": 0,
                "descs": [],
                "srcs": Counter(),
                "dsts": Counter(),
                "seen": set(),
                "attack": [],
            }
            grouped[title] = grp
            order.append(title)
        if _SEVERITY_RANK.get(sev, 0) > _SEVERITY_RANK.get(str(grp["severity"]), 0):
            grp["severity"] = sev
        attack = _attack_tag(anomaly)
        if attack and attack not in grp["attack"]:  # type: ignore[operator]
            grp["attack"].append(attack)  # type: ignore[union-attr]
        ev_key = (description, src, dst)
        if ev_key in grp["seen"]:  # type: ignore[operator]
            continue
        grp["seen"].add(ev_key)  # type: ignore[union-attr]
        grp["count"] = int(grp["count"]) + 1
        if description and description not in grp["descs"] and len(grp["descs"]) < 5:  # type: ignore[operator]
            grp["descs"].append(description)  # type: ignore[union-attr]
        if src:
            grp["srcs"][src] += 1  # type: ignore[index]
        if dst:
            grp["dsts"][dst] += 1  # type: ignore[index]
    for title in order:
        grp = grouped[title]
        count = int(grp["count"])
        details = "; ".join(grp["descs"][:4])  # type: ignore[index]
        if count > 1:
            details = f"{count} occurrences. {details}".strip()
        item: dict[str, object] = {
            "source": source,
            "severity": grp["severity"],
            "summary": title,
            "details": details[:400],
        }
        srcs: Counter = grp["srcs"]  # type: ignore[assignment]
        dsts: Counter = grp["dsts"]  # type: ignore[assignment]
        if srcs:
            item["top_sources"] = srcs.most_common(5)
        if dsts:
            item["top_destinations"] = dsts.most_common(5)
        if grp["attack"]:
            item["attack"] = "; ".join(grp["attack"])  # type: ignore[arg-type]
        detections.append(item)


# Where analyzers file the ATT&CK technique(s) of a finding: an anomaly's
# ``attack`` attribute, a detection's "attack"/"technique"/"mitre" key.
_ATTACK_TAG_KEYS = ("attack", "technique", "mitre")


def _attack_tag(finding: object) -> str:
    """The analyzer's own ATT&CK tag on an anomaly object or dict ("" for
    none). Carried onto the detection so --mitre maps what the analyzer saw
    rather than inferring it from words in the title."""
    for key in _ATTACK_TAG_KEYS:
        value = finding.get(key) if isinstance(finding, dict) else getattr(finding, key, None)
        if isinstance(value, (set, frozenset)):
            value = sorted(str(entry) for entry in value)
        if isinstance(value, (list, tuple)):
            value = "; ".join(str(entry) for entry in value if entry)
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _append_detection_items(
    detections: list[dict[str, object]],
    source: str,
    items: list[dict[str, object]] | None,
) -> None:
    if not items:
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        # Apply the skeptical filter (default-on; --strict CLI flag bypasses
        # by setting the module-level default). Attaches ``skeptical_*``
        # annotation keys when a known-FP shape matches; renderer picks them
        # up and shows a ``[skeptical: <rule>]`` marker inline. See
        # ``pcapper.skeptical`` for the rule registry.
        #
        # Then tag with the hypothesis lens (no-op unless the CLI's
        # --hypothesis <REGEX> was set). Adds a ``hypothesis_relevance``
        # key valued ``relevant`` / ``adjacent`` / ``unrelated`` so the
        # reviewer can scan for the findings that touch the hunt hypothesis.
        merged = apply_skeptical_filter({"source": source, **item})
        merged = _annotate_hypothesis(merged)
        detections.append(merged)


def _append_anomaly_items(
    detections: list[dict[str, object]],
    source: str,
    anomalies: list[object] | None,
) -> None:
    if not anomalies:
        return
    for anomaly in anomalies:
        if isinstance(anomaly, dict):
            severity = _normalize_severity(anomaly.get("severity", "info"))
            summary = str(anomaly.get("title") or anomaly.get("summary") or "Anomaly")
            details = str(anomaly.get("details") or anomaly.get("description") or "")
            item: dict[str, object] = {
                "source": source,
                "severity": severity,
                "summary": summary,
                "details": details,
            }
            src = anomaly.get("src") or anomaly.get("source_ip")
            dst = anomaly.get("dst") or anomaly.get("dest_ip")
            if src:
                item["top_sources"] = [(str(src), 1)]
            if dst:
                item["top_destinations"] = [(str(dst), 1)]
            attack = _attack_tag(anomaly)
            if attack:
                item["attack"] = attack
            detections.append(item)
            continue

        title = str(
            getattr(anomaly, "title", "")
            or getattr(anomaly, "summary", "")
            or getattr(anomaly, "type", "")
            or "Anomaly"
        )
        details = str(
            getattr(anomaly, "details", "") or getattr(anomaly, "description", "") or ""
        )
        severity = _normalize_severity(getattr(anomaly, "severity", "info"))
        item = {
            "source": source,
            "severity": severity,
            "summary": title,
            "details": details,
        }
        src = getattr(anomaly, "src", None) or getattr(anomaly, "src_ip", None)
        dst = getattr(anomaly, "dst", None) or getattr(anomaly, "dst_ip", None)
        if src:
            item["top_sources"] = [(str(src), 1)]
        if dst:
            item["top_destinations"] = [(str(dst), 1)]
        attack = _attack_tag(anomaly)
        if attack:
            item["attack"] = attack
        detections.append(item)


_ARP_THREAT_SEVERITY = {
    "ARP Spoofing": "high",
    "Poisoning Indicators": "high",
    "Address Impersonation": "high",
    "Failover/Poisoning Signal": "high",
    "ARP Sweep": "warning",
    "Layer2 Flooding": "warning",
}


_DHCP_THREAT_SEVERITY = {
    "Rogue DHCP Server": "high",
    "DHCP Starvation": "high",
    "DHCP NAK Flooding": "warning",
    "Lease Brute Force/Enumeration": "warning",
    "DHCP Probing/Scanning": "warning",
    "DHCP Beaconing": "info",
    "DHCP Option Exfiltration": "warning",
    "Public DHCP Infrastructure Exposure": "high",
}


def _collect_ot_command_hits(source: str, summary: object) -> tuple[Counter[str], str]:
    """The state-changing commands of one OT analyzer's summary and their
    grade, by the rule --ot-commands counts and grades them with: requests
    only (a device answering a write is not a writer), each protocol as its
    own analyzer classifies it (an ADS ReadWrite is a symbol lookup unless it
    goes through a sum-write group), graded by the most consequential kind of
    command seen and never by how many. The keyword list used here before
    counted replies, filed ADS lookups and notification unsubscribes as
    writes, and called them HIGH where --ot-commands said MEDIUM."""
    hits = control_command_counts(source, summary)
    return hits, worst_command_severity(hits)


def _counter_total(value: object) -> int:
    if isinstance(value, Counter):
        return int(sum(value.values()))
    return 0


def _protocol_packet_count(summary: object) -> int:
    packet_keys = [
        "enip_packets",
        "cip_packets",
        "modbus_packets",
        "dnp3_packets",
        "iec104_packets",
        "bacnet_packets",
        "profinet_packets",
        "s7_packets",
        "opc_packets",
        "ethercat_packets",
        "fins_packets",
        "crimson_packets",
        "pcworx_packets",
        "melsec_packets",
        "codesys_packets",
        "niagara_packets",
        "mms_packets",
        "srtp_packets",
        "df1_packets",
        "pccc_packets",
        "csp_packets",
        "modicon_packets",
        "yokogawa_packets",
        "honeywell_packets",
        "mqtt_packets",
        "coap_packets",
        "hart_packets",
        "prconos_packets",
        "iccp_packets",
    ]
    for key in packet_keys:
        value = getattr(summary, key, None)
        if isinstance(value, int) and value > 0:
            return value

    for key, value in vars(summary).items():
        if (
            key.endswith("_packets")
            and key != "total_packets"
            and isinstance(value, int)
            and value > 0
        ):
            return value
    return 0


def _ot_presence_confident(
    source: str, summary: object, anomalies: list[object]
) -> bool:
    packet_count = _protocol_packet_count(summary)
    requests = int(getattr(summary, "requests", 0) or 0)
    responses = int(getattr(summary, "responses", 0) or 0)
    artifacts_count = len(getattr(summary, "artifacts", []) or [])
    anomalies_count = len(anomalies)

    semantic_signal = 0
    semantic_signal += _counter_total(getattr(summary, "enip_commands", Counter()))
    semantic_signal += _counter_total(getattr(summary, "cip_services", Counter()))
    semantic_signal += _counter_total(
        getattr(summary, "suspicious_services", Counter())
    )
    semantic_signal += _counter_total(getattr(summary, "high_risk_services", Counter()))
    semantic_signal += _counter_total(getattr(summary, "status_codes", Counter()))

    if source in {"CIP", "EtherNet/IP"}:
        session_count = len(getattr(summary, "sessions", Counter()) or [])
        identity_count = len(getattr(summary, "identities", []) or [])
        if packet_count >= 12 and semantic_signal >= 8 and (requests + responses) >= 8:
            return True
        if packet_count >= 8 and session_count >= 2 and semantic_signal >= 6:
            return True
        if packet_count >= 6 and identity_count >= 1 and semantic_signal >= 4:
            return True
        if packet_count >= 10 and anomalies_count >= 3 and semantic_signal >= 8:
            return True
        return False

    if packet_count >= 8:
        return True
    if packet_count >= 4 and anomalies_count >= 3:
        return True
    if packet_count >= 4 and artifacts_count >= 5:
        return True
    return False


def _payload_bytes(pkt) -> bytes:
    if Raw is not None and pkt.haslayer(Raw):
        try:
            return bytes(pkt[Raw].load)
        except Exception:
            return b""
    if TCP is not None and pkt.haslayer(TCP):
        try:
            return bytes(pkt[TCP].payload)
        except Exception:
            return b""
    if UDP is not None and pkt.haslayer(UDP):
        try:
            return bytes(pkt[UDP].payload)
        except Exception:
            return b""
    return b""


def _lite_flow(record: LitePacket) -> Optional[tuple]:
    """``(is_tcp, sport, dport, flags, payload)`` of a lite record whose only
    TCP/UDP layer carries a ``Raw`` payload or none, as analyze_threats reads
    them from scapy: ``payload`` is :func:`_payload_bytes`' answer (the Raw
    load, else ``bytes(transport.payload)``: the Ethernet padding behind an
    empty segment, or nothing) and ``flags`` the 9-bit TCP flags as an int
    (None for UDP). Such a packet has no DNS layer. None when only scapy can
    tell: no TCP/UDP layer, a payload scapy dissects further, UNSUPPORTED."""
    l4 = record.lite_l4()
    if l4 is None or l4 is UNSUPPORTED or l4[5] < 0:
        return None
    data = record.original
    payload = data[l4[5] : l4[6]] if l4[6] > l4[5] else data[l4[7] :]
    return (l4[0], l4[1], l4[2], l4[4], payload)


def _strict_enip_cip_marker(payload: bytes) -> tuple[bool, bool]:
    if len(payload) < 24:
        return False, False

    command = int.from_bytes(payload[0:2], "little")
    if command not in ENIP_COMMAND_SET:
        return False, False

    length = int.from_bytes(payload[2:4], "little")
    if length <= 0 or length > len(payload) - 24:
        return False, False

    encap_data = payload[24 : 24 + length]
    if not encap_data:
        return True, False

    cip_like = False
    if command in {0x006F, 0x0070} and len(encap_data) >= 10:
        scan = encap_data[: min(96, len(encap_data))]
        for idx in range(len(scan)):
            if (scan[idx] & 0x7F) in CIP_SERVICE_CODE_SET:
                cip_like = True
                break

    return True, cip_like


def _strict_dnp3_marker(payload: bytes) -> bool:
    if len(payload) < 10:
        return False
    idx = payload.find(b"\x05\x64")
    if idx == -1 or len(payload) - idx < 10:
        return False
    frame_len = int(payload[idx + 2])
    return 5 <= frame_len <= 255


# Ephemeral/dynamic source-port floor. Linux uses 32768+, Windows 49152+; we
# take the lower bound so a server response (server_port -> ephemeral) is still
# recognized as OT while a coincidental ephemeral source port is not.
_EPHEMERAL_PORT_MIN = 32768


def _ot_proto_for_flow(sport: int, dport: int) -> tuple[str, int] | None:
    """Classify a TCP/UDP flow as OT only when the OT port is the *server* side.

    Port-number matching alone produces false positives: a host's ephemeral
    source port can collide with an OT port (e.g. a TCP DNS query to
    ``8.8.8.8:53`` whose ephemeral source port happens to be 44818 would
    otherwise be reported as "EtherNet/IP -> 8.8.8.8"). The OT service is the
    listener, so a flow is OT when the OT port is the destination (client ->
    server), or the source with an ephemeral destination (server -> client
    response). An OT port appearing as the source while the destination is a
    well-known/registered port (the real server) is an ephemeral collision and
    is not OT.

    Returns ``(proto_name, ot_port)`` or ``None``.
    """
    if dport in OT_PORTS:
        return OT_PORTS[dport], dport
    if sport in OT_PORTS and dport >= _EPHEMERAL_PORT_MIN:
        return OT_PORTS[sport], sport
    return None


AUTH_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    110: "POP3",
    143: "IMAP",
    389: "LDAP",
    445: "SMB",
    3389: "RDP",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
}

LATERAL_PORTS: dict[int, str] = {
    135: "MSRPC",
    139: "NetBIOS-SSN",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM",
    5986: "WinRM TLS",
    22: "SSH",
    5900: "VNC",
    1433: "MSSQL",
}

WEB_PORTS = {80, 443, 8080, 8000, 8443}

FAILED_AUTH_PATTERNS = [
    "authentication failed",
    "login failed",
    "invalid password",
    "incorrect password",
    "access denied",
    "535 5.7.8",
    "-err",
    "auth failed",
    "authorization failed",
]

# Markers must be specific enough not to fire on ordinary text. Short generic
# tokens (notably "nc " — which matches "Inc ", "func ", "sync ") were removed
# because they matched constantly in benign payloads; netcat is now matched via
# its unambiguous reverse-shell forms below. Each marker maps to the ATT&CK
# tactic it most strongly implies, used to tag the resulting detection.
SUSPICIOUS_PAYLOAD_MARKERS_TACTICS: dict[str, str] = {
    # Execution / command interpreters (TA0002)
    "powershell -": "Execution",
    "powershell.exe": "Execution",
    "cmd.exe /c": "Execution",
    "cmd /c ": "Execution",
    "/bin/sh -": "Execution",
    "/bin/bash -": "Execution",
    "cscript ": "Execution",
    "wscript ": "Execution",
    "mshta ": "Execution",
    "wmic ": "Execution",
    # Defense evasion / encoded & proxy execution (TA0005)
    "-encodedcommand": "Defense Evasion",
    "-enc ": "Defense Evasion",
    "frombase64string": "Defense Evasion",
    "iex(": "Defense Evasion",
    "invoke-expression": "Defense Evasion",
    "downloadstring": "Defense Evasion",
    "rundll32 ": "Defense Evasion",
    "regsvr32 ": "Defense Evasion",
    "bitsadmin /": "Defense Evasion",
    "certutil -": "Defense Evasion",
    "msiexec /": "Defense Evasion",
    # Ingress tool transfer (TA0011)
    "wget http": "Command & Control",
    "curl http": "Command & Control",
    "/dev/tcp/": "Command & Control",
    "nc -e": "Command & Control",
    "nc -lvp": "Command & Control",
    "ncat ": "Command & Control",
    # Discovery (TA0007)
    "whoami /": "Discovery",
    "net user ": "Discovery",
    "net localgroup": "Discovery",
    "net group ": "Discovery",
    # Persistence (TA0003)
    "schtasks /create": "Persistence",
    "reg add ": "Persistence",
    # Credential access (TA0006)
    "mimikatz": "Credential Access",
    "sekurlsa": "Credential Access",
    "lsass.dmp": "Credential Access",
    # Impact / anti-recovery (TA0040)
    "vssadmin delete": "Impact",
    "wevtutil cl": "Impact",
}
SUSPICIOUS_PAYLOAD_MARKERS = list(SUSPICIOUS_PAYLOAD_MARKERS_TACTICS.keys())

FAILED_AUTH_PATTERNS_BYTES = [
    pattern.encode("utf-8", errors="ignore") for pattern in FAILED_AUTH_PATTERNS
]
SUSPICIOUS_PAYLOAD_MARKERS_BYTES = [
    pattern.encode("utf-8", errors="ignore") for pattern in SUSPICIOUS_PAYLOAD_MARKERS
]

OBFUSCATION_IOC_KINDS = {
    "ioc_url",
    "ioc_domain",
    "ioc_ipv4",
    "ioc_email",
    "ioc_hash",
}

OT_SENSITIVE_ARTIFACT_TOKENS = (
    "safety",
    "security",
    "firmware",
    "program",
    "download",
    "write",
    "override",
    "estop",
    "trip",
    "interlock",
    "sensitive",
)


def _ot_risk_posture_from_detections(
    detections: list[dict[str, object]],
    public_ot_flows: int,
    control_hits: int,
) -> tuple[int, list[str]]:
    high_sev_ot = 0
    high_sev_general = 0
    for item in detections:
        source = str(item.get("source", "")).lower()
        severity = str(item.get("severity", "info")).lower()
        summary = str(item.get("summary", "")).lower()
        if severity not in {"high", "critical"}:
            continue
        is_ot = "ot/ics" in source or any(
            token in summary
            for token in (
                "modbus",
                "dnp3",
                "iec-104",
                "s7",
                "enip",
                "cip",
                "opc",
                "bacnet",
            )
        )
        if is_ot:
            high_sev_ot += 1
        else:
            high_sev_general += 1

    score, findings = compute_ot_risk_posture(
        public_ot_flows=public_ot_flows,
        control_hits=control_hits,
        anomaly_hits=high_sev_ot,
        high_sev_ot=high_sev_ot,
        high_sev_general=high_sev_general,
    )
    return score, dedupe_findings(findings, limit=6)


def _threats_storyline(
    detections: list[dict[str, object]],
    ot_protocol_counts: dict[str, int],
    risk_score: int,
    risk_findings: list[str],
    first_seen: Optional[float] = None,
    last_seen: Optional[float] = None,
    duration_seconds: Optional[float] = None,
) -> list[str]:
    if not detections:
        return ["No notable threat detections observed."]

    def _fmt_time(value: Optional[float]) -> str:
        if value is None:
            return "unknown time"
        try:
            # Render in UTC (ISO-8601 Z) for forensic unambiguity; the prior
            # datetime.fromtimestamp(...) implicitly used the analyst's local
            # timezone, which is unsafe for evidence timestamps.
            return format_ts(float(value))
        except Exception:
            return "unknown time"

    def _extract_first_int(text: str) -> int:
        match = re.search(r"\b(\d{1,9})\b", text)
        if not match:
            return 0
        try:
            return int(match.group(1))
        except Exception:
            return 0

    def _extract_flow_triplet(text: str) -> tuple[str, str, str]:
        pattern = r"(\d{1,3}(?:\.\d{1,3}){3})\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})([^,;]*)"
        match = re.search(pattern, text)
        if not match:
            return "", "", ""
        return match.group(1), match.group(2), match.group(3).strip()

    def _stage_for_item(item: dict[str, object]) -> str:
        source = str(item.get("source", "")).lower()
        summary = str(item.get("summary", "")).lower()
        details = str(item.get("details", "")).lower()
        blob = f"{source} {summary} {details}"
        if any(
            token in blob
            for token in ("scan", "sweep", "recon", "enumeration", "probing")
        ):
            return "recon"
        if any(
            token in blob for token in ("brute-force", "credential", "auth", "password")
        ):
            return "access"
        if any(token in blob for token in ("lateral", "smb", "rdp", "winrm", "ssh")):
            return "movement"
        if any(token in blob for token in ("beacon", "c2", "command and control")):
            return "c2"
        if any(
            token in blob for token in ("exfil", "outbound", "transfer", "dns tunn")
        ):
            return "exfil"
        return "other"

    def _narrative_for_item(item: dict[str, object]) -> str:
        summary = str(item.get("summary", "")).strip()
        details = str(item.get("details", "")).strip()
        evidence = item.get("evidence")
        evidence_list = (
            [str(value) for value in evidence] if isinstance(evidence, list) else []
        )
        evidence_blob = "; ".join(evidence_list[:2])
        blob = f"{details}; {evidence_blob}".strip("; ")

        if "port sweep" in summary.lower():
            src, dst, suffix = _extract_flow_triplet(blob or details)
            count = _extract_first_int(suffix or details)
            if src and dst and count:
                return f"{src} scanned {dst} across about {count} destination ports."
            if src and dst:
                return f"{src} performed a broad port sweep against {dst}."

        if "host sweep" in summary.lower():
            match = re.search(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s*->\s*\*:(\d+)\s*\((\d+)\s+hosts\)",
                blob or details,
            )
            if match:
                return (
                    f"{match.group(1)} probed port {match.group(2)} across {match.group(3)} internal hosts "
                    "in host-sweep behavior."
                )

        if "beacon" in summary.lower() or "c2" in summary.lower():
            src, dst, suffix = _extract_flow_triplet(blob or details)
            count_match = re.search(r"count=(\d+)", blob)
            if src and dst and count_match:
                return f"Periodic beacon traffic was observed from {src} to {dst} ({count_match.group(1)} callbacks)."
            if src and dst:
                return f"Periodic beacon traffic was observed from {src} to {dst}."

        if "large outbound" in summary.lower() or "transfer" in summary.lower():
            src, dst, _suffix = _extract_flow_triplet(details)
            bytes_sent = _extract_first_int(details)
            if src and dst and bytes_sent:
                return (
                    f"{src} transferred roughly {bytes_sent} bytes outbound to {dst}."
                )
            if src and dst:
                return f"A large outbound transfer occurred from {src} to {dst}."

        if details:
            return f"{summary}: {details}"
        return summary

    def _extract_all_flow_pairs(item: dict[str, object]) -> list[tuple[str, str]]:
        details = str(item.get("details", "") or "")
        evidence = item.get("evidence")
        evidence_text = ""
        if isinstance(evidence, list):
            evidence_text = "; ".join(str(value) for value in evidence[:6])
        elif isinstance(evidence, str):
            evidence_text = evidence
        blob = f"{details}; {evidence_text}"
        pairs: list[tuple[str, str]] = []
        for match in re.finditer(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})", blob
        ):
            src_ip = match.group(1)
            dst_ip = match.group(2)
            if src_ip and dst_ip and src_ip != dst_ip:
                pairs.append((src_ip, dst_ip))
        return list(dict.fromkeys(pairs))

    severity_order = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    sorted_dets = sorted(
        detections,
        key=lambda item: (
            severity_order.get(str(item.get("severity", "info")).lower(), 99),
            -_extract_first_int(str(item.get("details", ""))),
        ),
    )

    staged: dict[str, dict[str, object]] = {}
    stage_order = ["recon", "access", "movement", "c2", "exfil"]
    for item in sorted_dets:
        stage = _stage_for_item(item)
        if stage in stage_order and stage not in staged:
            staged[stage] = item

    timeline_markers: list[str] = []
    if first_seen is not None:
        timeline_markers.append(f"at {_fmt_time(first_seen)}")
    if last_seen is not None and last_seen != first_seen:
        timeline_markers.append(f"through {_fmt_time(last_seen)}")
    window_text = " ".join(timeline_markers).strip()

    storyline: list[str] = []
    if window_text:
        if duration_seconds is not None and duration_seconds > 0:
            storyline.append(
                f"During the capture window {window_text} ({duration_seconds:.1f}s), we observed this sequence:"
            )
        else:
            storyline.append(
                f"During the capture window {window_text}, we observed this sequence:"
            )
    else:
        storyline.append("During this capture, we observed this sequence:")

    stage_prefixes = {
        "recon": "First,",
        "access": "Then,",
        "movement": "Next,",
        "c2": "After that,",
        "exfil": "Finally,",
    }
    for stage in stage_order:
        item = staged.get(stage)
        if not item:
            continue
        sentence = _narrative_for_item(item)
        prefix = stage_prefixes.get(stage, "Then,")
        storyline.append(f"{prefix} {sentence}")

    # Host-chaining hint: if host B appears as destination from host A, and B also acts as an
    # active source in recon/movement/C2/exfil detections, narrate potential host-to-host chaining.
    source_activity: dict[str, set[str]] = defaultdict(set)
    source_example: dict[str, str] = {}
    observed_pairs: list[tuple[str, str]] = []
    for item in sorted_dets:
        stage = _stage_for_item(item)
        pairs = _extract_all_flow_pairs(item)
        for src_ip, dst_ip in pairs:
            observed_pairs.append((src_ip, dst_ip))
            source_activity[src_ip].add(stage)
            source_example.setdefault(src_ip, str(item.get("summary", "")).strip())

    transition_stage_names = {
        "recon": "reconnaissance",
        "movement": "lateral movement",
        "c2": "command-and-control",
        "exfil": "exfiltration",
    }
    transition_signal_stages = ("recon", "movement", "c2", "exfil")
    transition_sentence = ""
    for src_ip, dst_ip in observed_pairs:
        dst_stages = source_activity.get(dst_ip, set())
        stage_hit = next(
            (name for name in transition_signal_stages if name in dst_stages), ""
        )
        if not stage_hit:
            continue
        stage_label = transition_stage_names.get(stage_hit, stage_hit)
        dst_example = source_example.get(dst_ip, "follow-on network activity")
        transition_sentence = (
            f"Possible stage progression: after traffic from {src_ip} to {dst_ip}, {dst_ip} also "
            f"showed {stage_label} signals ({dst_example})."
        )
        break
    if transition_sentence:
        storyline.append(transition_sentence)

    if len(storyline) <= 1:
        top = sorted_dets[:2]
        for idx, item in enumerate(top):
            prefix = "Then," if idx else "First,"
            storyline.append(f"{prefix} {_narrative_for_item(item)}")

    top_protocols = sorted(
        ot_protocol_counts.items(), key=lambda item: (-item[1], item[0])
    )[:3]
    if top_protocols:
        proto_text = ", ".join(f"{name}({count})" for name, count in top_protocols)
        storyline.append(f"OT protocol context seen in the same capture: {proto_text}.")

    if risk_score:
        posture = "low"
        if risk_score >= 60:
            posture = "high"
        elif risk_score >= 25:
            posture = "medium"
        storyline.append(
            f"Overall OT risk posture for this capture was {risk_score}/100 ({posture})."
        )

    if risk_findings:
        storyline.append("Supporting risk signals: " + "; ".join(risk_findings[:3]))

    return storyline[:8]


def _tcp_is_syn(flags: object) -> bool:
    if isinstance(flags, int):
        return (flags & 0x02) != 0 and (flags & 0x10) == 0
    text = str(flags)
    return "S" in text and "A" not in text


def _dedupe_evidence(values: list[str], limit: int = 8) -> list[str]:
    seen: set[str] = set()
    output: list[str] = []
    for value in values:
        normalized = value.strip()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        output.append(normalized)
        if len(output) >= limit:
            break
    return output


_NOISY_DETECTION_SUMMARIES = {
    "Beacon candidate flow",
    "Suspicious file artifact",
    "OT protocol activity observed",
    "High TXT-query activity",
    "OT protocol function operations observed",
    "OT diagnostic/maintenance operations observed",
    "OT reconnaissance error telemetry observed",
    "ENIP session/discovery reconnaissance telemetry",
    "Safety PLC/SIS traffic detected",
    "Broad outbound external communication",
    "High traffic concentration on a target",
}


_HIGH_VALUE_SUMMARY_TOKENS = (
    "critical",
    # A desktop dialling out to a listening viewer / repeater: the shape of
    # backconnect remote-control malware, so never curated away as noise.
    "reverse vnc",
    "brute-force",
    "multi-stage",
    "correlation",
    "beaconing",
    "c2",
    "credential",
    "lateral",
    "exfil",
    "ot control",
    "internet-exposed",
    "threat-intel",
)


_LOW_CONFIDENCE_SUMMARY_TOKENS = (
    "telemetry",
    "activity observed",
    "candidate",
    "potential ",
)


_RECON_SUMMARY_TOKENS = (
    "sweep",
    "scan",
    "recon",
    "enumeration",
    "probing",
)


def _dedupe_ranked_pairs(values: object, *, limit: int = 10) -> list[tuple[str, int]]:
    if not isinstance(values, list):
        return []
    merged: Counter[str] = Counter()
    for pair in values:
        if not isinstance(pair, tuple) or len(pair) < 2:
            continue
        label = str(pair[0]).strip()
        if not label:
            continue
        try:
            score = int(pair[1])
        except Exception:
            score = 0
        merged[label] += score
    return merged.most_common(limit)


def _parse_detail_count(details: str) -> int:
    numbers = re.findall(r"\b(\d{1,6})\b", details)
    if not numbers:
        return 0
    try:
        return max(int(value) for value in numbers)
    except Exception:
        return 0


def _detection_signal_score(item: dict[str, object]) -> int:
    severity = str(item.get("severity", "info")).lower()
    summary = str(item.get("summary", "")).strip()
    details = str(item.get("details", "")).strip()

    base = {
        "critical": 5,
        "high": 4,
        "warning": 2,
        "info": 0,
    }.get(severity, 0)

    evidence = item.get("evidence")
    evidence_count = (
        len(evidence)
        if isinstance(evidence, list)
        else (1 if isinstance(evidence, str) and evidence.strip() else 0)
    )
    top_sources = _dedupe_ranked_pairs(item.get("top_sources"), limit=8)
    top_destinations = _dedupe_ranked_pairs(item.get("top_destinations"), limit=8)
    top_clients = _dedupe_ranked_pairs(item.get("top_clients"), limit=8)
    top_servers = _dedupe_ranked_pairs(item.get("top_servers"), limit=8)
    max_peer_count = 0
    for pairs in (top_sources, top_destinations, top_clients, top_servers):
        if pairs:
            max_peer_count = max(max_peer_count, int(pairs[0][1]))

    score = base
    if evidence_count >= 2:
        score += 1
    if max_peer_count >= 3:
        score += 1
    if _parse_detail_count(details) >= 5:
        score += 1

    lowered_summary = summary.lower()
    if any(token in lowered_summary for token in _HIGH_VALUE_SUMMARY_TOKENS):
        score += 1

    if summary in _NOISY_DETECTION_SUMMARIES:
        score -= 2
    if (
        severity == "warning"
        and evidence_count <= 1
        and max_peer_count <= 2
        and any(token in lowered_summary for token in _LOW_CONFIDENCE_SUMMARY_TOKENS)
    ):
        score -= 1
    if (
        severity == "warning"
        and not evidence_count
        and max_peer_count <= 1
        and _parse_detail_count(details) < 5
    ):
        score -= 1

    # Keep volumetric recon signals (scan/sweep patterns) from being over-pruned.
    if any(token in lowered_summary for token in _RECON_SUMMARY_TOKENS):
        if _parse_detail_count(details) >= 10 or max_peer_count >= 5:
            score += 1

    return score


_IP_TOKEN_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_TOKEN_RE = re.compile(r"[:/](\d{2,5})\b")
_OT_PROTO_TOKENS = {str(name).lower() for name in OT_PORTS.values()} | {
    "modbus",
    "dnp3",
    "iec-104",
    "iec 104",
    "ethernet/ip",
    "enip",
    "cip",
    "s7",
    "profinet",
    "bacnet",
    "opc",
    "goose",
    "mms",
}

# Broadcast/multicast discovery services that are periodic *by design* (Windows
# browser/name service, service discovery, DHCP, link-local resolution). Steady
# traffic on these to a broadcast/multicast address is baseline noise, never C2.
_BROADCAST_DISCOVERY_PORTS = {137, 138, 139, 1900, 5353, 5355, 67, 68}


def _ip_is_broadcast_or_multicast(ip: str) -> bool:
    text = str(ip).strip()
    if text == "255.255.255.255":
        return True
    if text.endswith(".255"):  # /24-style broadcast, the common case
        return True
    try:
        first = int(text.split(".", 1)[0])
    except Exception:
        return False
    return 224 <= first <= 239  # IPv4 multicast (mDNS/SSDP/LLMNR/IGMP/etc.)


def _detection_ip_set(item: dict[str, object]) -> set[str]:
    ips: set[str] = set()
    for key in ("top_sources", "top_destinations", "top_clients", "top_servers"):
        for pair in item.get(key, []) or []:
            if isinstance(pair, tuple) and pair:
                ips.add(str(pair[0]))
    blob_parts = [str(item.get("details", ""))]
    evidence = item.get("evidence")
    if isinstance(evidence, list):
        blob_parts.extend(str(value) for value in evidence)
    elif isinstance(evidence, str):
        blob_parts.append(evidence)
    for match in _IP_TOKEN_RE.findall(" ".join(blob_parts)):
        ips.add(match)
    return {ip for ip in ips if ip}


def _classify_internal_periodicity(
    item: dict[str, object], ot_peer_ips: set[str] | None = None
) -> str | None:
    """Classify an internal-only periodic Beacon/C2/UDP-beacon detection.

    Periodicity is not by itself command-and-control: genuine C2 beacons cross
    to a *public* peer. An internal-only periodic flow is one of:
      - "broadcast"  : to a broadcast/multicast address or on a discovery
                       service port (NetBIOS/SSDP/mDNS/LLMNR/DHCP) — benign by
                       design, never C2.
      - "ot_baseline": OT service port / OT-protocol token / among confirmed OT
                       peers — deterministic HMI<->PLC polling or cyclic I/O.
      - "internal"   : any other internal-only periodicity — likely baseline or
                       lateral, not external C2.
    Returns the class, or None when the detection is not internal-only periodic
    (e.g. a private->public beacon, which keeps its original severity).
    """
    source = str(item.get("source", "")).strip().lower()
    summary = str(item.get("summary", "")).strip().lower()
    # The TCP analyzer's per-flow cadence check ("Possible TCP beaconing") is
    # periodicity like the beacon analysis's, and is judged the same way: an
    # internal HMI->PLC poll stayed HIGH from it while the beacon verdict on
    # the very same flow was OT baseline.
    is_periodic = source in {"beacon", "c2"} or (
        source in {"udp", "tcp"} and "beacon" in summary
    )
    if not is_periodic:
        return None
    ips = _detection_ip_set(item)
    if not ips or not all(_is_private_ip(ip) for ip in ips):
        return None

    blob = summary + " " + str(item.get("details", "")).lower()
    port_blob = str(item.get("summary", "")) + " " + str(item.get("details", ""))
    evidence = item.get("evidence")
    if isinstance(evidence, list):
        ev_text = " ".join(str(value) for value in evidence)
        blob += " " + ev_text.lower()
        port_blob += " " + ev_text
    ports: set[int] = set()
    for port_text in _PORT_TOKEN_RE.findall(port_blob):
        try:
            ports.add(int(port_text))
        except Exception:
            continue

    if any(_ip_is_broadcast_or_multicast(ip) for ip in ips) or (
        ports & _BROADCAST_DISCOVERY_PORTS
    ):
        return "broadcast"
    if (
        any(token in blob for token in _OT_PROTO_TOKENS)
        or (ports & set(OT_PORTS))
        or (ot_peer_ips and ips <= ot_peer_ips)
    ):
        return "ot_baseline"
    return "internal"


def _recontextualize_ot_cyclic(
    detections: list[dict[str, object]],
    ot_peer_ips: set[str] | None = None,
) -> list[dict[str, object]]:
    # Downgrade internal-only periodicity that reads as high/critical "beaconing"
    # but is baseline noise (broadcast/discovery, OT cyclic polling) or at most
    # internal lateral -- so a capture full of NetBIOS broadcast and SCADA polls
    # does not present as "ACTIVE THREAT / critical C2".
    _NOTE = {
        "broadcast": (
            "Internal broadcast/multicast discovery traffic (NetBIOS/SSDP/mDNS/"
            "LLMNR/DHCP) — periodic by design, not C2."
        ),
        "ot_baseline": (
            "Internal-only periodic OT flow — likely baseline cyclic polling "
            "(HMI/PLC poll or cyclic I/O); verify the (src,dst,port) tuple "
            "against a process baseline rather than treating periodicity as C2."
        ),
        "internal": (
            "Internal-only periodic flow with no external egress — genuine C2 "
            "beacons cross to a public peer; treat as baseline/lateral and "
            "verify against a network baseline."
        ),
    }
    out: list[dict[str, object]] = []
    for item in detections:
        kind = (
            _classify_internal_periodicity(item, ot_peer_ips)
            if isinstance(item, dict)
            else None
        )
        if kind is None:
            out.append(item)
            continue
        adjusted = dict(item)
        current = _normalize_severity(item.get("severity", "info"))
        # Broadcast/discovery is benign (info); OT/internal periodicity is at
        # most a baseline lead (warning, never critical/high).
        if kind == "broadcast":
            adjusted["severity"] = "info"
        elif current in {"critical", "high"}:
            adjusted["severity"] = "warning"
        adjusted["confidence"] = "low"
        # Machine-readable form of the note, so downstream consumers (the
        # compromise assessment) can treat baseline periodicity as context
        # rather than re-deriving it from the prose.
        adjusted["internal_periodicity"] = kind
        details = str(adjusted.get("details", "")).strip()
        note = _NOTE[kind]
        adjusted["details"] = f"{details} [{note}]" if details else note
        out.append(adjusted)
    return out


def _merge_detection_items(
    primary: dict[str, object], secondary: dict[str, object]
) -> dict[str, object]:
    merged = dict(primary)

    for key in ("top_sources", "top_destinations", "top_clients", "top_servers"):
        merged[key] = _dedupe_ranked_pairs(
            list(primary.get(key, []) or []) + list(secondary.get(key, []) or []),
            limit=10,
        )
        if not merged[key]:
            merged.pop(key, None)

    evidence_values: list[str] = []
    for value in (primary.get("evidence"), secondary.get("evidence")):
        if isinstance(value, list):
            evidence_values.extend(str(item) for item in value)
        elif isinstance(value, str) and value.strip():
            evidence_values.append(value)
    deduped_evidence = _dedupe_evidence(evidence_values, limit=10)
    if deduped_evidence:
        merged["evidence"] = deduped_evidence
    else:
        merged.pop("evidence", None)

    if not str(merged.get("details", "")).strip():
        merged["details"] = str(secondary.get("details", "")).strip()

    return merged


def _drop_enip_duplicates_of_cip(detections: list[dict[str, object]]) -> list[dict[str, object]]:
    """The EtherNet/IP analyzer also decodes the CIP services it carries, so a
    finding both raise (a CIP Stop, enumeration) is worded and counted a little
    differently by each: keep the CIP analyzer's, the service layer, and drop
    EtherNet/IP's finding of the same title and severity."""
    cip_titles = {
        (str(det.get("summary", "")), str(det.get("severity", "")))
        for det in detections
        if str(det.get("source", "")) == "CIP"
    }
    return [
        det for det in detections
        if not (str(det.get("source", "")) == "EtherNet/IP"
                and (str(det.get("summary", "")), str(det.get("severity", ""))) in cip_titles)
    ]


def _curate_threat_detections(
    detections: list[dict[str, object]],
) -> list[dict[str, object]]:
    if not detections:
        return []

    curated: list[dict[str, object]] = []
    merged_by_key: dict[tuple[str, str, str, str], dict[str, object]] = {}

    for raw in detections:
        if not isinstance(raw, dict):
            continue

        source = str(raw.get("source", "Threats")).strip() or "Threats"
        severity = _normalize_severity(raw.get("severity", "info"))
        summary = str(raw.get("summary", "")).strip()
        details = str(raw.get("details", "")).strip()
        if not summary:
            continue

        item: dict[str, object] = {
            **raw,
            "source": source,
            "severity": severity,
            "summary": summary,
            "details": details,
        }

        item["top_sources"] = _dedupe_ranked_pairs(item.get("top_sources"), limit=10)
        item["top_destinations"] = _dedupe_ranked_pairs(
            item.get("top_destinations"), limit=10
        )
        item["top_clients"] = _dedupe_ranked_pairs(item.get("top_clients"), limit=10)
        item["top_servers"] = _dedupe_ranked_pairs(item.get("top_servers"), limit=10)

        for key in ("top_sources", "top_destinations", "top_clients", "top_servers"):
            if not item[key]:
                item.pop(key, None)

        evidence_values: list[str] = []
        evidence = item.get("evidence")
        if isinstance(evidence, list):
            evidence_values.extend(str(value) for value in evidence)
        elif isinstance(evidence, str) and evidence.strip():
            evidence_values.append(evidence)
        deduped_evidence = _dedupe_evidence(evidence_values, limit=10)
        if deduped_evidence:
            item["evidence"] = deduped_evidence
        else:
            item.pop("evidence", None)

        signal = _detection_signal_score(item)
        lowered_summary = summary.lower()
        has_context = (
            bool(item.get("evidence"))
            or bool(item.get("top_sources"))
            or bool(item.get("top_destinations"))
            or bool(item.get("top_clients"))
            or bool(item.get("top_servers"))
        )
        recon_signal = any(
            token in lowered_summary for token in _RECON_SUMMARY_TOKENS
        ) and (
            _parse_detail_count(details) >= 10
            or bool(item.get("top_destinations"))
            or bool(item.get("top_sources"))
        )
        high_value = any(
            token in lowered_summary for token in _HIGH_VALUE_SUMMARY_TOKENS
        )
        noisy_summary = summary in _NOISY_DETECTION_SUMMARIES or any(
            token in lowered_summary for token in _LOW_CONFIDENCE_SUMMARY_TOKENS
        )
        # Skeptical-filter downgrades are surfaced regardless of the
        # curation min-signal threshold — the whole point of the annotation
        # is to keep the finding visible AND explain why it's not the
        # severity the raw analyzer emitted. Silently dropping downgrades
        # would undo the reviewer's value.
        _is_skeptical_downgrade = bool(item.get("skeptical_downgraded", False))
        if severity == "info" and not _is_skeptical_downgrade:
            continue
        if severity == "warning" and not _is_skeptical_downgrade:
            min_signal = 3 if high_value else 4
            if recon_signal:
                min_signal = min(min_signal, 3)
            if noisy_summary:
                min_signal += 1
            if not has_context:
                min_signal += 1
            if signal < min_signal:
                continue

        key = (source, severity, summary, details)
        existing = merged_by_key.get(key)
        if existing is None:
            merged_by_key[key] = item
        else:
            merged_by_key[key] = _merge_detection_items(existing, item)

    curated.extend(merged_by_key.values())

    severity_order = {"critical": 0, "high": 1, "warning": 2, "info": 3}
    curated.sort(
        key=lambda item: (
            severity_order.get(str(item.get("severity", "info")).lower(), 99),
            -_detection_signal_score(item),
            str(item.get("source", "")),
            str(item.get("summary", "")),
        )
    )

    return curated[:60]


def _filename_from_summary(summary_text: str) -> str:
    prefix = "File extension/type mismatch:"
    if summary_text.startswith(prefix):
        return summary_text.split(":", 1)[1].strip()
    return ""


def _http_detection_evidence(item: dict[str, object], http_summary) -> list[str]:
    summary_text = str(item.get("summary", ""))
    evidence: list[str] = []

    if summary_text == "HTTP file type discrepancies":
        mismatch_downloads = [
            entry for entry in http_summary.downloads if entry.get("mismatch")
        ]
        for entry in mismatch_downloads[:8]:
            filename = str(entry.get("filename", "-"))
            src = str(entry.get("src", "-"))
            dst = str(entry.get("dst", "-"))
            expected = str(entry.get("expected_type", "-"))
            detected = str(entry.get("detected_type", "-"))
            ctype = str(entry.get("content_type", "-") or "-")
            evidence.append(
                f"{filename} {src}->{dst} expected={expected} detected={detected} ctype={ctype}"
            )

    elif summary_text == "Suspicious file artifacts observed":
        for filename, count in http_summary.file_artifacts.most_common(8):
            evidence.append(f"{filename} ({count})")

    elif summary_text == "Potential tokens in HTTP referrers":
        for token, count in http_summary.referrer_token_counts.most_common(8):
            evidence.append(f"{token} ({count})")
        for referrer, host_counter in list(
            http_summary.referrer_request_host_counts.items()
        )[:4]:
            top_hosts = ", ".join(
                f"{host}({host_count})"
                for host, host_count in host_counter.most_common(2)
            )
            evidence.append(f"referrer={referrer} hosts={top_hosts}")

    elif summary_text == "Suspicious user agents observed":
        for agent, count in http_summary.user_agents.most_common(8):
            evidence.append(f"UA {agent} ({count})")

    elif summary_text == "Long URLs observed":
        long_urls = [url for url in http_summary.url_counts if len(url) > 200]
        for url in long_urls[:6]:
            evidence.append(url)

    elif summary_text == "High HTTP error rate":
        for code, count in http_summary.status_counts.most_common(6):
            if str(code).startswith(("4", "5")):
                evidence.append(f"HTTP {code}: {count}")

    # The finding's own artifacts ("103.207.42.11 /ca") before anything
    # general.
    if not evidence:
        evidence.extend(str(a) for a in (item.get("artifacts") or [])[:8] if str(a).strip())
    # The capture's busiest hosts are context only for a finding with no
    # evidence of its own: on every finding, --mitre and --compromised read
    # them as the finding's hosts (an Adobe updater and an OCSP responder got
    # the C2 role beside a real check-in).
    if http_summary.host_counts and not evidence:
        top_hosts = ", ".join(
            f"{host}({count})"
            for host, count in http_summary.host_counts.most_common(4)
        )
        evidence.append(f"hosts={top_hosts}")
    return _dedupe_evidence(evidence, limit=10)


def _file_detection_evidence(
    item: dict[str, object], artifacts_by_name: dict[str, list[object]]
) -> list[str]:
    summary_text = str(item.get("summary", ""))
    evidence: list[str] = []

    filename = _filename_from_summary(summary_text)
    if filename:
        for artifact in artifacts_by_name.get(filename.lower(), [])[:3]:
            evidence.append(
                f"{artifact.protocol} {artifact.src_ip}->{artifact.dst_ip} type={artifact.file_type} size={artifact.size_bytes or '-'}"
            )

    details_text = str(item.get("details", ""))
    if details_text:
        evidence.append(details_text)

    return _dedupe_evidence(evidence, limit=8)


def _elevate_crown_jewel_detections(
    detections: list[dict[str, object]], nb_facts: dict[str, dict[str, object]]
) -> None:
    """Annotate and bump detections that touch a browser-announced DC /
    critical-infrastructure host.

    When a detection names more than one such asset, the one credited is the
    first in its ranked ``top_sources`` then ``top_destinations`` order -- a
    fixed, meaningful choice. Picking from a ``set`` of the IPs, as this used
    to, made the label (and so the report text) depend on string-hash order.
    """
    infra_assets = {
        ip: facts
        for ip, facts in nb_facts.items()
        if facts.get("is_dc")
        or facts.get("is_master_browser")
        or any(
            r in ("SQL Server", "Domain Master Browser")
            for r in (facts.get("roles", []) or [])
        )
    }
    if not infra_assets:
        return
    sev_bump = {"warning": "high", "high": "critical"}
    for det in detections:
        hit = None
        for key in ("top_sources", "top_destinations"):
            for pair in det.get(key, []) or []:
                try:
                    ip = str(pair[0])
                except Exception:
                    continue
                if ip in infra_assets:
                    hit = ip
                    break
            if hit:
                break
        if not hit:
            continue
        facts = infra_assets[hit]
        label = (
            "Domain Controller"
            if facts.get("is_dc")
            else (", ".join((facts.get("roles", []) or [])[:2]) or "critical infrastructure")
        )
        hostname = str(facts.get("hostname", "") or "")
        det["details"] = (
            f"{str(det.get('details', '') or '')} "
            f"[ASSET: {hit}{f' ({hostname})' if hostname else ''} announces {label} role — "
            "crown-jewel / high-value]"
        ).strip()
        sev = str(det.get("severity", "info"))
        if sev in sev_bump:
            det["severity"] = sev_bump[sev]
            det["asset_elevated"] = True


# A run of connection attempts only reads as brute force when it is
# *concentrated*: 20 SMB sessions from a workstation to its file server over
# an eight-hour capture is a normal working day, 20 within a few minutes is
# not. The attempts must average at least one per this-many seconds.
_BRUTE_FORCE_MIN_ATTEMPTS = 20
_BRUTE_FORCE_MAX_SECONDS_PER_ATTEMPT = 30.0


# Services a Windows domain member reconnects to all day (a logon opens twenty
# LDAP connections to its DC; SMB reuses sessions across connections): their
# connection count says nothing about logins. Their brute force shows as
# failures (LDAP invalidCredentials, SMB STATUS_LOGON_FAILURE, Kerberos
# pre-authentication), which their own analyzers report.
_RECONNECTING_AUTH_SERVICES = frozenset({"LDAP", "SMB"})

# Ports a browser connects to across the internet: many public web servers
# from one host is browsing, not a horizontal scan.
_WEB_PORTS = frozenset({80, 443, 8080, 8443})


def _brute_force_candidates(
    auth_attempts: Counter[tuple[str, str, str]],
    auth_windows: dict[tuple[str, str, str], tuple[float, float]],
) -> list[tuple[str, str, str, int]]:
    hits: list[tuple[str, str, str, int]] = []
    for key, count in auth_attempts.items():
        if count < _BRUTE_FORCE_MIN_ATTEMPTS or key[2] in _RECONNECTING_AUTH_SERVICES:
            continue
        window = auth_windows.get(key)
        if window is not None:
            span = max(0.0, window[1] - window[0])
            if span > count * _BRUTE_FORCE_MAX_SECONDS_PER_ATTEMPT:
                continue
        hits.append((key[0], key[1], key[2], count))
    return hits


# A UDP "flood" is a rate, not a total: a DNS resolver or syslog collector
# receives far more than 5000 datagrams over a day without being flooded.
_UDP_FLOOD_MIN_PACKETS = 5000
_UDP_FLOOD_MIN_RATE = 500.0  # packets per second


def _udp_flood_target(
    udp_target_counts: Counter[str], duration_seconds: Optional[float]
) -> tuple[str, int] | None:
    if not udp_target_counts:
        return None
    top_dst, top_count = udp_target_counts.most_common(1)[0]
    if top_count < _UDP_FLOOD_MIN_PACKETS:
        return None
    if duration_seconds is None or duration_seconds < 1.0:
        # A sub-second capture cannot establish a sustained rate.
        return None
    if top_count / duration_seconds < _UDP_FLOOD_MIN_RATE:
        return None
    return top_dst, top_count


def _dns_question_names(dns_layer: object) -> list[tuple[str, int]]:
    """``(qname, qtype)`` for every question; see ``utils.dns_questions``."""
    return dns_questions(dns_layer)


# analyzer step -> key of ``ot_summaries`` in analyze_threats
_STEP_THREAT_LABELS = {
    "modbus": "Modbus", "dnp3": "DNP3", "iec104": "IEC-104", "bacnet": "BACnet",
    "enip": "EtherNet/IP", "profinet": "Profinet", "s7": "S7", "opc": "OPC UA",
    "fins": "FINS", "melsec": "MELSEC", "cip": "CIP", "codesys": "CODESYS",
    "niagara": "Niagara", "mms": "MMS", "srtp": "SRTP", "hart": "HART-IP",
    "iccp": "ICCP", "mqtt": "MQTT", "coap": "CoAP", "knx": "KNXnet/IP",
    "xgt": "XGT FEnet", "rocplus": "ROC Plus", "ads": "ADS/AMS",
    "dlms": "DLMS/COSEM", "c1222": "C12.22", "lontalk": "LonTalk", "powerlink": "POWERLINK",
}


def _table_driven_endpoints(ot_summaries: dict[str, object]) -> dict[str, set[str]]:
    """For the OT_PORTS label of each table-driven analyzer's port (ADS/AMS,
    KNXnet/IP, ROC Plus ...): the addresses that analyzer decoded the
    protocol between -- empty when it decoded none."""
    out: dict[str, set[str]] = {}
    for spec in OT_EXTRA:
        summary = ot_summaries.get(_STEP_THREAT_LABELS.get(spec.step, spec.label))
        seen = set(getattr(summary, "src_ips", None) or ()) | set(getattr(summary, "dst_ips", None) or ())
        for port in spec.ports:
            label = OT_PORTS.get(port)
            if label:
                out.setdefault(label, set()).update(str(ip) for ip in seen)
    return out


def _nonstandard_port_detections(
    path: Path, ot_summaries: dict[str, object] | None = None
) -> list[dict[str, object]]:
    """An OT protocol proven (or declared) on a port it does not normally use.

    Port-forwarding/NAT to a controller, a honeypot, a vendor gateway, or an
    attempt to slip control traffic past port-based monitoring: either way
    the analyst needs to know the protocol is there and where.
    """
    items: list[dict[str, object]] = []
    for override in port_overrides_for(path):
        if is_standard_port(override):
            continue
        auto = override.origin.startswith("auto")
        summary = (ot_summaries or {}).get(_STEP_THREAT_LABELS.get(override.step, ""))
        servers = getattr(summary, "server_ips", None) or getattr(summary, "dst_ips", None)
        clients = getattr(summary, "client_ips", None) or getattr(summary, "src_ips", None)
        evidence = [f"{override.transport}/{override.port}: {override.origin}"]
        if servers:
            evidence.append(
                "server(s): " + ", ".join(f"{ip} ({n})" for ip, n in Counter(servers).most_common(4))
            )
        items.append(
            {
                "evidence": evidence,
                "top_servers": Counter(servers).most_common(5) if servers else [],
                "top_clients": Counter(clients).most_common(5) if clients else [],
                "severity": "warning" if auto else "info",
                "summary": (
                    f"OT protocol on non-standard port: {override.step} on "
                    f"{override.transport}/{override.port}"
                ),
                "details": (
                    (
                        "Payload structure proves the protocol on a port it does not "
                        f"normally use ({override.origin.removeprefix('auto: ')}). "
                        "Check for port-forwarding/NAT to a controller, a honeypot or "
                        "monitoring evasion (ATT&CK T1571 Non-Standard Port)."
                    )
                    if auto
                    else f"Analysed as {override.step} because of --decode-as."
                ),
            }
        )
    return items


def _credential_exposure_detection(creds_summary: object) -> dict[str, object]:
    """The consolidated credential-exposure detection, graded by the signals
    --creds grades its own verdict by (reporting/creds.py): a credential sent
    to a public destination or a privileged account's is critical, an active
    credential attack (brute force, spray, stuffing) high, cleartext secrets,
    reuse and crackable hashes a warning. Graded by hit count instead
    (critical from 20), one cleartext Administrator logon was a warning the
    report then suppressed as noise while --creds called it critical. Those
    signals lead the evidence, so a cleartext secret is never a context-free
    one-liner the noise filter drops. One pass over the hits: there can be
    thousands."""
    external = list(getattr(creds_summary, "external_exposures", None) or [])
    privileged = list(getattr(creds_summary, "privileged_exposures", None) or [])
    abuse = list(getattr(creds_summary, "auth_abuse_sequences", None) or [])
    reuse = list(getattr(creds_summary, "replay_candidates", None) or []) + list(
        getattr(creds_summary, "token_fanout", None) or []
    )
    exposed = {
        (str(row.get("src", "")), str(row.get("dst", "")), row.get("pkt"))
        for row in external + privileged
        if isinstance(row, dict)
    }
    by_src: Counter[str] = Counter()
    by_dst: Counter[str] = Counter()
    hashes = 0
    first: list[object] = []  # exposed (public/privileged) hits first, then the rest
    rest: list[object] = []
    for hit in getattr(creds_summary, "hits", None) or []:
        by_src[str(hit.src_ip)] += 1
        by_dst[str(hit.dst_ip)] += 1
        if "hashcat -m" in str(hit.evidence or "") or str(hit.kind or "").endswith("Hash"):
            hashes += 1
        shown = first if (str(hit.src_ip), str(hit.dst_ip), hit.packet_number) in exposed else rest
        if len(shown) < 8:
            shown.append(hit)
    matches = int(getattr(creds_summary, "matches", 0) or 0)

    reasons: list[str] = []
    if external:
        dsts = sorted({str(row.get("dst", "-")) for row in external if isinstance(row, dict)})
        reasons.append(f"{len(external)} credential(s) sent to a public destination ({', '.join(dsts[:4])})")
    if privileged:
        users = sorted({str(row.get("user", "-")) for row in privileged if isinstance(row, dict)})
        reasons.append("privileged account(s) exposed: " + ", ".join(users[:6]))
    if abuse:
        patterns = sorted({str(p) for seq in abuse if isinstance(seq, dict) for p in (seq.get("patterns") or [])})
        reasons.append(f"active credential attack ({', '.join(patterns) or 'auth abuse'}) from {len(abuse)} source(s)")
    if reuse:
        reasons.append(f"credential reuse across hosts ({len(reuse)} value(s))")
    if matches > hashes:
        reasons.append("cleartext credential(s) on the wire")
    if hashes:
        reasons.append(f"{hashes} offline-crackable hash(es)")
    # The one grader --creds and --overview also use, so the three agree; its
    # report vocabulary maps onto the threat engine's (medium->warning,
    # low->info), and a critical credential detection is never curated as noise.
    severity = {
        "critical": "critical", "high": "high", "medium": "warning", "low": "info",
    }.get(credential_severity(creds_summary) or "", "warning")

    cred_evidence: list[str] = list(reasons)
    for hit in (first + rest)[:8]:
        secret = str(hit.secret or "-")
        if len(secret) > 40:
            secret = f"{secret[:40]}..."
        cred_evidence.append(
            f"{hit.kind} {hit.src_ip}->{hit.dst_ip} user={hit.username or '-'} secret={secret} evidence={hit.evidence}"
        )
    kinds = len(getattr(creds_summary, "kind_counts", None) or {})
    return {
        "source": "Creds",
        "severity": severity,
        "summary": "Credential exposure artifacts observed",
        "details": (
            f"{matches} credential/token artifact(s) detected across {kinds} method(s)"
            + (f": {'; '.join(reasons)}." if reasons else ".")
        ),
        "top_sources": by_src.most_common(5),
        "top_destinations": by_dst.most_common(5),
        "evidence": _dedupe_evidence(cred_evidence, limit=12),
    }


def _certificate_detections(summary: object) -> list[dict[str, object]]:
    """Certificate findings the TLS analyzer does not already raise (it reports
    self-signed, expired, weak-key, validity-outlier and impersonation
    certificates itself): known-malicious certificates (critical, as
    --certificates grades them) and weak signature algorithms (medium, like
    the weak keys). A missing SAN is hygiene, left to --certificates."""
    out: list[dict[str, object]] = []
    known_bad = [row for row in getattr(summary, "known_bad_certs", None) or [] if isinstance(row, dict)]
    if known_bad:
        out.append(
            {
                "severity": "critical",
                "summary": "Known-malicious TLS certificate observed",
                "details": "Certificate(s) matching a known-malicious IOC: "
                + ", ".join(sorted({str(row.get("label", "IOC match")) for row in known_bad})[:4]) + ".",
                "top_sources": Counter(str(row.get("src")) for row in known_bad if row.get("src")).most_common(5),
                "top_destinations": Counter(str(row.get("dst")) for row in known_bad if row.get("dst")).most_common(5),
                "evidence": [
                    f"{row.get('label', 'IOC match')} serial={row.get('serial', '-')} sha256={row.get('sha256', '-')}"
                    for row in known_bad[:8]
                ],
            }
        )
    weak = [row for row in getattr(summary, "weak_signatures", None) or [] if isinstance(row, dict)]
    if weak:
        out.append(
            {
                "severity": "warning",
                "summary": "Weak certificate signature algorithms",
                "details": f"{len(weak)} certificate(s) signed with a weak algorithm.",
                "top_destinations": Counter(str(row.get("dst")) for row in weak if row.get("dst")).most_common(5),
                "evidence": [f"{row.get('subject', '-')}: {row.get('sig_algo', '-')}" for row in weak[:8]],
            }
        )
    return out


# Frames this analysis's pass hands the VLAN and Wi-Fi analyses: 802.1Q,
# 802.1ad and QinQ tags, and the 802.11 link types (802.11, Prism, radiotap,
# AVS, PPI) -- by the first layer scapy builds for a packet held in memory.
_VLAN_TAG_BYTES = (b"\x81\x00", b"\x88\xa8", b"\x91\x00")
_VLAN_ETHERTYPES = frozenset({0x8100, 0x88A8, 0x9100})
_WLAN_LINKTYPES = frozenset({105, 119, 127, 163, 192})
_WLAN_FIRST_LAYERS = frozenset({"Dot11", "Dot11FCS", "RadioTap", "PrismHeader", "PPI", "AVSWLANHeader"})
_SSDP_STARTS = (b"m-search", b"notify", b"http/1.")


def _l2_frame_kind(pkt: object) -> str | None:
    """The frame's kind: "vlan" for an 802.1Q/802.1ad-tagged Ethernet frame,
    "vlan2" for one carrying two tags (the VLAN-hopping shape), "wlan" for an
    802.11 frame, else None. A lite record answers from its bytes."""
    if type(pkt) is LitePacket:
        linktype = pkt.linktype
        if linktype in _WLAN_LINKTYPES:
            return "wlan"
        if linktype == 1 and pkt.original[12:14] in _VLAN_TAG_BYTES:
            return "vlan2" if pkt.original[16:18] in _VLAN_TAG_BYTES else "vlan"
        return None
    name = type(pkt).__name__
    if name in _WLAN_FIRST_LAYERS:
        return "wlan"
    if name == "Ether" and getattr(pkt, "type", None) in _VLAN_ETHERTYPES:
        return "vlan2" if getattr(pkt.payload, "type", None) in _VLAN_ETHERTYPES else "vlan"
    return None


def _teamviewer_packet(sport: int, dport: int, payload_lower: bytes) -> bool:
    """teamviewer.py's own test for a TeamViewer packet: its port as the
    server side, or its name / a TV id in the first 64 payload bytes."""
    if dport in TEAMVIEWER_PORTS or (sport in TEAMVIEWER_PORTS and dport >= TEAMVIEWER_EPHEMERAL_MIN):
        return True
    head = payload_lower[:64]
    return (b"tv" in head or b"teamviewer" in head) and TEAMVIEWER_HINT_RE.search(head.decode("latin-1")) is not None


def _ssdp_packet(payload: bytes, payload_lower: bytes) -> bool:
    """ssdp.py's own test for an SSDP message (any port)."""
    return payload_lower[:16].lstrip().startswith(_SSDP_STARTS) and _looks_like_ssdp(payload)


class _ProtocolPackets:
    """The packets of the protocols whose analyzers dissect every packet they
    read (VLAN, 802.11, NTP, SSDP, TeamViewer), kept by the threat pass: each
    a superset of what that analyzer itself accepts (its own port, tag or
    signature test), so its analysis over them finds what it finds over the
    whole capture -- the contract iter_packets' prefilters keep. --threats
    reads lightweight records: a capture streamed from disk is never
    dissected whole for them. At most SUBSET_CAP per protocol are kept."""

    SUBSET_CAP = 20_000

    def __init__(self) -> None:
        self.kept: dict[str, list[object]] = defaultdict(list)
        self.seen: Counter[str] = Counter()

    def __repr__(self) -> str:
        # What was selected, not the packet objects: a pass over lite records
        # and one over scapy packets select the same (tests/test_lite_threats).
        return f"_ProtocolPackets({sorted(self.seen.items())})"

    def keep(self, name: str, pkt: object) -> None:
        kept = self.kept[name]
        if kept and kept[-1] is pkt:  # a packet with a TCP and a UDP layer
            return
        self.seen[name] += 1
        if len(kept) < self.SUBSET_CAP:
            kept.append(pkt)

    def analysis(
        self,
        name: str,
        func,
        path: Path,
        packets: list[object] | None,
        meta: PcapMeta | None,
        errors: list[str],
        *,
        present: bool | None = None,
    ) -> object | None:
        """``func``'s result for this capture when the protocol is present
        (``present``, else any packet kept): held in memory, the analysis of
        the whole capture (memoised, shared with its own flag); streamed, the
        analysis of the packets kept. None when absent -- always so in a
        plan's dry run, which sees no packet: --threats' plan stays one of
        lightweight reads."""
        kept = self.kept.get(name) or []
        if not (present if present is not None else kept):
            return None
        if packets is not None or get_forced_packet_view(path) is not None:
            return call_with_packet_view(func, path, packets=packets, meta=meta, show_status=False)
        if self.seen[name] > len(kept):
            errors.append(
                f"{name}: --threats analysed the first {len(kept):,} of {self.seen[name]:,} packets; "
                f"run its own flag for all of them."
            )
        return getattr(func, "__wrapped__", func)(
            path, show_status=False, packets=[_dissected(pkt) for pkt in kept], meta=meta
        )


def _dissected(pkt: object) -> object:
    return pkt.materialize() if type(pkt) is LitePacket else pkt


@fan_out
@memoize_analysis
def analyze_threats(
    path: Path,
    show_status: bool = True,
    vt_lookup: bool = False,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ThreatSummary:
    if show_status:
        return run_with_busy_status(
            path,
            True,
            "Threats",
            analyze_threats,
            path,
            show_status=False,
            vt_lookup=vt_lookup,
            packets=packets,
            meta=meta,
        )

    errors: list[str] = []
    detections: list[dict[str, object]] = []
    public_ot_pairs: set[tuple[str, str, str]] = set()
    ot_peer_internal: Counter[str] = Counter()
    ot_peer_external: Counter[str] = Counter()

    def _analyze(func, *args, **kwargs):
        return call_with_packet_view(
            func, path, *args, packets=packets, meta=meta, **kwargs
        )

    # OT protocols on non-standard ports must be registered before the OT
    # analyzers below run (cached per capture; off with --no-auto-decode).
    try:
        auto_decode(path, packets=packets, meta=meta)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"auto decode-as: {type(exc).__name__}: {exc}")

    # This analysis's own pass over the capture comes first: inside a shared
    # pass it then reads in the round that computes the analyses below
    # instead of a round of its own after them (a second full dissection of
    # the capture). It needs none of their results; its OT protocol counts
    # join the analyzers' ones further down, in order.
    loop_ot_protocol_counts: Counter[str] = Counter()
    src_counts: Counter[str] = Counter()
    dst_counts: Counter[str] = Counter()
    syn_counts: Counter[str] = Counter()
    udp_target_counts: Counter[str] = Counter()

    pair_ports: dict[tuple[str, str], set[int]] = defaultdict(set)
    src_ports: dict[str, set[int]] = defaultdict(set)
    src_targets: dict[str, set[str]] = defaultdict(set)
    auth_attempts: Counter[tuple[str, str, str]] = Counter()
    auth_windows: dict[tuple[str, str, str], tuple[float, float]] = {}
    auth_failures: Counter[tuple[str, str, str]] = Counter()
    lateral_targets: dict[str, set[str]] = defaultdict(set)
    lateral_service_targets: dict[str, dict[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )

    outbound_bytes_public: Counter[tuple[str, str]] = Counter()
    outbound_public_dests_by_src: dict[str, set[str]] = defaultdict(set)
    suspicious_payload_sources: Counter[str] = Counter()
    command_markers: dict[str, set[str]] = defaultdict(set)
    credential_exposure_sources: Counter[str] = Counter()

    safety_sources: Counter[str] = Counter()
    safety_destinations: Counter[str] = Counter()
    safety_services: Counter[str] = Counter()
    safety_pairs: set[tuple[str, str]] = set()

    dns_tunnel_sources: Counter[str] = Counter()
    dns_txt_query_sources: Counter[str] = Counter()
    strict_ot_counts: Counter[str] = Counter()
    strict_ot_pairs: dict[str, set[tuple[str, str]]] = defaultdict(set)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    total_packets = 0
    control_command_total = 0
    kept_packets = _ProtocolPackets()
    vlan_double_tagged = False

    # Read from disk, records come lite: a TCP/UDP segment whose payload scapy
    # leaves Raw (95% of a scan-heavy capture's packets) is counted from its
    # bytes, and only the rest is dissected.
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1

        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts

        frame_kind = _l2_frame_kind(pkt)
        if frame_kind == "wlan":
            kept_packets.keep("WLAN", pkt)
        elif frame_kind is not None:
            kept_packets.keep("VLAN", pkt)
            vlan_double_tagged = vlan_double_tagged or frame_kind == "vlan2"

        src_ip, dst_ip = extract_packet_endpoints(pkt)

        if not src_ip or not dst_ip:
            continue

        if type(pkt) is LitePacket:
            flow = _lite_flow(pkt)
            if flow is None:
                pkt = pkt.materialize()
            else:
                # The scapy path's state changes for such a packet, in its
                # order: one transport layer, no DNS layer, the payload
                # _payload_bytes reads (tests/test_lite_threats.py).
                is_tcp, sport, dport, tcp_flags, payload_data = flow
                counter_inc(src_counts, src_ip)
                counter_inc(dst_counts, dst_ip)

                pkt_len = packet_length(pkt)
                if _is_private_ip(src_ip) and _is_public_ip(dst_ip):
                    outbound_bytes_public[(src_ip, dst_ip)] += pkt_len
                    setdict_add(outbound_public_dests_by_src, src_ip, dst_ip)

                payload_lower = payload_data.lower() if payload_data else b""
                if not is_tcp:
                    if NTP_PORT in (sport, dport):
                        kept_packets.keep("NTP", pkt)
                    if _ssdp_packet(payload_data, payload_lower):
                        kept_packets.keep("SSDP", pkt)
                if _teamviewer_packet(sport, dport, payload_lower):
                    kept_packets.keep("TeamViewer", pkt)
                if payload_lower:
                    matched_any = False
                    for marker_text, marker_bytes in zip(
                        SUSPICIOUS_PAYLOAD_MARKERS, SUSPICIOUS_PAYLOAD_MARKERS_BYTES
                    ):
                        if marker_bytes in payload_lower:
                            matched_any = True
                            command_markers[src_ip].add(marker_text)
                    if matched_any:
                        counter_inc(suspicious_payload_sources, src_ip)

                ot_match = _ot_proto_for_flow(sport, dport)
                if ot_match is not None:
                    proto, _ot_port = ot_match
                    if _is_public_ip(src_ip) or _is_public_ip(dst_ip):
                        public_ot_pairs.add((proto, src_ip, dst_ip))
                        if _is_public_ip(src_ip):
                            counter_inc(ot_peer_external, src_ip)
                        if _is_public_ip(dst_ip):
                            counter_inc(ot_peer_external, dst_ip)
                    if _is_private_ip(src_ip):
                        counter_inc(ot_peer_internal, src_ip)
                    if _is_private_ip(dst_ip):
                        counter_inc(ot_peer_internal, dst_ip)
                    counter_inc(loop_ot_protocol_counts, proto)

                    if sport in ENIP_PORTS or dport in ENIP_PORTS:
                        enip_ok, cip_ok = _strict_enip_cip_marker(payload_data)
                        if enip_ok:
                            strict_ot_counts["EtherNet/IP"] += 1
                            setdict_add(strict_ot_pairs, "EtherNet/IP", (src_ip, dst_ip))
                        if cip_ok:
                            strict_ot_counts["CIP"] += 1
                            setdict_add(strict_ot_pairs, "CIP", (src_ip, dst_ip))

                    if sport == DNP3_PORT or dport == DNP3_PORT:
                        if _strict_dnp3_marker(payload_data):
                            strict_ot_counts["DNP3"] += 1
                            setdict_add(strict_ot_pairs, "DNP3", (src_ip, dst_ip))

                if is_tcp:
                    # The int flags answer as scapy's FlagValue does (tests).
                    if _tcp_is_syn(tcp_flags):
                        if dport:
                            setdict_add(pair_ports, (src_ip, dst_ip), dport)
                            setdict_add(src_ports, src_ip, dport)
                        setdict_add(src_targets, src_ip, dst_ip)
                        counter_inc(syn_counts, src_ip)
                        if dport in AUTH_PORTS:
                            auth_key = (src_ip, dst_ip, AUTH_PORTS[dport])
                            counter_inc(auth_attempts, auth_key)
                            if ts is not None:
                                window = auth_windows.get(auth_key)
                                auth_windows[auth_key] = (
                                    (ts, ts)
                                    if window is None
                                    else (min(window[0], ts), max(window[1], ts))
                                )

                    service = AUTH_PORTS.get(dport) or AUTH_PORTS.get(sport)
                    if (
                        service
                        and payload_lower
                        and any(
                            pattern in payload_lower
                            for pattern in FAILED_AUTH_PATTERNS_BYTES
                        )
                    ):
                        if dport in AUTH_PORTS:
                            counter_inc(auth_failures, (src_ip, dst_ip, service))
                        elif sport in AUTH_PORTS:
                            counter_inc(auth_failures, (dst_ip, src_ip, service))
                        else:
                            counter_inc(auth_failures, (src_ip, dst_ip, service))

                    lateral_service = LATERAL_PORTS.get(dport)
                    if (
                        lateral_service
                        and _is_private_ip(src_ip)
                        and _is_private_ip(dst_ip)
                    ):
                        setdict_add(lateral_targets, src_ip, dst_ip)
                        lateral_service_targets[src_ip][lateral_service].add(dst_ip)
                elif dport:
                    counter_inc(udp_target_counts, dst_ip)
                    setdict_add(src_ports, src_ip, dport)

                safety_service = SAFETY_PORTS.get(dport) or SAFETY_PORTS.get(sport)
                if safety_service:
                    safety_sources[src_ip] += 1
                    safety_destinations[dst_ip] += 1
                    safety_services[safety_service] += 1
                    safety_pairs.add((src_ip, dst_ip))
                continue

        counter_inc(src_counts, src_ip)
        counter_inc(dst_counts, dst_ip)

        pkt_len = packet_length(pkt)
        if _is_private_ip(src_ip) and _is_public_ip(dst_ip):
            outbound_bytes_public[(src_ip, dst_ip)] += pkt_len
            setdict_add(outbound_public_dests_by_src, src_ip, dst_ip)

        payload_data = _payload_bytes(pkt)
        payload_lower = payload_data.lower() if payload_data else b""
        if payload_lower:
            # Single scan over the marker list; record hits as we go.
            matched_any = False
            for marker_text, marker_bytes in zip(
                SUSPICIOUS_PAYLOAD_MARKERS, SUSPICIOUS_PAYLOAD_MARKERS_BYTES
            ):
                if marker_bytes in payload_lower:
                    matched_any = True
                    command_markers[src_ip].add(marker_text)
            if matched_any:
                counter_inc(suspicious_payload_sources, src_ip)

        if DNS is not None and DNSQR is not None and pkt.haslayer(DNS):
            dns_layer = pkt[DNS]
            if int(getattr(dns_layer, "qr", 0) or 0) == 0:
                for qname, qtype in _dns_question_names(dns_layer):
                    labels = [label for label in qname.split(".") if label]
                    longest_label = max((len(label) for label in labels), default=0)
                    # DNS-tunneling signal. Entropy alone is a weak signal:
                    # benign CDN/cloud names ("d1a2b3c4.cloudfront.net") have
                    # entropy ~3.8 and short hex labels, so an entropy-only
                    # threshold floods on normal traffic. Require either a
                    # genuinely long encoded label, an oversized qname, or
                    # high entropy *combined* with a long label (the shape of
                    # base32/hex tunneling). Reverse-DNS is excluded.
                    if not qname.endswith((".in-addr.arpa", ".ip6.arpa")) and (
                        longest_label >= 32
                        or len(qname) >= 80
                        or (longest_label >= 20 and shannon_entropy(qname) >= 4.0)
                    ):
                        counter_inc(dns_tunnel_sources, src_ip)
                    if qtype == 16:
                        counter_inc(dns_txt_query_sources, src_ip)

        if TCP is not None and pkt.haslayer(TCP):
            tcp_layer = pkt[TCP]
            dport = int(getattr(tcp_layer, "dport", 0) or 0)
            sport = int(getattr(tcp_layer, "sport", 0) or 0)
            if _teamviewer_packet(sport, dport, payload_lower):
                kept_packets.keep("TeamViewer", pkt)

            ot_match = _ot_proto_for_flow(sport, dport)
            if ot_match is not None:
                proto, _ot_port = ot_match
                if _is_public_ip(src_ip) or _is_public_ip(dst_ip):
                    public_ot_pairs.add((proto, src_ip, dst_ip))
                    if _is_public_ip(src_ip):
                        counter_inc(ot_peer_external, src_ip)
                    if _is_public_ip(dst_ip):
                        counter_inc(ot_peer_external, dst_ip)
                if _is_private_ip(src_ip):
                    counter_inc(ot_peer_internal, src_ip)
                if _is_private_ip(dst_ip):
                    counter_inc(ot_peer_internal, dst_ip)
                counter_inc(loop_ot_protocol_counts, proto)

            if _ot_proto_for_flow(sport, dport) is not None and (
                sport in ENIP_PORTS or dport in ENIP_PORTS
            ):
                enip_ok, cip_ok = _strict_enip_cip_marker(payload_data)
                if enip_ok:
                    strict_ot_counts["EtherNet/IP"] += 1
                    setdict_add(strict_ot_pairs, "EtherNet/IP", (src_ip, dst_ip))
                if cip_ok:
                    strict_ot_counts["CIP"] += 1
                    setdict_add(strict_ot_pairs, "CIP", (src_ip, dst_ip))

            if (sport == DNP3_PORT or dport == DNP3_PORT) and _ot_proto_for_flow(
                sport, dport
            ) is not None:
                if _strict_dnp3_marker(payload_data):
                    strict_ot_counts["DNP3"] += 1
                    setdict_add(strict_ot_pairs, "DNP3", (src_ip, dst_ip))

            flags = getattr(tcp_layer, "flags", None)
            if flags is not None and _tcp_is_syn(flags):
                if dport:
                    setdict_add(pair_ports, (src_ip, dst_ip), dport)
                    setdict_add(src_ports, src_ip, dport)
                setdict_add(src_targets, src_ip, dst_ip)
                counter_inc(syn_counts, src_ip)
                if dport in AUTH_PORTS:
                    auth_key = (src_ip, dst_ip, AUTH_PORTS[dport])
                    counter_inc(auth_attempts, auth_key)
                    if ts is not None:
                        window = auth_windows.get(auth_key)
                        auth_windows[auth_key] = (
                            (ts, ts)
                            if window is None
                            else (min(window[0], ts), max(window[1], ts))
                        )

            service = AUTH_PORTS.get(dport) or AUTH_PORTS.get(sport)
            if (
                service
                and payload_lower
                and any(
                    pattern in payload_lower
                    for pattern in FAILED_AUTH_PATTERNS_BYTES
                )
            ):
                if dport in AUTH_PORTS:
                    counter_inc(auth_failures, (src_ip, dst_ip, service))
                elif sport in AUTH_PORTS:
                    counter_inc(auth_failures, (dst_ip, src_ip, service))
                else:
                    counter_inc(auth_failures, (src_ip, dst_ip, service))

            lateral_service = LATERAL_PORTS.get(dport)
            if (
                lateral_service
                and _is_private_ip(src_ip)
                and _is_private_ip(dst_ip)
            ):
                setdict_add(lateral_targets, src_ip, dst_ip)
                lateral_service_targets[src_ip][lateral_service].add(dst_ip)

            safety_service = SAFETY_PORTS.get(dport) or SAFETY_PORTS.get(sport)
            if safety_service:
                safety_sources[src_ip] += 1
                safety_destinations[dst_ip] += 1
                safety_services[safety_service] += 1
                safety_pairs.add((src_ip, dst_ip))

        if UDP is not None and pkt.haslayer(UDP):
            udp_layer = pkt[UDP]
            dport = int(getattr(udp_layer, "dport", 0) or 0)
            sport = int(getattr(udp_layer, "sport", 0) or 0)
            if NTP_PORT in (sport, dport):
                kept_packets.keep("NTP", pkt)
            if _ssdp_packet(payload_data, payload_lower):
                kept_packets.keep("SSDP", pkt)
            if _teamviewer_packet(sport, dport, payload_lower):
                kept_packets.keep("TeamViewer", pkt)

            ot_match = _ot_proto_for_flow(sport, dport)
            if ot_match is not None:
                proto, _ot_port = ot_match
                if _is_public_ip(src_ip) or _is_public_ip(dst_ip):
                    public_ot_pairs.add((proto, src_ip, dst_ip))
                    if _is_public_ip(src_ip):
                        counter_inc(ot_peer_external, src_ip)
                    if _is_public_ip(dst_ip):
                        counter_inc(ot_peer_external, dst_ip)
                if _is_private_ip(src_ip):
                    counter_inc(ot_peer_internal, src_ip)
                if _is_private_ip(dst_ip):
                    counter_inc(ot_peer_internal, dst_ip)
                counter_inc(loop_ot_protocol_counts, proto)

            if _ot_proto_for_flow(sport, dport) is not None and (
                sport in ENIP_PORTS or dport in ENIP_PORTS
            ):
                enip_ok, cip_ok = _strict_enip_cip_marker(payload_data)
                if enip_ok:
                    strict_ot_counts["EtherNet/IP"] += 1
                    setdict_add(strict_ot_pairs, "EtherNet/IP", (src_ip, dst_ip))
                if cip_ok:
                    strict_ot_counts["CIP"] += 1
                    setdict_add(strict_ot_pairs, "CIP", (src_ip, dst_ip))

            if (sport == DNP3_PORT or dport == DNP3_PORT) and _ot_proto_for_flow(
                sport, dport
            ) is not None:
                if _strict_dnp3_marker(payload_data):
                    strict_ot_counts["DNP3"] += 1
                    setdict_add(strict_ot_pairs, "DNP3", (src_ip, dst_ip))

            if dport:
                counter_inc(udp_target_counts, dst_ip)
                setdict_add(src_ports, src_ip, dport)

            safety_service = SAFETY_PORTS.get(dport) or SAFETY_PORTS.get(sport)
            if safety_service:
                safety_sources[src_ip] += 1
                safety_destinations[dst_ip] += 1
                safety_services[safety_service] += 1
                safety_pairs.add((src_ip, dst_ip))

    # Aggregate detections from specialized modules
    icmp_summary = _analyze(analyze_icmp, show_status=show_status)
    dns_summary = _analyze(analyze_dns, show_status=show_status, vt_lookup=vt_lookup)
    beacon_summary = _analyze(analyze_beacons, show_status=show_status)
    remote_access_summary = _analyze(analyze_remote_access, show_status=show_status)
    files_summary = _analyze(analyze_files, show_status=show_status)
    obfuscation_summary = _analyze(analyze_obfuscation, show_status=show_status)
    carving_summary = _analyze(analyze_carving, show_status=show_status)
    http_summary = _analyze(analyze_http, show_status=show_status, vt_lookup=vt_lookup)
    creds_summary = _analyze(analyze_creds, show_status=show_status)
    tls_summary = _analyze(analyze_tls, show_status=show_status, vt_lookup=vt_lookup)
    ldap_summary = _analyze(analyze_ldap, show_status=show_status)
    kerberos_summary = _analyze(analyze_kerberos, show_status=show_status)
    ntlm_summary = _analyze(analyze_ntlm, show_status=show_status)
    syslog_summary = _analyze(analyze_syslog, show_status=show_status)
    arp_summary = _analyze(analyze_arp, show_status=show_status)
    netbios_summary = _analyze(analyze_netbios, show_status=show_status)
    dhcp_summary = _analyze(analyze_dhcp, show_status=show_status)
    exfil_summary = _analyze(analyze_exfil, show_status=show_status)
    quic_summary = _analyze(analyze_quic, show_status=show_status)
    edns_summary = _analyze(analyze_encrypted_dns, show_status=show_status)
    vpn_summary = _analyze(analyze_vpn, show_status=show_status)
    socks_summary = _analyze(analyze_socks, show_status=show_status)
    smb_summary = _analyze(analyze_smb, show_status=show_status)
    rdp_summary = _analyze(analyze_rdp, show_status=show_status)
    winrm_summary = _analyze(analyze_winrm, show_status=show_status)
    wmic_summary = _analyze(analyze_wmic, show_status=show_status)
    powershell_summary = _analyze(analyze_powershell, show_status=show_status)
    ssh_summary = _analyze(analyze_ssh, show_status=show_status)
    ftp_summary = _analyze(analyze_ftp, show_status=show_status)
    nfs_summary = _analyze(analyze_nfs, show_status=show_status)
    malware_summary = _analyze(analyze_malware, show_status=show_status)
    email_summary = _analyze(analyze_email, show_status=show_status)
    safety_summary = _analyze(analyze_safety, show_status=show_status)
    telnet_summary = _analyze(analyze_telnet, show_status=show_status)
    vnc_summary = _analyze(analyze_vnc, show_status=show_status)
    voip_summary = _analyze(analyze_voip, show_status=show_status)
    routing_summary = _analyze(analyze_routing, show_status=show_status)
    rpc_summary = _analyze(analyze_rpc, show_status=show_status)
    snmp_summary = _analyze(analyze_snmp, show_status=show_status)
    tcp_summary = _analyze(analyze_tcp, show_status=show_status)
    udp_summary = _analyze(analyze_udp, show_status=show_status)
    goose_summary = _analyze(analyze_goose, show_status=show_status)
    sv_summary = _analyze(analyze_sv, show_status=show_status)
    ptp_summary = _analyze(analyze_ptp, show_status=show_status)
    lldp_summary = _analyze(analyze_lldp_dcp, show_status=show_status)
    opc_classic_summary = _analyze(analyze_opc_classic, show_status=show_status)
    synchrophasor_summary = _analyze(analyze_synchrophasor, show_status=show_status)
    iec101_103_summary = _analyze(analyze_iec101_103, show_status=show_status)
    # Findings that stopped at their own flag and so never reached --threats,
    # nor --overview, which reads it. AIM (computed for --files) and the
    # certificates (computed for TLS) read lightweight records like the rest
    # of this plan. The VLAN, Wi-Fi, NTP, SSDP and TeamViewer analyses
    # dissect every packet they read: they run when their protocol is in the
    # capture, over the packets of it this pass kept (_ProtocolPackets), so
    # --threats never dissects a whole capture for them and its plan stays
    # one of lightweight reads (test_jobs_groups). VLAN runs when a frame
    # carries two tags: its other findings are context-free warnings the
    # curation below drops. The domain, HTTP/2, secrets, strings and
    # web-request analyses also dissect every packet and need most of them;
    # they stay with their own flags.
    aim_summary = _analyze(analyze_aim, show_status=show_status)
    certificates_summary = _analyze(analyze_certificates, show_status=show_status)
    vlan_summary = kept_packets.analysis(
        "VLAN", analyze_vlans, path, packets, meta, errors, present=vlan_double_tagged
    )
    wlan_summary = kept_packets.analysis("WLAN", analyze_wlan, path, packets, meta, errors)
    ntp_summary = kept_packets.analysis("NTP", analyze_ntp, path, packets, meta, errors)
    ssdp_summary = kept_packets.analysis("SSDP", analyze_ssdp, path, packets, meta, errors)
    teamviewer_summary = kept_packets.analysis("TeamViewer", analyze_teamviewer, path, packets, meta, errors)
    del kept_packets

    artifacts_by_name: dict[str, list[object]] = defaultdict(list)
    for artifact in files_summary.artifacts:
        name = str(getattr(artifact, "filename", "") or "").lower()
        if name:
            artifacts_by_name[name].append(artifact)

    ot_summaries = {
        "Modbus": _analyze(analyze_modbus, show_status=show_status),
        "DNP3": _analyze(analyze_dnp3, show_status=show_status),
        "IEC-104": _analyze(analyze_iec104, show_status=show_status),
        "BACnet": _analyze(analyze_bacnet, show_status=show_status),
        "EtherNet/IP": _analyze(analyze_enip, show_status=show_status),
        "Profinet": _analyze(analyze_profinet, show_status=show_status),
        "S7": _analyze(analyze_s7, show_status=show_status),
        "OPC UA": _analyze(analyze_opc, show_status=show_status),
        "EtherCAT": _analyze(analyze_ethercat, show_status=show_status),
        "FINS": _analyze(analyze_fins, show_status=show_status),
        "Crimson": _analyze(analyze_crimson, show_status=show_status),
        "PCWorx": _analyze(analyze_pcworx, show_status=show_status),
        "MELSEC": _analyze(analyze_melsec, show_status=show_status),
        "CIP": _analyze(analyze_cip, show_status=show_status),
        "CODESYS": _analyze(analyze_codesys, show_status=show_status),
        "Niagara": _analyze(analyze_niagara, show_status=show_status),
        "MMS": _analyze(analyze_mms, show_status=show_status),
        "SRTP": _analyze(analyze_srtp, show_status=show_status),
        "DF1": _analyze(analyze_df1, show_status=show_status),
        "PCCC": _analyze(analyze_pccc, show_status=show_status),
        "CSP": _analyze(analyze_csp, show_status=show_status),
        "Modicon": _analyze(analyze_modicon, show_status=show_status),
        "Yokogawa": _analyze(analyze_yokogawa, show_status=show_status),
        "Honeywell": _analyze(analyze_honeywell, show_status=show_status),
        "MQTT": _analyze(analyze_mqtt, show_status=show_status),
        "CoAP": _analyze(analyze_coap, show_status=show_status),
        "HART-IP": _analyze(analyze_hart, show_status=show_status),
        "ProConOS": _analyze(analyze_prconos, show_status=show_status),
        "ICCP": _analyze(analyze_iccp, show_status=show_status),
        "BSAP": _analyze(analyze_bsap, show_status=show_status),
        "Genisys": _analyze(analyze_genisys, show_status=show_status),
        **{
            _STEP_THREAT_LABELS.get(spec.step, spec.label): _analyze(spec.analyzer(), show_status=show_status)
            for spec in OT_EXTRA
        },
    }
    ot_protocol_counts: Counter[str] = Counter()
    ot_enip_enum_sources: Counter[str] = Counter()
    ot_recon_error_sources: Counter[str] = Counter()
    ot_server_error_sources: Counter[str] = Counter()
    ot_service_error_counts: Counter[str] = Counter()
    ot_artifact_kind_counts: Counter[str] = Counter()
    ot_artifact_sources: Counter[str] = Counter()
    ot_artifact_destinations: Counter[str] = Counter()
    ot_artifact_evidence: list[str] = []
    ot_sensitive_artifact_hits = 0

    ot_candidates: dict[str, list[object]] = {}
    for source, summary in ot_summaries.items():
        anomalies = getattr(summary, "anomalies", None)
        if isinstance(anomalies, list) and anomalies:
            ot_candidates[source] = anomalies
        protocol_packets = getattr(summary, "protocol_packets", 0) or 0
        if protocol_packets:
            ot_protocol_counts[source] += int(protocol_packets)
        for err in getattr(summary, "errors", []) or []:
            errors.append(f"{source}: {err}")

    control_loop_summary = build_control_loop_summary(
        path,
        {
            "Modbus": getattr(ot_summaries.get("Modbus"), "value_changes", []) or [],
            "DNP3": getattr(ot_summaries.get("DNP3"), "value_changes", []) or [],
        },
        errors=[],
    )

    for item in icmp_summary.detections:
        detections.append(
            {
                "source": "ICMP",
                **item,
            }
        )
    for item in dns_summary.detections:
        detections.append(
            {
                "source": "DNS",
                **item,
            }
        )
    for item in beacon_summary.detections:
        detections.append(
            {
                "source": "Beacon",
                **item,
            }
        )
    for item in http_summary.detections:
        enriched = {
            "source": "HTTP",
            **item,
        }
        http_evidence = _http_detection_evidence(enriched, http_summary)
        if http_evidence:
            enriched["evidence"] = http_evidence
        detections.append(enriched)

    _append_detection_items(detections, "TLS", tls_summary.detections)
    _append_detection_items(detections, "LDAP", ldap_summary.detections)
    _append_detection_items(detections, "Kerberos", kerberos_summary.detections)
    _append_detection_items(detections, "Syslog", syslog_summary.detections)
    _append_detection_items(detections, "Exfil", exfil_summary.detections)
    _append_detection_items(detections, "QUIC", quic_summary.detections)
    _append_detection_items(detections, "Encrypted DNS", edns_summary.detections)
    _append_detection_items(detections, "VPN", vpn_summary.detections)
    _append_detection_items(detections, "SOCKS", socks_summary.detections)
    _append_detection_items(detections, "RDP", rdp_summary.detections)
    _append_detection_items(detections, "WinRM", winrm_summary.detections)
    _append_detection_items(detections, "WMIC", wmic_summary.detections)
    _append_detection_items(detections, "PowerShell", powershell_summary.detections)
    _append_detection_items(detections, "SSH", ssh_summary.detections)
    _append_detection_items(detections, "FTP", ftp_summary.detections)
    _append_anomaly_items(detections, "NFS", nfs_summary.anomalies)
    _append_detection_items(detections, "Malware", malware_summary.detections)
    _append_detection_items(detections, "Email", email_summary.detections)
    _append_anomaly_items(detections, "Email", email_summary.anomalies)
    _append_detection_items(detections, "Safety/SIS", safety_summary.detections)
    _append_detection_items(detections, "Telnet", telnet_summary.detections)
    _append_anomaly_items(detections, "Telnet", telnet_summary.anomalies)
    _append_detection_items(detections, "VNC", vnc_summary.detections)
    _append_detection_items(detections, "VoIP", voip_summary.detections)
    _append_anomaly_items(detections, "VNC", vnc_summary.anomalies)
    _append_detection_items(detections, "Routing", routing_summary.detections)
    _append_detection_items(detections, "RPC", rpc_summary.detections)
    _append_detection_items(detections, "SNMP", snmp_summary.detections)
    _append_detection_items(detections, "TCP", tcp_summary.detections)
    _append_detection_items(detections, "UDP", udp_summary.detections)
    _append_detection_items(detections, "GOOSE", goose_summary.detections)
    _append_detection_items(detections, "SV", sv_summary.detections)
    _append_detection_items(detections, "PTP", ptp_summary.detections)
    _append_detection_items(
        detections, "Synchrophasor", synchrophasor_summary.detections
    )
    _append_detection_items(detections, "IEC-101/103", iec101_103_summary.detections)
    _append_detection_items(detections, "LLDP/DCP", lldp_summary.detections)
    _append_detection_items(detections, "OPC Classic", opc_classic_summary.detections)
    _append_detection_items(
        detections, "Decode-as", _nonstandard_port_detections(path, ot_summaries)
    )
    _append_detection_items(detections, "Obfuscation", obfuscation_summary.detections)
    _append_detection_items(detections, "Carving", carving_summary.detections)
    _append_detection_items(detections, "ControlLoop", control_loop_summary.detections)
    _append_detection_items(detections, "AIM", aim_summary.detections)
    _append_detection_items(detections, "Certificates", _certificate_detections(certificates_summary))
    _append_detection_items(detections, "VLAN", getattr(vlan_summary, "detections", None))
    _append_detection_items(detections, "WLAN", getattr(wlan_summary, "detections", None))
    _append_detection_items(detections, "NTP", getattr(ntp_summary, "detections", None))
    # SSDP files its findings under "title", as anomalies are.
    _append_anomaly_items(detections, "SSDP", getattr(ssdp_summary, "detections", None))
    _append_anomaly_items(detections, "SSDP", getattr(ssdp_summary, "anomalies", None))
    _append_detection_items(detections, "TeamViewer", getattr(teamviewer_summary, "detections", None))
    _append_anomaly_items(detections, "TeamViewer", getattr(teamviewer_summary, "anomalies", None))

    _append_anomaly_items(detections, "NTLM", ntlm_summary.anomalies)
    _append_anomaly_items(detections, "Syslog", syslog_summary.anomalies)
    _append_anomaly_items(detections, "SMB", smb_summary.anomalies)
    _append_anomaly_items(detections, "RDP", rdp_summary.anomalies)
    _append_anomaly_items(detections, "WinRM", winrm_summary.anomalies)
    _append_anomaly_items(detections, "WMIC", wmic_summary.anomalies)
    _append_anomaly_items(detections, "PowerShell", powershell_summary.anomalies)
    _append_anomaly_items(detections, "SSH", ssh_summary.anomalies)
    _append_anomaly_items(detections, "RPC", rpc_summary.anomalies)
    _append_anomaly_items(detections, "SNMP", snmp_summary.anomalies)

    if smb_summary.lateral_movement:
        detections.append(
            {
                "source": "SMB",
                "severity": "warning",
                "summary": "SMB lateral movement indicators",
                "details": f"{len(smb_summary.lateral_movement)} lateral movement signals.",
                "evidence": _dedupe_evidence(
                    [str(item) for item in smb_summary.lateral_movement[:8]],
                    limit=8,
                ),
            }
        )
    # SMBv1 presence is a vulnerability/hygiene finding (exploitable by
    # EternalBlue-class attacks), not by itself evidence of an active intrusion.
    # It is reported once at "high" rather than "critical" so it does not
    # outrank live attack activity in the verdict; the dedicated "SMBv1 hosts
    # detected" emitter below (with src/dst attribution) is suppressed when this
    # one fires to avoid double-counting the same condition.
    smb_version_smb1 = bool(smb_summary.versions and smb_summary.versions.get("SMB1"))
    if smb_version_smb1:
        detections.append(
            {
                "source": "SMB",
                "severity": "warning",
                "summary": "SMBv1 in use",
                "details": (
                    f"{smb_summary.versions.get('SMB1')} SMBv1 packet(s) detected "
                    "(deprecated, EternalBlue/WannaCry-exploitable; remediate, then "
                    "confirm whether the usage is attacker-driven)."
                ),
            }
        )

    if arp_summary.threats:
        for threat, count in arp_summary.threats.items():
            detections.append(
                {
                    "source": "ARP",
                    "severity": _ARP_THREAT_SEVERITY.get(threat, "warning"),
                    "summary": threat,
                    "details": f"{count} event(s) flagged.",
                }
            )
    _append_anomaly_items(detections, "ARP", arp_summary.anomalies)

    # NetBIOS / Browser (MS-BRWS) threat detections: NBNS poisoning/spoofing,
    # rogue master browser, browser election storm, PDC/role conflict, NETLOGON
    # user enumeration, SMB-over-NetBIOS brute-force/exfil. These previously never
    # reached the consolidated --threats view (netbios wasn't aggregated).
    _append_anomaly_items(detections, "NetBIOS", netbios_summary.anomalies)
    errors.extend(getattr(netbios_summary, "errors", []) or [])

    if dhcp_summary.threat_summary:
        for threat, count in dhcp_summary.threat_summary.items():
            detections.append(
                {
                    "source": "DHCP",
                    "severity": _DHCP_THREAT_SEVERITY.get(threat, "warning"),
                    "summary": threat,
                    "details": f"{count} event(s) flagged.",
                }
            )
    _append_anomaly_items(detections, "DHCP", dhcp_summary.anomalies)

    if creds_summary.matches:
        detections.append(_credential_exposure_detection(creds_summary))

    errors.extend(http_summary.errors)
    errors.extend(creds_summary.errors)
    errors.extend(tls_summary.errors)
    errors.extend(ldap_summary.errors)
    errors.extend(kerberos_summary.errors)
    errors.extend(ntlm_summary.errors)
    errors.extend(syslog_summary.errors)
    errors.extend(arp_summary.errors)
    errors.extend(dhcp_summary.errors)
    errors.extend(exfil_summary.errors)
    errors.extend(quic_summary.errors)
    errors.extend(edns_summary.errors)
    errors.extend(vpn_summary.errors)
    errors.extend(socks_summary.errors)
    errors.extend(smb_summary.errors)
    errors.extend(rdp_summary.errors)
    errors.extend(winrm_summary.errors)
    errors.extend(wmic_summary.errors)
    errors.extend(powershell_summary.errors)
    errors.extend(ssh_summary.errors)
    errors.extend(ftp_summary.errors)
    errors.extend(nfs_summary.errors)
    errors.extend(malware_summary.errors)
    errors.extend(email_summary.errors)
    errors.extend(safety_summary.errors)
    errors.extend(telnet_summary.errors)
    errors.extend(vnc_summary.errors)
    errors.extend(voip_summary.errors)
    errors.extend(routing_summary.errors)
    errors.extend(rpc_summary.errors)
    errors.extend(snmp_summary.errors)
    errors.extend(tcp_summary.errors)
    errors.extend(udp_summary.errors)
    errors.extend(goose_summary.errors)
    errors.extend(sv_summary.errors)
    errors.extend(ptp_summary.errors)
    errors.extend(lldp_summary.errors)
    errors.extend(opc_classic_summary.errors)
    errors.extend(obfuscation_summary.errors)
    errors.extend(carving_summary.errors)
    errors.extend(control_loop_summary.errors)
    for summary_obj in (
        aim_summary, certificates_summary, vlan_summary, wlan_summary, ntp_summary, ssdp_summary,
        teamviewer_summary,
    ):
        # Some carry their sub-analyses' errors (TLS already reported the
        # certificate parser's): each error once.
        for err in getattr(summary_obj, "errors", []) or []:
            if err not in errors:
                errors.append(err)

    smb1_sources: Counter[str] = Counter()
    smb1_destinations: Counter[str] = Counter()
    smb1_detected = False
    for item in files_summary.detections:
        enriched = {
            "source": "Files",
            **item,
        }
        file_evidence = _file_detection_evidence(enriched, artifacts_by_name)
        if file_evidence:
            enriched["evidence"] = file_evidence
        detections.append(enriched)
        if str(item.get("summary", "")).lower().startswith("smbv1 detected"):
            smb1_detected = True
            for ip, count in item.get("top_sources", []) or []:
                smb1_sources[ip] += count
            for ip, count in item.get("top_destinations", []) or []:
                smb1_destinations[ip] += count

    for art in files_summary.artifacts:
        if str(getattr(art, "protocol", "")).upper() == "SMB1":
            smb1_detected = True
            if art.src_ip:
                smb1_sources[art.src_ip] += 1
            if art.dst_ip:
                smb1_destinations[art.dst_ip] += 1

    external_beacon_candidates: list[object] = []
    if beacon_summary.candidates:
        for candidate in beacon_summary.candidates[:10]:
            duration = 0.0
            if candidate.first_seen is not None and candidate.last_seen is not None:
                duration = max(0.0, candidate.last_seen - candidate.first_seen)
            if candidate.src_port and candidate.dst_port:
                proto_label = (
                    f"{candidate.proto}:{candidate.src_port}->{candidate.dst_port}"
                )
            elif candidate.dst_port:
                proto_label = f"{candidate.proto}:{candidate.dst_port}"
            else:
                proto_label = candidate.proto
            detections.append(
                {
                    "source": "Beacon",
                    "severity": "info",
                    "summary": "Beacon candidate flow",
                    "details": f"{candidate.src_ip} -> {candidate.dst_ip} ({proto_label}) {candidate.count} events, "
                    f"mean {candidate.mean_interval:.2f}s, jitter {candidate.jitter:.2f}, duration {duration:.0f}s, "
                    f"top interval {candidate.top_interval}s, avg bytes {candidate.avg_bytes:.0f}",
                    "top_sources": [(candidate.src_ip, candidate.count)],
                    "top_destinations": [(candidate.dst_ip, candidate.count)],
                }
            )

        external_beacon_candidates = [
            candidate
            for candidate in beacon_summary.candidates
            if _is_private_ip(candidate.src_ip)
            and _is_public_ip(candidate.dst_ip)
            and float(getattr(candidate, "score", 0.0) or 0.0) >= 0.72
            and int(getattr(candidate, "count", 0) or 0) >= 15
        ]
        if external_beacon_candidates:
            top = sorted(
                external_beacon_candidates,
                key=lambda item: (
                    float(getattr(item, "score", 0.0) or 0.0),
                    int(getattr(item, "count", 0) or 0),
                ),
                reverse=True,
            )[:8]
            beacon_evidence = []
            for candidate in top:
                beacon_evidence.append(
                    f"{candidate.src_ip}->{candidate.dst_ip} {candidate.proto}:{candidate.src_port or '-'}->{candidate.dst_port or '-'} "
                    f"count={candidate.count} interval={candidate.mean_interval:.2f}s jitter={candidate.jitter:.2f} score={candidate.score:.2f}"
                )
            detections.append(
                {
                    "source": "C2",
                    "severity": "high"
                    if top and float(getattr(top[0], "score", 0.0) or 0.0) >= 0.85
                    else "warning",
                    "summary": "Probable external beaconing/C2 activity",
                    "details": (
                        f"{len(external_beacon_candidates)} periodic private->public beacon flow(s) identified "
                        "with stable timing behavior."
                    ),
                    "top_sources": Counter(
                        candidate.src_ip for candidate in top
                    ).most_common(6),
                    "top_destinations": Counter(
                        candidate.dst_ip for candidate in top
                    ).most_common(6),
                    "evidence": _dedupe_evidence(beacon_evidence, limit=8),
                }
            )

    # Suspicious file download detection. NB: `.js` is intentionally excluded —
    # every website serves JavaScript, so flagging .js as a malicious-download
    # IOC floods benign captures (and buries the real EK payloads, which are
    # exe/dll/archive/octet-stream). A masqueraded .js (PE/ELF magic) is still
    # caught below via the magic-derived file_type check.
    suspicious_exts = {
        ".exe",
        ".dll",
        ".ps1",
        ".bat",
        ".vbs",
        ".vbe",
        ".jse",
        ".wsf",
        ".hta",
        ".scr",
        ".sys",
        ".lnk",
        ".zip",
        ".rar",
        ".7z",
        ".iso",
        ".img",
    }
    suspicious_artifacts: list[dict[str, object]] = []
    src_counts_files: Counter[str] = Counter()
    dst_counts_files: Counter[str] = Counter()
    for art in files_summary.artifacts:
        fname = art.filename.lower()
        ext = f".{fname.split('.')[-1]}" if "." in fname else ""
        is_suspicious = ext in suspicious_exts
        if not is_suspicious and "extracted_pe" in fname:
            is_suspicious = True
        ftype = getattr(art, "file_type", "UNKNOWN")
        if ftype in ("EXE/DLL", "ARCHIVE"):
            is_suspicious = True
        if is_suspicious:
            suspicious_artifacts.append(
                {
                    "filename": art.filename,
                    "protocol": art.protocol,
                    "file_type": ftype,
                    "src": art.src_ip,
                    "dst": art.dst_ip,
                    "size": art.size_bytes,
                    "note": getattr(art, "note", "") or "",
                }
            )
            if art.src_ip:
                src_counts_files[art.src_ip] += 1
            if art.dst_ip:
                dst_counts_files[art.dst_ip] += 1

    if suspicious_artifacts:
        suspicious_evidence = [
            f"{str(entry.get('filename', '-'))} {str(entry.get('src', '-'))}->{str(entry.get('dst', '-'))} {str(entry.get('file_type', 'UNKNOWN'))}"
            for entry in suspicious_artifacts[:10]
        ]
        detections.append(
            {
                "source": "Files",
                "severity": "warning",
                "summary": "Potential malicious file downloads detected",
                "details": f"{len(suspicious_artifacts)} suspicious file(s) observed (executables/scripts/archives).",
                "top_sources": src_counts_files.most_common(3),
                "top_destinations": dst_counts_files.most_common(3),
                "evidence": _dedupe_evidence(suspicious_evidence, limit=10),
            }
        )
        for item in suspicious_artifacts[:10]:
            fname = str(item.get("filename", ""))
            ftype = str(item.get("file_type", "UNKNOWN"))
            ext = f".{fname.lower().split('.')[-1]}" if "." in fname else ""
            expected_type = None
            if ext in {".exe", ".dll", ".sys", ".scr"}:
                expected_type = "EXE/DLL"
            elif ext in {".zip", ".rar", ".7z", ".iso", ".img"}:
                expected_type = "ARCHIVE"
            elif ext in {".pdf"}:
                expected_type = "PDF"
            elif ext in {".doc", ".docx"}:
                expected_type = "DOC"
            elif ext in {".xls", ".xlsx"}:
                expected_type = "XLS"
            elif ext in {".ppt", ".pptx"}:
                expected_type = "PPT"
            elif ext in {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff"}:
                expected_type = "IMAGE"
            elif ext in {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm"}:
                expected_type = "VIDEO"

            # A byte range or a cut-short transfer has the piece's magic, not
            # the file's: an .exe fetched in BITS ranges reads as BINARY.
            from .files import is_partial_artifact

            mismatch = bool(expected_type and ftype not in ("UNKNOWN", expected_type)
                            and not is_partial_artifact(item))

            detections.append(
                {
                    "source": "Files",
                    "severity": "high" if mismatch else "info",
                    "summary": "Suspicious file artifact"
                    + (" (type mismatch)" if mismatch else ""),
                    "details": f"{item['protocol']} {item['filename']} ({item['file_type']}) {item['src']} -> {item['dst']}",
                }
            )

    if smb1_detected and not smb_version_smb1:
        detections.append(
            {
                "source": "Files",
                "severity": "warning",
                "summary": "SMBv1 in use",
                "details": (
                    "Hosts observed communicating with legacy SMBv1 "
                    "(deprecated, EternalBlue/WannaCry-exploitable; remediate, then "
                    "confirm whether the usage is attacker-driven)."
                ),
                "top_sources": smb1_sources.most_common(10),
                "top_destinations": smb1_destinations.most_common(10),
            }
        )

    suspicious_hash_evidence: list[str] = []
    suspicious_hash_sources: Counter[str] = Counter()
    suspicious_hash_destinations: Counter[str] = Counter()
    suspicious_hash_values: set[str] = set()
    for artifact in files_summary.artifacts:
        file_type = str(getattr(artifact, "file_type", "") or "").upper()
        filename = str(getattr(artifact, "filename", "") or "")
        lowered_name = filename.lower()
        ext = f".{lowered_name.rsplit('.', 1)[-1]}" if "." in lowered_name else ""
        is_suspicious_type = (
            file_type in {"EXE/DLL", "ARCHIVE", "ZIP/OFFICE"}
            or ext in suspicious_exts
            or "extracted_pe" in lowered_name
        )
        hash_value = str(
            getattr(artifact, "sha256", "") or getattr(artifact, "md5", "") or ""
        ).lower()
        if not is_suspicious_type or not hash_value:
            continue
        suspicious_hash_values.add(hash_value)
        src_ip = str(getattr(artifact, "src_ip", "") or "")
        dst_ip = str(getattr(artifact, "dst_ip", "") or "")
        if src_ip:
            suspicious_hash_sources[src_ip] += 1
        if dst_ip:
            suspicious_hash_destinations[dst_ip] += 1
        if len(suspicious_hash_evidence) < 12:
            suspicious_hash_evidence.append(
                f"{filename or '-'} sha={hash_value[:20]}... type={file_type or '-'} {src_ip or '?'}->{dst_ip or '?'}"
            )
    if suspicious_hash_values:
        detections.append(
            {
                "source": "Files",
                "severity": "high" if len(suspicious_hash_values) >= 5 else "warning",
                "summary": "Suspicious file hash IOC artifacts",
                "details": (
                    f"{len(suspicious_hash_values)} unique file hash IOC candidate(s) captured from "
                    f"{sum(suspicious_hash_sources.values())} suspicious artifact event(s)."
                ),
                "top_sources": suspicious_hash_sources.most_common(6),
                "top_destinations": suspicious_hash_destinations.most_common(6),
                "evidence": _dedupe_evidence(suspicious_hash_evidence, limit=10),
            }
        )

    # The table-driven analyzers' ports (ROC Plus 4000, XGT 2004/2005, KNX
    # 3671 ...) are told by port alone in the packet pass, and some are busy
    # IT ports too (TCP 4000 is NoMachine's): such a protocol is counted only
    # where its own analyzer decoded it.
    table_driven = _table_driven_endpoints(ot_summaries)

    # The packet pass ran first (above): its OT protocol counts go in after the
    # analyzers' ones, in the order it met them, as when it ran here.
    for proto, count in loop_ot_protocol_counts.items():
        if proto in table_driven and not table_driven[proto]:
            continue
        counter_inc(ot_protocol_counts, proto, count)

    duration_seconds = (
        max(0.0, (last_seen or 0.0) - (first_seen or 0.0))
        if first_seen is not None and last_seen is not None
        else None
    )

    # Internet-exposed OT is a HIGH-severity, risk-driving finding, so for the
    # protocols where we can validate the wire format (ENIP/CIP/DNP3) require a
    # strict marker match before believing a public flow is really that
    # protocol. This drops port-number coincidences (e.g. an ephemeral source
    # port equal to an OT port on an otherwise unrelated public flow).
    _STRICT_VALIDATED_PROTOS = {"EtherNet/IP", "CIP", "DNP3"}
    if public_ot_pairs:
        validated_public_ot_pairs: set[tuple[str, str, str]] = set()
        for proto, src, dst in public_ot_pairs:
            if proto in _STRICT_VALIDATED_PROTOS:
                pairs = strict_ot_pairs.get(proto, set())
                if (src, dst) not in pairs and (dst, src) not in pairs:
                    continue
            if proto in table_driven and not {src, dst} <= table_driven[proto]:
                continue
            validated_public_ot_pairs.add((proto, src, dst))
        public_ot_pairs = validated_public_ot_pairs

    # Add layer-2 OT/ICS protocol presence not captured by port heuristics
    if goose_summary.goose_packets:
        ot_protocol_counts["GOOSE"] += goose_summary.goose_packets
    if sv_summary.sv_packets:
        ot_protocol_counts["SV"] += sv_summary.sv_packets
    if ptp_summary.ptp_packets:
        ot_protocol_counts["PTP"] += ptp_summary.ptp_packets
    if lldp_summary.lldp_packets:
        ot_protocol_counts["LLDP"] += lldp_summary.lldp_packets
    if lldp_summary.dcp_packets:
        ot_protocol_counts["DCP"] += lldp_summary.dcp_packets
    if opc_classic_summary.opc_packets:
        ot_protocol_counts["OPC Classic"] += opc_classic_summary.opc_packets
    if synchrophasor_summary.synchrophasor_packets:
        ot_protocol_counts["Synchrophasor"] += (
            synchrophasor_summary.synchrophasor_packets
        )
    if iec101_103_summary.candidate_packets:
        ot_protocol_counts["IEC-101/103"] += iec101_103_summary.candidate_packets

    for source, anomalies in ot_candidates.items():
        summary_obj = ot_summaries.get(source)
        if summary_obj is None:
            continue

        strict_count = strict_ot_counts.get(source, 0)
        strict_pair_count = len(strict_ot_pairs.get(source, set()))

        if source in {"CIP", "EtherNet/IP"}:
            if strict_count < 3 or strict_pair_count < 1:
                continue
        elif source == "DNP3":
            if strict_count < 2:
                continue

        high_anoms = [
            anomaly
            for anomaly in anomalies
            if _normalize_severity(getattr(anomaly, "severity", "info"))
            in {"high", "critical"}
        ]

        # Either/or, not both: when OT presence is confident, ingest the full
        # anomaly set (which already includes the high/critical ones); otherwise
        # surface only the high/critical anomalies. Calling both double-counted
        # every high-severity OT anomaly (inflating the threat count and showing
        # each finding type twice in the triage view).
        if _ot_presence_confident(source, summary_obj, anomalies):
            _append_ot_anomalies(detections, source, anomalies)
        elif high_anoms:
            _append_ot_anomalies(detections, source, high_anoms)

    # OT command/control activity across protocols
    for source, summary_obj in ot_summaries.items():
        commands = getattr(summary_obj, "commands", None)
        if isinstance(commands, Counter) and commands:
            hits, severity = _collect_ot_command_hits(source, summary_obj)
            if hits:
                evidence = [f"{cmd}({count})" for cmd, count in hits.most_common(10)]
                detections.append(
                    {
                        "source": source,
                        "severity": severity,
                        "summary": "OT control/engineering command activity",
                        "details": f"{sum(hits.values())} control-like command(s) observed in {source}.",
                        "evidence": _dedupe_evidence(evidence, limit=10),
                    }
                )

        func_counts = getattr(summary_obj, "func_counts", None)
        if isinstance(func_counts, Counter):
            # Requests only where the analyzer keeps them apart: a Modbus
            # write is echoed by its response under the same function name.
            func_counts = getattr(summary_obj, "request_func_counts", None) or func_counts
            func_hits, func_sev = _collect_ot_command_hits(
                source, SimpleNamespace(func_counts=func_counts)
            )
            if func_hits:
                detections.append(
                    {
                        "source": source,
                        "severity": func_sev,
                        "summary": "OT protocol function operations observed",
                        "details": f"{sum(func_hits.values())} control-like function call(s) detected.",
                        "evidence": _dedupe_evidence(
                            [
                                f"{name}({count})"
                                for name, count in func_hits.most_common(10)
                            ],
                            limit=8,
                        ),
                    }
                )
            diag_total = sum(
                count
                for name, count in func_counts.items()
                if "diagnostic" in name.lower()
            )
            if diag_total:
                detections.append(
                    {
                        "source": source,
                        "severity": "warning",
                        "summary": "OT diagnostic/maintenance operations observed",
                        "details": f"{diag_total} diagnostic function call(s) detected.",
                        "evidence": _dedupe_evidence(
                            [
                                f"{name}({count})"
                                for name, count in func_counts.items()
                                if "diagnostic" in name.lower()
                            ],
                            limit=6,
                        ),
                    }
                )

        if hasattr(summary_obj, "source_risky_commands"):
            risky = getattr(summary_obj, "source_risky_commands", Counter())
            if isinstance(risky, Counter) and risky:
                detections.append(
                    {
                        "source": source,
                        "severity": "high",
                        "summary": "High-risk OT commands observed",
                        "details": f"{sum(risky.values())} risky command(s) issued.",
                        "top_sources": risky.most_common(8),
                    }
                )
        if hasattr(summary_obj, "source_enum_commands"):
            enum_cmds = getattr(summary_obj, "source_enum_commands", Counter())
            if isinstance(enum_cmds, Counter) and enum_cmds:
                detections.append(
                    {
                        "source": source,
                        "severity": "warning",
                        "summary": "OT enumeration activity observed",
                        "details": f"{sum(enum_cmds.values())} enumeration command(s) issued.",
                        "top_sources": enum_cmds.most_common(8),
                    }
                )
        if hasattr(summary_obj, "high_risk_services"):
            high_risk_services = getattr(summary_obj, "high_risk_services", Counter())
            if isinstance(high_risk_services, Counter) and high_risk_services:
                detections.append(
                    {
                        "source": source,
                        "severity": "high",
                        "summary": "High-risk OT services observed",
                        "details": f"{sum(high_risk_services.values())} high-risk service invocation(s).",
                        "evidence": _dedupe_evidence(
                            [
                                f"{name}({count})"
                                for name, count in high_risk_services.most_common(8)
                            ],
                            limit=8,
                        ),
                    }
                )
        if hasattr(summary_obj, "suspicious_services"):
            suspicious_services = getattr(summary_obj, "suspicious_services", Counter())
            if isinstance(suspicious_services, Counter) and suspicious_services:
                detections.append(
                    {
                        "source": source,
                        "severity": "warning",
                        "summary": "Suspicious OT service usage",
                        "details": f"{sum(suspicious_services.values())} suspicious service invocation(s).",
                        "evidence": _dedupe_evidence(
                            [
                                f"{name}({count})"
                                for name, count in suspicious_services.most_common(8)
                            ],
                            limit=8,
                        ),
                    }
                )
        if hasattr(summary_obj, "source_enip_enum_commands"):
            enum_enip = getattr(summary_obj, "source_enip_enum_commands", Counter())
            if isinstance(enum_enip, Counter) and enum_enip:
                for ip_value, count in enum_enip.items():
                    ot_enip_enum_sources[str(ip_value)] += int(count)
        if hasattr(summary_obj, "source_recon_commands"):
            recon_counts = getattr(summary_obj, "source_recon_commands", Counter())
            if isinstance(recon_counts, Counter) and recon_counts:
                for ip_value, count in recon_counts.items():
                    ot_recon_error_sources[str(ip_value)] += int(count)
        if hasattr(summary_obj, "server_error_responses"):
            server_errors = getattr(summary_obj, "server_error_responses", Counter())
            if isinstance(server_errors, Counter) and server_errors:
                for ip_value, count in server_errors.items():
                    ot_server_error_sources[str(ip_value)] += int(count)
        if hasattr(summary_obj, "service_error_counts"):
            service_errors = getattr(summary_obj, "service_error_counts", Counter())
            if isinstance(service_errors, Counter) and service_errors:
                for service_name, count in service_errors.items():
                    ot_service_error_counts[f"{source}:{service_name}"] += int(count)
        artifacts = getattr(summary_obj, "artifacts", None)
        if isinstance(artifacts, list) and artifacts:
            for artifact in artifacts[:80]:
                kind = str(getattr(artifact, "kind", "") or "artifact")
                detail = str(getattr(artifact, "detail", "") or "")
                src = str(getattr(artifact, "src", "") or "")
                dst = str(getattr(artifact, "dst", "") or "")
                ot_artifact_kind_counts[f"{source}:{kind}"] += 1
                if src:
                    ot_artifact_sources[src] += 1
                if dst:
                    ot_artifact_destinations[dst] += 1
                if len(ot_artifact_evidence) < 24:
                    ot_artifact_evidence.append(
                        f"{source}:{kind} {src or '?'}->{dst or '?'} {detail[:120] or '-'}"
                    )
                lowered_blob = f"{kind} {detail}".lower()
                if any(token in lowered_blob for token in OT_SENSITIVE_ARTIFACT_TOKENS):
                    ot_sensitive_artifact_hits += 1

    if ot_protocol_counts:
        proto_text = ", ".join(
            f"{name} ({count})" for name, count in ot_protocol_counts.most_common(8)
        )
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "info",
                "summary": "OT protocol activity observed",
                "details": proto_text or "-",
            }
        )

    if ot_enip_enum_sources:
        enip_enum_total = sum(ot_enip_enum_sources.values())
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "high" if enip_enum_total >= 80 else "warning",
                "summary": "ENIP session/discovery reconnaissance telemetry",
                "details": f"{enip_enum_total} ENIP discovery/session command(s) observed across OT analyzers.",
                "top_sources": ot_enip_enum_sources.most_common(10),
            }
        )

    if ot_recon_error_sources:
        recon_total = sum(ot_recon_error_sources.values())
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "high" if recon_total >= 40 else "warning",
                "summary": "OT reconnaissance error telemetry observed",
                "details": (
                    f"{recon_total} recon-style OT protocol error response(s) detected "
                    "(path/service/attribute errors)."
                ),
                "top_sources": ot_recon_error_sources.most_common(10),
                "evidence": _dedupe_evidence(
                    [
                        f"{name}({count})"
                        for name, count in ot_service_error_counts.most_common(10)
                    ],
                    limit=10,
                ),
            }
        )

    if ot_server_error_sources:
        server_error_total = sum(ot_server_error_sources.values())
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "high" if server_error_total >= 60 else "warning",
                "summary": "OT server error response surge",
                "details": (
                    f"{server_error_total} OT server-side failed responses recorded; "
                    "possible malformed command abuse or reconnaissance."
                ),
                "top_sources": ot_server_error_sources.most_common(10),
                "evidence": _dedupe_evidence(
                    [
                        f"{name}({count})"
                        for name, count in ot_service_error_counts.most_common(8)
                    ],
                    limit=8,
                ),
            }
        )

    if ot_artifact_kind_counts:
        artifact_total = sum(ot_artifact_kind_counts.values())
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "high" if ot_sensitive_artifact_hits >= 3 else "warning",
                "summary": "OT/ICS artifact and IOC trail observed",
                "details": (
                    f"{artifact_total} OT artifact event(s) across {len(ot_artifact_kind_counts)} kind bucket(s); "
                    f"{ot_sensitive_artifact_hits} sensitive artifact hit(s)."
                ),
                "top_sources": ot_artifact_sources.most_common(8),
                "top_destinations": ot_artifact_destinations.most_common(8),
                "evidence": _dedupe_evidence(
                    [
                        f"{name}({count})"
                        for name, count in ot_artifact_kind_counts.most_common(10)
                    ]
                    + ot_artifact_evidence,
                    limit=12,
                ),
            }
        )

    if public_ot_pairs:
        top_pairs = sorted(public_ot_pairs)[:10]
        evidence = [f"{proto} {src}->{dst}" for proto, src, dst in top_pairs]
        detections.append(
            {
                "source": "OT/ICS",
                "severity": "high",
                "summary": "OT protocol traffic involving public IPs",
                "details": f"{len(public_ot_pairs)} OT flow(s) included public addressing.",
                "evidence": _dedupe_evidence(evidence, limit=10),
            }
        )

    # The same commands, classified and graded as above (and as --ot-commands
    # does): requests only, graded by kind. Five ADS symbol lookups and their
    # five replies made this HIGH by count alone.
    control_commands: Counter[str] = Counter()
    for source, summary_obj in ot_summaries.items():
        commands = getattr(summary_obj, "commands", None)
        if not isinstance(commands, Counter):
            continue
        for cmd, count in control_command_counts(source, summary_obj).items():
            control_commands[f"{source}:{cmd}"] += int(count)
            control_command_total += int(count)
    if control_commands:
        top_cmds = [
            f"{cmd} ({count})" for cmd, count in control_commands.most_common(10)
        ]
        detections.append(
            {
                "source": "OT/ICS",
                "severity": worst_command_severity(control_commands),
                "summary": "OT control/program operations observed",
                "details": f"{sum(control_commands.values())} control-like command(s) detected.",
                "evidence": _dedupe_evidence(top_cmds, limit=10),
            }
        )

    if public_ot_pairs and control_commands:
        exposed_pairs = [
            (proto, src, dst)
            for proto, src, dst in public_ot_pairs
            if _is_public_ip(src) or _is_public_ip(dst)
        ]
        if exposed_pairs:
            top_pairs = sorted(exposed_pairs)[:10]
            detections.append(
                {
                    "source": "OT/ICS",
                    "severity": "critical" if control_command_total >= 10 else "high",
                    "summary": "Potential internet-exposed OT control activity",
                    "details": (
                        f"{len(exposed_pairs)} public-facing OT flow(s) coincide with "
                        f"{control_command_total} control/program operation(s)."
                    ),
                    "evidence": _dedupe_evidence(
                        [f"{proto} {src}->{dst}" for proto, src, dst in top_pairs]
                        + [
                            f"{cmd}({count})"
                            for cmd, count in control_commands.most_common(6)
                        ],
                        limit=10,
                    ),
                }
            )

    vertical_scan_hits: list[tuple[str, str, int]] = []
    scanner_candidates = {
        src
        for src in src_targets
        if len(src_targets.get(src, set())) >= 2 or len(src_ports.get(src, set())) >= 40
    }
    for (src_ip, dst_ip), ports in pair_ports.items():
        if len(ports) >= 40 and src_ip in scanner_candidates:
            vertical_scan_hits.append((src_ip, dst_ip, len(ports)))
    if vertical_scan_hits:
        top = sorted(vertical_scan_hits, key=lambda item: item[2], reverse=True)[:5]
        scanner_pairs = Counter(src for src, _dst, _ports in vertical_scan_hits)
        scanner_text = ", ".join(
            f"{src} ({count} pair{'s' if count != 1 else ''})"
            for src, count in scanner_pairs.most_common(5)
        )
        scan_evidence = [
            f"{src} -> {dst}: {port_count} destination ports"
            for src, dst, port_count in sorted(
                vertical_scan_hits, key=lambda item: (-item[2], item[0], item[1])
            )[:12]
        ]
        detections.append(
            {
                "source": "Recon",
                "severity": "high" if top[0][2] >= 120 else "warning",
                "summary": "Vertical port scanning/probing detected",
                "details": (
                    f"{len(vertical_scan_hits)} src->dst pair(s) touched >=40 destination ports. "
                    f"Scanner source(s): {scanner_text or '-'}."
                ),
                "top_sources": [(item[0], item[2]) for item in top],
                "top_destinations": [(item[1], item[2]) for item in top],
                "evidence": _dedupe_evidence(scan_evidence, limit=12),
            }
        )

    def _scan_targets(src: str, targets: set[str]) -> set[str]:
        # Browsing: web ports on public hosts. Internal web sweeps and any
        # other port still count.
        return {dst for dst in targets
                if not (_is_public_ip(dst) and (pair_ports.get((src, dst)) or set()) <= _WEB_PORTS)}

    horizontal_scan_hits = []
    for src, targets in src_targets.items():
        scanned = _scan_targets(src, targets)
        if len(scanned) >= 30:
            ports = {port for dst in scanned for port in pair_ports.get((src, dst)) or set()}
            horizontal_scan_hits.append((src, len(scanned), len(ports)))
    if horizontal_scan_hits:
        top = sorted(
            horizontal_scan_hits, key=lambda item: (item[1], item[2]), reverse=True
        )[:5]
        detections.append(
            {
                "source": "Recon",
                "severity": "high" if top[0][1] >= 100 else "warning",
                "summary": "Horizontal host scanning/probing detected",
                "details": "; ".join(f"{src} opened connections to {targets} hosts on {ports} port(s)"
                                     for src, targets, ports in top[:3])
                           + " (web connections to public hosts -- browsing -- not counted).",
                "top_sources": [(src, targets) for src, targets, _ in top],
                "attack": "T1046 Network Service Discovery",
            }
        )

    if syn_counts:
        top_src, top_count = syn_counts.most_common(1)[0]
        if top_count >= 1500:
            detections.append(
                {
                    "source": "TCP",
                    "severity": "warning",
                    "summary": "High SYN volume",
                    "details": f"Source {top_src} sent {top_count} SYN packets.",
                    "top_sources": [(top_src, top_count)],
                }
            )

    brute_force_hits = _brute_force_candidates(auth_attempts, auth_windows)
    if brute_force_hits:
        top = sorted(brute_force_hits, key=lambda item: item[3], reverse=True)[:8]
        auth_evidence = [
            f"{src}->{dst} {service} attempts={count}"
            for src, dst, service, count in top
        ]
        # Connections are attempts; failures from the same source to the same
        # service are what make them brute force.
        failed = {key for key, count in auth_failures.items() if count >= 5}
        corroborated = [hit for hit in top if (hit[0], hit[1], hit[2]) in failed]
        detections.append(
            {
                "source": "Auth",
                "severity": "high" if corroborated else "warning",
                "summary": "Potential brute-force authentication attempts",
                "details": "; ".join(
                    f"{src}->{dst} {service} ({count} connections"
                    + (f", {auth_failures[(src, dst, service)]} failures" if (src, dst, service) in failed else "")
                    + ")"
                    for src, dst, service, count in top[:3]
                ) + ("" if corroborated else " -- repeated connections without observed failures"),
                "attack": "T1110 Brute Force",
                "top_sources": Counter(src for src, _, _, _ in top).most_common(5),
                "top_destinations": Counter(dst for _, dst, _, _ in top).most_common(5),
                "evidence": _dedupe_evidence(auth_evidence, limit=8),
            }
        )

    auth_failure_hits = [
        (src, dst, service, count)
        for (src, dst, service), count in auth_failures.items()
        if count >= 5
    ]
    if auth_failure_hits:
        top = sorted(auth_failure_hits, key=lambda item: item[3], reverse=True)[:8]
        failure_evidence = [
            f"{src}->{dst} {service} fail_indicators={count}"
            for src, dst, service, count in top
        ]
        detections.append(
            {
                "source": "Auth",
                "severity": "warning",
                "summary": "Repeated authentication failures observed",
                "details": "; ".join(
                    f"{src}->{dst} {service} ({count} fail indicators)"
                    for src, dst, service, count in top[:3]
                ),
                "top_sources": Counter(src for src, _, _, _ in top).most_common(5),
                "top_destinations": Counter(dst for _, dst, _, _ in top).most_common(5),
                "evidence": _dedupe_evidence(failure_evidence, limit=8),
            }
        )

    lateral_hits = [
        (src, len(targets))
        for src, targets in lateral_targets.items()
        if len(targets) >= 12
    ]
    if lateral_hits:
        detections.append(
            {
                "source": "Lateral",
                "severity": "warning",
                "summary": "Potential lateral movement",
                "details": "Private source(s) reached many internal hosts over admin/lateral protocols (SMB/RDP/WinRM/etc).",
                "top_sources": sorted(
                    lateral_hits, key=lambda item: item[1], reverse=True
                )[:8],
            }
        )

    lateral_chain_hits: list[tuple[str, int, int, str]] = []
    for src, services in lateral_service_targets.items():
        if not services:
            continue
        service_count = len(services)
        targets: set[str] = set()
        service_summary: list[str] = []
        for svc, svc_targets in services.items():
            targets.update(svc_targets)
            service_summary.append(f"{svc}({len(svc_targets)})")
        if service_count >= 2 and len(targets) >= 5:
            lateral_chain_hits.append(
                (src, service_count, len(targets), ", ".join(sorted(service_summary)))
            )
    if lateral_chain_hits:
        top = sorted(
            lateral_chain_hits, key=lambda item: (item[1], item[2]), reverse=True
        )[:6]
        detections.append(
            {
                "source": "Lateral",
                "severity": "high" if top and top[0][2] >= 10 else "warning",
                "summary": "Lateral movement chain indicators",
                "details": "Sources used multiple lateral protocols across internal targets.",
                "top_sources": [(src, targets) for src, _svc_count, targets, _ in top],
                "evidence": [
                    f"{src} services={svc_count} targets={targets} [{svc_detail}]"
                    for src, svc_count, targets, svc_detail in top
                ],
            }
        )

    if creds_summary.hits:
        cred_sources: Counter[str] = Counter(hit.src_ip for hit in creds_summary.hits)
        credential_exposure_sources.update(cred_sources)
        chain_hits: list[tuple[str, int, int, int]] = []
        for src, cred_count in cred_sources.items():
            lateral_count = len(lateral_targets.get(src, set()))
            auth_count = sum(
                count for (s, _d, _svc), count in auth_attempts.items() if s == src
            )
            if lateral_count >= 3 or auth_count >= 15:
                chain_hits.append((src, cred_count, lateral_count, auth_count))
        if chain_hits:
            top = sorted(
                chain_hits, key=lambda item: (item[2], item[3], item[1]), reverse=True
            )[:6]
            detections.append(
                {
                    "source": "Credential",
                    "severity": "high",
                    "summary": "Credential access chaining indicators",
                    "details": "Credential exposure coincides with lateral movement/auth activity.",
                    "top_sources": [
                        (src, cred_count) for src, cred_count, _lat, _auth in top
                    ],
                    "evidence": [
                        f"{src} creds={cred_count} lateral_targets={lat} auth_attempts={auth}"
                        for src, cred_count, lat, auth in top
                    ],
                }
            )

    command_chain_hits = [
        (src, len(markers))
        for src, markers in command_markers.items()
        if len(markers) >= 3
    ]
    if command_chain_hits:
        top = sorted(command_chain_hits, key=lambda item: item[1], reverse=True)[:6]
        evidence = [
            f"{src} markers={','.join(sorted(command_markers.get(src, set())))}"
            for src, _count in top
        ]
        detections.append(
            {
                "source": "Execution",
                "severity": "warning",
                "summary": "Command sequence anomalies detected",
                "details": "Multiple distinct tooling/command markers observed from the same source.",
                "top_sources": top,
                "evidence": evidence,
            }
        )

    if safety_pairs:
        public_exposed = any(
            _is_public_ip(src) or _is_public_ip(dst) for src, dst in safety_pairs
        )
        detections.append(
            {
                "source": "Safety",
                "severity": "high" if public_exposed else "warning",
                "summary": "Safety PLC/SIS traffic detected",
                "details": f"{len(safety_pairs)} safety flow(s) observed across {len(safety_services)} service(s).",
                "top_sources": safety_sources.most_common(6),
                "top_destinations": safety_destinations.most_common(6),
                "evidence": _dedupe_evidence(
                    [
                        f"{service}({count})"
                        for service, count in safety_services.most_common(6)
                    ]
                    + [f"{src}->{dst}" for src, dst in sorted(safety_pairs)[:6]],
                    limit=8,
                ),
            }
        )

    udp_flood = _udp_flood_target(udp_target_counts, duration_seconds)
    if udp_flood is not None:
        top_dst, top_count = udp_flood
        detections.append(
            {
                "source": "UDP",
                "severity": "warning",
                "summary": "Potential UDP flood",
                "details": (
                    f"Destination {top_dst} received {top_count} UDP packets "
                    f"(~{top_count / duration_seconds:.0f} pkt/s)."
                ),
                "top_destinations": udp_target_counts.most_common(5),
            }
        )

    # Sustained concentration only — a near-zero duration would otherwise turn a
    # handful of packets into a fake multi-thousand pkt/s "flood".
    if dst_counts and duration_seconds and duration_seconds >= 1.0:
        top_dst, top_dst_count = dst_counts.most_common(1)[0]
        rate = top_dst_count / duration_seconds
        if rate >= 5000 and top_dst_count >= 1000:
            detections.append(
                {
                    "source": "Traffic",
                    "severity": "warning",
                    "summary": "High traffic concentration on a target",
                    "details": f"{top_dst} received {top_dst_count} packets (~{rate:.1f} pkt/s).",
                    "top_destinations": dst_counts.most_common(5),
                }
            )

    exfil_pairs = [
        (src, dst, byte_count)
        for (src, dst), byte_count in outbound_bytes_public.items()
        if byte_count >= 20 * 1024 * 1024
    ]
    if exfil_pairs:
        top = sorted(exfil_pairs, key=lambda item: item[2], reverse=True)[:8]
        exfil_evidence = [f"{src}->{dst} bytes={count}" for src, dst, count in top]
        detections.append(
            {
                "source": "Exfil",
                "severity": "high",
                "summary": "Potential large outbound data transfer",
                "details": "; ".join(
                    f"{src}->{dst} {count / (1024 * 1024):.1f}MB"
                    for src, dst, count in top[:3]
                ),
                "top_sources": Counter(src for src, _, _ in top).most_common(5),
                "top_destinations": Counter(dst for _, dst, _ in top).most_common(5),
                "evidence": _dedupe_evidence(exfil_evidence, limit=8),
            }
        )

    broad_egress = [
        (src, len(dsts))
        for src, dsts in outbound_public_dests_by_src.items()
        if len(dsts) >= 15
    ]
    if broad_egress:
        detections.append(
            {
                "source": "Exfil",
                "severity": "warning",
                "summary": "Broad outbound external communication",
                "details": "Source(s) communicated with many public destinations.",
                "top_sources": sorted(
                    broad_egress, key=lambda item: item[1], reverse=True
                )[:8],
            }
        )

    if dns_tunnel_sources:
        top = dns_tunnel_sources.most_common(8)
        if top[0][1] >= 20:
            detections.append(
                {
                    "source": "DNS",
                    "severity": "warning",
                    "summary": "Potential DNS tunneling/exfil indicators",
                    "details": "High-entropy or oversized DNS query labels observed.",
                    "top_sources": top,
                    "evidence": _dedupe_evidence(
                        [f"{src} suspicious_dns_queries={count}" for src, count in top],
                        limit=8,
                    ),
                }
            )

    if dns_txt_query_sources:
        top = dns_txt_query_sources.most_common(8)
        if top[0][1] >= 20:
            detections.append(
                {
                    "source": "DNS",
                    "severity": "info",
                    "summary": "High TXT-query activity",
                    "details": "Frequent TXT DNS queries can indicate tunneling/staging or telemetry channels.",
                    "top_sources": top,
                    "evidence": _dedupe_evidence(
                        [f"{src} txt_queries={count}" for src, count in top], limit=8
                    ),
                }
            )

    if suspicious_payload_sources:
        observed_markers = {
            marker
            for markers in command_markers.values()
            for marker in markers
        }
        observed_tactics = sorted(
            {
                SUSPICIOUS_PAYLOAD_MARKERS_TACTICS.get(marker, "Execution")
                for marker in observed_markers
            }
        )
        marker_evidence = [
            f"{src} markers=[{','.join(sorted(command_markers.get(src, set())))}] hits={count}"
            for src, count in suspicious_payload_sources.most_common(10)
        ]
        detections.append(
            {
                "source": "Payload",
                # Cleartext offensive tooling on the wire is a strong signal; a
                # single isolated marker can still be benign (documentation,
                # admin scripting), so escalate only when a source shows several
                # distinct command markers (corroborated tooling chain).
                "severity": "high"
                if any(len(m) >= 3 for m in command_markers.values())
                else "warning",
                "summary": "Suspicious command/tooling markers in payloads",
                "details": (
                    "Cleartext payloads matched offensive tooling/command-execution "
                    f"strings. ATT&CK tactics implied: {', '.join(observed_tactics) or '-'}."
                ),
                "top_sources": suspicious_payload_sources.most_common(10),
                "evidence": _dedupe_evidence(marker_evidence, limit=10),
            }
        )

    if obfuscation_summary.artifacts:
        obf_ioc_sources: Counter[str] = Counter()
        obf_ioc_destinations: Counter[str] = Counter()
        obf_ioc_kind_counts: Counter[str] = Counter()
        obf_ioc_evidence: list[str] = []
        attack_artifact_hits = 0
        for artifact in obfuscation_summary.artifacts:
            kind = str(getattr(artifact, "kind", "") or "").lower()
            if kind not in OBFUSCATION_IOC_KINDS and kind != "attack":
                continue
            value = str(getattr(artifact, "value", "") or "")
            if not value:
                continue
            src = str(getattr(artifact, "src", "") or "")
            dst = str(getattr(artifact, "dst", "") or "")
            confidence = str(getattr(artifact, "confidence", "") or "-")
            # A bare name out of decoded bytes, or a technique inferred from the
            # port a payload used, is the obfuscation report's context: not
            # an indicator to publish (--compromised links hosts by them).
            if confidence == "low" or (kind == "attack" and str(getattr(artifact, "source_kind", "")) == "high_entropy"):
                continue
            obf_ioc_kind_counts[kind] += 1
            if src:
                obf_ioc_sources[src] += 1
            if dst:
                obf_ioc_destinations[dst] += 1
            if kind == "attack":
                attack_artifact_hits += 1
            if len(obf_ioc_evidence) < 12:
                obf_ioc_evidence.append(
                    f"{kind}:{value} conf={confidence} {src or '?'}->{dst or '?'}"
                )
        if obf_ioc_kind_counts:
            detections.append(
                {
                    "source": "Obfuscation",
                    "severity": "high" if attack_artifact_hits >= 3 else "warning",
                    "summary": "Recovered IOC/attack artifacts from encoded payloads",
                    "details": (
                        f"{sum(obf_ioc_kind_counts.values())} IOC/attack artifact(s) recovered "
                        f"across {len(obf_ioc_kind_counts)} artifact type(s)."
                    ),
                    "top_sources": obf_ioc_sources.most_common(6),
                    "top_destinations": obf_ioc_destinations.most_common(6),
                    "evidence": _dedupe_evidence(
                        [
                            f"{name}({count})"
                            for name, count in obf_ioc_kind_counts.most_common(8)
                        ]
                        + obf_ioc_evidence,
                        limit=10,
                    ),
                }
            )

    vt_suspicious: list[dict[str, object]] = []
    if dns_summary.vt_results:
        for domain, result in dns_summary.vt_results.items():
            malicious = int(result.get("malicious", 0) or 0)
            suspicious = int(result.get("suspicious", 0) or 0)
            if malicious > 0 or suspicious > 0:
                vt_suspicious.append(
                    {
                        "domain": domain,
                        "malicious": malicious,
                        "suspicious": suspicious,
                        "reputation": result.get("reputation", 0),
                    }
                )
        if vt_suspicious:
            vt_suspicious.sort(
                key=lambda item: (int(item["malicious"]), int(item["suspicious"])),
                reverse=True,
            )
            detections.append(
                {
                    "source": "DNS/Intel",
                    "severity": "critical"
                    if int(vt_suspicious[0]["malicious"]) > 0
                    else "warning",
                    "summary": "Threat-intel positive DNS IOC domains",
                    "details": (
                        f"{len(vt_suspicious)} queried domain(s) scored suspicious/malicious by VT-style intelligence."
                    ),
                    "evidence": _dedupe_evidence(
                        [
                            f"{item['domain']} mal={item['malicious']} susp={item['suspicious']} rep={item['reputation']}"
                            for item in vt_suspicious[:10]
                        ],
                        limit=10,
                    ),
                }
            )

    source_stages: dict[str, set[str]] = defaultdict(set)
    for src, _dst, _ports in vertical_scan_hits:
        source_stages[src].add("Recon")
    for src, _targets, _ports in horizontal_scan_hits:
        source_stages[src].add("Recon")
    for src, count in dns_tunnel_sources.items():
        if count >= 10:
            source_stages[src].add("Recon")
    for src, _count in ot_enip_enum_sources.items():
        source_stages[src].add("Recon")
    for src, _count in ot_recon_error_sources.items():
        source_stages[src].add("Recon")
    for src, _dst, _svc, _count in brute_force_hits:
        source_stages[src].add("Credential")
    for src, _dst, _svc, _count in auth_failure_hits:
        source_stages[src].add("Credential")
    for src, _count in credential_exposure_sources.items():
        source_stages[src].add("Credential")
    for src, _targets in lateral_hits:
        source_stages[src].add("Lateral")
    for src, _svc_count, _targets, _svc_detail in lateral_chain_hits:
        source_stages[src].add("Lateral")
    for src, _count in suspicious_payload_sources.items():
        source_stages[src].add("Execution")
    for src, _count in command_chain_hits:
        source_stages[src].add("Execution")
    for candidate in external_beacon_candidates:
        source_stages[str(getattr(candidate, "src_ip", ""))].add("C2")
    for src, _dst, _bytes in exfil_pairs:
        source_stages[src].add("Exfil")
    for src, _dst_count in broad_egress:
        source_stages[src].add("Exfil")

    multi_stage_hits = [
        (src, sorted(stages))
        for src, stages in source_stages.items()
        if len(stages) >= 3
    ]
    if multi_stage_hits:
        top_multi = sorted(
            multi_stage_hits, key=lambda item: len(item[1]), reverse=True
        )[:8]
        critical_combo = {"Credential", "Execution", "Lateral"}
        severity = "high"
        if any(critical_combo.issubset(set(stages)) for _src, stages in top_multi):
            severity = "critical"
        detections.append(
            {
                "source": "Correlation",
                "severity": severity,
                "summary": "Multi-stage intrusion behavior correlation",
                "details": (
                    f"{len(multi_stage_hits)} source(s) exhibited >=3 attack stages "
                    "(recon/credential/execution/lateral/C2/exfil)."
                ),
                "top_sources": [(src, len(stages)) for src, stages in top_multi],
                "evidence": _dedupe_evidence(
                    [
                        f"{src} stages={','.join(stages)} markers={','.join(sorted(command_markers.get(src, set())))}"
                        for src, stages in top_multi
                    ],
                    limit=8,
                ),
            }
        )

    # IT->OT pivot: a host that received an inbound remote-access connection
    # (SSH/RDP/etc.) and then issued an OT command to another host -- the
    # canonical industrial intrusion sequence. Flagged CRITICAL (external remote
    # source) or HIGH (internal). Appended before curation so it is normalised,
    # deduped and counted like every other detection.
    for pivot in getattr(remote_access_summary, "pivots", []) or []:
        ri = pivot.remote_in
        scope = "external/public" if ri.external else "internal"
        detections.append(
            {
                "source": "Pivot",
                "severity": "critical" if pivot.severity == "critical" else "high",
                "summary": "IT->OT pivot: remote access then OT command",
                "details": (
                    f"Host {pivot.host} accepted inbound {ri.proto} remote access "
                    f"from {ri.client_ip} ({scope} source) and subsequently issued a "
                    f"{pivot.ot_proto} command to {pivot.ot_target}."
                ),
                "top_sources": [(ri.client_ip, 1)],
                "top_destinations": [(pivot.host, 1), (pivot.ot_target, 1)],
                "evidence": [
                    f"Inbound {ri.proto} from {ri.client_ip} ({scope}) -> {pivot.host}:{ri.port}",
                    f"Then {pivot.host} issued {pivot.ot_proto} command -> "
                    f"{pivot.ot_target} (+{max(0.0, pivot.ot_ts - ri.ts):.0f}s later)",
                ],
                "attack": "T0859 Valid Accounts / T0855 Unauthorized Command Message",
            }
        )

    ot_peer_ip_set = {str(ip) for ip in ot_peer_internal} | {
        str(ip) for ip in ot_peer_external
    }
    detections = _recontextualize_ot_cyclic(detections, ot_peer_ip_set)
    detections = _curate_threat_detections(detections)

    # Crown-jewel asset weighting: a real threat (warning/high) that involves a
    # browser-announced Domain Controller / critical-infra host is more severe —
    # annotate it and bump its severity one level so triage surfaces it first.
    try:
        _nb_facts = collect_netbios_host_intel(netbios_summary)
    except Exception:
        _nb_facts = {}
    # `detections` holds fresh dicts built by _curate_threat_detections, so the
    # annotation below never touches a memoized analyzer result.
    _elevate_crown_jewel_detections(detections, _nb_facts)

    risk_score, risk_findings = _ot_risk_posture_from_detections(
        detections,
        public_ot_flows=len(public_ot_pairs),
        control_hits=control_command_total,
    )
    storyline = _threats_storyline(
        detections,
        dict(ot_protocol_counts),
        risk_score,
        risk_findings,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )

    deterministic_checks: dict[str, list[str]] = {
        "recon_scan_pressure": [],
        "credential_access_abuse": [],
        "execution_payload_tooling": [],
        "lateral_movement": [],
        "c2_tunneling": [],
        "exfiltration_staging": [],
        "ot_ics_impact_safety": [],
        "ioc_intel_corroboration": [],
        "multi_stage_correlation": [],
        "it_to_ot_pivot": [],
    }

    for pivot in getattr(remote_access_summary, "pivots", []) or []:
        ri = pivot.remote_in
        deterministic_checks["it_to_ot_pivot"].append(
            f"{ri.client_ip} -> {pivot.host} ({ri.proto}) then {pivot.ot_proto} -> {pivot.ot_target}"
        )

    for src, dst, port_count in sorted(
        vertical_scan_hits, key=lambda item: item[2], reverse=True
    )[:12]:
        deterministic_checks["recon_scan_pressure"].append(
            f"{src}->{dst} ports={port_count}"
        )
    for src, target_count, port_count in sorted(
        horizontal_scan_hits, key=lambda item: (item[1], item[2]), reverse=True
    )[:12]:
        deterministic_checks["recon_scan_pressure"].append(
            f"{src} targets={target_count} ports={port_count}"
        )
    if syn_counts:
        for src, count in syn_counts.most_common(6):
            if count >= 500:
                deterministic_checks["recon_scan_pressure"].append(
                    f"{src} syn={int(count)}"
                )
    for src, count in dns_tunnel_sources.most_common(6):
        if int(count) >= 10:
            deterministic_checks["recon_scan_pressure"].append(
                f"{src} suspicious_dns_queries={int(count)}"
            )

    for src, dst, service, count in sorted(
        brute_force_hits, key=lambda item: item[3], reverse=True
    )[:12]:
        deterministic_checks["credential_access_abuse"].append(
            f"{src}->{dst} {service} attempts={count}"
        )
    for src, dst, service, count in sorted(
        auth_failure_hits, key=lambda item: item[3], reverse=True
    )[:12]:
        deterministic_checks["credential_access_abuse"].append(
            f"{src}->{dst} {service} fail_indicators={count}"
        )
    for src, count in credential_exposure_sources.most_common(8):
        deterministic_checks["credential_access_abuse"].append(
            f"{src} exposed_credentials={int(count)}"
        )

    for src, marker_count in sorted(
        command_chain_hits, key=lambda item: item[1], reverse=True
    )[:10]:
        markers = ",".join(sorted(command_markers.get(src, set())))
        deterministic_checks["execution_payload_tooling"].append(
            f"{src} markers={markers} marker_types={marker_count}"
        )
    for src, count in suspicious_payload_sources.most_common(10):
        deterministic_checks["execution_payload_tooling"].append(
            f"{src} payload_marker_hits={int(count)}"
        )

    for src, targets in sorted(lateral_hits, key=lambda item: item[1], reverse=True)[
        :10
    ]:
        deterministic_checks["lateral_movement"].append(
            f"{src} internal_targets={targets}"
        )
    for src, svc_count, targets, svc_detail in sorted(
        lateral_chain_hits, key=lambda item: (item[1], item[2]), reverse=True
    )[:10]:
        deterministic_checks["lateral_movement"].append(
            f"{src} services={svc_count} targets={targets} [{svc_detail}]"
        )
    for item in list(getattr(smb_summary, "lateral_movement", []) or [])[:8]:
        deterministic_checks["lateral_movement"].append(str(item))

    for candidate in external_beacon_candidates[:12]:
        deterministic_checks["c2_tunneling"].append(
            f"{candidate.src_ip}->{candidate.dst_ip} {candidate.proto}:{candidate.src_port or '-'}->{candidate.dst_port or '-'} "
            f"count={candidate.count} interval={candidate.mean_interval:.1f}s score={candidate.score:.2f}"
        )
    for src, count in dns_tunnel_sources.most_common(8):
        if int(count) >= 10:
            deterministic_checks["c2_tunneling"].append(
                f"{src} dns_tunnel_signal_count={int(count)}"
            )
    for item in list(
        getattr(beacon_summary, "deterministic_category_checks", {}).get(
            "cross_protocol_cadence", []
        )
        or []
    )[:8]:
        deterministic_checks["c2_tunneling"].append(str(item))

    for src, dst, byte_count in sorted(
        exfil_pairs, key=lambda item: item[2], reverse=True
    )[:12]:
        deterministic_checks["exfiltration_staging"].append(
            f"{src}->{dst} outbound={byte_count / (1024 * 1024):.1f}MB"
        )
    for src, dst_count in sorted(broad_egress, key=lambda item: item[1], reverse=True)[
        :8
    ]:
        deterministic_checks["exfiltration_staging"].append(
            f"{src} public_destinations={dst_count}"
        )
    for item in list(
        getattr(exfil_summary, "deterministic_checks", {}).get(
            "internal_staging_then_external_exfil", []
        )
        or []
    )[:8]:
        deterministic_checks["exfiltration_staging"].append(str(item))

    for proto, src, dst in sorted(public_ot_pairs)[:12]:
        deterministic_checks["ot_ics_impact_safety"].append(f"{proto} {src}->{dst}")
    for cmd, count in control_commands.most_common(10):
        deterministic_checks["ot_ics_impact_safety"].append(f"{cmd}({count})")
    for src, dst in sorted(safety_pairs)[:8]:
        deterministic_checks["ot_ics_impact_safety"].append(f"safety_flow {src}->{dst}")

    for item in vt_suspicious[:10]:
        deterministic_checks["ioc_intel_corroboration"].append(
            f"{item.get('domain')} mal={int(item.get('malicious', 0) or 0)} susp={int(item.get('suspicious', 0) or 0)}"
        )
    for item in ot_artifact_evidence[:8]:
        deterministic_checks["ioc_intel_corroboration"].append(item)

    for src, stages in sorted(
        multi_stage_hits, key=lambda item: len(item[1]), reverse=True
    )[:12]:
        deterministic_checks["multi_stage_correlation"].append(
            f"{src} stages={','.join(stages)} markers={','.join(sorted(command_markers.get(src, set())))}"
        )

    threat_hypotheses: list[dict[str, object]] = []
    if (
        deterministic_checks["credential_access_abuse"]
        and deterministic_checks["lateral_movement"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Credential abuse likely enabled lateral movement activity",
                "confidence": "high",
                "evidence": len(deterministic_checks["credential_access_abuse"])
                + len(deterministic_checks["lateral_movement"]),
            }
        )
    if (
        deterministic_checks["execution_payload_tooling"]
        and deterministic_checks["c2_tunneling"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Execution/tooling activity paired with stable C2 signaling suggests active compromise",
                "confidence": "high",
                "evidence": len(deterministic_checks["execution_payload_tooling"])
                + len(deterministic_checks["c2_tunneling"]),
            }
        )
    if (
        deterministic_checks["exfiltration_staging"]
        and deterministic_checks["multi_stage_correlation"]
    ):
        threat_hypotheses.append(
            {
                "hypothesis": "Multi-stage intrusion likely progressed to data staging/exfiltration phase",
                "confidence": "high",
                "evidence": len(deterministic_checks["exfiltration_staging"])
                + len(deterministic_checks["multi_stage_correlation"]),
            }
        )
    if deterministic_checks["ot_ics_impact_safety"]:
        threat_hypotheses.append(
            {
                "hypothesis": "OT/ICS process or safety impact risk requires immediate validation with process telemetry",
                "confidence": "medium",
                "evidence": len(deterministic_checks["ot_ics_impact_safety"]),
            }
        )

    benign_context: list[str] = []
    if not deterministic_checks["recon_scan_pressure"]:
        benign_context.append(
            "No strong scan-pressure reconstruction crossed deterministic thresholds"
        )
    if not deterministic_checks["credential_access_abuse"]:
        benign_context.append("No strong credential abuse burst was reconstructed")
    if not deterministic_checks["c2_tunneling"]:
        benign_context.append(
            "No high-confidence beacon/C2/tunneling chain dominated the capture"
        )
    if not deterministic_checks["exfiltration_staging"]:
        benign_context.append(
            "No deterministic external data-staging/exfil chain was reconstructed"
        )
    if not deterministic_checks["ot_ics_impact_safety"]:
        benign_context.append(
            "No direct OT/ICS impact/safety-risk chain crossed deterministic thresholds"
        )

    # Collapse exact-duplicate detections (e.g. the EtherNet/IP and CIP analyzers
    # both report "CIP Program Transfer"/"High-risk OT services" for the same
    # shared traffic) so the triage view and the critical/high count aren't
    # double-counted across overlapping sources.
    detections = _drop_enip_duplicates_of_cip(detections)
    _det_seen: set[tuple[str, str, str]] = set()
    _det_unique: list[dict[str, object]] = []
    for _det in detections:
        _dk = (
            str(_det.get("summary", "")),
            str(_det.get("severity", "")),
            str(_det.get("details", "")),
        )
        if _dk in _det_seen:
            continue
        _det_seen.add(_dk)
        _det_unique.append(_det)
    detections = _det_unique

    return ThreatSummary(
        path=path,
        detections=detections,
        errors=errors,
        total_packets=total_packets,
        first_seen=first_seen,
        last_seen=last_seen,
        duration=duration_seconds,
        ot_protocol_counts=dict(ot_protocol_counts),
        public_ot_pairs=sorted(public_ot_pairs),
        ot_peer_internal=_top_peers(ot_peer_internal),
        ot_peer_external=_top_peers(ot_peer_external),
        ot_risk_score=risk_score,
        ot_risk_findings=risk_findings,
        storyline=storyline,
        deterministic_checks=deterministic_checks,
        threat_hypotheses=threat_hypotheses,
        benign_context=benign_context,
    )
