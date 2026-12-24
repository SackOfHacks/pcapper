from __future__ import annotations

from .utils import is_valid_ip as _valid_ip, fan_out
from .utils import is_public_ip as _is_public_ip
from .utils import gateway_macs
import ipaddress
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Iterable, Optional

from .arp import analyze_arp
from .creds import analyze_creds
from .tls import analyze_tls
from .smb import analyze_smb
from .email import analyze_email
from .dhcp import analyze_dhcp
from .enip import analyze_enip
from .files import analyze_files
from .hostname import analyze_hostname
from .ips import analyze_ips
from .netbios import analyze_netbios, collect_netbios_host_intel
from .kerberos import analyze_kerberos
from .progress import run_with_busy_status
from .services import analyze_services
from .threats import analyze_threats
from .timeline import analyze_timeline
from .webrequests import analyze_webrequests
from .ctf import analyze_ctf
from .host_context import (
    analyze_host_os_signals,
    ctf_findings,
    discovered_hosts,
    dns_lookup_profile,
    network_context,
    os_from_signals,
    peer_name_map,
    tls_client_fingerprints,
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SEVERITY_WEIGHT = {"critical": 8, "high": 5, "warning": 3, "medium": 3, "info": 1}

_NO_OS_EVIDENCE = "no reliable passive OS indicators observed"

# Inferred "OS / device" labels a device's own identity is more precise than.
_GENERIC_DEVICE_LABELS = {
    "",
    "-",
    "Unknown",
    "OT/ICS Device (Embedded/Appliance)",
    "Embedded RTOS",
    "Network/IoT Appliance",
}


def _enip_identity_text(ident) -> tuple[str, str]:
    """``(label, evidence)`` of an EtherNet/IP ListIdentity reply: the product
    name the device gives itself (``1756-ENBT/A``), with the vendor, device
    type and revision the identity object resolves to -- as --enip lists it."""
    vendor = ident.vendor_name or (f"Vendor {ident.vendor_id}" if ident.vendor_id is not None else "")
    device_type = ident.device_type_name or (
        f"DeviceType {ident.device_type}" if ident.device_type is not None else ""
    )
    model = ident.product_code_name or (
        f"Product {ident.product_code}" if ident.product_code is not None else ""
    )
    product = str(ident.product_name or "").strip() or model or "EtherNet/IP device"
    maker = " ".join(part for part in (vendor, device_type) if part)
    qualifiers = [part for part in (maker, f"rev {ident.revision}" if ident.revision else "") if part]
    label = f"{product} ({', '.join(qualifiers)})" if qualifiers else product
    fields = [
        ("vendor", vendor),
        ("product", ident.product_name or ""),
        ("model", model),
        ("type", device_type),
        ("revision", ident.revision or ""),
        ("serial", str(ident.serial_number) if ident.serial_number is not None else ""),
    ]
    evidence = "EtherNet/IP ListIdentity: " + " ".join(f"{k}={v}" for k, v in fields if v)
    return label, evidence


def _detection_pair_ips(detection: dict[str, object], field: str) -> list[str]:
    out: list[str] = []
    for pair in detection.get(field, []) or []:
        if isinstance(pair, (list, tuple)) and pair:
            out.append(str(pair[0]))
    return out


def _detection_role_for_host(
    detection: dict[str, object], target_ip: str
) -> Optional[str]:
    """Return the target host's role in a threat detection: 'actor' (the source
    of the activity), 'target' (the destination/victim), 'involved' (named in
    evidence/details), or None when the host is not referenced. Source vs target
    is the key triage distinction (is this host the scanner or the scanned?)."""
    sources = _detection_pair_ips(detection, "top_sources")
    destinations = _detection_pair_ips(detection, "top_destinations")
    src = str(detection.get("src", "") or "")
    dst = str(detection.get("dst", "") or "")
    if target_ip in sources or target_ip == src:
        return "actor"
    if target_ip in destinations or target_ip == dst:
        return "target"
    blob = str(detection.get("details", "") or "")
    evidence = detection.get("evidence")
    if isinstance(evidence, list):
        blob += " " + " ".join(str(v) for v in evidence)
    elif isinstance(evidence, str):
        blob += " " + evidence
    # Word-boundary IP match so 10.0.0.1 doesn't match 10.0.0.10.
    if target_ip and re.search(rf"(?<![\d.]){re.escape(target_ip)}(?![\d.])", blob):
        # Determine side from "src->dst" ordering in the text when possible.
        for s, d in re.findall(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s*->\s*(\d{1,3}(?:\.\d{1,3}){3})", blob
        ):
            if s == target_ip:
                return "actor"
            if d == target_ip:
                return "target"
        return "involved"
    return None


@dataclass(frozen=True)
class HostDetailsSummary:
    path: Path
    target_ip: str
    hostname_query: str | None
    port_filter: int | None
    search_query: str | None
    operating_system: str
    os_evidence: list[str]
    total_packets: int
    relevant_packets: int
    packets_sent: int
    packets_recv: int
    bytes_sent: int
    bytes_recv: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    mac_addresses: list[str]
    hostnames: list[str]
    user_agents: list[str]
    hostname_findings: list[dict[str, object]]
    user_evidence: list[dict[str, object]]
    file_transfers: list[dict[str, object]]
    dns_queries: list[dict[str, object]]
    web_requests: list[dict[str, object]]
    peer_counts: Counter[str]
    protocol_counts: Counter[str]
    port_counts: Counter[int]
    conversations: list[dict[str, object]]
    services: list[dict[str, object]]
    attack_categories: Counter[str]
    detections: list[dict[str, object]]
    artifacts: list[str]
    deterministic_checks: dict[str, list[str]]
    sequence_violations: list[str]
    attack_path_steps: list[str]
    peer_risk: Counter[str]
    evidence_anchors: list[dict[str, object]]
    host_verdict: str
    host_confidence: str
    host_verdict_score: int
    host_verdict_reasons: list[str]
    errors: list[str]
    # Browser (MS-BRWS) announced identity for the target host.
    netbios_roles: list[str] = field(default_factory=list)
    netbios_domain: str = ""
    netbios_comment: str = ""
    # Deep host-centric detail sections (TH/IR/forensics).
    auth_events: list[dict[str, object]] = field(default_factory=list)
    tls_fingerprints: list[dict[str, object]] = field(default_factory=list)
    smb_access: list[dict[str, object]] = field(default_factory=list)
    email_activity: list[dict[str, object]] = field(default_factory=list)
    peer_intel: list[dict[str, object]] = field(default_factory=list)
    # Investigation context (3.6.0): see host_context.py. The host's
    # chronology is --timeline -ip's, not repeated here.
    peer_names: dict[str, list[str]] = field(default_factory=dict)
    network: dict[str, object] = field(default_factory=dict)
    dns_lookups: list[dict[str, object]] = field(default_factory=list)
    discovery: dict[str, object] = field(default_factory=dict)
    ctf_findings: list[dict[str, object]] = field(default_factory=list)


def _canonical_ip(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except Exception:
        return None


def _host_window(
    conversations: list[dict[str, object]],
    dns_queries: list[dict[str, object]],
    file_transfers: list[dict[str, object]],
) -> tuple[Optional[float], Optional[float]]:
    points: list[float] = []
    for row in conversations:
        for key in ("first_seen", "last_seen"):
            value = row.get(key)
            if isinstance(value, (int, float)):
                points.append(float(value))
    for row in dns_queries:
        value = row.get("ts")
        if isinstance(value, (int, float)):
            points.append(float(value))
    for row in file_transfers:
        for key in ("first_seen", "last_seen"):
            value = row.get(key)
            if isinstance(value, (int, float)):
                points.append(float(value))
    if not points:
        return None, None
    return min(points), max(points)


def _extract_mac_values(
    target_ip: str, arp_summary, dhcp_summary, ips_summary=None
) -> list[str]:
    macs: set[str] = set()

    # Every Ethernet frame to/from the host carries its L2 address, so the IP
    # pass already records the host's MAC(s) per IP. This is the primary, most
    # reliable source — ARP/DHCP only see the subset of hosts that did ARP/DHCP,
    # so on captures without ARP (e.g. a mid-session HTTP capture) those alone
    # report no MAC even though every packet has one.
    bound: set[str] = set()  # ARP / DHCP: the address owner's own MAC
    for convo in getattr(arp_summary, "conversations", []) or []:
        if convo.src_ip == target_ip and convo.src_mac:
            bound.add(convo.src_mac.lower())
        if convo.dst_ip == target_ip and convo.dst_mac:
            bound.add(convo.dst_mac.lower())

    for session in getattr(dhcp_summary, "sessions", []) or []:
        if (
            session.client_ip == target_ip or session.server_ip == target_ip
        ) and session.client_mac:
            bound.add(str(session.client_mac).lower())

    # ...except that frames to or from an off-link address carry the
    # gateway's MAC, which is not that address's unless ARP or DHCP says so.
    ip_mac_counts = getattr(ips_summary, "ip_mac_counts", {}) or {}
    gateways = gateway_macs(ip_mac_counts) if _is_public_ip(target_ip) else set()
    for mac in ip_mac_counts.get(target_ip, {}):
        mac_text = str(mac or "").lower()
        if mac_text and (mac_text not in gateways or mac_text in bound):
            macs.add(mac_text)
    macs |= bound

    def _is_real_host_mac(mac: str) -> bool:
        # A host's own NIC address is unicast; drop the all-zero placeholder and
        # any broadcast/multicast address (ff:ff:ff:ff:ff:ff, 01:00:5e:*, 33:33:*),
        # which are destinations seen in the host's frames, not its identity. The
        # multicast/broadcast bit is the least-significant bit of the first octet.
        if not mac or mac == "00:00:00:00:00:00":
            return False
        try:
            first_octet = int(mac.split(":")[0], 16)
        except (ValueError, IndexError):
            return False
        return not (first_octet & 0x01)

    return sorted(mac for mac in macs if _is_real_host_mac(mac))


def _infer_operating_system(
    hostnames: set[str],
    services: list[dict[str, object]],
    dhcp_summary,
    user_agents: Iterable[str] = (),
) -> tuple[str, list[str]]:
    os_scores: Counter[str] = Counter()
    evidence: list[str] = []
    evidence_seen: set[str] = set()

    def _add_evidence(label: str) -> None:
        if label in evidence_seen:
            return
        evidence_seen.add(label)
        evidence.append(label)

    # HTTP User-Agent is the single strongest passive OS/client signal — it
    # usually names the OS family and build directly (and exposes tooling/malware).
    _WIN_NT_VERSIONS = {
        "10.0": "Windows 10/11",
        "6.3": "Windows 8.1 / Server 2012 R2",
        "6.2": "Windows 8 / Server 2012",
        "6.1": "Windows 7 / Server 2008 R2",
        "6.0": "Windows Vista / Server 2008",
        "5.1": "Windows XP",
    }
    for ua in user_agents:
        low = str(ua or "").lower()
        if not low:
            continue
        nt = re.search(r"windows nt (\d+\.\d+)", low)
        if nt:
            os_scores["Windows"] += 4
            ver = _WIN_NT_VERSIONS.get(nt.group(1))
            _add_evidence(
                f"user-agent: Windows NT {nt.group(1)}"
                + (f" ({ver})" if ver else "")
            )
        elif "windows" in low:
            os_scores["Windows"] += 3
            _add_evidence("user-agent: windows token")
        if "android" in low:
            os_scores["Mobile"] += 4
            _add_evidence("user-agent: Android")
        elif any(t in low for t in ("iphone", "ipad", "cfnetwork", " ios ")):
            os_scores["Mobile"] += 4
            _add_evidence("user-agent: iOS/Apple-mobile")
        elif any(t in low for t in ("mac os x", "macintosh", "darwin")):
            os_scores["macOS"] += 4
            _add_evidence("user-agent: macOS")
        elif any(t in low for t in ("linux", "ubuntu", "debian", "fedora", "x11")):
            os_scores["Linux/Unix"] += 4
            _add_evidence("user-agent: Linux/Unix")

    ics_protocol_markers = {
        "modbus",
        "dnp3",
        "iec-104",
        "iec104",
        "bacnet",
        "ethernet/ip",
        "enip",
        "profinet",
        "s7",
        "opc",
        "opc ua",
        "fins",
        "melsec",
        "pcworx",
        "hart",
        "iccp",
        "niagara",
        "srtp",
        "yokogawa",
        "honeywell",
        "codesys",
    }
    appliance_markers = {
        "router",
        "switch",
        "firewall",
        "gateway",
        "sensor",
        "camera",
        "iot",
        "embedded",
    }
    rtos_markers = {"vxworks", "qnx", "freertos", "threadx", "ecos", "rtos"}
    plc_markers = {
        "siemens",
        "allen-bradley",
        "rockwell",
        "schneider",
        "omron",
        "mitsubishi",
        "yokogawa",
        "honeywell",
        "ge",
        "abb",
        "plc",
        "hmi",
        "dcs",
    }

    for name in hostnames:
        lower = name.lower()
        if any(
            token in lower for token in ("win", "wks", "pc-", "desktop-", "server-")
        ):
            os_scores["Windows"] += 2
            _add_evidence(f"hostname:{name} -> windows-like naming")
        if any(
            token in lower for token in ("ubuntu", "debian", "centos", "kali", "linux")
        ):
            os_scores["Linux/Unix"] += 2
            _add_evidence(f"hostname:{name} -> linux-like naming")
        if any(token in lower for token in ("macbook", "imac", "apple", "darwin")):
            os_scores["macOS"] += 2
            _add_evidence(f"hostname:{name} -> mac-like naming")

    for service in services:
        software = str(service.get("software", "")).lower()
        service_name = str(service.get("service", "")).lower()
        blob = f"{software} {service_name}"

        if any(marker in blob for marker in ics_protocol_markers):
            os_scores["OT/ICS Device (Embedded/Appliance)"] += 4
            _add_evidence(
                f"service:{service.get('service', '-')} -> OT/ICS protocol marker"
            )
        if any(marker in blob for marker in appliance_markers):
            os_scores["Network/IoT Appliance"] += 3
            _add_evidence(f"service:{service.get('service', '-')} -> appliance marker")
        if any(marker in blob for marker in rtos_markers):
            os_scores["Embedded RTOS"] += 5
            _add_evidence(f"software:{service.get('software', '-')} -> RTOS marker")
        if any(marker in blob for marker in plc_markers):
            os_scores["OT/ICS Device (Embedded/Appliance)"] += 4
            _add_evidence(
                f"software/service:{service.get('software', '-')}/{service.get('service', '-')} -> PLC/HMI vendor marker"
            )

        if any(token in blob for token in ("microsoft", "windows", "iis", "exchange")):
            os_scores["Windows"] += 3
            _add_evidence(
                f"software:{service.get('software', '-')} -> windows server marker"
            )
        if any(
            token in blob
            for token in ("ubuntu", "debian", "centos", "red hat", "linux kernel")
        ):
            os_scores["Linux/Unix"] += 3
            _add_evidence(f"software:{service.get('software', '-')} -> linux marker")
        if any(token in blob for token in ("darwin", "mac os", "macos", "apple")):
            os_scores["macOS"] += 3
            _add_evidence(f"software:{service.get('software', '-')} -> macOS marker")
        if "openssh" in blob and "windows" not in blob:
            os_scores["Linux/Unix"] += 1
            _add_evidence("software:OpenSSH without windows marker")

    for vendor_class, count in getattr(
        dhcp_summary, "vendor_classes", Counter()
    ).most_common(20):
        text = str(vendor_class).lower()
        if "msft" in text or "microsoft" in text:
            os_scores["Windows"] += max(1, int(count // 5) + 1)
            _add_evidence(f"dhcp_vendor:{vendor_class} -> windows marker")
        if any(token in text for token in ("android", "ios", "iphone", "ipad")):
            os_scores["Mobile"] += max(1, int(count // 5) + 1)
            _add_evidence(f"dhcp_vendor:{vendor_class} -> mobile marker")
        if any(token in text for token in ("linux", "ubuntu", "debian")):
            os_scores["Linux/Unix"] += max(1, int(count // 5) + 1)
            _add_evidence(f"dhcp_vendor:{vendor_class} -> linux marker")
        if any(
            token in text
            for token in (
                "plc",
                "hmi",
                "scada",
                "dcs",
                "siemens",
                "rockwell",
                "schneider",
                "omron",
                "yokogawa",
                "honeywell",
                "mitsubishi",
            )
        ):
            os_scores["OT/ICS Device (Embedded/Appliance)"] += max(
                1, int(count // 4) + 1
            )
            _add_evidence(f"dhcp_vendor:{vendor_class} -> OT/ICS vendor marker")
        if any(token in text for token in ("vxworks", "qnx", "freertos", "rtos")):
            os_scores["Embedded RTOS"] += max(1, int(count // 4) + 1)
            _add_evidence(f"dhcp_vendor:{vendor_class} -> RTOS marker")

    for hostname in hostnames:
        text = hostname.lower()
        if any(
            token in text
            for token in ("plc", "hmi", "scada", "rtu", "dcs", "histori", "opc")
        ):
            os_scores["OT/ICS Device (Embedded/Appliance)"] += 3
            _add_evidence(f"hostname:{hostname} -> OT/ICS naming marker")
        if any(
            token in text
            for token in (
                "router",
                "switch",
                "fw",
                "firewall",
                "gateway",
                "sensor",
                "camera",
            )
        ):
            os_scores["Network/IoT Appliance"] += 2
            _add_evidence(f"hostname:{hostname} -> network/appliance marker")

    if not os_scores:
        return "Unknown", [_NO_OS_EVIDENCE]

    # If OT/ICS/embedded indicators exist and no strong desktop/server OS dominates,
    # prefer the OT-oriented classification for operationally useful triage.
    ot_score = os_scores.get("OT/ICS Device (Embedded/Appliance)", 0)
    rtos_score = os_scores.get("Embedded RTOS", 0)
    windows_score = os_scores.get("Windows", 0)
    linux_score = os_scores.get("Linux/Unix", 0)
    mac_score = os_scores.get("macOS", 0)
    if (ot_score >= 4 or rtos_score >= 4) and max(
        windows_score, linux_score, mac_score
    ) <= max(ot_score, rtos_score):
        if rtos_score > ot_score:
            return "Embedded RTOS", evidence[:8]
        return "OT/ICS Device (Embedded/Appliance)", evidence[:8]

    return os_scores.most_common(1)[0][0], evidence[:8]


def merge_hostdetails_summaries(
    summaries: Iterable[HostDetailsSummary],
) -> HostDetailsSummary:
    summary_list = list(summaries)
    if not summary_list:
        return HostDetailsSummary(
            path=Path("ALL_PCAPS_0"),
            target_ip="-",
            hostname_query=None,
            port_filter=None,
            search_query=None,
            operating_system="Unknown",
            os_evidence=[],
            total_packets=0,
            relevant_packets=0,
            packets_sent=0,
            packets_recv=0,
            bytes_sent=0,
            bytes_recv=0,
            first_seen=None,
            last_seen=None,
            duration_seconds=0.0,
            mac_addresses=[],
            hostnames=[],
            user_agents=[],
            hostname_findings=[],
            user_evidence=[],
            file_transfers=[],
            dns_queries=[],
            web_requests=[],
            peer_counts=Counter(),
            protocol_counts=Counter(),
            port_counts=Counter(),
            conversations=[],
            services=[],
            attack_categories=Counter(),
            detections=[],
            artifacts=[],
            deterministic_checks={},
            sequence_violations=[],
            attack_path_steps=[],
            peer_risk=Counter(),
            evidence_anchors=[],
            host_verdict="NO STRONG SIGNAL - NO CONVINCING HIGH-CONFIDENCE HOST ABUSE PATTERN",
            host_confidence="low",
            host_verdict_score=0,
            host_verdict_reasons=[],
            errors=[],
        )

    target_ip = summary_list[0].target_ip
    hostname_query = summary_list[0].hostname_query
    port_filter = summary_list[0].port_filter
    search_query = summary_list[0].search_query
    os_counter: Counter[str] = Counter()
    os_evidence_seen: set[str] = set()
    os_evidence: list[str] = []
    total_packets = 0
    relevant_packets = 0
    packets_sent = 0
    packets_recv = 0
    bytes_sent = 0
    bytes_recv = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds = 0.0

    macs: set[str] = set()
    hostnames: set[str] = set()
    user_agents: set[str] = set()
    hostname_findings: list[dict[str, object]] = []
    hostname_seen: dict[tuple[str, str, str, str, str, str], int] = {}
    user_evidence: list[dict[str, object]] = []
    user_seen: set[tuple[str, str, str, str, str]] = set()
    file_transfers: list[dict[str, object]] = []
    file_seen: set[tuple[str, ...]] = set()
    dns_queries: list[dict[str, object]] = []
    dns_seen: set[tuple[object, ...]] = set()
    web_requests: list[dict[str, object]] = []
    web_seen: set[tuple[object, ...]] = set()
    peer_counts: Counter[str] = Counter()
    protocol_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    attack_categories: Counter[str] = Counter()
    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    sequence_violations: list[str] = []
    attack_path_steps: list[str] = []
    peer_risk: Counter[str] = Counter()
    evidence_anchors: list[dict[str, object]] = []
    host_verdict = "NO STRONG SIGNAL - NO CONVINCING HIGH-CONFIDENCE HOST ABUSE PATTERN"
    host_confidence = "low"
    host_verdict_score = 0
    host_verdict_reasons: list[str] = []

    convo_seen: set[tuple[str, str, str, str]] = set()
    conversations: list[dict[str, object]] = []
    svc_seen: set[tuple[str, str, int, str]] = set()
    services: list[dict[str, object]] = []
    detection_seen: dict[tuple[str, str, str], int] = {}
    detections: list[dict[str, object]] = []
    artifact_seen: set[str] = set()
    artifacts: list[str] = []
    error_seen: set[str] = set()
    errors: list[str] = []
    # Dossier sections added in 2.1.0; they were never carried into the
    # rolled-up report, so -summarize --hostdetails showed a host with no
    # authentication, TLS, SMB, mail or peer-intel activity and no announced
    # NetBIOS identity.
    netbios_roles: list[str] = []
    netbios_domain = ""
    netbios_comment = ""
    dossier: dict[str, list[dict[str, object]]] = {
        "auth_events": [], "tls_fingerprints": [], "smb_access": [], "email_activity": [], "peer_intel": [],
        "ctf_findings": [],
    }
    dossier_seen: dict[str, set[str]] = {key: set() for key in dossier}
    peer_names: dict[str, list[str]] = {}
    network: dict[str, object] = {}
    dns_rows: dict[str, dict[str, object]] = {}
    discovered: dict[str, dict[str, object]] = {}
    asked = arp_asked = 0

    for summary in summary_list:
        for ip_value, names in (getattr(summary, "peer_names", None) or {}).items():
            merged_names = peer_names.setdefault(ip_value, [])
            merged_names.extend(n for n in names if n not in merged_names)
        for key, value in (getattr(summary, "network", None) or {}).items():
            network.setdefault(key, value)
        for row in getattr(summary, "dns_lookups", None) or []:
            name = str(row.get("name", ""))
            have = dns_rows.get(name)
            if have is None:
                dns_rows[name] = dict(row, qtypes=list(row.get("qtypes") or []))
                continue
            have["count"] = int(have.get("count", 0) or 0) + int(row.get("count", 0) or 0)
            have["qtypes"] = list(dict.fromkeys(list(have["qtypes"]) + list(row.get("qtypes") or [])))
            if row.get("first") is not None and (have.get("first") is None or row["first"] < have["first"]):
                have["first"] = row["first"]
        disc = getattr(summary, "discovery", None) or {}
        asked = max(asked, int(disc.get("asked", 0) or 0))
        arp_asked = max(arp_asked, int(disc.get("arp_asked", 0) or 0))
        for host in disc.get("hosts", []) or []:
            have = discovered.setdefault(str(host.get("ip")), {"ip": host.get("ip"), "mac": "", "via": [], "ports": []})
            have["mac"] = have["mac"] or host.get("mac", "")
            have["via"] = list(dict.fromkeys(list(have["via"]) + list(host.get("via") or [])))
            have["ports"] = sorted(set(have["ports"]) | set(host.get("ports") or []))
        for role in getattr(summary, "netbios_roles", None) or []:
            if role not in netbios_roles:
                netbios_roles.append(role)
        netbios_domain = netbios_domain or str(getattr(summary, "netbios_domain", "") or "")
        netbios_comment = netbios_comment or str(getattr(summary, "netbios_comment", "") or "")
        for key, rows in dossier.items():
            for row in getattr(summary, key, None) or []:
                fingerprint = repr(sorted((str(k), str(v)) for k, v in dict(row).items()))
                if fingerprint in dossier_seen[key]:
                    continue
                dossier_seen[key].add(fingerprint)
                rows.append(row)
        total_packets += summary.total_packets
        relevant_packets += summary.relevant_packets
        packets_sent += summary.packets_sent
        packets_recv += summary.packets_recv
        bytes_sent += summary.bytes_sent
        bytes_recv += summary.bytes_recv

        if summary.first_seen is not None and (
            first_seen is None or summary.first_seen < first_seen
        ):
            first_seen = summary.first_seen
        if summary.last_seen is not None and (
            last_seen is None or summary.last_seen > last_seen
        ):
            last_seen = summary.last_seen
        # Duration is normalized later from merged first/last seen.

        macs.update(summary.mac_addresses)
        hostnames.update(summary.hostnames)
        user_agents.update(getattr(summary, "user_agents", []) or [])
        for finding in summary.hostname_findings:
            key = (
                str(finding.get("hostname", "")),
                str(finding.get("mapped_ip", "")),
                str(finding.get("method", "")),
                str(finding.get("protocol", "")),
                str(finding.get("src_ip", "")),
                str(finding.get("dst_ip", "")),
            )
            idx = hostname_seen.get(key)
            if idx is None:
                hostname_seen[key] = len(hostname_findings)
                hostname_findings.append(dict(finding))
            else:
                existing = hostname_findings[idx]
                existing["count"] = int(existing.get("count", 0) or 0) + int(
                    finding.get("count", 0) or 0
                )
                first_seen_val = existing.get("first_seen")
                new_first = finding.get("first_seen")
                if new_first is not None and (
                    first_seen_val is None or new_first < first_seen_val
                ):
                    existing["first_seen"] = new_first
                last_seen_val = existing.get("last_seen")
                new_last = finding.get("last_seen")
                if new_last is not None and (
                    last_seen_val is None or new_last > last_seen_val
                ):
                    existing["last_seen"] = new_last

        for item in summary.user_evidence:
            key = (
                str(item.get("username", "")),
                str(item.get("domain", "")),
                str(item.get("full_name", "")),
                str(item.get("method", "")),
                str(item.get("location", "")),
            )
            if key in user_seen:
                continue
            user_seen.add(key)
            user_evidence.append(dict(item))

        for item in summary.file_transfers:
            key = (
                str(item.get("direction", "")),
                str(item.get("kind", "")),
                str(item.get("protocol", "")),
                str(item.get("src_ip", "")),
                str(item.get("dst_ip", "")),
                str(item.get("src_port", "")),
                str(item.get("dst_port", "")),
                str(item.get("filename", "")),
                str(item.get("size_bytes", "")),
                str(item.get("bytes", "")),
                str(item.get("note", "")),
                str(item.get("file_type", "")),
                str(item.get("hostname", "")),
                str(item.get("content_type", "")),
                str(item.get("sha256", "")),
                str(item.get("md5", "")),
                str(item.get("first_seen", "")),
                str(item.get("last_seen", "")),
                str(item.get("packet_index", "")),
            )
            if key in file_seen:
                continue
            file_seen.add(key)
            file_transfers.append(dict(item))

        for query in summary.dns_queries:
            key = (
                query.get("ts"),
                query.get("name"),
                query.get("qtype"),
                query.get("src_ip"),
                query.get("dst_ip"),
                query.get("protocol"),
                query.get("dst_port"),
            )
            if key in dns_seen:
                continue
            dns_seen.add(key)
            dns_queries.append(dict(query))

        for req in summary.web_requests:
            key = (
                req.get("ts"),
                req.get("src_ip"),
                req.get("dst_ip"),
                req.get("src_port"),
                req.get("dst_port"),
                req.get("method"),
                req.get("host"),
                req.get("uri"),
                req.get("response_code"),
            )
            if key in web_seen:
                continue
            web_seen.add(key)
            web_requests.append(dict(req))

        peer_counts.update(summary.peer_counts)
        protocol_counts.update(summary.protocol_counts)
        port_counts.update(summary.port_counts)
        attack_categories.update(summary.attack_categories)
        for key, values in (summary.deterministic_checks or {}).items():
            for value in values or []:
                deterministic_checks[str(key)].append(str(value))
        for value in summary.sequence_violations or []:
            text = str(value)
            if text and text not in sequence_violations:
                sequence_violations.append(text)
        for value in summary.attack_path_steps or []:
            text = str(value)
            if text and text not in attack_path_steps:
                attack_path_steps.append(text)
        peer_risk.update(summary.peer_risk or Counter())
        for row in summary.evidence_anchors or []:
            if row not in evidence_anchors:
                evidence_anchors.append(dict(row))
        # The first capture's own assessment is the baseline (its wording and
        # reasons), replaced by any capture that scores higher.
        if summary is summary_list[0] or int(summary.host_verdict_score or 0) > host_verdict_score:
            host_verdict_score = int(summary.host_verdict_score or 0)
            host_verdict = str(summary.host_verdict or host_verdict)
            host_confidence = str(summary.host_confidence or host_confidence)
            host_verdict_reasons = [
                str(v) for v in (summary.host_verdict_reasons or [])
            ]
        if summary.operating_system and summary.operating_system != "Unknown":
            os_counter[summary.operating_system] += 1
        for item in summary.os_evidence:
            if item in os_evidence_seen:
                continue
            os_evidence_seen.add(item)
            os_evidence.append(item)

        for convo in summary.conversations:
            key = (
                str(convo.get("direction", "-")),
                str(convo.get("peer", "-")),
                str(convo.get("protocol", "-")),
                str(convo.get("ports", "-")),
            )
            if key in convo_seen:
                continue
            convo_seen.add(key)
            conversations.append(convo)

        for service in summary.services:
            key = (
                str(service.get("role", "-")),
                str(service.get("asset", "-")),
                int(service.get("port", 0) or 0),
                str(service.get("protocol", "-")),
            )
            if key in svc_seen:
                continue
            svc_seen.add(key)
            services.append(service)

        for item in summary.detections:
            key = (
                str(item.get("severity", "info")),
                str(item.get("summary", "")),
                str(item.get("details", "")),
            )
            existing_idx = detection_seen.get(key)
            if existing_idx is None:
                detection_seen[key] = len(detections)
                detections.append(item)
                continue

            merged = dict(detections[existing_idx])
            existing_evidence = [
                str(value)
                for value in (merged.get("evidence", []) or [])
                if str(value).strip()
            ]
            new_evidence = [
                str(value)
                for value in (item.get("evidence", []) or [])
                if str(value).strip()
            ]
            seen_ev: set[str] = set(existing_evidence)
            for value in new_evidence:
                if value not in seen_ev:
                    seen_ev.add(value)
                    existing_evidence.append(value)
            if existing_evidence:
                merged["evidence"] = existing_evidence[:12]

            def _merge_top(key: str) -> None:
                top_counter: Counter[str] = Counter()
                for ip, count in merged.get(key, []) or []:
                    top_counter[str(ip)] += int(count)
                for ip, count in item.get(key, []) or []:
                    top_counter[str(ip)] += int(count)
                if top_counter:
                    merged[key] = top_counter.most_common(6)

            _merge_top("top_sources")
            _merge_top("top_destinations")
            detections[existing_idx] = merged

        for artifact in summary.artifacts:
            if artifact in artifact_seen:
                continue
            artifact_seen.add(artifact)
            artifacts.append(artifact)

        for err in summary.errors:
            if err in error_seen:
                continue
            error_seen.add(err)
            errors.append(err)

    conversations.sort(key=lambda item: int(item.get("bytes", 0) or 0), reverse=True)
    services.sort(key=lambda item: int(item.get("packets", 0) or 0), reverse=True)
    hostname_findings.sort(
        key=lambda item: int(item.get("count", 0) or 0), reverse=True
    )
    dns_queries.sort(key=lambda item: (item.get("ts") is None, item.get("ts")))
    web_requests.sort(key=lambda item: (item.get("ts") is None, item.get("ts")))
    file_transfers.sort(
        key=lambda item: (
            item.get("first_seen") is None,
            float(item.get("first_seen") or 0.0),
            0 if str(item.get("kind", "")) == "artifact" else 1,
            -int(item.get("bytes") or item.get("size_bytes") or 0),
        )
    )

    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, float(last_seen) - float(first_seen))

    dedup_checks: dict[str, list[str]] = {}
    for key, values in deterministic_checks.items():
        dedup_checks[key] = list(
            dict.fromkeys([str(v) for v in values if str(v).strip()])
        )[:80]

    return HostDetailsSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        target_ip=target_ip,
        hostname_query=hostname_query,
        port_filter=port_filter,
        search_query=search_query,
        operating_system=os_counter.most_common(1)[0][0] if os_counter else "Unknown",
        # A quiet capture's "no reliable passive OS indicators" is not true
        # of the merge once another capture had some.
        os_evidence=[e for e in os_evidence if e != _NO_OS_EVIDENCE or len(os_evidence) == 1][:10],
        total_packets=total_packets,
        relevant_packets=relevant_packets,
        packets_sent=packets_sent,
        packets_recv=packets_recv,
        bytes_sent=bytes_sent,
        bytes_recv=bytes_recv,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        mac_addresses=sorted(macs),
        hostnames=sorted(hostnames),
        user_agents=sorted(user_agents),
        hostname_findings=hostname_findings,
        user_evidence=user_evidence,
        file_transfers=file_transfers,
        dns_queries=dns_queries,
        web_requests=web_requests,
        peer_counts=peer_counts,
        protocol_counts=protocol_counts,
        port_counts=port_counts,
        conversations=conversations,
        services=services,
        attack_categories=attack_categories,
        detections=detections,
        artifacts=artifacts,
        deterministic_checks=dedup_checks,
        sequence_violations=sequence_violations[:40],
        attack_path_steps=attack_path_steps[:16],
        peer_risk=peer_risk,
        evidence_anchors=evidence_anchors[:150],
        host_verdict=host_verdict,
        host_confidence=host_confidence,
        host_verdict_score=host_verdict_score,
        host_verdict_reasons=host_verdict_reasons[:16],
        errors=errors,
        netbios_roles=netbios_roles,
        netbios_domain=netbios_domain,
        netbios_comment=netbios_comment,
        auth_events=dossier["auth_events"][:200],
        tls_fingerprints=dossier["tls_fingerprints"][:200],
        smb_access=dossier["smb_access"][:200],
        email_activity=dossier["email_activity"][:200],
        peer_intel=dossier["peer_intel"][:200],
        peer_names=peer_names,
        network=network,
        dns_lookups=sorted(dns_rows.values(), key=lambda r: (not r.get("flags"), -int(r.get("count", 0) or 0), str(r.get("name")))),
        discovery={"asked": asked, "arp_asked": arp_asked, "hosts": list(discovered.values())} if (asked or discovered) else {},
        ctf_findings=dossier["ctf_findings"][:50],
    )


@fan_out
def analyze_hostdetails(
    path: Path,
    target_ip: str,
    show_status: bool = True,
    *,
    hostname_query: str | None = None,
    port_filter: int | None = None,
    search_query: str | None = None,
    services_summary=None,
    smb_summary=None,
    file_summary=None,
    threats_summary=None,
    timeline_summary=None,
) -> HostDetailsSummary:
    hostname_query_text = str(hostname_query or "").strip()
    search_query_text = str(search_query or "").strip()
    errors: list[str] = []
    if not _valid_ip(target_ip):
        return HostDetailsSummary(
            path=path,
            target_ip=target_ip,
            hostname_query=hostname_query_text or None,
            port_filter=port_filter,
            search_query=search_query_text or None,
            operating_system="Unknown",
            os_evidence=["invalid target IP"],
            total_packets=0,
            relevant_packets=0,
            packets_sent=0,
            packets_recv=0,
            bytes_sent=0,
            bytes_recv=0,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
            mac_addresses=[],
            hostnames=[],
            user_agents=[],
            hostname_findings=[],
            user_evidence=[],
            file_transfers=[],
            dns_queries=[],
            web_requests=[],
            peer_counts=Counter(),
            protocol_counts=Counter(),
            port_counts=Counter(),
            conversations=[],
            services=[],
            attack_categories=Counter(),
            detections=[],
            artifacts=[],
            deterministic_checks={},
            sequence_violations=[],
            attack_path_steps=[],
            peer_risk=Counter(),
            evidence_anchors=[],
            host_verdict="NO STRONG SIGNAL - NO CONVINCING HIGH-CONFIDENCE HOST ABUSE PATTERN",
            host_confidence="low",
            host_verdict_score=0,
            host_verdict_reasons=[],
            errors=[f"Invalid target IP: {target_ip}"],
        )

    peer_counts: Counter[str] = Counter()
    protocol_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    attack_categories: Counter[str] = Counter()
    detections: list[dict[str, object]] = []
    artifacts: list[str] = []
    hostname_findings: list[dict[str, object]] = []
    user_evidence: list[dict[str, object]] = []
    file_transfers: list[dict[str, object]] = []
    file_seen: set[tuple[str, ...]] = set()
    dns_queries: list[dict[str, object]] = []
    web_requests: list[dict[str, object]] = []

    def add_file_transfer(
        *,
        direction: str,
        kind: str,
        protocol: str,
        src_ip: str,
        dst_ip: str,
        src_port: Optional[int],
        dst_port: Optional[int],
        filename: str,
        size_bytes: Optional[int],
        bytes_count: Optional[int],
        packets: Optional[int],
        first_seen: Optional[float],
        last_seen: Optional[float],
        note: str,
        file_type: str,
        hostname: str | None,
        content_type: str | None,
        sha256: str | None,
        md5: str | None,
        packet_index: Optional[int] = None,
    ) -> None:
        key = (
            direction,
            kind,
            protocol,
            src_ip,
            dst_ip,
            str(src_port),
            str(dst_port),
            filename,
            str(size_bytes),
            str(bytes_count),
            note,
            file_type,
            hostname or "",
            content_type or "",
            sha256 or "",
            md5 or "",
            str(first_seen),
            str(last_seen),
            str(packet_index),
        )
        if key in file_seen:
            return
        file_seen.add(key)
        file_transfers.append(
            {
                "direction": direction,
                "kind": kind,
                "protocol": protocol,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "filename": filename,
                "size_bytes": size_bytes,
                "bytes": bytes_count,
                "packets": packets,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "note": note,
                "file_type": file_type,
                "hostname": hostname,
                "content_type": content_type,
                "sha256": sha256,
                "md5": md5,
                "packet_index": packet_index,
            }
        )

    def file_direction(src_ip: str, dst_ip: str) -> str:
        if src_ip == target_ip and dst_ip == target_ip:
            return "loopback"
        if src_ip == target_ip:
            return "upload"
        if dst_ip == target_ip:
            return "download"
        return "transit"

    def _busy(desc: str, func, *args, **kwargs):
        return run_with_busy_status(
            path, show_status, f"Host details: {desc}", func, *args, **kwargs
        )

    ips_summary = _busy("IPs", analyze_ips, path, show_status=False)
    # Hostdetails identity should only include names mapped to the target IP itself.
    hostname_summary = _busy(
        "Hostnames",
        analyze_hostname,
        path,
        target_ip,
        show_status=False,
        include_related=False,
        hostname_query=hostname_query_text or None,
        port_filter=port_filter,
        search_query=search_query_text or None,
    )
    services_summary = (
        services_summary
        if services_summary is not None
        else _busy("Services", analyze_services, path, show_status=False)
    )
    netbios_summary = _busy("NetBIOS", analyze_netbios, path, show_status=False)
    kerberos_summary = _busy("Kerberos", analyze_kerberos, path, show_status=False)
    creds_summary = _busy("Credentials", analyze_creds, path, show_status=False)
    webrequests_summary = _busy(
        "Web requests",
        analyze_webrequests,
        path,
        target_ip=target_ip,
        show_status=False,
    )
    file_summary = (
        file_summary
        if file_summary is not None
        else _busy("Files", analyze_files, path, show_status=False)
    )
    timeline_summary = (
        timeline_summary
        if timeline_summary is not None
        else _busy("Timeline", analyze_timeline, path, target_ip, show_status=False)
    )
    arp_summary = _busy("ARP", analyze_arp, path, show_status=False)
    dhcp_summary = _busy("DHCP", analyze_dhcp, path, show_status=False)
    tls_summary = _busy("TLS", analyze_tls, path, show_status=False)
    smb_summary = _busy("SMB", analyze_smb, path, show_status=False)
    email_summary = _busy("Email", analyze_email, path, show_status=False)

    errors.extend(getattr(ips_summary, "errors", []))
    errors.extend(getattr(hostname_summary, "errors", []))
    errors.extend(getattr(services_summary, "errors", []))
    errors.extend(getattr(netbios_summary, "errors", []))
    errors.extend(getattr(webrequests_summary, "errors", []))
    errors.extend(getattr(file_summary, "errors", []))
    errors.extend(getattr(timeline_summary, "errors", []))
    errors.extend(getattr(arp_summary, "errors", []))
    errors.extend(getattr(dhcp_summary, "errors", []))

    endpoint = next(
        (item for item in ips_summary.endpoints if item.ip == target_ip), None
    )
    packets_sent = endpoint.packets_sent if endpoint else 0
    packets_recv = endpoint.packets_recv if endpoint else 0
    bytes_sent = endpoint.bytes_sent if endpoint else 0
    bytes_recv = endpoint.bytes_recv if endpoint else 0

    # Endpoint peer/protocol/port presence is intentionally not merged into packet-volume counters.

    # Handshake-confirmed server ports per IP (who actually LISTENS on a port).
    # This is the authoritative client/server role signal: a conversation's
    # "remote service" is the *peer's* confirmed service port, never the focused
    # host's own service port or either side's ephemeral source ports.
    service_port_map: dict[str, set[int]] = {
        str(ip_text): {int(p) for p in (ports or [])}
        for ip_text, ports in (
            getattr(ips_summary, "confirmed_tcp_service_ports", {}) or {}
        ).items()
    }

    # What --services proved each endpoint runs (banner/handshake first, the
    # port table only as its fallback): the renderer names a service from
    # this, so VNC on 5500 or SSH on 2222 is named as --services names it.
    service_names: dict[tuple[str, int], str] = {
        (str(asset.ip), int(asset.port)): str(asset.service_name)
        for asset in getattr(services_summary, "assets", []) or []
        if str(asset.protocol).upper() == "TCP" and asset.service_name
    }

    conversations: list[dict[str, object]] = []
    relevant_packets = 0
    for conv in ips_summary.conversations:
        if conv.src != target_ip and conv.dst != target_ip:
            continue
        direction = "outbound" if conv.src == target_ip else "inbound"
        peer = conv.dst if conv.src == target_ip else conv.src
        peer_counts[peer] += conv.packets
        protocol_counts[conv.protocol] += conv.packets
        for port in conv.ports:
            port_counts[int(port)] += conv.packets
        relevant_packets += conv.packets
        # Remote service(s) the focused host CONNECTED TO over this conversation:
        # the ports the peer confirmed it serves. If the peer serves nothing in
        # this conversation, the focused host is the server (or the role is
        # unconfirmed), so it established no remote service here.
        peer_service_ports = sorted(
            int(port)
            for port in conv.ports
            if int(port) in service_port_map.get(peer, set())
        )
        # Service port(s) the FOCUSED HOST serves in this conversation — i.e. the
        # peer connected INTO the host here (host is the server/responder). Feeds
        # the "Remote Access Into This Host" view.
        local_service_ports = sorted(
            int(port)
            for port in conv.ports
            if int(port) in service_port_map.get(target_ip, set())
        )
        conversations.append(
            {
                "direction": direction,
                "peer": peer,
                "src_ip": conv.src,
                "dst_ip": conv.dst,
                "protocol": conv.protocol,
                "packets": conv.packets,
                "bytes": conv.bytes,
                "first_seen": conv.first_seen,
                "last_seen": conv.last_seen,
                "ports": ",".join(str(port) for port in conv.ports[:8])
                if conv.ports
                else "-",
                "remote_service_ports": peer_service_ports,
                "local_service_ports": local_service_ports,
                "service_names": {
                    str(port): service_names[(owner, int(port))]
                    for owner, ports in ((peer, peer_service_ports), (target_ip, local_service_ports))
                    for port in ports
                    if (owner, int(port)) in service_names
                },
            }
        )

    hostnames: set[str] = set()
    target_canonical = _canonical_ip(target_ip) or target_ip
    for finding in hostname_summary.findings:
        mapped_canonical = _canonical_ip(finding.mapped_ip) or finding.mapped_ip
        src_canonical = _canonical_ip(finding.src_ip) or finding.src_ip
        dst_canonical = _canonical_ip(finding.dst_ip) or finding.dst_ip
        involves_target = (
            mapped_canonical == target_canonical
            or src_canonical == target_canonical
            or dst_canonical == target_canonical
        )
        # DHCP option 15 is the network's DNS domain, not the host's name:
        # keep it as evidence, never as an identity hostname.
        if mapped_canonical == target_canonical and finding.method != "DHCP domain option":
            hostnames.add(finding.hostname)
        if involves_target:
            hostname_findings.append(
                {
                    "hostname": finding.hostname,
                    "mapped_ip": finding.mapped_ip,
                    "method": finding.method,
                    "protocol": finding.protocol,
                    "confidence": finding.confidence,
                    "details": finding.details,
                    "src_ip": finding.src_ip,
                    "dst_ip": finding.dst_ip,
                    "first_seen": finding.first_seen,
                    "last_seen": finding.last_seen,
                    "count": finding.count,
                }
            )

    # Recover NetBIOS-resolved identity for the exact target host (NBNS/NBSTAT only).
    target_netbios_host = None
    for nb_host_ip, nb_host in getattr(netbios_summary, "hosts", {}).items():
        nb_canonical = _canonical_ip(nb_host_ip) or str(nb_host_ip)
        if nb_canonical == target_canonical:
            target_netbios_host = nb_host
            break

    if target_netbios_host is not None:
        nb_name_counts: Counter[tuple[str, int, str, str, str]] = Counter()
        for nb_name in getattr(target_netbios_host, "names", []) or []:
            name_value = str(getattr(nb_name, "name", "") or "").strip()
            if not name_value:
                continue
            suffix_value = int(getattr(nb_name, "suffix", 0) or 0)
            scope_value = str(getattr(nb_name, "scope", "UNKNOWN") or "UNKNOWN")
            source_value = str(getattr(nb_name, "source", "NBNS") or "NBNS")
            type_value = str(getattr(nb_name, "type_str", "") or "")
            hostnames.add(name_value)
            nb_name_counts[
                (name_value, suffix_value, scope_value, source_value, type_value)
            ] += 1

        for (
            name_value,
            suffix_value,
            scope_value,
            source_value,
            type_value,
        ), count in nb_name_counts.items():
            confidence = "high" if source_value.upper() == "NBSTAT" else "medium"
            details = f"NetBIOS {source_value} name {name_value}<{suffix_value:02X}> ({scope_value})"
            if type_value:
                details = f"{details} type={type_value}"
            hostname_findings.append(
                {
                    "hostname": name_value,
                    "mapped_ip": target_ip,
                    "method": "netbios",
                    "protocol": "NBNS",
                    "confidence": confidence,
                    "details": details,
                    "src_ip": target_ip,
                    "dst_ip": "-",
                    "first_seen": None,
                    "last_seen": None,
                    "count": int(count),
                }
            )

    # Browser (MS-BRWS) announced identity for the target: hostname, OS, server
    # roles (DC/SQL/print/master-browser), domain/workgroup, and comment — a
    # passive, self-reported fact sheet that needs no active probing.
    netbios_roles: list[str] = []
    netbios_domain = ""
    netbios_comment = ""
    netbios_os = ""
    try:
        nb_intel = collect_netbios_host_intel(netbios_summary)
    except Exception:
        nb_intel = {}
    for intel_ip, facts in nb_intel.items():
        if (_canonical_ip(intel_ip) or str(intel_ip)) != target_canonical:
            continue
        bname = str(facts.get("hostname", "") or "").strip()
        if bname:
            hostnames.add(bname)
            hostname_findings.append(
                {
                    "hostname": bname,
                    "mapped_ip": target_ip,
                    "method": "netbios-browser",
                    "protocol": "Browser",
                    "confidence": "high",
                    "details": (
                        "Browser (MS-BRWS) announcement"
                        + (f" in domain {facts.get('domain')}" if facts.get("domain") else "")
                    ),
                    "src_ip": target_ip,
                    "dst_ip": "-",
                    "first_seen": None,
                    "last_seen": None,
                    "count": 1,
                }
            )
        netbios_roles = [str(r) for r in facts.get("roles", []) or []]
        netbios_domain = str(facts.get("domain", "") or "")
        netbios_comment = str(facts.get("comment", "") or "")
        netbios_os = str(facts.get("os", "") or "")
        break

    for query in timeline_summary.dns_queries:
        dns_queries.append(
            {
                "ts": query.ts,
                "name": query.name,
                "qtype": query.qtype,
                "src_ip": query.src_ip,
                "dst_ip": query.dst_ip,
                "protocol": query.protocol,
                "dst_port": query.dst_port,
            }
        )

    # User-Agent strings the host SENT are a high-value passive signal: they
    # reveal the OS/build, the browser/tooling, and often malware (custom or
    # anomalous UAs). Collect the distinct values the focused host emitted.
    host_user_agents: Counter[str] = Counter()
    for req in getattr(webrequests_summary, "requests", []) or []:
        src_ip = str(getattr(req, "src_ip", "") or "")
        if src_ip != target_ip:
            continue
        headers = getattr(req, "headers", {}) or {}
        user_agent = ""
        if isinstance(headers, dict):
            for hk, hv in headers.items():
                if str(hk).lower() == "user-agent":
                    user_agent = str(hv or "").strip()
                    break
        if user_agent:
            host_user_agents[user_agent] += 1
        web_requests.append(
            {
                "ts": getattr(req, "ts", None),
                "src_ip": src_ip,
                "dst_ip": str(getattr(req, "dst_ip", "") or ""),
                "src_port": getattr(req, "src_port", None),
                "dst_port": getattr(req, "dst_port", None),
                "method": str(getattr(req, "method", "") or ""),
                "host": str(getattr(req, "host", "") or ""),
                "uri": str(getattr(req, "uri", "") or ""),
                "http_version": str(getattr(req, "http_version", "") or ""),
                "user_agent": user_agent,
                "response_code": getattr(req, "response_code", None),
                "response_name": str(getattr(req, "response_name", "") or ""),
                "risk_level": str(getattr(req, "risk_level", "") or ""),
                "risk_score": int(getattr(req, "risk_score", 0) or 0),
            }
        )

    services: list[dict[str, object]] = []
    for asset in services_summary.assets:
        if asset.ip != target_ip and target_ip not in asset.clients:
            continue
        role = "server" if asset.ip == target_ip else "client"
        peer_hint = ", ".join(sorted(asset.clients)[:4]) if asset.clients else "-"
        services.append(
            {
                "role": role,
                "asset": f"{asset.ip}:{asset.port}",
                "service": asset.service_name,
                "protocol": asset.protocol,
                "port": asset.port,
                "packets": asset.packets,
                "bytes": asset.bytes,
                "peers": peer_hint,
                "software": asset.software or "-",
                "handshake_confirmed": bool(
                    getattr(asset, "handshake_confirmed", False)
                ),
                "discovery_method": str(
                    getattr(asset, "discovery_method", "observed") or "observed"
                ),
            }
        )
        protocol_counts[asset.protocol] += asset.packets
        port_counts[int(asset.port)] += asset.packets

    # Legacy threat/detection enrichment removed after hostdetails output revamp.

    for artifact in getattr(file_summary, "artifacts", []) or []:
        src_ip = str(getattr(artifact, "src_ip", "") or "")
        dst_ip = str(getattr(artifact, "dst_ip", "") or "")
        if target_ip not in {src_ip, dst_ip}:
            continue
        add_file_transfer(
            direction=file_direction(src_ip, dst_ip),
            kind="artifact",
            protocol=str(getattr(artifact, "protocol", "-")),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=getattr(artifact, "src_port", None),
            dst_port=getattr(artifact, "dst_port", None),
            filename=str(getattr(artifact, "filename", "-") or "-"),
            size_bytes=getattr(artifact, "size_bytes", None),
            bytes_count=getattr(artifact, "size_bytes", None),
            packets=None,
            first_seen=None,
            last_seen=None,
            note=str(getattr(artifact, "note", "") or ""),
            file_type=str(getattr(artifact, "file_type", "") or ""),
            hostname=getattr(artifact, "hostname", None),
            content_type=getattr(artifact, "content_type", None),
            sha256=getattr(artifact, "sha256", None),
            md5=getattr(artifact, "md5", None),
            packet_index=getattr(artifact, "packet_index", None),
        )

    for transfer in getattr(file_summary, "candidates", []) or []:
        src_ip = str(getattr(transfer, "src_ip", "") or "")
        dst_ip = str(getattr(transfer, "dst_ip", "") or "")
        if target_ip not in {src_ip, dst_ip}:
            continue
        add_file_transfer(
            direction=file_direction(src_ip, dst_ip),
            kind="candidate",
            protocol=str(getattr(transfer, "protocol", "-")),
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=getattr(transfer, "src_port", None),
            dst_port=getattr(transfer, "dst_port", None),
            filename="-",
            size_bytes=None,
            bytes_count=getattr(transfer, "bytes", None),
            packets=getattr(transfer, "packets", None),
            first_seen=getattr(transfer, "first_seen", None),
            last_seen=getattr(transfer, "last_seen", None),
            note=str(getattr(transfer, "note", "") or ""),
            file_type="",
            hostname=None,
            content_type=None,
            sha256=None,
            md5=None,
        )

    def _row_matches_port(row: dict[str, object], port: int | None) -> bool:
        if not isinstance(port, int) or port <= 0:
            return True
        for key in ("port", "src_port", "dst_port"):
            value = row.get(key)
            if isinstance(value, int) and value == port:
                return True
            if isinstance(value, str):
                text = value.strip()
                if text.isdigit() and int(text) == port:
                    return True
        ports_blob = str(row.get("ports", "") or "")
        if ports_blob:
            for token in ports_blob.split(","):
                token = token.strip()
                if token.isdigit() and int(token) == port:
                    return True
        return False

    def _row_matches_search(row: dict[str, object], query: str) -> bool:
        if not query:
            return True
        haystack = " ".join(str(v) for v in row.values()).lower()
        return query in haystack

    # Hostdetails filters intentionally narrow output artifacts/rows while keeping
    # baseline host identity and host-level packet/byte counters for context.
    if port_filter is not None:
        conversations = [
            item for item in conversations if _row_matches_port(item, port_filter)
        ]
        services = [item for item in services if _row_matches_port(item, port_filter)]
        web_requests = [
            item for item in web_requests if _row_matches_port(item, port_filter)
        ]
        dns_queries = [
            item for item in dns_queries if _row_matches_port(item, port_filter)
        ]
        file_transfers = [
            item for item in file_transfers if _row_matches_port(item, port_filter)
        ]

    hostname_filter_lc = hostname_query_text.lower()
    if hostname_filter_lc:
        hostname_findings = [
            item
            for item in hostname_findings
            if hostname_filter_lc in str(item.get("hostname", "")).lower()
        ]
        hostnames = {
            value
            for value in hostnames
            if hostname_filter_lc in str(value).lower()
        }
        web_requests = [
            item
            for item in web_requests
            if hostname_filter_lc in str(item.get("host", "")).lower()
        ]
        file_transfers = [
            item
            for item in file_transfers
            if hostname_filter_lc in str(item.get("hostname", "")).lower()
        ]

    search_token = search_query_text.lower()
    if search_token:
        hostname_findings = [
            item for item in hostname_findings if _row_matches_search(item, search_token)
        ]
        dns_queries = [item for item in dns_queries if _row_matches_search(item, search_token)]
        web_requests = [
            item for item in web_requests if _row_matches_search(item, search_token)
        ]
        file_transfers = [
            item for item in file_transfers if _row_matches_search(item, search_token)
        ]
        conversations = [
            item for item in conversations if _row_matches_search(item, search_token)
        ]
        services = [item for item in services if _row_matches_search(item, search_token)]
        hostnames = {
            value
            for value in hostnames
            if search_token in str(value).lower()
        }

    mac_addresses = _extract_mac_values(
        target_ip, arp_summary, dhcp_summary, ips_summary
    )

    dedup_errors: list[str] = []
    seen_errors: set[str] = set()
    for err in errors:
        if err in seen_errors:
            continue
        seen_errors.add(err)
        dedup_errors.append(err)

    conversations.sort(key=lambda item: int(item.get("bytes", 0) or 0), reverse=True)
    services.sort(key=lambda item: int(item.get("packets", 0) or 0), reverse=True)
    # Only what the HOST says about itself: the software it serves (a peer's
    # "Microsoft-IIS" is the peer's OS) and its own DHCP vendor class (the
    # capture-wide counter made one Windows client's "MSFT 5.0" every host's).
    host_vendor_classes: Counter[str] = Counter()
    host_vendor_classes.update((getattr(dhcp_summary, "vendor_classes_by_ip", None) or {}).get(target_ip, Counter()))
    for mac in mac_addresses:
        host_vendor_classes.update((getattr(dhcp_summary, "vendor_classes_by_mac", None) or {}).get(str(mac).lower(), Counter()))
    operating_system, os_evidence = _infer_operating_system(
        hostnames,
        [s for s in services if str(s.get("role", "")) == "server"],
        SimpleNamespace(vendor_classes=host_vendor_classes),
        user_agents=list(host_user_agents),
    )
    # A Browser-announced OS is a direct, self-reported signal; adopt it when
    # the naming/service heuristics couldn't determine one.
    if netbios_os and (not operating_system or operating_system in ("Unknown", "-", "")):
        operating_system = netbios_os
        os_evidence = list(os_evidence) + [f"Browser (MS-BRWS) announced OS: {netbios_os}"]
    # The device's own EtherNet/IP identity (a ListIdentity reply it sent):
    # the product, vendor, type, revision and serial --enip lists for it. For
    # an OT device the naming/service heuristics can only call generic, that
    # identity IS its "OS / device"; beside a real OS it is added to it.
    try:
        enip_summary = _busy("EtherNet/IP", analyze_enip, path, show_status=False)
    except Exception:  # noqa: BLE001 - an identity lookup must not sink the host view
        enip_summary = None
    identities = [
        ident
        for ident in getattr(enip_summary, "identities", None) or []
        if (_canonical_ip(ident.src_ip) or ident.src_ip) == target_canonical
    ]
    if identities:
        label, _evidence = _enip_identity_text(identities[0])
        os_evidence = [item for item in os_evidence if item != _NO_OS_EVIDENCE]
        for ident in identities[:4]:
            line = _enip_identity_text(ident)[1]
            if line not in os_evidence:
                os_evidence.append(line)
        if operating_system in _GENERIC_DEVICE_LABELS:
            operating_system = label
        else:
            operating_system = f"{operating_system}; EtherNet/IP {label}"
    # Header-level signals from the packets the host sent: TTL family, TCP SYN
    # options and the MAC vendor. They name a host that never says its name or
    # OS (a silent scanner); they only fill in, never override, a stated OS.
    try:
        ttl_counts, syn_hints, syn_evidence = _busy(
            "OS fingerprint", analyze_host_os_signals, path, target_ip, show_status=False
        )
        from .ipmac import mac_manufacturer as _mac_vendor

        header_os, header_evidence = os_from_signals(
            ttl_counts, syn_hints, [_mac_vendor(m) for m in mac_addresses]
        )
        if header_evidence or syn_evidence:
            os_evidence = [item for item in os_evidence if item != _NO_OS_EVIDENCE]
            os_evidence = list(os_evidence) + header_evidence + syn_evidence
        if header_os and operating_system in _GENERIC_DEVICE_LABELS:
            operating_system = f"{header_os} (passive fingerprint)"
    except Exception as exc:  # noqa: BLE001 - a fingerprint must not sink the host view
        errors.append(f"hostdetails OS fingerprint: {exc}")
    hostname_findings.sort(
        key=lambda item: int(item.get("count", 0) or 0), reverse=True
    )
    web_requests.sort(key=lambda item: (item.get("ts") is None, item.get("ts")))
    file_transfers.sort(
        key=lambda item: (
            item.get("first_seen") is None,
            float(item.get("first_seen") or 0.0),
            0 if str(item.get("kind", "")) == "artifact" else 1,
            -int(item.get("bytes") or item.get("size_bytes") or 0),
        )
    )

    host_first_seen, host_last_seen = _host_window(
        conversations, dns_queries, file_transfers
    )
    if host_first_seen is None:
        host_first_seen = getattr(ips_summary, "first_seen", None)
    if host_last_seen is None:
        host_last_seen = getattr(ips_summary, "last_seen", None)
    host_duration_seconds = None
    if host_first_seen is not None and host_last_seen is not None:
        host_duration_seconds = max(0.0, float(host_last_seen) - float(host_first_seen))

    deterministic_checks: dict[str, list[str]] = {}
    sequence_violations: list[str] = []
    attack_path_steps: list[str] = []
    peer_risk: Counter[str] = Counter()
    evidence_anchors: list[dict[str, object]] = []

    # --- Host-attributed detections + verdict -----------------------------
    # The whole point of scoping a single host is "what did this host do / have
    # done to it, and is it a threat?". Pull the cross-protocol threat detections
    # and attribute the ones that reference this host, separating where the host
    # is the ACTOR (source) from where it is the TARGET (victim).
    if threats_summary is None:
        threats_summary = _busy(
            "Threat correlation", analyze_threats, path, show_status=False
        )
    errors.extend(getattr(threats_summary, "errors", []) or [])

    actor_detections: list[dict[str, object]] = []
    target_detections: list[dict[str, object]] = []
    for det in getattr(threats_summary, "detections", []) or []:
        if not isinstance(det, dict):
            continue
        role = _detection_role_for_host(det, target_ip)
        if role is None:
            continue
        enriched = dict(det)
        enriched["host_role"] = role
        detections.append(enriched)
        attack_categories[str(det.get("source", "threats") or "threats")] += 1
        if role == "actor":
            actor_detections.append(enriched)
        elif role == "target":
            target_detections.append(enriched)

    # Peer risk: how many distinct public vs private peers this host talked to.
    public_peers = sorted(
        {peer for peer in peer_counts if _is_public_ip(str(peer))}
    )
    for peer in public_peers:
        peer_risk[peer] = int(peer_counts.get(peer, 0) or 0)

    # User/identity evidence from NetBIOS logged-on-user (<03>) name records.
    if target_netbios_host is not None:
        for nb_name in getattr(target_netbios_host, "names", []) or []:
            if int(getattr(nb_name, "suffix", -1) or -1) == 0x03:
                uname = str(getattr(nb_name, "name", "") or "").strip()
                if uname:
                    user_evidence.append(
                        {
                            "username": uname,
                            "domain": str(getattr(nb_name, "scope", "") or ""),
                            "full_name": "",
                            "method": "NetBIOS <03> logged-on user",
                            "location": target_ip,
                        }
                    )

    # Kerberos client principal = the AD user logged on to this host (the most
    # reliable identity source in a domain; this is how the "Windows user
    # account name" answer is found). Attribute principals whose AS/TGS exchange
    # involves the target IP.
    _krb_user_realm: dict[str, str] = {}
    _service_prefixes = (
        "host",
        "http",
        "ldap",
        "cifs",
        "gc",
        "krbtgt",
        "rpcss",
        "termsrv",
        "dns",
        "restrictedkrbhost",
        "wsman",
    )
    for item in getattr(kerberos_summary, "principal_evidence", []) or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("kind", "")) != "CNameString":
            continue
        if target_ip not in (str(item.get("src_ip", "")), str(item.get("dst_ip", ""))):
            continue
        principal = str(item.get("principal", "") or "").strip()
        if not principal:
            continue
        user_part, _, realm = principal.partition("@")
        user_part = user_part.strip()
        low = user_part.lower()
        # Skip machine ($) / service-principal (SPN) names — those identify the
        # host or a service, not the human user. A user sAMAccountName is not an
        # FQDN, so reject names with >=2 dots or a service-class prefix.
        if (
            not user_part
            or "$" in user_part
            or "/" in user_part
            or user_part.count(".") >= 2
            or low.startswith(_service_prefixes)
        ):
            continue
        _krb_user_realm[user_part] = realm
    # Collapse the Kerberos trailing-digit extraction artifact (e.g.
    # "momia.juanita0" alongside "momia.juanita") — drop the digit variant when
    # the base name is also present.
    for user_part in sorted(_krb_user_realm, key=len):
        if (
            user_part[-1:].isdigit()
            and user_part[:-1] in _krb_user_realm
        ):
            continue
        user_evidence.append(
            {
                "username": user_part,
                "domain": _krb_user_realm[user_part],
                "full_name": "",
                "method": "Kerberos CNameString (logged-on AD user)",
                "location": target_ip,
            }
        )

    # Credential-borne identities: analyze_creds already extracts usernames from
    # HTTP Basic / form fields, NTLMSSP (binary + HTTP), FTP USER, SMTP/POP3/IMAP
    # AUTH, Telnet, and SMB — the full PCredz/NetworkMiner-style protocol set.
    # Attribute each to this host by traffic direction: a username sent FROM the
    # host is the account in use on it (client); one sent TO the host is an
    # account authenticating against it (server).
    for hit in getattr(creds_summary, "hits", []) or []:
        raw_user = str(getattr(hit, "username", "") or "").strip()
        if not raw_user:
            continue
        src_ip = str(getattr(hit, "src_ip", "") or "")
        dst_ip = str(getattr(hit, "dst_ip", "") or "")
        if target_ip == src_ip:
            seen_as = "as client (account in use on host)"
        elif target_ip == dst_ip:
            seen_as = "as server (account authenticating to host)"
        else:
            continue
        # Split DOMAIN\\user and user@realm into username + domain.
        domain = ""
        username = raw_user
        if "\\" in raw_user:
            domain, _, username = raw_user.partition("\\")
        elif "@" in raw_user:
            username, _, domain = raw_user.partition("@")
        username = username.strip()
        if not username:
            continue
        # `kind` already describes the source (e.g. "NTLM Authenticate User",
        # "HTTP Basic Auth", "FTP PASS"); `protocol` is often "TCP/<port>" which
        # only adds per-port noise that breaks method consolidation. Prefer kind.
        kind = str(getattr(hit, "kind", "") or "").strip()
        protocol = str(getattr(hit, "protocol", "") or "").strip()
        method = kind or protocol or "credential"
        user_evidence.append(
            {
                "username": username,
                "domain": domain.strip(),
                "full_name": "",
                "method": method,
                "location": f"{src_ip}->{dst_ip} {seen_as}".strip(),
            }
        )

    # De-duplicate identity evidence by (username, domain, method); keep the
    # first (most specific) location seen for each.
    _seen_user_keys: set[tuple[str, str, str]] = set()
    _deduped_users: list[dict[str, object]] = []
    for item in user_evidence:
        key = (
            str(item.get("username", "")).lower(),
            str(item.get("domain", "")).lower(),
            str(item.get("method", "")).lower(),
        )
        if key in _seen_user_keys:
            continue
        _seen_user_keys.add(key)
        _deduped_users.append(item)
    user_evidence = _deduped_users

    # --- Host verdict -----------------------------------------------------
    sev_counts: Counter[str] = Counter(
        str(d.get("severity", "info") or "info").lower() for d in detections
    )
    host_verdict_score = 0
    host_verdict_reasons = []
    crit = int(sev_counts.get("critical", 0))
    high = int(sev_counts.get("high", 0))
    warn_ct = int(sev_counts.get("warning", 0)) + int(sev_counts.get("medium", 0))
    if crit:
        host_verdict_score += min(6, crit * 3)
        host_verdict_reasons.append(f"{crit} critical detection(s) involving this host")
    if high:
        host_verdict_score += min(6, high * 2)
        host_verdict_reasons.append(f"{high} high-severity detection(s)")
    # Any medium/warning detection is a signal: the verdict may not read "no
    # strong signal" under a MEDIUM headline that the same detection set.
    if warn_ct:
        host_verdict_score += 1 if warn_ct < 3 else 2
        host_verdict_reasons.append(f"{warn_ct} medium/warning-level detection(s)")
    if actor_detections:
        actor_sev = [
            str(d.get("severity", "info") or "info").lower() for d in actor_detections
        ]
        if any(s in {"critical", "high"} for s in actor_sev):
            host_verdict_score += 2
            host_verdict_reasons.append(
                f"Host is the ACTOR/source in {len(actor_detections)} detection(s)"
            )
    if public_peers and (crit or high):
        host_verdict_reasons.append(
            f"Communicates with {len(public_peers)} public peer(s)"
        )

    if host_verdict_score >= 8 and actor_detections and (crit or high):
        host_verdict = "LIKELY COMPROMISED / HOSTILE - high-confidence malicious activity attributed to this host"
        host_confidence = "high"
    elif host_verdict_score >= 8:
        host_verdict = "HIGH RISK - this host is central to high-severity detections (verify actor vs victim)"
        host_confidence = "high"
    elif host_verdict_score >= 4:
        host_verdict = "SUSPICIOUS - notable detections involve this host; corroborate before escalating"
        host_confidence = "medium"
    elif host_verdict_score >= 1:
        host_verdict = "LOW SIGNAL - minor/uncorroborated detections involve this host"
        host_confidence = "low"
    else:
        host_verdict = (
            "NO STRONG SIGNAL - no threat detections attributed to this host"
        )
        host_confidence = "low"
    if not host_verdict_reasons:
        host_verdict_reasons.append("No host-attributed threat detections crossed threshold")

    # Order detections most-severe first for triage.
    detections.sort(
        key=lambda d: _SEVERITY_WEIGHT.get(
            str(d.get("severity", "info") or "info").lower(), 0
        ),
        reverse=True,
    )

    # ---- Deep host-centric detail sections (best-effort, host-scoped) -------
    auth_events: list[dict[str, object]] = []
    try:
        for hit in getattr(creds_summary, "hits", []) or []:
            s_ip = str(getattr(hit, "src_ip", "") or "")
            d_ip = str(getattr(hit, "dst_ip", "") or "")
            if target_ip not in (s_ip, d_ip):
                continue
            secret = getattr(hit, "secret", None)
            auth_events.append(
                {
                    "ts": getattr(hit, "ts", None),
                    "protocol": str(getattr(hit, "protocol", "") or "-"),
                    "kind": str(getattr(hit, "kind", "") or "-"),
                    "direction": "outbound" if s_ip == target_ip else "inbound",
                    "peer": d_ip if s_ip == target_ip else s_ip,
                    "username": str(getattr(hit, "username", "") or "-"),
                    "secret_exposed": bool(secret),
                    "evidence": str(getattr(hit, "evidence", "") or ""),
                }
            )
    except Exception:
        pass

    peer_intel: list[dict[str, object]] = []
    try:
        enrichment = getattr(ips_summary, "ip_enrichment", {}) or {}
        intel_by_ip: dict[str, list[str]] = {}
        for finding in getattr(ips_summary, "intel_findings", []) or []:
            fip = str(finding.get("ip", "") or "")
            if fip:
                intel_by_ip.setdefault(fip, []).append(
                    str(finding.get("summary", finding.get("detail", "")) or "")
                )
        for peer, pkts in peer_counts.most_common(40):
            enr = enrichment.get(peer, {})
            intel = intel_by_ip.get(peer, [])
            if not enr and not intel and not _is_public_ip(peer):
                continue
            geo_bits = [
                str(enr.get(k))
                for k in ("country", "geo", "asn", "org")
                if enr.get(k)
            ]
            flags = [f for f in ("hosting", "proxy", "mobile") if enr.get(f)]
            peer_intel.append(
                {
                    "peer": peer,
                    "scope": "external" if _is_public_ip(peer) else "internal",
                    "geo": " / ".join(dict.fromkeys(geo_bits)) or "-",
                    "flags": ",".join(flags) or "-",
                    "intel": "; ".join(intel[:2]) or "-",
                    "packets": int(pkts),
                }
            )
    except Exception:
        pass

    # Per-SNI client fingerprints from the TLS conversations this host opened
    # (JA3/JA4 were always "-" when read from sni_to_clients, which has none).
    tls_fingerprints: list[dict[str, object]] = []
    try:
        for row in tls_client_fingerprints(tls_summary, target_ip):
            tls_fingerprints.append({
                "sni": row["sni"], "count": row["count"], "servers": ", ".join(row["servers"][:3]),
                "ja3": ", ".join(row["ja3"][:2]) or "-", "ja4": ", ".join(row["ja4"][:2]) or "-",
            })
        if not tls_fingerprints:
            for sni, clients in (getattr(tls_summary, "sni_to_clients", {}) or {}).items():
                if target_ip in (clients or {}):
                    tls_fingerprints.append({"sni": str(sni), "count": int(clients.get(target_ip, 0)),
                                             "servers": "-", "ja3": "-", "ja4": "-"})
            tls_fingerprints.sort(key=lambda r: -int(r.get("count", 0)))
    except Exception:
        pass

    # --- Investigation context (host_context.py) ---------------------------
    def _safe(fn, default):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - one section must not sink the host view
            errors.append(f"hostdetails context: {fn.__name__ if hasattr(fn, '__name__') else 'section'}: {exc}")
            return default

    peer_names = _safe(lambda: peer_name_map(list(peer_counts), ips_summary, tls_summary, target_ip), {})
    network = _safe(lambda: network_context(target_ip, mac_addresses, dns_queries, arp_summary, dhcp_summary,
                                            ips_summary, gateway_macs_fn=gateway_macs), {})
    dns_lookups = _safe(lambda: dns_lookup_profile(dns_queries, target_ip), [])
    discovery = _safe(lambda: discovered_hosts(target_ip, arp_summary, conversations), {})
    ctf_summary = _safe(lambda: _busy("CTF flags", analyze_ctf, path, show_status=False), None)
    ctf_rows = _safe(lambda: ctf_findings(ctf_summary, target_ip), []) if ctf_summary is not None else []

    smb_access: list[dict[str, object]] = []
    try:
        shares_by_server: dict[str, list] = {}
        for share in getattr(smb_summary, "shares", []) or []:
            srv = str(getattr(share, "server_ip", "") or "")
            shares_by_server.setdefault(srv, []).append(
                (str(getattr(share, "name", "") or ""), bool(getattr(share, "is_admin", False)))
            )
        _smb_seen: set = set()
        for sess in getattr(smb_summary, "sessions", []) or []:
            c_ip = str(getattr(sess, "client_ip", "") or "")
            s_ip = str(getattr(sess, "server_ip", "") or "")
            if target_ip not in (c_ip, s_ip):
                continue
            role = "client" if c_ip == target_ip else "server"
            server_shares = shares_by_server.get(s_ip, [])
            share_names = ", ".join(n for n, _a in server_shares[:5]) or "-"
            _sk = (role, c_ip, s_ip, share_names, str(getattr(sess, "username", "") or ""))
            if _sk in _smb_seen:
                continue
            _smb_seen.add(_sk)
            smb_access.append(
                {
                    "role": role,
                    "peer": s_ip if role == "client" else c_ip,
                    "shares": share_names,
                    "admin": any(a for _n, a in server_shares),
                    "user": str(getattr(sess, "username", "") or "-"),
                    "version": str(getattr(sess, "smb_version", "-") or "-"),
                    "signing": "yes" if getattr(sess, "signing_required", False) else "no",
                }
            )
        # If there were no session objects, fall back to shares the host serves.
        if not smb_access:
            for name, is_admin in shares_by_server.get(target_ip, []):
                smb_access.append(
                    {
                        "role": "server",
                        "peer": "-",
                        "shares": name,
                        "admin": is_admin,
                        "user": "-",
                        "version": "-",
                        "signing": "-",
                    }
                )
    except Exception:
        pass

    email_activity: list[dict[str, object]] = []
    try:
        e_clients = getattr(email_summary, "client_counts", {}) or {}
        e_servers = getattr(email_summary, "server_counts", {}) or {}
        if target_ip in e_clients or target_ip in e_servers:
            role = "client (sender)" if target_ip in e_clients else "server"
            for field_name, counter in (
                ("From", getattr(email_summary, "from_counts", {}) or {}),
                ("To", getattr(email_summary, "to_counts", {}) or {}),
                ("Subject", getattr(email_summary, "subject_counts", {}) or {}),
                ("Account", getattr(email_summary, "username_counts", {}) or {}),
            ):
                for value, cnt in list(
                    counter.most_common(4) if hasattr(counter, "most_common") else list(counter.items())[:4]
                ):
                    if str(value).strip():
                        email_activity.append(
                            {"role": role, "field": field_name, "value": str(value), "count": int(cnt)}
                        )
            if getattr(email_summary, "password_counts", None):
                email_activity.append(
                    {"role": role, "field": "Password", "value": "EXPOSED", "count": 1}
                )
    except Exception:
        pass

    return HostDetailsSummary(
        path=path,
        target_ip=target_ip,
        hostname_query=hostname_query_text or None,
        port_filter=port_filter,
        search_query=search_query_text or None,
        operating_system=operating_system,
        os_evidence=os_evidence,
        total_packets=int(getattr(ips_summary, "total_packets", 0) or 0),
        relevant_packets=relevant_packets,
        packets_sent=packets_sent,
        packets_recv=packets_recv,
        bytes_sent=bytes_sent,
        bytes_recv=bytes_recv,
        first_seen=host_first_seen,
        last_seen=host_last_seen,
        duration_seconds=host_duration_seconds,
        mac_addresses=mac_addresses,
        hostnames=sorted(hostnames),
        user_agents=[ua for ua, _ in host_user_agents.most_common(12)],
        hostname_findings=hostname_findings,
        user_evidence=user_evidence,
        file_transfers=file_transfers,
        dns_queries=dns_queries,
        web_requests=web_requests,
        peer_counts=peer_counts,
        protocol_counts=protocol_counts,
        port_counts=port_counts,
        conversations=conversations,
        services=services,
        attack_categories=attack_categories,
        detections=detections,
        artifacts=artifacts[:200],
        deterministic_checks=deterministic_checks,
        sequence_violations=sequence_violations,
        attack_path_steps=attack_path_steps,
        peer_risk=peer_risk,
        evidence_anchors=evidence_anchors,
        host_verdict=host_verdict,
        host_confidence=host_confidence,
        host_verdict_score=host_verdict_score,
        host_verdict_reasons=host_verdict_reasons,
        # Re-deduplicated: threat correlation and the context sections append
        # after dedup_errors was taken, and their errors were being dropped.
        errors=list(dict.fromkeys(dedup_errors + errors)),
        netbios_roles=netbios_roles,
        netbios_domain=netbios_domain,
        netbios_comment=netbios_comment,
        auth_events=auth_events,
        tls_fingerprints=tls_fingerprints,
        smb_access=smb_access,
        email_activity=email_activity,
        peer_intel=peer_intel,
        peer_names=peer_names,
        network=network,
        dns_lookups=dns_lookups,
        discovery=discovery,
        ctf_findings=ctf_rows,
    )
