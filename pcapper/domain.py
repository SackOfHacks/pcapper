from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .dns import analyze_dns
from .files import analyze_files
from .kerberos import _krb_ticket_info
from .ldap_ber import iter_ldap_messages
from .netbios import analyze_netbios, collect_netbios_host_intel
from .ntlm import analyze_ntlm
from .rpc import analyze_rpc
from .pcap_cache import PcapMeta, iter_packets
from .progress import run_with_busy_status
from .utils import (
    extract_ascii_strings as _extract_ascii_strings,
    extract_packet_endpoints,
    is_public_ip,
    memoize_analysis,
    safe_float,
)
from .utils import extract_utf16le_strings as _extract_utf16le_strings

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    UDP = None  # type: ignore
    IPv6 = None  # type: ignore


DOMAIN_PORTS = {53, 88, 135, 139, 389, 445, 464, 593, 3268, 3269, 636}
KERBEROS_PORTS = {88, 464}
LDAP_PORTS = {389, 636, 3268, 3269}
SMB_PORTS = {445, 139}
RPC_PORTS = {135, 593}
DNS_PORTS = {53}


def _port_to_domain_service(port: int) -> str:
    if port in KERBEROS_PORTS:
        return "Kerberos"
    if port in LDAP_PORTS:
        return "LDAP"
    if port in SMB_PORTS:
        return "SMB"
    if port in RPC_PORTS:
        return "RPC"
    if port in DNS_PORTS:
        return "DNS"
    return f"Port {port}"


@dataclass(frozen=True)
class DomainConversation:
    src_ip: str
    dst_ip: str
    dst_port: int
    proto: str
    packets: int


@dataclass(frozen=True)
class DomainAnalysis:
    path: Path
    duration: float
    total_packets: int
    domains: Counter[str]
    dc_hosts: Counter[str]
    servers: Counter[str]
    clients: Counter[str]
    service_counts: Counter[str]
    response_codes: Counter[str]
    request_counts: Counter[str]
    urls: Counter[str]
    user_agents: Counter[str]
    users: Counter[str]
    credentials: Counter[str]
    computer_names: Counter[str]
    files: List[str]
    conversations: List[DomainConversation]
    anomalies: List[str]
    detections: List[Dict[str, object]]
    errors: List[str]
    deterministic_checks: Dict[str, List[str]] = field(default_factory=dict)
    dc_role_drift: List[Dict[str, object]] = field(default_factory=list)
    kerberos_abuse_profiles: List[Dict[str, object]] = field(default_factory=list)
    dcsync_signals: List[Dict[str, object]] = field(default_factory=list)
    ldap_bind_risks: List[Dict[str, object]] = field(default_factory=list)
    ntlm_relay_signals: List[str] = field(default_factory=list)
    sequence_violations: List[Dict[str, object]] = field(default_factory=list)
    host_attack_paths: List[Dict[str, object]] = field(default_factory=list)
    incident_clusters: List[Dict[str, object]] = field(default_factory=list)
    campaign_indicators: List[Dict[str, object]] = field(default_factory=list)
    baseline_anomalies: List[Dict[str, object]] = field(default_factory=list)
    benign_context: List[str] = field(default_factory=list)
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None
    # Passive domain intelligence from Browser (MS-BRWS) announcements — works
    # even with no Kerberos/LDAP traffic (e.g. OT/DCS segments).
    netbios_domains: Counter = field(default_factory=Counter)
    browser_roles: Dict[str, List[str]] = field(default_factory=dict)
    # The base domains of every DNS query (-v context; ``domains`` is AD's).
    dns_domains: Counter = field(default_factory=Counter)
    # AD domain -> what named it ("DC-locator DNS", "LDAP naming context").
    domain_sources: Dict[str, List[str]] = field(default_factory=dict)
    # One row per DC: ip, name, services answered, clients, evidence.
    dc_inventory: List[Dict[str, object]] = field(default_factory=list)


_DOMAIN_SKIP_SUFFIXES = (".in-addr.arpa", ".ip6.arpa")
_CRED_USER_PATTERNS = [
    re.compile(
        r"(?i)\b(user(name)?|login|uid|samaccountname|userprincipalname)\b\s*[:=]\s*([^\s'\";]{2,})"
    ),
]
_CRED_PASS_PATTERNS = [
    re.compile(r"(?i)\b(pass(word)?|passwd|pwd)\b\s*[:=]\s*([^\s'\";<>]{4,})"),
]
_DOMAIN_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$@-]{2,63}$")
_DOMAIN_COMPUTER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
_KERBEROS_MSG_TYPES = {
    10: "AS-REQ",
    11: "AS-REP",
    12: "TGS-REQ",
    13: "TGS-REP",
    14: "AP-REQ",
    15: "AP-REP",
    30: "KRB-ERROR",
}
_KERBEROS_ETYPE_MAP = {
    23: "RC4-HMAC",
    17: "AES128",
    18: "AES256",
    3: "DES-CBC-MD5",
    1: "DES-CBC-CRC",
}
_LDAP_RISKY_TOKENS = {
    "admincount=1": "Admin-protected object enumeration",
    "samaccountname=*": "Broad account enumeration wildcard",
    "msds-allowedtoactonbehalfofotheridentity": "RBCD delegation abuse surface",
    "serviceprincipalname=": "SPN discovery / kerberoast prep",
    "useraccountcontrol": "Account control flag manipulation/enumeration",
    "unicodepwd": "Password attribute reference",
    "trusteddomain": "Domain trust reconnaissance",
    "ms-pki-certificate-name-flag": "AD CS template abuse context",
    "pkicertificatetemplate": "AD CS template enumeration",
    "ntsecuritydescriptor": "ACL / security descriptor access",
}
_RELAY_COERCION_HINTS = ("wpad", "llmnr", "nbns", "responder", "mitm", "poison")


def _clean_identity_token(value: str) -> str:
    text = str(value or "").replace("\x00", "").strip()
    text = text.strip(" \t\r\n\"'`[]{}()<>,;:!|&*?^%")
    return text


def _looks_like_hex_noise(value: str) -> bool:
    text = str(value or "")
    if len(text) < 8 or len(text) % 2 != 0:
        return False
    return bool(re.fullmatch(r"[0-9A-Fa-f]+", text))


def _is_plausible_domain_user(value: str) -> bool:
    user = _clean_identity_token(value)
    if not user or user.lower() == "unknown":
        return False
    if not _DOMAIN_USER_RE.fullmatch(user):
        return False
    if _looks_like_hex_noise(user):
        return False
    if user.isdigit():
        return False
    if sum(1 for ch in user if ch.isalpha()) < 2:
        return False
    return True


def _is_plausible_computer_name(value: str) -> bool:
    name = _clean_identity_token(value)
    if not name or name.lower() == "unknown":
        return False
    if not _DOMAIN_COMPUTER_RE.fullmatch(name):
        return False
    if _looks_like_hex_noise(name):
        return False
    if sum(1 for ch in name if ch.isalpha()) < 2:
        return False
    return True


def _is_plausible_credential_string(value: str) -> bool:
    text = _clean_identity_token(value)
    if len(text) < 8 or len(text) > 140:
        return False
    if not any(ch.isalpha() for ch in text):
        return False
    if "=" not in text and ":" not in text:
        return False
    lower = text.lower()
    if any(
        token in lower
        for token in ("</", "<", ">", "&nbsp", "form", "submit", "button", "enter")
    ):
        return False
    return True


def _base_domain(name: str) -> str:
    name = name.strip(".")
    if not name:
        return name
    parts = [part for part in name.split(".") if part]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return name


_KERBEROS_APP_TAGS = {0x6A: "AS-REQ", 0x6B: "AS-REP", 0x6C: "TGS-REQ", 0x6D: "TGS-REP", 0x7E: "KRB-ERROR"}


def _extract_kerberos_message_types(payload: bytes, tcp: bool = False) -> List[str]:
    """The message a Kerberos PDU is: its [APPLICATION n] tag, first on UDP
    and after the 4-byte record marker on TCP. A continuation segment has
    none. (Any context tag followed by a one-byte INTEGER, the old reading,
    turned a kvno or etype into a message type.)"""
    offset = 4 if tcp else 0
    if len(payload) <= offset or (tcp and payload[0] != 0):
        return []
    name = _KERBEROS_APP_TAGS.get(payload[offset])
    return [name] if name else []


def _issued_ticket(payload: bytes) -> Optional[Tuple[str, str]]:
    """(cipher, service) of the ticket a KDC reply carries: what the KDC
    chose, where a request only lists what the client would accept."""
    info = _krb_ticket_info(payload)
    if info is None:
        return None
    etype, service = info
    return _KERBEROS_ETYPE_MAP.get(int(etype), f"etype {int(etype)}"), str(service or "")


_DC_LOCATOR_PREFIXES = ("_ldap._tcp.", "_kerberos._tcp.", "_kerberos._udp.", "_kpasswd._tcp.",
                        "_kpasswd._udp.", "_gc._tcp.")


def _dc_locator_domain(qname: str) -> str:
    """The AD domain a DC-locator lookup is for: _ldap._tcp.dc._msdcs.corp.example,
    _ldap._tcp.<site>._sites.corp.example and _kerberos._tcp.corp.example all
    name corp.example."""
    name = str(qname or "").lower().strip(".")
    if "._msdcs." in name:
        rest = name.split("._msdcs.", 1)[1]
    elif name.startswith(_DC_LOCATOR_PREFIXES):
        rest = name.split(".", 2)[2] if name.count(".") >= 2 else ""
        if "._sites." in rest:
            rest = rest.split("._sites.", 1)[1]
    else:
        return ""
    for partition in ("domaindnszones.", "forestdnszones."):
        if rest.startswith(partition):
            rest = rest[len(partition):]
    return rest if rest and not rest.startswith("_") else ""


_DN_DC_RE = re.compile(r"(?i)\bDC=([A-Za-z0-9-]+)")


def _dn_domain(dn: str) -> str:
    """corp.example from "CN=x,DC=corp,DC=example" (an LDAP naming context);
    the DNS application partitions name the same domain."""
    parts = [part.lower() for part in _DN_DC_RE.findall(dn or "")]
    if parts and parts[0] in ("domaindnszones", "forestdnszones"):
        parts = parts[1:]
    return ".".join(parts) if len(parts) >= 2 else ""


def _extract_primary_host_label(host_obj: object) -> str:
    names = getattr(host_obj, "names", []) or []
    for item in names:
        name = _clean_identity_token(str(getattr(item, "name", "") or ""))
        if name:
            return name
    group_name = _clean_identity_token(str(getattr(host_obj, "group_name", "") or ""))
    return group_name


def _parse_http_request(payload: bytes) -> Tuple[Optional[str], Optional[str]]:
    try:
        header, _ = payload.split(b"\r\n\r\n", 1)
    except Exception:
        return None, None
    try:
        lines = header.split(b"\r\n")
        if not lines:
            return None, None
        req_line = lines[0].decode("latin-1", errors="ignore")
        parts = req_line.split(" ")
        if len(parts) < 2:
            return None, None
        path = parts[1]
        host = None
        ua = None
        for line in lines[1:]:
            if line.lower().startswith(b"host:"):
                host = line.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
            if line.lower().startswith(b"user-agent:"):
                ua = line.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
        if host:
            url = f"{host}{path}"
        else:
            url = path
        return url, ua
    except Exception:
        return None, None


@memoize_analysis
def analyze_domain(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> DomainAnalysis:
    errors: List[str] = []
    detections: List[Dict[str, object]] = []
    anomalies: List[str] = []

    def _busy(desc: str, func, *args, **kwargs):
        return run_with_busy_status(
            path, show_status, f"Domain: {desc}", func, *args, **kwargs
        )

    # This analysis's own pass over the capture comes first: inside a shared
    # pass it then reads in the round that computes the analyses below
    # instead of a round of its own after them. It needs none of their
    # results; the users it sees join the NTLM ones further down, in order.
    loop_users: Counter[str] = Counter()
    total_packets = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    servers = Counter()
    clients = Counter()
    service_counts = Counter()
    urls = Counter()
    user_agents = Counter()
    convos: Dict[Tuple[str, str, int, str], int] = defaultdict(int)
    credentials = Counter()
    server_service_hits: Dict[str, Counter[str]] = defaultdict(Counter)
    src_service_hits: Dict[str, Counter[str]] = defaultdict(Counter)
    pair_ports: Dict[Tuple[str, str], set[int]] = defaultdict(set)
    pair_packets: Counter[Tuple[str, str]] = Counter()
    kerberos_targets_by_src: Dict[str, set[str]] = defaultdict(set)
    adcs_hits: Counter[str] = Counter()
    ot_identity_overlap_hits: Counter[str] = Counter()
    dcsync_fingerprint_hits: Dict[Tuple[str, str], Counter[str]] = defaultdict(Counter)
    dcsync_fingerprint_packets: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    kerberos_msgtype_by_src: Dict[str, Counter[str]] = defaultdict(Counter)
    kerberos_etypes_by_src: Dict[str, Counter[str]] = defaultdict(Counter)
    # client -> services it was issued tickets for (TGS-REP), krbtgt aside
    kerberos_service_tickets: Dict[str, set[str]] = defaultdict(set)
    # host -> the domain services it answered (sent from the service port)
    served_services: Dict[str, set[str]] = defaultdict(set)
    # (client, server, mechanism, bind name, password in the clear) -> binds
    ldap_bind_records: Counter[Tuple[str, str, str, str, bool]] = Counter()
    ad_domains: Counter[str] = Counter()
    ad_domain_sources: Dict[str, set[str]] = defaultdict(set)
    adcs_web_hits: Counter[Tuple[str, str]] = Counter()
    ldap_risky_query_hits: Counter[Tuple[str, str, str]] = Counter()
    relay_chain_hints_by_src: Counter[str] = Counter()
    src_first_packet: Dict[str, int] = {}

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status):
        total_packets += 1
        ts = safe_float(getattr(pkt, "time", None))
        if ts is not None:
            if first_seen is None or ts < first_seen:
                first_seen = ts
            if last_seen is None or ts > last_seen:
                last_seen = ts

        src_ip, dst_ip = extract_packet_endpoints(pkt)

        if not src_ip or not dst_ip:
            continue

        src_first_packet.setdefault(src_ip, total_packets)

        if TCP is not None and pkt.haslayer(TCP):  # type: ignore[truthy-bool]
            tcp_layer = pkt[TCP]  # type: ignore[index]
            sport = int(getattr(tcp_layer, "sport", 0) or 0)
            dport = int(getattr(tcp_layer, "dport", 0) or 0)
            if dport in DOMAIN_PORTS or sport in DOMAIN_PORTS:
                if dport in DOMAIN_PORTS:
                    server_ip = dst_ip
                    client_ip = src_ip
                    server_port = dport
                else:
                    server_ip = src_ip
                    client_ip = dst_ip
                    server_port = sport

                service_name = _port_to_domain_service(server_port)
                servers[server_ip] += 1
                clients[client_ip] += 1
                service_counts[f"TCP/{server_port}"] += 1
                convos[(client_ip, server_ip, server_port, "TCP")] += 1
                server_service_hits[server_ip][service_name] += 1
                src_service_hits[client_ip][service_name] += 1
                pair_ports[(client_ip, server_ip)].add(server_port)
                pair_packets[(client_ip, server_ip)] += 1
                if server_port in KERBEROS_PORTS:
                    kerberos_targets_by_src[client_ip].add(server_ip)

            payload = bytes(getattr(tcp_layer, "payload", b""))
            if payload and sport in DOMAIN_PORTS:
                served_services[src_ip].add(_port_to_domain_service(sport))
            if payload and ((dport in KERBEROS_PORTS) or (sport in KERBEROS_PORTS)):
                kerb_src = src_ip if dport in KERBEROS_PORTS else dst_ip
                for msg_type in _extract_kerberos_message_types(payload, tcp=True):
                    kerberos_msgtype_by_src[kerb_src][msg_type] += 1
                ticket = _issued_ticket(payload) if sport in KERBEROS_PORTS else None
                if ticket is not None:
                    kerberos_etypes_by_src[kerb_src][ticket[0]] += 1
                    if ticket[1] and not ticket[1].lower().startswith("krbtgt"):
                        kerberos_service_tickets[kerb_src].add(ticket[1])
            if payload and dport in (389, 3268):
                for msg in iter_ldap_messages(payload):
                    if msg.op == "BindRequest":
                        identity = msg.dn or ("(anonymous)" if msg.auth == "simple" else "")
                        ldap_bind_records[(src_ip, dst_ip, msg.auth or "?", identity, bool(msg.password))] += 1
                    elif msg.op == "SearchRequest":
                        naming_context = _dn_domain(msg.dn)
                        if naming_context:
                            ad_domains[naming_context] += 1
                            ad_domain_sources[naming_context].add("LDAP naming context")

            if payload and (
                (dport in RPC_PORTS)
                or (sport in RPC_PORTS)
                or dport == 445
                or sport == 445
            ):
                pair_key = (
                    (src_ip, dst_ip)
                    if dport in {135, 593, 445}
                    else (dst_ip, src_ip)
                )
                payload_lower = payload.lower()
                if b"drsuapi" in payload_lower:
                    dcsync_fingerprint_hits[pair_key]["drsuapi_string"] += 1
                    dcsync_fingerprint_packets[pair_key].append(total_packets)
                if b"idl_drsgetncchanges" in payload_lower:
                    dcsync_fingerprint_hits[pair_key]["drsgetncchanges"] += 1
                    dcsync_fingerprint_packets[pair_key].append(total_packets)
                if (
                    b"\x35\x42\x51\xe3\x06\x4b\xd1\x11\xab\x04\x00\xc0\x4f\xc2\xdc\xd2"
                    in payload
                ):
                    dcsync_fingerprint_hits[pair_key]["drsuapi_uuid"] += 1
                    dcsync_fingerprint_packets[pair_key].append(total_packets)

            if payload and payload.startswith(
                (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ")
            ):
                url, ua = _parse_http_request(payload)
                if url:
                    urls[url] += 1
                    if "/certsrv" in url.lower():
                        # AD CS web enrollment: it takes NTLM, the ESC8 relay target.
                        adcs_web_hits[(src_ip, dst_ip)] += 1
                if ua:
                    user_agents[ua] += 1

            if payload:
                extracted = _extract_ascii_strings(
                    payload
                ) + _extract_utf16le_strings(payload)
                values: set[str] = set()
                for value in extracted:
                    cleaned = _clean_identity_token(value)
                    if cleaned:
                        values.add(cleaned)
                for value in values:
                    value_lower = value.lower()
                    if any(token in value_lower for token in _RELAY_COERCION_HINTS):
                        relay_chain_hints_by_src[src_ip] += 1
                    # A certificate-abuse tool named in the traffic. Template and
                    # enrollment-service lookups are every domain member's
                    # autoenrollment ("enrollment" matched them).
                    if "certipy" in value_lower:
                        adcs_hits[src_ip] += 1
                    if any(
                        token in value_lower
                        for token in (
                            "plc",
                            "scada",
                            "hmi",
                            "modbus",
                            "dnp3",
                            "iec104",
                            "profinet",
                            "s7",
                            "opc",
                        )
                    ):
                        ot_identity_overlap_hits[src_ip] += 1
                    if dport in LDAP_PORTS or sport in LDAP_PORTS:
                        pair_key = (
                            (src_ip, dst_ip)
                            if dport in LDAP_PORTS
                            else (dst_ip, src_ip)
                        )
                        for token, reason in _LDAP_RISKY_TOKENS.items():
                            if token in value_lower:
                                ldap_risky_query_hits[
                                    (pair_key[0], pair_key[1], reason)
                                ] += 1
                    for pattern in _CRED_USER_PATTERNS:
                        match = pattern.search(value)
                        if match:
                            user_val = _clean_identity_token(match.group(3))
                            if _is_plausible_domain_user(user_val):
                                loop_users[user_val] += 1
                    for pattern in _CRED_PASS_PATTERNS:
                        match = pattern.search(value)
                        if match:
                            field_name = _clean_identity_token(
                                match.group(1) or "password"
                            ).lower()
                            raw_value = _clean_identity_token(match.group(3))
                            if not raw_value:
                                continue
                            credential_value = f"{field_name}={raw_value}"
                            if _is_plausible_credential_string(credential_value):
                                credentials[credential_value] += 1

        if UDP is not None and pkt.haslayer(UDP):  # type: ignore[truthy-bool]
            udp_layer = pkt[UDP]  # type: ignore[index]
            sport = int(getattr(udp_layer, "sport", 0) or 0)
            dport = int(getattr(udp_layer, "dport", 0) or 0)
            payload = bytes(getattr(udp_layer, "payload", b""))
            if dport in DOMAIN_PORTS or sport in DOMAIN_PORTS:
                if dport in DOMAIN_PORTS:
                    server_ip = dst_ip
                    client_ip = src_ip
                    server_port = dport
                else:
                    server_ip = src_ip
                    client_ip = dst_ip
                    server_port = sport

                service_name = _port_to_domain_service(server_port)
                servers[server_ip] += 1
                clients[client_ip] += 1
                service_counts[f"UDP/{server_port}"] += 1
                convos[(client_ip, server_ip, server_port, "UDP")] += 1
                server_service_hits[server_ip][service_name] += 1
                src_service_hits[client_ip][service_name] += 1
                pair_ports[(client_ip, server_ip)].add(server_port)
                pair_packets[(client_ip, server_ip)] += 1
                if payload and sport in DOMAIN_PORTS:
                    served_services[src_ip].add(_port_to_domain_service(sport))
                if server_port in KERBEROS_PORTS:
                    kerberos_targets_by_src[client_ip].add(server_ip)
                    for msg_type in _extract_kerberos_message_types(payload, tcp=False):
                        kerberos_msgtype_by_src[client_ip][msg_type] += 1
                    ticket = _issued_ticket(payload) if sport in KERBEROS_PORTS else None
                    if ticket is not None:
                        kerberos_etypes_by_src[client_ip][ticket[0]] += 1
                        if ticket[1] and not ticket[1].lower().startswith("krbtgt"):
                            kerberos_service_tickets[client_ip].add(ticket[1])

    dns_summary = _busy(
        "DNS", analyze_dns, path, show_status=False, packets=packets, meta=meta
    )
    netbios_summary = _busy("NetBIOS", analyze_netbios, path, show_status=False)
    ntlm_summary = _busy("NTLM", analyze_ntlm, path, show_status=False)
    # DRSUAPI sessions on any port (the replication endpoint is a dynamic
    # port, so the 135/593/445 scan below never sees it), including those
    # identified from their opnums when the bind is not in the capture.
    try:
        rpc_summary = _busy("RPC", analyze_rpc, path, show_status=False)
    except Exception as exc:  # noqa: BLE001 - one helper must not sink the report
        rpc_summary = None
        errors.append(f"RPC helper failed: {exc}")
    files_summary = _busy("Files", analyze_files, path, show_status=False)

    # The AD domain from what names it: DC-locator lookups (and the LDAP
    # naming contexts searched, above). Every DNS query's base domain is the
    # DNS report's, and here only -v context.
    dns_domains = Counter()
    for qname, count in dns_summary.qname_counts.items():
        qname_lower = qname.lower().strip(".")
        located = _dc_locator_domain(qname_lower)
        if located:
            ad_domains[located] += count
            ad_domain_sources[located].add("DC-locator DNS")
        if any(qname_lower.endswith(suffix) for suffix in _DOMAIN_SKIP_SUFFIXES):
            continue
        base = _base_domain(qname_lower)
        if base:
            dns_domains[base] += count

    dc_hosts = Counter()
    host_labels_by_ip: Dict[str, str] = {}
    for ip, host in netbios_summary.hosts.items():
        if host.is_domain_controller:
            dc_hosts[ip] += 1
        primary = _extract_primary_host_label(host)
        if primary:
            host_labels_by_ip[str(ip)] = primary

    # Passive domain/DC discovery from Browser (MS-BRWS) announcements — the
    # announced workgroup/domain name, the DC/BDC/master-browser roster, and
    # per-host server roles. Present even when there is no Kerberos/LDAP.
    netbios_domains: Counter = Counter()
    browser_roles: Dict[str, List[str]] = {}
    try:
        _nb_intel = collect_netbios_host_intel(netbios_summary)
    except Exception:
        _nb_intel = {}
    for _bip, _facts in _nb_intel.items():
        if _facts.get("is_dc"):
            dc_hosts[str(_bip)] += 1
        _hn = str(_facts.get("hostname", "") or "").strip()
        if _hn:
            host_labels_by_ip.setdefault(str(_bip), _hn)
        _roles = [str(r) for r in _facts.get("roles", []) or []]
        if _roles:
            browser_roles[str(_bip)] = _roles
    for _dom, _cnt in getattr(netbios_summary, "browser_domains", Counter()).items():
        if _dom:
            netbios_domains[str(_dom)] += int(_cnt)

    users = Counter(
        {
            name: int(count)
            for name, count in Counter(ntlm_summary.raw_users).items()
            if _is_plausible_domain_user(name)
        }
    )
    computer_names = Counter(
        {
            name: int(count)
            for name, count in Counter(ntlm_summary.raw_workstations).items()
            if _is_plausible_computer_name(name)
        }
    )

    # Names a host claimed -- registered, answered for, listed in a node
    # status reply -- and NETLOGON's querying computer. A name a host only
    # looked up is not a computer (Chromium's three random intranet-redirect
    # probes were listed as three).
    for _host in (getattr(netbios_summary, "hosts", None) or {}).values():
        for _nm in getattr(_host, "names", None) or []:
            if int(getattr(_nm, "suffix", -1)) not in (0x00, 0x20):
                continue
            if str(getattr(_nm, "scope", "") or "").upper() == "GROUP":
                continue
            if _is_plausible_computer_name(str(_nm.name)):
                computer_names[_clean_identity_token(str(_nm.name))] += 1
    for _logon in getattr(netbios_summary, "logon_requests", None) or []:
        _computer = str((_logon or {}).get("computer", "") or "")
        if _computer and _is_plausible_computer_name(_computer):
            computer_names[_clean_identity_token(_computer)] += 1
    for _bip, _facts in _nb_intel.items():
        _hn = str(_facts.get("hostname", "") or "").strip()
        if _hn and _is_plausible_computer_name(_hn):
            computer_names[_clean_identity_token(_hn)] += 1

    response_codes = Counter()
    response_codes.update(netbios_summary.response_codes)
    response_codes.update(ntlm_summary.status_codes)

    request_counts = Counter()
    request_counts.update(netbios_summary.request_counts)
    request_counts.update(ntlm_summary.request_counts)

    files = [art.filename for art in files_summary.artifacts]

    users.update(loop_users)  # the packet pass's users (it ran first), in its order

    duration = 0.0
    if first_seen is not None and last_seen is not None:
        duration = max(0.0, last_seen - first_seen)

    conversations = [
        DomainConversation(src, dst, port, proto, count)
        for (src, dst, port, proto), count in convos.items()
    ]
    conversations.sort(key=lambda c: c.packets, reverse=True)

    if ntlm_summary.anomalies:
        anomalies.extend([a.title for a in ntlm_summary.anomalies])
    if netbios_summary.anomalies:
        anomalies.extend([a.type for a in netbios_summary.anomalies])

    if dc_hosts:
        detections.append(
            {
                "severity": "info",
                "summary": "Domain Controllers observed",
                "details": ", ".join(dc_hosts.keys()),
                "source": "Domain",
            }
        )
    if users:
        detections.append(
            {
                "severity": "info",
                "summary": "Domain users observed",
                "details": ", ".join([u for u, _ in users.most_common(10)]),
                "source": "Domain",
            }
        )
    if credentials:
        detections.append(
            {
                "severity": "warning",
                "summary": "Potential credentials observed",
                "details": ", ".join([c for c, _ in credentials.most_common(5)]),
                "source": "Domain",
            }
        )

    deterministic_checks: Dict[str, List[str]] = {
        "dc_role_consistency": [],
        "kerberos_ticket_abuse": [],
        "dcsync_replication_activity": [],
        "ldap_bind_risk": [],
        "ntlm_downgrade_or_relay_exposure": [],
        "auth_sequence_plausibility": [],
        "name_resolution_poisoning_context": [],
        "privileged_account_spread": [],
        "public_domain_service_exposure": [],
        "adcs_or_certificate_abuse_context": [],
        "credential_material_in_domain_flows": [],
        "ot_identity_attack_surface_overlap": [],
        "dcsync_fingerprint_evidence": [],
        "kerberos_roast_or_cipher_risk": [],
        "ldap_directory_abuse_context": [],
        "relay_coercion_chain_context": [],
        "identity_attack_path_correlation": [],
        "baseline_service_deviation": [],
    }
    dc_role_drift: List[Dict[str, object]] = []
    kerberos_abuse_profiles: List[Dict[str, object]] = []
    dcsync_signals: List[Dict[str, object]] = []
    ldap_bind_risks: List[Dict[str, object]] = []
    ntlm_relay_signals: List[str] = []
    sequence_violations: List[Dict[str, object]] = []
    host_attack_paths: List[Dict[str, object]] = []
    incident_clusters: List[Dict[str, object]] = []
    campaign_indicators: List[Dict[str, object]] = []
    benign_context: List[str] = []
    baseline_anomalies: List[Dict[str, object]] = []

    # A domain controller, on the wire, is a host that answers both as a KDC
    # and as the directory. The NetBIOS roster names only the DCs that
    # announce themselves; one that did not was reported as "role drift".
    dc_evidence: Dict[str, List[str]] = defaultdict(list)
    for _ip in list(dc_hosts):
        dc_evidence[_ip].append("NetBIOS")
    for server_ip, served in served_services.items():
        if "Kerberos" in served and "LDAP" in served:
            dc_hosts[server_ip] += 1
            dc_evidence[server_ip].append("answers Kerberos + LDAP")
    dc_set = set(dc_hosts.keys())

    # Drift is a host answering as a DC that announced itself without a DC
    # role (a rogue DC or DCShadow, T1207).
    for server_ip in sorted(dc_set):
        roles = browser_roles.get(server_ip) or []
        served = served_services.get(server_ip) or set()
        if roles and "Kerberos" in served and not any("Domain Controller" in str(r) for r in roles):
            dc_role_drift.append(
                {"server": server_ip, "answers": sorted(served), "announced": ", ".join(roles)}
            )
            deterministic_checks["dc_role_consistency"].append(
                f"{server_ip} answers as a KDC and directory but announces itself as {', '.join(roles)}"
            )

    # Names for the DCs: NetBIOS, else the name DNS resolved to the address.
    dc_names: Dict[str, str] = {}
    for _ip in dc_set:
        if host_labels_by_ip.get(_ip):
            dc_names[_ip] = host_labels_by_ip[_ip]
    for _qname, _answers in sorted((getattr(dns_summary, "answers_by_qname", None) or {}).items()):
        if str(_qname).startswith("_"):
            continue
        for _ip in dc_set:
            if _ip not in dc_names and _ip in (_answers or ()):
                dc_names[_ip] = str(_qname).strip(".")
    dc_inventory: List[Dict[str, object]] = []
    for _ip in sorted(dc_set, key=lambda i: (-int(servers.get(i, 0)), i)):
        dc_inventory.append({
            "ip": _ip,
            "name": dc_names.get(_ip, ""),
            "answers": sorted(served_services.get(_ip) or ()),
            "clients": len({c for (c, srv) in pair_packets if srv == _ip}),
            "evidence": dc_evidence.get(_ip, []),
        })

    for src_ip, svc_counter in src_service_hits.items():
        kerberos_hits = int(svc_counter.get("Kerberos", 0))
        target_count = len(kerberos_targets_by_src.get(src_ip, set()))
        if kerberos_hits >= 20 and target_count >= 3:
            profile = {
                "src": src_ip,
                "kerberos_requests": kerberos_hits,
                "target_dcs": target_count,
                "targets": sorted(kerberos_targets_by_src.get(src_ip, set())),
            }
            kerberos_abuse_profiles.append(profile)
            deterministic_checks["kerberos_ticket_abuse"].append(
                f"{src_ip} generated {kerberos_hits} Kerberos requests across {target_count} targets"
            )

    # DCSync is DRSGetNCChanges called by a host that is not a DC: the RPC
    # analyzer reads the opnum, on whatever port DRSUAPI was bound. (A client
    # using RPC, SMB and LDAP against its DC -- the old signal -- is every
    # domain member.)
    for _session in getattr(rpc_summary, "dcsync_sessions", None) or []:
        if not _session.get("replication") or str(_session.get("client")) in dc_set:
            continue
        dcsync_signals.append({
            "src": _session.get("client"),
            "dc": _session.get("server"),
            "port": _session.get("server_port"),
            "call": "DRSGetNCChanges",
        })
        deterministic_checks["dcsync_replication_activity"].append(
            f"{_session.get('client')} called DRSGetNCChanges on {_session.get('server')}:{_session.get('server_port')}"
        )

    for (src_ip, dst_ip), token_counts in dcsync_fingerprint_hits.items():
        if dst_ip not in dc_set:
            continue
        if src_ip in dc_set:
            continue
        evidence = [
            f"{name}={int(count)}"
            for name, count in token_counts.items()
            if int(count) > 0
        ]
        if not evidence:
            continue
        packet_refs = sorted(set(dcsync_fingerprint_packets.get((src_ip, dst_ip), [])))[
            :5
        ]
        if not int(token_counts.get("drsgetncchanges", 0)):
            # The DRSUAPI interface named without the replication call: name
            # translation (DsCrackNames) and endpoint-mapper lookups, which
            # every domain member makes.
            benign_context.append(
                f"{src_ip}->{dst_ip} named DRSUAPI ({', '.join(evidence)}) without DRSGetNCChanges: "
                "DsCrackNames and endpoint-mapper lookups are routine"
            )
            continue
        deterministic_checks["dcsync_fingerprint_evidence"].append(
            f"{src_ip}->{dst_ip} fingerprints [{', '.join(evidence)}] packets={','.join(str(v) for v in packet_refs) or '-'}"
        )

    # A bind risks something on the wire when it carries a password in the
    # clear: a simple bind, or SASL PLAIN. Windows binds with GSS-SPNEGO, the
    # account inside a Kerberos or NTLM token; LDAP on 389 is not "cleartext"
    # for that.
    for (src_ip, dst_ip, auth, identity, has_password), count in sorted(
        ldap_bind_records.items(), key=lambda kv: (-kv[1], kv[0])
    ):
        if not has_password:
            continue
        kind = "simple bind" if auth == "simple" else f"{auth} bind"
        ldap_bind_risks.append(
            {"src": src_ip, "dst": dst_ip, "bind": f"{kind}, password in the clear",
             "account": identity or "-", "binds": int(count)}
        )
        deterministic_checks["ldap_bind_risk"].append(
            f"{src_ip}->{dst_ip} {kind} with a cleartext password as {identity or '-'} x{int(count)}"
        )
    for (src_ip, dst_ip, reason), count in ldap_risky_query_hits.most_common(12):
        deterministic_checks["ldap_directory_abuse_context"].append(
            f"{src_ip}->{dst_ip} {reason} hits={int(count)}"
        )

    ntlm_versions = getattr(ntlm_summary, "versions", Counter())
    ntlm_v1_hits = int(ntlm_versions.get("NTLMv1", 0)) + int(ntlm_versions.get("v1", 0))
    if ntlm_v1_hits > 0:
        msg = f"NTLMv1 authentication observed ({ntlm_v1_hits})"
        ntlm_relay_signals.append(msg)
        deterministic_checks["ntlm_downgrade_or_relay_exposure"].append(msg)
    for item in getattr(ntlm_summary, "anomalies", []):
        title = str(getattr(item, "title", "") or "")
        if "Anonymous NTLM" in title or "NTLMv1" in title:
            evidence = f"{title}: {str(getattr(item, 'description', '') or '')}"
            ntlm_relay_signals.append(evidence)
            deterministic_checks["ntlm_downgrade_or_relay_exposure"].append(evidence)

    for src_ip, msg_counter in kerberos_msgtype_by_src.items():
        as_req = int(msg_counter.get("AS-REQ", 0))
        tgs_req = int(msg_counter.get("TGS-REQ", 0))
        tgs_rep = int(msg_counter.get("TGS-REP", 0))
        if as_req >= 10 and tgs_req >= 25 and tgs_req >= max(1, (as_req * 2)):
            deterministic_checks["kerberos_roast_or_cipher_risk"].append(
                f"{src_ip} produced elevated Kerberos ticket-request ratio AS-REQ={as_req} TGS-REQ={tgs_req}"
            )
        if tgs_req >= 20 and tgs_rep == 0:
            deterministic_checks["kerberos_roast_or_cipher_risk"].append(
                f"{src_ip} generated many TGS-REQ without visible TGS-REP responses (req={tgs_req})"
            )
    # The tickets the KDC issued (each reply's ticket etype), not the ciphers
    # a request offered: every Windows client still lists RC4.
    for src_ip, et_counter in kerberos_etypes_by_src.items():
        rc4 = int(et_counter.get("RC4-HMAC", 0))
        aes = int(et_counter.get("AES128", 0)) + int(et_counter.get("AES256", 0))
        if rc4 >= 5 and rc4 > aes:
            deterministic_checks["kerberos_roast_or_cipher_risk"].append(
                f"{src_ip} was issued {rc4} RC4 tickets ({aes} AES): crackable offline"
            )
        des = sorted(k for k, v in et_counter.items() if v and k.startswith("DES"))
        if des:
            deterministic_checks["kerberos_roast_or_cipher_risk"].append(
                f"{src_ip} was issued DES tickets ({', '.join(des)}): an account allows DES"
            )
    for src_ip, services in kerberos_service_tickets.items():
        if len(services) >= 15:
            deterministic_checks["kerberos_roast_or_cipher_risk"].append(
                f"{src_ip} was issued tickets for {len(services)} services (TGS burst): "
                + ", ".join(sorted(services)[:3]) + " ..."
            )

    ntlm_src_counts = getattr(ntlm_summary, "src_counts", Counter())
    for src_ip, svc_counter in src_service_hits.items():
        lateral_hits = int(svc_counter.get("SMB", 0)) + int(svc_counter.get("RPC", 0))
        auth_signal = int(svc_counter.get("Kerberos", 0)) + int(
            ntlm_src_counts.get(src_ip, 0)
        )
        if lateral_hits >= 15 and auth_signal == 0:
            violation = {
                "src": src_ip,
                "lateral_hits": lateral_hits,
                "auth_signals": auth_signal,
                "reason": "SMB/RPC activity without clear auth precursor",
            }
            sequence_violations.append(violation)
            deterministic_checks["auth_sequence_plausibility"].append(
                f"{src_ip} produced SMB/RPC activity ({lateral_hits}) without visible auth precursor"
            )

    high_risk_nbns = [
        a
        for a in getattr(netbios_summary, "anomalies", [])
        if str(getattr(a, "severity", "")).upper() in {"HIGH", "CRITICAL"}
    ]
    if high_risk_nbns:
        for item in high_risk_nbns[:8]:
            deterministic_checks["name_resolution_poisoning_context"].append(
                f"{item.type} {item.src_ip}->{item.dst_ip}: {item.details}"
            )

    nbns_sources = {
        str(getattr(a, "src_ip", "") or "")
        for a in high_risk_nbns
        if str(getattr(a, "src_ip", "") or "")
    }
    for src_ip in sorted(nbns_sources):
        svc_counter = src_service_hits.get(src_ip, Counter())
        ntlm_hits = int(ntlm_src_counts.get(src_ip, 0))
        smb_rpc_hits = int(svc_counter.get("SMB", 0)) + int(svc_counter.get("RPC", 0))
        relay_hints = int(relay_chain_hints_by_src.get(src_ip, 0))
        if ntlm_hits > 0 and smb_rpc_hits > 0:
            deterministic_checks["relay_coercion_chain_context"].append(
                f"{src_ip} poisoning context + NTLM({ntlm_hits}) + SMB/RPC({smb_rpc_hits}) suggests relay/coercion chain"
            )
        if relay_hints > 0:
            deterministic_checks["relay_coercion_chain_context"].append(
                f"{src_ip} contains relay/coercion lexical hints in payload strings hits={relay_hints}"
            )

    user_to_hosts: Dict[str, set[str]] = defaultdict(set)
    for sess in getattr(ntlm_summary, "sessions", []):
        username = str(getattr(sess, "username", "") or "").strip()
        src_ip = str(getattr(sess, "src_ip", "") or "").strip()
        if username and src_ip and _is_plausible_domain_user(username):
            user_to_hosts[username].add(src_ip)
    for username, hosts in user_to_hosts.items():
        if len(hosts) >= 3:
            deterministic_checks["privileged_account_spread"].append(
                f"Account {username} used from {len(hosts)} hosts ({', '.join(sorted(hosts)[:6])})"
            )

    for service_name in ("Kerberos", "LDAP", "SMB", "RPC", "DNS"):
        sample = [
            int(counter.get(service_name, 0))
            for counter in src_service_hits.values()
            if int(counter.get(service_name, 0)) > 0
        ]
        if len(sample) < 3:
            continue
        avg = float(sum(sample) / len(sample))
        variance = float(sum((value - avg) ** 2 for value in sample) / len(sample))
        stdev = math.sqrt(variance)
        if stdev <= 0:
            continue
        for src_ip, counter in src_service_hits.items():
            value = int(counter.get(service_name, 0))
            if value <= 0:
                continue
            zscore = (value - avg) / stdev
            if zscore >= 2.5:
                baseline_anomalies.append(
                    {
                        "src": src_ip,
                        "service": service_name,
                        "count": value,
                        "avg": avg,
                        "stdev": stdev,
                        "zscore": zscore,
                    }
                )
                deterministic_checks["baseline_service_deviation"].append(
                    f"{src_ip} {service_name} volume={value} deviates from peer baseline (avg={avg:.1f}, z={zscore:.2f})"
                )

    # Only the domain-CONTROL protocols (Kerberos/LDAP/SMB/RPC) reaching a
    # public address are an exposure. DNS is in DOMAIN_PORTS because DC-hosted
    # resolvers matter for the service mix, but a query to 8.8.8.8 or 1.1.1.1
    # is ordinary internet recursion, and flagging every external resolver as
    # "domain-control protocol surface" made the HIGH detection fire on
    # nearly every enterprise capture.
    for server_ip, count in servers.items():
        server_text = str(server_ip)
        if not is_public_ip(server_text):
            continue
        control_services = [
            name
            for name in ("Kerberos", "LDAP", "SMB", "RPC")
            if int(server_service_hits.get(server_ip, Counter()).get(name, 0)) > 0
        ]
        if not control_services:
            continue
        deterministic_checks["public_domain_service_exposure"].append(
            f"Public domain-service endpoint observed server={server_text} "
            f"services={','.join(control_services)} packets={int(count)}"
        )

    for (src_ip, dst_ip), count in adcs_web_hits.most_common(10):
        deterministic_checks["adcs_or_certificate_abuse_context"].append(
            f"{src_ip} -> {dst_ip} AD CS web enrollment (/certsrv/) x{int(count)}: "
            "it accepts NTLM, the ESC8 relay target"
        )
    for src_ip, count in adcs_hits.most_common(10):
        deterministic_checks["adcs_or_certificate_abuse_context"].append(
            f"{src_ip} traffic names Certipy x{int(count)}"
        )
    for src_ip, count in ot_identity_overlap_hits.most_common(10):
        deterministic_checks["ot_identity_attack_surface_overlap"].append(
            f"OT/ICS context mixed with identity/domain strings from {src_ip} hits={int(count)}"
        )
    for cred, count in credentials.most_common(12):
        deterministic_checks["credential_material_in_domain_flows"].append(
            f"Credential-like material observed count={int(count)} sample={cred[:96]}"
        )

    host_accounts: Dict[str, set[str]] = defaultdict(set)
    for account, hosts in user_to_hosts.items():
        for host in hosts:
            host_accounts[host].add(account)

    indicators_by_src: Dict[str, List[str]] = defaultdict(list)
    targets_by_src: Dict[str, set[str]] = defaultdict(set)
    for item in kerberos_abuse_profiles:
        src_ip = str(item.get("src", ""))
        indicators_by_src[src_ip].append(
            "Kerberos ticketing burst across multiple targets"
        )
        for target in item.get("targets", []):
            targets_by_src[src_ip].add(str(target))
    for item in dcsync_signals:
        src_ip = str(item.get("src", ""))
        indicators_by_src[src_ip].append("Replication-like RPC+SMB+LDAP sequence to DC")
        targets_by_src[src_ip].add(str(item.get("dc", "")))
    for item in sequence_violations:
        src_ip = str(item.get("src", ""))
        indicators_by_src[src_ip].append(
            str(item.get("reason", "Sequence plausibility issue"))
        )

    for src_ip, indicators in indicators_by_src.items():
        unique_indicators = list(dict.fromkeys([v for v in indicators if v]))
        if not unique_indicators:
            continue
        confidence = "high" if len(unique_indicators) >= 2 else "medium"
        services = src_service_hits.get(src_ip, Counter())
        service_path = [
            name
            for name in ("Kerberos", "LDAP", "SMB", "RPC", "DNS")
            if int(services.get(name, 0)) > 0
        ]
        account_values = sorted(host_accounts.get(src_ip, set()))
        first_pkt = int(src_first_packet.get(src_ip, 0))
        target_rows = sorted(targets_by_src.get(src_ip, set()))
        labeled_targets = []
        for target in target_rows:
            label_value = host_labels_by_ip.get(str(target), "")
            if label_value:
                labeled_targets.append(f"{target}({label_value})")
            else:
                labeled_targets.append(str(target))
        host_attack_paths.append(
            {
                "host": src_ip,
                "steps": unique_indicators,
                "targets": labeled_targets,
                "accounts": account_values,
                "service_path": service_path,
                "first_packet": first_pkt,
                "confidence": confidence,
            }
        )
        deterministic_checks["identity_attack_path_correlation"].append(
            f"{src_ip} path services={','.join(service_path) or '-'} accounts={','.join(account_values[:3]) or '-'} "
            f"targets={','.join(target_rows[:3]) or '-'} first_packet={first_pkt}"
        )
        incident_clusters.append(
            {
                "cluster": f"cluster-{src_ip}",
                "host": src_ip,
                "indicators": unique_indicators,
                "target_count": len(targets_by_src.get(src_ip, set())),
                "confidence": confidence,
            }
        )

    shared_dc_sources: Dict[str, set[str]] = defaultdict(set)
    for signal in dcsync_signals:
        shared_dc_sources[str(signal.get("dc", ""))].add(str(signal.get("src", "")))
    for dc_ip, source_hosts in shared_dc_sources.items():
        if len(source_hosts) >= 2:
            campaign_indicators.append(
                {
                    "indicator": "Shared DC target for replication-like behavior",
                    "value": dc_ip,
                    "hosts": sorted(source_hosts),
                }
            )

    for username, hosts in user_to_hosts.items():
        if len(hosts) >= 2:
            campaign_indicators.append(
                {
                    "indicator": "Shared account across hosts",
                    "value": username,
                    "hosts": sorted(hosts),
                }
            )

    relay_sources: Dict[str, set[str]] = defaultdict(set)
    for evidence in deterministic_checks["relay_coercion_chain_context"]:
        match = re.match(r"^(\S+)", str(evidence))
        if not match:
            continue
        src_ip = match.group(1)
        for target in targets_by_src.get(src_ip, set()):
            relay_sources[src_ip].add(str(target))
    for src_ip, targets in relay_sources.items():
        campaign_indicators.append(
            {
                "indicator": "Potential relay/coercion campaign path",
                "value": src_ip,
                "hosts": sorted(targets),
            }
        )

    if baseline_anomalies:
        for item in baseline_anomalies[:10]:
            campaign_indicators.append(
                {
                    "indicator": "Service baseline outlier",
                    "value": f"{item.get('src', '-')}/{item.get('service', '-')}",
                    "hosts": [str(item.get("src", "-"))],
                }
            )

    if not deterministic_checks["dc_role_consistency"]:
        benign_context.append(
            "No strong DC role drift signal based on observed service mix"
        )
    if not deterministic_checks["auth_sequence_plausibility"]:
        benign_context.append(
            "No major domain auth sequence plausibility violations detected"
        )
    if not deterministic_checks["baseline_service_deviation"]:
        benign_context.append(
            "No material per-service baseline deviation detected among active domain clients"
        )

    if deterministic_checks["kerberos_ticket_abuse"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Kerberos ticket abuse indicators",
                "details": "; ".join(deterministic_checks["kerberos_ticket_abuse"][:3]),
                "source": "Domain",
            }
        )
    if deterministic_checks["ntlm_downgrade_or_relay_exposure"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "NTLM downgrade/relay exposure",
                "details": "; ".join(
                    deterministic_checks["ntlm_downgrade_or_relay_exposure"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["public_domain_service_exposure"]:
        detections.append(
            {
                "severity": "high",
                "summary": "Public exposure of domain-control protocol surface",
                "details": "; ".join(
                    deterministic_checks["public_domain_service_exposure"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["adcs_or_certificate_abuse_context"]:
        detections.append(
            {
                "severity": "warning",
                "mitre": "T1649",
                "summary": "AD CS web enrollment or certificate-abuse tooling",
                "details": "; ".join(
                    deterministic_checks["adcs_or_certificate_abuse_context"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["credential_material_in_domain_flows"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Credential material observed in domain traffic flows",
                "details": "; ".join(
                    deterministic_checks["credential_material_in_domain_flows"][:3]
                ),
                "source": "Domain",
            }
        )
    dcsync_sessions = [d for d in (getattr(rpc_summary, "dcsync_sessions", None) or []) if d.get("replication")]
    rogue = [d for d in dcsync_sessions if str(d.get("client")) not in dc_set]
    for d in dcsync_sessions:
        if str(d.get("client")) in dc_set:
            benign_context.append(f"DRSUAPI replication {d['client']} -> {d['server']} is between domain controllers")
    if rogue:
        flows = ", ".join(f"{d['client']} -> {d['server']}:{d['server_port']}" for d in rogue[:5])
        inferred = sum(1 for d in rogue if d.get("inferred"))
        detections.append(
            {
                "severity": "high",
                "summary": "DCSync from a non-DC host (DRSGetNCChanges)",
                "details": (
                    f"{flows}"
                    + (f"; {inferred} identified from the DRSUAPI opnum sequence (bind not captured)" if inferred else "")
                    + ". Domain-controller replication from a workstation or server is credential theft "
                    "(secretsdump, mimikatz lsadump::dcsync): reset krbtgt and the replicated accounts."
                ),
                "source": "Domain",
                "mitre": "T1003.006",
                "src": rogue[0]["client"],
                "dst": rogue[0]["server"],
                "ts": rogue[0].get("first_seen"),
            }
        )
    if deterministic_checks["dcsync_fingerprint_evidence"] and not rogue:
        detections.append(
            {
                "severity": "high",
                "summary": "DCSync RPC fingerprint evidence observed",
                "details": "; ".join(
                    deterministic_checks["dcsync_fingerprint_evidence"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["kerberos_roast_or_cipher_risk"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Weak Kerberos tickets issued or a TGS burst",
                "details": "; ".join(
                    deterministic_checks["kerberos_roast_or_cipher_risk"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["relay_coercion_chain_context"]:
        detections.append(
            {
                "severity": "high",
                "summary": "Relay/coercion chain context observed",
                "details": "; ".join(
                    deterministic_checks["relay_coercion_chain_context"][:3]
                ),
                "source": "Domain",
            }
        )
    if deterministic_checks["baseline_service_deviation"]:
        detections.append(
            {
                "severity": "warning",
                "summary": "Domain client baseline deviation observed",
                "details": "; ".join(
                    deterministic_checks["baseline_service_deviation"][:3]
                ),
                "source": "Domain",
            }
        )

    return DomainAnalysis(
        path=path,
        duration=duration,
        first_seen=first_seen,
        last_seen=last_seen,
        total_packets=total_packets,
        domains=Counter({d: c for d, c in ad_domains.items()
                         if "LDAP naming context" in ad_domain_sources.get(d, ())})
        or ad_domains,
        dns_domains=dns_domains,
        domain_sources={d: sorted(src) for d, src in ad_domain_sources.items()},
        dc_inventory=dc_inventory,
        dc_hosts=dc_hosts,
        servers=servers,
        clients=clients,
        service_counts=service_counts,
        response_codes=response_codes,
        request_counts=request_counts,
        urls=urls,
        user_agents=user_agents,
        users=users,
        credentials=credentials,
        computer_names=computer_names,
        files=files,
        conversations=conversations,
        anomalies=anomalies,
        detections=detections,
        errors=errors,
        deterministic_checks=deterministic_checks,
        dc_role_drift=dc_role_drift,
        kerberos_abuse_profiles=kerberos_abuse_profiles,
        dcsync_signals=dcsync_signals,
        ldap_bind_risks=ldap_bind_risks,
        ntlm_relay_signals=ntlm_relay_signals,
        sequence_violations=sequence_violations,
        host_attack_paths=host_attack_paths,
        incident_clusters=incident_clusters,
        campaign_indicators=campaign_indicators,
        baseline_anomalies=baseline_anomalies,
        benign_context=benign_context,
        netbios_domains=netbios_domains,
        browser_roles=browser_roles,
    )
