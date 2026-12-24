from __future__ import annotations


import ipaddress
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .device_detection import device_fingerprints_from_text
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .textscan import SuffixedRun
from .utils import (
    extract_packet_endpoints,
    is_public_ip,
    memoize_analysis,
    safe_float,
    shannon_entropy,
)

try:
    from scapy.layers.dhcp import BOOTP, DHCP  # type: ignore
    from scapy.layers.inet import UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:
    UDP = IPv6 = Ether = DHCP = BOOTP = Raw = None


_FILENAME_RE = SuffixedRun(
    r"[\w\-.()\[\] ]+",
    r"\.(?:exe|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|txt|bat|ps1|jpg|jpeg|png|gif|iso|img|tar|gz|7z|rar)",
    re.IGNORECASE,
)
_PRINTABLE_RUN_RE = re.compile(r"[ -~]{6,}")
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_ZERO_MAC = "00:00:00:00:00:00"
# Per-packet evidence lists are capped at insertion; the report shows at most
# this many anyway, and a NAK storm used to buffer one dict per packet.
_MAX_TRANSACTION_VIOLATIONS = 120
_MAX_CHECK_LINES = 50

_BENIGN_DHCP_IDENTITY_TOKENS = (
    "msft",
    "android",
    "iphone",
    "ios",
    "linux",
    "ubuntu",
    "debian",
    "fedora",
    "windows",
    "apple",
    "chromebook",
    "vmware",
    "virtualbox",
    "pxeclient",
)

_DHCP_MESSAGE_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}

_DHCP6_MESSAGE_TYPES = {
    1: "SOLICITv6",
    2: "ADVERTISEv6",
    3: "REQUESTv6",
    4: "CONFIRMv6",
    5: "RENEWv6",
    6: "REBINDv6",
    7: "REPLYv6",
    8: "RELEASEv6",
    9: "DECLINEv6",
    10: "RECONFIGUREv6",
    11: "INFO-REQUESTv6",
    12: "RELAY-FORWv6",
    13: "RELAY-REPLv6",
}

_SERVER_MSG_TYPES = {"OFFER", "ACK", "NAK"}
_CLIENT_MSG_TYPES = {"DISCOVER", "REQUEST", "DECLINE", "RELEASE", "INFORM"}

_SERVER_MSG_TYPES.update({"ADVERTISEv6", "REPLYv6", "RECONFIGUREv6", "RELAY-REPLv6"})
_CLIENT_MSG_TYPES.update(
    {
        "SOLICITv6",
        "REQUESTv6",
        "CONFIRMv6",
        "RENEWv6",
        "REBINDv6",
        "RELEASEv6",
        "DECLINEv6",
        "INFO-REQUESTv6",
        "RELAY-FORWv6",
    }
)
# The UDP ports the packet loop looks at (DHCP, then DHCPv6): a lite record
# with neither port on either side is never dissected.
_LITE_DHCP_PORTS = frozenset((67, 68, 546, 547))


@dataclass
class DhcpConversation:
    src_ip: str
    dst_ip: str
    src_mac: str
    dst_mac: str
    src_port: int
    dst_port: int
    message_type: str
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DhcpSession:
    client_mac: str
    client_ip: str
    server_ip: str
    requests: int = 0
    offers: int = 0
    acks: int = 0
    naks: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DhcpHostLease:
    client_mac: str
    client_ip: str
    hostname: str = "-"
    server: str = "-"
    lease_seconds: Optional[int] = None
    lease_start: Optional[float] = None
    lease_end_estimate: Optional[float] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    message_count: int = 0


@dataclass
class DhcpArtifact:
    kind: str
    detail: str
    src: str
    dst: str
    ts: float


@dataclass
class DhcpAnomaly:
    severity: str
    title: str
    description: str
    src: str
    dst: str
    ts: float


@dataclass
class DhcpSummary:
    path: Path
    duration: float = 0.0
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None
    total_packets: int = 0
    dhcp_packets: int = 0
    conversations: list[DhcpConversation] = field(default_factory=list)
    sessions: list[DhcpSession] = field(default_factory=list)
    host_leases: list[DhcpHostLease] = field(default_factory=list)
    message_types: Counter[str] = field(default_factory=Counter)
    src_ips: Counter[str] = field(default_factory=Counter)
    dst_ips: Counter[str] = field(default_factory=Counter)
    src_macs: Counter[str] = field(default_factory=Counter)
    dst_macs: Counter[str] = field(default_factory=Counter)
    client_details: Counter[str] = field(default_factory=Counter)
    server_details: Counter[str] = field(default_factory=Counter)
    relay_agents: Counter[str] = field(default_factory=Counter)
    requested_ips: Counter[str] = field(default_factory=Counter)
    offered_ips: Counter[str] = field(default_factory=Counter)
    hostnames: Counter[str] = field(default_factory=Counter)
    client_hostnames_by_mac: dict[str, list[str]] = field(default_factory=dict)
    domains: Counter[str] = field(default_factory=Counter)
    vendor_classes: Counter[str] = field(default_factory=Counter)
    vendor_classes_by_mac: dict[str, Counter[str]] = field(default_factory=dict)
    vendor_classes_by_ip: dict[str, Counter[str]] = field(default_factory=dict)
    client_ids: Counter[str] = field(default_factory=Counter)
    lease_servers: Counter[str] = field(default_factory=Counter)
    lease_time_buckets: Counter[str] = field(default_factory=Counter)
    dhcp_option_counts: Counter[str] = field(default_factory=Counter)
    dhcp_option_values: dict[str, Counter[str]] = field(default_factory=dict)
    plaintext_observed: Counter[str] = field(default_factory=Counter)
    files_discovered: list[str] = field(default_factory=list)
    attacks: Counter[str] = field(default_factory=Counter)
    threat_summary: Counter[str] = field(default_factory=Counter)
    beacon_candidates: Counter[str] = field(default_factory=Counter)
    exfil_candidates: Counter[str] = field(default_factory=Counter)
    probe_sources: Counter[str] = field(default_factory=Counter)
    brute_force_sources: Counter[str] = field(default_factory=Counter)
    policy_tampering: list[dict[str, object]] = field(default_factory=list)
    transaction_violations: list[dict[str, object]] = field(default_factory=list)
    lease_conflicts: list[dict[str, object]] = field(default_factory=list)
    relay_anomalies: list[dict[str, object]] = field(default_factory=list)
    server_policy_profiles: list[dict[str, object]] = field(default_factory=list)
    client_abuse_profiles: list[dict[str, object]] = field(default_factory=list)
    timeline: list[dict[str, object]] = field(default_factory=list)
    risk_factors: Counter[str] = field(default_factory=Counter)
    deterministic_checks: dict[str, list[str]] = field(default_factory=dict)
    benign_context: list[str] = field(default_factory=list)
    artifacts: list[DhcpArtifact] = field(default_factory=list)
    anomalies: list[DhcpAnomaly] = field(default_factory=list)
    # MAC -> (fingerprint string, OS/device guess) from DHCP option 55.
    os_fingerprints: dict[str, tuple[str, str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def _decode_name(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("latin-1", errors="ignore").strip("\x00").strip()
    return str(value).strip()


def _format_mac(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) >= 6:
            raw = raw[:6]
            return ":".join(f"{b:02x}" for b in raw)
    text = _decode_name(value).lower().replace("-", ":")
    if _MAC_RE.match(text):
        return text
    return text or _ZERO_MAC


def _extract_ip_pair(pkt) -> tuple[str, str]:
    src_ip, dst_ip = extract_packet_endpoints(pkt)
    return src_ip or "0.0.0.0", dst_ip or "0.0.0.0"


def _extract_mac_pair(pkt) -> tuple[str, str]:
    ether = pkt.getlayer(Ether) if Ether is not None else None
    if ether is None:
        return _ZERO_MAC, _ZERO_MAC
    return str(ether.src), str(ether.dst)


def _extract_payload(udp_layer) -> bytes:
    """The UDP payload bytes, whether scapy left them as Raw or dissected them."""
    raw_layer = udp_layer.getlayer(Raw) if Raw is not None else None
    try:
        if raw_layer is not None:
            return bytes(raw_layer.load)
        return bytes(udp_layer.payload)
    except Exception:
        return b""


def _decode_dns_names(data: bytes) -> list[str]:
    """Decode a sequence of uncompressed DNS wire-format names (RFC 1035 §3.1).

    DHCPv6 carries the Client FQDN (option 39) and Domain Search List (option
    24) this way; reading them as text leaves the length bytes in the string.
    """
    names: list[str] = []
    labels: list[str] = []
    pos = 0
    while pos < len(data):
        length = data[pos]
        pos += 1
        if length == 0:
            if labels:
                names.append(".".join(labels))
            labels = []
            continue
        if length >= 0xC0 or pos + length > len(data):
            break  # compression pointers are not valid here; truncated otherwise
        labels.append(data[pos : pos + length].decode("latin-1", errors="ignore"))
        pos += length
    if labels:  # a name without the terminating zero label
        names.append(".".join(labels))
    return [name for name in names if name]


def _extract_payload_strings(payload: bytes) -> list[str]:
    if not payload:
        return []
    text = payload.decode("latin-1", errors="ignore")
    tokens: list[str] = []
    for token in _PRINTABLE_RUN_RE.findall(text):
        cleaned = " ".join(token.split())
        if cleaned:
            tokens.append(cleaned[:120])
    return tokens


def _extract_files(strings: list[str]) -> set[str]:
    found: set[str] = set()
    for item in strings:
        found.update(_FILENAME_RE.findall(item))
    return found


def _iter_dhcp_options(dhcp_layer: object) -> list[tuple[str, object]]:
    options = getattr(dhcp_layer, "options", None)
    if not isinstance(options, (list, tuple)):
        return []

    output: list[tuple[str, object]] = []
    for option in options:
        if not isinstance(option, tuple) or len(option) < 2:
            continue
        key = str(option[0]).strip().lower()
        if not key or key in {"end", "pad"}:
            continue
        output.append((key, option[1]))
    return output


def _message_type_name(value: object) -> str:
    if isinstance(value, str):
        text = value.strip().upper()
        return text or "UNKNOWN"
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == 1:
            code = int(raw[0])
            return _DHCP_MESSAGE_TYPES.get(code, f"TYPE_{code}")
        text = _decode_name(raw).upper()
        return text or "UNKNOWN"
    try:
        code = int(value)
    except Exception:
        return "UNKNOWN"
    return _DHCP_MESSAGE_TYPES.get(code, f"TYPE_{code}")


# DHCP option-55 (parameter request list) fingerprints. The ordered list of
# requested option codes is characteristic of the OS/stack ("DHCP fingerprint"),
# which is valuable for passive asset identification on IT and OT networks — and
# a changed fingerprint on a known MAC can indicate device spoofing or a NAC
# bypass. Exact OS attribution needs a full Fingerbank DB; these are a small set
# of high-confidence, widely-documented prefixes matched against the start of
# the request list so minor tail variations still classify.
_DHCP_FINGERPRINT_PREFIXES: tuple[tuple[tuple[int, ...], str], ...] = (
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43), "Windows (7/8/10/11)"),
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 252, 43), "Windows"),
    ((1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 121, 249, 252), "Windows"),
    ((1, 3, 6, 15, 119, 95, 252, 44, 46), "Apple macOS/iOS"),
    ((1, 121, 3, 6, 15, 119, 252, 95, 44, 46), "Apple macOS/iOS"),
    ((1, 33, 3, 6, 15, 28, 51, 58, 59), "Linux / Android (dhclient)"),
    ((1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42), "Linux (dhclient)"),
    ((1, 3, 6, 12, 15, 28, 42), "Linux / embedded"),
    ((1, 3, 6, 15, 66, 67), "Network boot / thin client (PXE)"),
    ((1, 3, 6, 12, 15, 28), "Embedded / IoT device"),
    ((1, 3, 6, 15, 42, 66, 150), "VoIP phone (Cisco/Avaya)"),
)


def _dhcp_fingerprint(param_req_list: object) -> Optional[tuple[str, str]]:
    """Build a DHCP option-55 fingerprint string and best-effort OS/device guess."""
    if not isinstance(param_req_list, (list, tuple)):
        return None
    codes: list[int] = []
    for item in param_req_list:
        try:
            codes.append(int(item))
        except Exception:
            return None
    if len(codes) < 3:
        return None
    fp = ",".join(str(c) for c in codes)
    guess = "unknown"
    for prefix, label in _DHCP_FINGERPRINT_PREFIXES:
        if tuple(codes[: len(prefix)]) == prefix:
            guess = label
            break
    return fp, guess


def _lease_bucket(seconds: int) -> str:
    if seconds <= 600:
        return "<=10m"
    if seconds <= 3600:
        return "10m-1h"
    if seconds <= 21600:
        return "1h-6h"
    if seconds <= 86400:
        return "6h-24h"
    if seconds <= 604800:
        return "1d-7d"
    return ">7d"


def _option_value_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (bytes, bytearray, str)):
        text = _decode_name(value)
        return [text] if text else []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            text = _decode_name(item)
            if text:
                out.append(text)
        return out
    text = _decode_name(value)
    return [text] if text else []


def _first_option(option_map: dict[str, object], keys: tuple[str, ...]) -> str:
    for key in keys:
        if key in option_map:
            values = _option_value_list(option_map.get(key))
            if values:
                return ",".join(values[:4])
    return ""


def _parse_dhcp6_options(payload: bytes) -> tuple[str, dict[str, object], int]:
    if not payload:
        return "UNKNOWNv6", {}, 0

    msg_type_code = int(payload[0])
    msg_type = _DHCP6_MESSAGE_TYPES.get(msg_type_code, f"TYPE{msg_type_code}v6")
    options: dict[str, object] = {}

    xid = 0
    offset = 4
    if msg_type_code in {12, 13}:  # relay-forward / relay-reply
        offset = 34 if len(payload) >= 34 else len(payload)
    elif len(payload) >= 4:
        xid = int.from_bytes(payload[1:4], "big", signed=False)

    while offset + 4 <= len(payload):
        code = int.from_bytes(payload[offset : offset + 2], "big", signed=False)
        length = int.from_bytes(payload[offset + 2 : offset + 4], "big", signed=False)
        offset += 4
        if offset + length > len(payload):
            break
        value = payload[offset : offset + length]
        offset += length

        if code == 1:  # ClientID (DUID)
            options["client_id"] = value.hex()
        elif code == 2:  # ServerID (DUID)
            options["server_id"] = value.hex()
        elif code == 23:  # DNS Recursive Name Server
            addrs: list[str] = []
            idx = 0
            while idx + 16 <= len(value):
                raw = value[idx : idx + 16]
                try:
                    addrs.append(str(ipaddress.IPv6Address(raw)))
                except Exception:
                    pass
                idx += 16
            if addrs:
                options["name_server"] = addrs
        elif code == 24:  # Domain Search List (DNS wire-format names)
            names = _decode_dns_names(value)
            if names:
                options["domain_name"] = names
        elif code == 59:  # Bootfile URL
            decoded = _decode_name(value)
            if decoded:
                options["bootfile_name"] = decoded
        elif code == 60:  # Bootfile params
            decoded = _decode_name(value)
            if decoded:
                options["bootfile_params"] = decoded
        elif code == 18:  # Interface-Id (relay)
            decoded = _decode_name(value)
            if decoded:
                options["relay_agent_information"] = decoded
        elif code == 5 and len(value) >= 16:  # IAADDR
            try:
                options["requested_addr"] = str(ipaddress.IPv6Address(value[0:16]))
            except Exception:
                pass
        elif code in {3, 4}:  # IA_NA / IA_TA contain nested IAADDR options
            nested_offset = 12 if code == 3 else 4
            while nested_offset + 4 <= len(value):
                nested_code = int.from_bytes(
                    value[nested_offset : nested_offset + 2], "big", signed=False
                )
                nested_length = int.from_bytes(
                    value[nested_offset + 2 : nested_offset + 4],
                    "big",
                    signed=False,
                )
                nested_offset += 4
                if nested_offset + nested_length > len(value):
                    break
                nested_value = value[nested_offset : nested_offset + nested_length]
                nested_offset += nested_length
                if nested_code == 5 and len(nested_value) >= 16:
                    try:
                        options["requested_addr"] = str(
                            ipaddress.IPv6Address(nested_value[:16])
                        )
                    except Exception:
                        pass
        elif code == 16:  # Vendor Class
            decoded = _decode_name(value)
            if decoded:
                options["vendor_class"] = decoded
        elif code == 15:  # User Class (was mislabelled as the hostname)
            decoded = _decode_name(value)
            if decoded:
                options["user_class"] = decoded
        elif code == 39 and len(value) >= 3:  # Flags, response codes, then DNS name
            names = _decode_dns_names(value[3:])
            if not names:
                # Accept the legacy one-byte-prefix form emitted by older
                # analyzers while preferring the RFC 4704 wire layout.
                names = _decode_dns_names(value[1:])
            if names:
                options["hostname"] = names[0]

    return msg_type, options, xid


@memoize_analysis
def analyze_dhcp(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> DhcpSummary:
    if DHCP is None or BOOTP is None or UDP is None:
        return DhcpSummary(
            path=path, errors=["Scapy unavailable (DHCP/BOOTP/UDP layer missing)"]
        )

    summary = DhcpSummary(path=path)
    start_ts: Optional[float] = None
    end_ts: Optional[float] = None

    conversations: dict[tuple[str, str, str, str, int, int, str], DhcpConversation] = {}
    sessions: dict[str, DhcpSession] = {}
    host_leases: dict[tuple[str, str, str], DhcpHostLease] = {}
    vendor_classes_by_mac: dict[str, Counter[str]] = defaultdict(Counter)
    vendor_classes_by_ip: dict[str, Counter[str]] = defaultdict(Counter)
    dhcp_option_values: dict[str, Counter[str]] = defaultdict(Counter)

    discover_intervals: dict[str, list[float]] = defaultdict(list)
    last_discover_ts: dict[str, float] = {}
    client_xids: dict[str, set[int]] = defaultdict(set)
    client_requested_ips: dict[str, set[str]] = defaultdict(set)
    src_unique_client_macs: dict[str, set[str]] = defaultdict(set)
    client_src_ips: Counter[str] = Counter()
    client_ips_by_mac: dict[str, set[str]] = defaultdict(set)  # chaddr -> source addresses it used
    server_src_ips: Counter[str] = Counter()
    source_first_seen: dict[str, float] = {}
    client_first_seen: dict[str, float] = {}
    offer_servers_by_client: dict[str, set[str]] = defaultdict(set)
    nak_by_server: Counter[str] = Counter()
    xid_client_requests: dict[str, set[int]] = defaultdict(set)
    xid_server_seen: dict[str, set[int]] = defaultdict(set)
    yiaddr_clients: dict[str, set[str]] = defaultdict(set)
    relay_to_servers: dict[str, set[str]] = defaultdict(set)
    relay_to_clients: dict[str, set[str]] = defaultdict(set)
    client_hostname_set: dict[str, set[str]] = defaultdict(set)
    client_id_set: dict[str, set[str]] = defaultdict(set)
    client_vendor_set: dict[str, set[str]] = defaultdict(set)
    server_policy_values: dict[str, dict[str, Counter[str]]] = defaultdict(
        lambda: defaultdict(Counter)
    )

    exfil_signals: Counter[str] = Counter()
    exfil_values: dict[str, set[str]] = defaultdict(set)
    strings_counter: Counter[str] = Counter()
    files: set[str] = set()
    seen_device_artifacts: set[str] = set()
    max_anomalies = 250

    deterministic_checks: dict[str, list[str]] = {
        "transaction_integrity_violation": [],
        "rogue_competing_server_evidence": [],
        "starvation_exhaustion_behavior": [],
        "option_tampering_router_dns_routes_wpad_pxe": [],
        "relay_abuse_option82": [],
        "lease_conflict_duplicate_assignment": [],
        "beacon_periodic_dhcp": [],
        "likely_benign_failover_context": [],
    }

    def _append_anomaly(
        severity: str, title: str, description: str, src: str, dst: str, ts: float
    ) -> None:
        if len(summary.anomalies) >= max_anomalies:
            return
        summary.anomalies.append(
            DhcpAnomaly(
                severity=severity,
                title=title,
                description=description,
                src=src,
                dst=dst,
                ts=ts,
            )
        )

    skipped_packets = 0
    first_skip_error: str | None = None

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        summary.total_packets += 1
        if type(pkt) is LitePacket:
            # Only UDP on a DHCP or DHCPv6 port goes further: decided from the
            # record's only TCP/UDP header, the rest is never dissected.
            l4 = pkt.lite_l4()
            if l4 is None:
                continue
            if l4 is not UNSUPPORTED and (
                l4[0] or (l4[1] not in _LITE_DHCP_PORTS and l4[2] not in _LITE_DHCP_PORTS)
            ):
                continue
            pkt = pkt.materialize()
        udp_layer = pkt.getlayer(UDP)
        if udp_layer is None:
            continue
        try:
            sport = int(getattr(udp_layer, "sport", 0) or 0)
            dport = int(getattr(udp_layer, "dport", 0) or 0)
            dhcp_layer = bootp_layer = None
            if sport in (67, 68) or dport in (67, 68):
                dhcp_layer = udp_layer.getlayer(DHCP)
                bootp_layer = udp_layer.getlayer(BOOTP)
            is_dhcpv4 = dhcp_layer is not None and bootp_layer is not None
            is_dhcpv6 = False
            payload = b""
            if (
                not is_dhcpv4
                and (sport in (546, 547) or dport in (546, 547))
                and IPv6 is not None
                and pkt.getlayer(IPv6) is not None
            ):
                payload = _extract_payload(udp_layer)
                if payload and int(payload[0]) in _DHCP6_MESSAGE_TYPES:
                    is_dhcpv6 = True

            if not (is_dhcpv4 or is_dhcpv6):
                continue
            if is_dhcpv4:
                payload = _extract_payload(udp_layer)

            summary.dhcp_packets += 1
            ts = safe_float(getattr(pkt, "time", None)) or 0.0
            if start_ts is None or ts < start_ts:
                start_ts = ts
            if end_ts is None or ts > end_ts:
                end_ts = ts

            src_ip, dst_ip = _extract_ip_pair(pkt)
            src_mac, dst_mac = _extract_mac_pair(pkt)
            if src_ip and src_ip not in source_first_seen:
                source_first_seen[src_ip] = ts

            summary.src_ips[src_ip] += 1
            summary.dst_ips[dst_ip] += 1
            summary.src_macs[src_mac] += 1
            summary.dst_macs[dst_mac] += 1

            chaddr = src_mac if src_mac and src_mac != _ZERO_MAC else src_ip
            ciaddr = src_ip
            yiaddr = "0.0.0.0"
            siaddr = dst_ip
            xid = 0
            option_map: dict[str, object] = {}
            msg_type = "UNKNOWN"

            if is_dhcpv4:
                chaddr = _format_mac(getattr(bootp_layer, "chaddr", b""))
                ciaddr = str(getattr(bootp_layer, "ciaddr", "0.0.0.0") or "0.0.0.0")
                yiaddr = str(getattr(bootp_layer, "yiaddr", "0.0.0.0") or "0.0.0.0")
                siaddr = str(getattr(bootp_layer, "siaddr", "0.0.0.0") or "0.0.0.0")
                xid = int(getattr(bootp_layer, "xid", 0) or 0)
                options = _iter_dhcp_options(dhcp_layer)
                option_map = {key: value for key, value in options}
                msg_type = _message_type_name(option_map.get("message-type", "UNKNOWN"))
            elif is_dhcpv6:
                msg_type, option_map, xid = _parse_dhcp6_options(payload)
                chaddr = _decode_name(option_map.get("client_id", ""))[:64] or chaddr
                ciaddr = src_ip
                yiaddr = _decode_name(option_map.get("requested_addr", "")) or "0.0.0.0"
                siaddr = dst_ip
            summary.message_types[msg_type] += 1

            for opt_key, opt_value in option_map.items():
                option_name = str(opt_key or "").strip().lower()
                if not option_name:
                    continue
                summary.dhcp_option_counts[option_name] += 1
                for item in _option_value_list(opt_value):
                    cleaned = str(item).strip()
                    if not cleaned:
                        continue
                    dhcp_option_values[option_name][cleaned[:120]] += 1

            server_id = _decode_name(
                option_map.get("server_id", option_map.get("server-id", ""))
            )
            requested_ip = _decode_name(
                option_map.get(
                    "requested_addr", option_map.get("requested-address", "")
                )
            )
            hostname = _decode_name(
                option_map.get("hostname", option_map.get("host_name", ""))
            ).lower()
            domain = _decode_name(
                option_map.get("domain", option_map.get("domain_name", ""))
            ).lower()
            vendor_class = _decode_name(
                option_map.get("vendor_class_id", option_map.get("vendor_class", ""))
            )
            client_id = _decode_name(option_map.get("client_id", ""))

            # Passive OS/device fingerprint from the parameter request list (opt 55).
            prl = option_map.get("param_req_list", option_map.get("param_req_list_"))
            if prl is not None and chaddr and chaddr not in summary.os_fingerprints:
                fp_result = _dhcp_fingerprint(prl)
                if fp_result:
                    summary.os_fingerprints[chaddr] = fp_result

            is_client_message = msg_type in _CLIENT_MSG_TYPES
            if is_client_message:
                session_client_ip = ciaddr if ciaddr != "0.0.0.0" else src_ip
            else:
                session_client_ip = (
                    yiaddr
                    if yiaddr != "0.0.0.0"
                    else ciaddr
                    if ciaddr != "0.0.0.0"
                    else dst_ip
                )
                if session_client_ip in {"255.255.255.255", "::", "ff02::1:2"}:
                    session_client_ip = "0.0.0.0"

            relay_ip = _decode_name(option_map.get("relay_agent_information", ""))
            if relay_ip:
                summary.relay_agents[relay_ip] += 1

            lease_seconds: Optional[int] = None
            lease_time_val = option_map.get("lease_time")
            if lease_time_val is not None:
                try:
                    lease_seconds = int(lease_time_val)
                except (TypeError, ValueError):
                    lease_seconds = None
            if lease_seconds is not None:
                summary.lease_time_buckets[_lease_bucket(lease_seconds)] += 1

            if requested_ip:
                summary.requested_ips[requested_ip] += 1
            if yiaddr and yiaddr != "0.0.0.0":
                summary.offered_ips[yiaddr] += 1
            if server_id:
                summary.lease_servers[server_id] += 1
            if hostname:
                summary.hostnames[hostname] += 1
            if domain:
                summary.domains[domain] += 1
            if vendor_class:
                summary.vendor_classes[vendor_class] += 1
                vendor_classes_by_mac[chaddr][vendor_class] += 1
                if session_client_ip and session_client_ip != "0.0.0.0":
                    vendor_classes_by_ip[session_client_ip][vendor_class] += 1
                if requested_ip and requested_ip != "0.0.0.0":
                    vendor_classes_by_ip[requested_ip][vendor_class] += 1
                if yiaddr and yiaddr != "0.0.0.0":
                    vendor_classes_by_ip[yiaddr][vendor_class] += 1
            if client_id:
                summary.client_ids[client_id] += 1

            if hostname:
                client_hostname_set[chaddr].add(hostname)
            if client_id:
                client_id_set[chaddr].add(client_id)
            if vendor_class:
                client_vendor_set[chaddr].add(vendor_class)

            server_key = server_id or src_ip or siaddr
            if relay_ip:
                relay_to_servers[relay_ip].add(server_key)
                relay_to_clients[relay_ip].add(chaddr)

            router_opt = _first_option(option_map, ("router",))
            dns_opt = _first_option(option_map, ("name_server", "domain_name_server"))
            domain_opt = _first_option(option_map, ("domain", "domain_name"))
            wpad_opt = _first_option(
                option_map, ("wpad", "option_252", "proxy_autodiscovery")
            )
            routes_opt = _first_option(
                option_map,
                (
                    "classless_static_routes",
                    "static_route",
                    "ms_classless_static_routes",
                ),
            )
            tftp_opt = _first_option(option_map, ("tftp_server_name",))
            bootfile_opt = _first_option(option_map, ("bootfile_name", "file"))

            for policy_key, policy_val in (
                ("router", router_opt),
                ("dns", dns_opt),
                ("domain", domain_opt),
                ("wpad", wpad_opt),
                ("routes", routes_opt),
                ("tftp", tftp_opt),
                ("bootfile", bootfile_opt),
            ):
                if policy_val:
                    server_policy_values[server_key][policy_key][policy_val] += 1

            for value, source_label in (
                (vendor_class, "DHCP vendor class"),
                (hostname, "DHCP hostname"),
                (client_id, "DHCP client-id"),
            ):
                if not value:
                    continue
                for detail in device_fingerprints_from_text(
                    str(value), source=source_label
                ):
                    key = f"device:{detail}"
                    if key in seen_device_artifacts:
                        continue
                    seen_device_artifacts.add(key)
                    summary.artifacts.append(
                        DhcpArtifact(
                            kind="device",
                            detail=detail,
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts,
                        )
                    )

            if msg_type in _CLIENT_MSG_TYPES:
                summary.client_details[chaddr] += 1
                client_src_ips[src_ip] += 1
                if len(client_ips_by_mac[chaddr]) < 4096:
                    client_ips_by_mac[chaddr].add(src_ip)
                if chaddr not in client_first_seen:
                    client_first_seen[chaddr] = ts
            if msg_type in _SERVER_MSG_TYPES:
                server_key = server_id or src_ip
                summary.server_details[server_key] += 1
                server_src_ips[src_ip] += 1

            convo_key = (src_ip, dst_ip, src_mac, dst_mac, sport, dport, msg_type)
            convo = conversations.get(convo_key)
            if convo is None:
                convo = DhcpConversation(
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_mac=src_mac,
                    dst_mac=dst_mac,
                    src_port=sport,
                    dst_port=dport,
                    message_type=msg_type,
                )
                conversations[convo_key] = convo
            convo.packets += 1
            if convo.first_seen is None or ts < convo.first_seen:
                convo.first_seen = ts
            if convo.last_seen is None or ts > convo.last_seen:
                convo.last_seen = ts

            session_server = server_id or siaddr or (
                src_ip if msg_type in _SERVER_MSG_TYPES else "0.0.0.0"
            )
            session_identity = (
                chaddr
                if chaddr != _ZERO_MAC
                else src_mac
                if src_mac != _ZERO_MAC
                else src_ip
            )
            sess_key = session_identity
            session = sessions.get(sess_key)
            if session is None:
                session = DhcpSession(
                    client_mac=session_identity,
                    client_ip=session_client_ip,
                    server_ip=session_server,
                )
                sessions[sess_key] = session
            else:
                if (
                    session.client_ip in {"0.0.0.0", "255.255.255.255", "::"}
                    and session_client_ip not in {"0.0.0.0", "255.255.255.255", "::"}
                ):
                    session.client_ip = session_client_ip
                if session.server_ip in {"", "0.0.0.0"} and session_server not in {
                    "",
                    "0.0.0.0",
                }:
                    session.server_ip = session_server

            # Any client message opens a transaction: an OFFER answers a
            # DISCOVER, an ACK answers a REQUEST or INFORM. Remembering only
            # REQUEST xids reported every DISCOVER/OFFER pair as a violation.
            if xid and msg_type in _CLIENT_MSG_TYPES:
                xid_client_requests[chaddr].add(xid)
            if msg_type in {
                "REQUEST",
                "REQUESTv6",
                "SOLICITv6",
                "RENEWv6",
                "REBINDv6",
                "CONFIRMv6",
                "INFO-REQUESTv6",
            }:
                session.requests += 1
            elif msg_type in {"OFFER", "ADVERTISEv6"}:
                session.offers += 1
                offer_servers_by_client[chaddr].add(server_id or src_ip)
                if xid:
                    xid_server_seen[chaddr].add(xid)
            elif msg_type in {"ACK", "REPLYv6"}:
                session.acks += 1
                if xid:
                    xid_server_seen[chaddr].add(xid)
            elif msg_type == "NAK":
                session.naks += 1
                nak_by_server[server_id or src_ip] += 1
                if xid:
                    xid_server_seen[chaddr].add(xid)

            if session.first_seen is None or ts < session.first_seen:
                session.first_seen = ts
            if session.last_seen is None or ts > session.last_seen:
                session.last_seen = ts

            # Build per-host lease records from DHCP assignment lifecycle evidence.
            assigned_ip = yiaddr if yiaddr and yiaddr != "0.0.0.0" else ""
            if not assigned_ip and requested_ip and requested_ip != "0.0.0.0":
                assigned_ip = requested_ip
            if not assigned_ip and session_client_ip and session_client_ip != "0.0.0.0":
                assigned_ip = session_client_ip

            if assigned_ip and msg_type in {"OFFER", "ACK", "ADVERTISEv6", "REPLYv6"}:
                lease_server = server_id or siaddr or src_ip or "-"
                lease_key = (chaddr or "-", assigned_ip, lease_server)
                lease = host_leases.get(lease_key)
                if lease is None:
                    lease = DhcpHostLease(
                        client_mac=chaddr or "-",
                        client_ip=assigned_ip,
                        server=lease_server,
                    )
                    host_leases[lease_key] = lease

                if hostname:
                    lease.hostname = hostname

                if lease.first_seen is None or ts < lease.first_seen:
                    lease.first_seen = ts
                if lease.last_seen is None or ts > lease.last_seen:
                    lease.last_seen = ts

                if msg_type in {"ACK", "REPLYv6"}:
                    if lease.lease_start is None or ts < lease.lease_start:
                        lease.lease_start = ts

                if lease_seconds is not None and lease_seconds > 0:
                    lease.lease_seconds = lease_seconds
                    lease_base = lease.lease_start if lease.lease_start is not None else ts
                    lease.lease_end_estimate = lease_base + float(lease_seconds)

                lease.message_count += 1

            if msg_type in {"DISCOVER", "SOLICITv6"}:
                prev = last_discover_ts.get(chaddr)
                if prev is not None and ts > prev:
                    discover_intervals[chaddr].append(ts - prev)
                last_discover_ts[chaddr] = ts

            if xid:
                client_xids[chaddr].add(xid)
            if requested_ip:
                client_requested_ips[chaddr].add(requested_ip)
            src_unique_client_macs[src_ip].add(chaddr)

            if yiaddr and yiaddr != "0.0.0.0" and msg_type in {"OFFER", "ACK"}:
                yiaddr_clients[yiaddr].add(chaddr)

            has_client_identity = bool(chaddr and chaddr != _ZERO_MAC)
            if (
                msg_type in _SERVER_MSG_TYPES
                and xid
                and has_client_identity
                and xid not in xid_client_requests.get(chaddr, set())
            ):
                if len(summary.transaction_violations) < _MAX_TRANSACTION_VIOLATIONS:
                    summary.transaction_violations.append(
                        {
                            "server": server_key,
                            "client_mac": chaddr,
                            "xid": xid,
                            "type": msg_type,
                            "src": src_ip,
                            "dst": dst_ip,
                            "ts": ts,
                        }
                    )
                violation_lines = deterministic_checks["transaction_integrity_violation"]
                if len(violation_lines) < _MAX_CHECK_LINES:
                    violation_lines.append(
                        f"{msg_type} xid={xid} server={server_key} client={chaddr} "
                        "without a client message opening that transaction"
                    )

            # Exfil/abuse heuristics for option values
            for option_name, value in (("hostname", hostname), ("domain", domain),
                                       ("vendor_class", vendor_class), ("client_id", client_id)):
                if not value:
                    continue
                low_value = value.lower()
                if any(token in low_value for token in _BENIGN_DHCP_IDENTITY_TOKENS):
                    continue
                entropy = shannon_entropy(value)
                # A client identifier (option 61) is binary by design -- a MAC
                # or a DUID -- so its entropy says nothing; only an oversized
                # one is out of place.
                high_entropy = entropy >= 3.8 and option_name != "client_id"
                if len(value) >= 80 or high_entropy:
                    exfil_signals[chaddr] += 1
                    if len(exfil_values[chaddr]) < 64:
                        exfil_values[chaddr].add(value)
                    summary.exfil_candidates[chaddr] += 1
                    summary.artifacts.append(
                        DhcpArtifact(
                            kind="suspicious-option",
                            detail=f"value={value[:96]} len={len(value)} entropy={entropy:.2f}",
                            src=src_ip,
                            dst=dst_ip,
                            ts=ts,
                        )
                    )

            strings = _extract_payload_strings(payload)
            for token in strings:
                strings_counter[token] += 1
            files.update(_extract_files(strings))
        except Exception as exc:  # noqa: BLE001 — one malformed message must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        summary.errors.append(
            f"{skipped_packets} DHCP message(s) skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )

    if start_ts is not None and end_ts is not None:
        summary.duration = max(0.0, end_ts - start_ts)
        summary.first_seen, summary.last_seen = start_ts, end_ts

    summary.plaintext_observed = Counter(
        {item: count for item, count in strings_counter.most_common(30)}
    )
    summary.files_discovered = sorted(files)[:80]
    summary.vendor_classes_by_mac = dict(vendor_classes_by_mac)
    summary.vendor_classes_by_ip = dict(vendor_classes_by_ip)
    summary.dhcp_option_values = dict(dhcp_option_values)
    summary.client_hostnames_by_mac = {
        str(mac): sorted(str(host) for host in hosts if str(host).strip())[:8]
        for mac, hosts in client_hostname_set.items()
        if hosts
    }
    summary.host_leases = sorted(
        host_leases.values(),
        key=lambda item: (
            safe_float(item.lease_start) if item.lease_start is not None else -1.0,
            safe_float(item.last_seen) if item.last_seen is not None else -1.0,
            item.message_count,
        ),
        reverse=True,
    )
    summary.conversations = sorted(
        conversations.values(), key=lambda item: item.packets, reverse=True
    )
    summary.sessions = sorted(
        sessions.values(),
        key=lambda item: (item.requests + item.offers + item.acks + item.naks),
        reverse=True,
    )

    # Threat hunting detections
    total_client_msgs = sum(client_src_ips.values())
    if summary.duration > 0 and total_client_msgs >= 300:
        overall_pps = total_client_msgs / summary.duration
        if overall_pps >= 80.0:
            summary.attacks["DHCP Flood Attack"] += 1
            summary.threat_summary["DHCP Flood Attack"] += 1
            summary.risk_factors["Elevated DHCP packets-per-second"] += 1
            deterministic_checks["starvation_exhaustion_behavior"].append(
                f"overall_client_dhcp_rate={overall_pps:.2f}pps packets={total_client_msgs} duration={summary.duration:.2f}s"
            )
            _append_anomaly(
                "HIGH",
                "High DHCP Packet Rate",
                f"Capture shows elevated client DHCP packet rate ({overall_pps:.2f} pkt/s, client-total={total_client_msgs}).",
                "-",
                "-",
                start_ts or 0.0,
            )

    if summary.duration > 0:
        flood_sources: list[tuple[str, int, float]] = []
        for src_ip, count in client_src_ips.items():
            if count < 150:
                continue
            pps = count / summary.duration
            if pps >= 25.0:
                flood_sources.append((src_ip, int(count), float(pps)))

        if flood_sources:
            flood_sources.sort(key=lambda item: item[2], reverse=True)
            summary.attacks["DHCP Flood Attack"] += len(flood_sources)
            summary.threat_summary["DHCP Flood Attack"] += len(flood_sources)
            for src_ip, count, pps in flood_sources[:10]:
                summary.brute_force_sources[src_ip] += count
                deterministic_checks["starvation_exhaustion_behavior"].append(
                    f"flood_source={src_ip} packets={count} rate={pps:.2f}pps"
                )
            top_src, top_count, top_pps = flood_sources[0]
            summary.risk_factors["High-rate DHCP source activity"] += len(flood_sources)
            _append_anomaly(
                "HIGH",
                "DHCP Flood Source Detected",
                f"Top source {top_src} sent {top_count} DHCP packets at {top_pps:.2f} pkt/s; suspicious sources={len(flood_sources)}.",
                top_src,
                "-",
                source_first_seen.get(top_src, start_ts or 0.0),
            )

    # The same per client MAC: one card flooding from rotating source
    # addresses is one source, not hundreds of quiet ones.
    if summary.duration > 0:
        mac_floods = sorted(
            ((mac, int(count), count / summary.duration) for mac, count in summary.client_details.items()
             if count >= 150 and count / summary.duration >= 25.0),
            key=lambda item: -item[2],
        )
        if mac_floods:
            top_mac, top_count, top_pps = mac_floods[0]
            addresses = len(client_ips_by_mac.get(top_mac, set()))
            summary.attacks["DHCP Flood Attack"] += len(mac_floods)
            summary.threat_summary["DHCP Flood Attack"] += len(mac_floods)
            summary.risk_factors["High-rate DHCP client"] += len(mac_floods)
            deterministic_checks["starvation_exhaustion_behavior"].append(
                f"flood_client_mac={top_mac} packets={top_count} rate={top_pps:.2f}pps source_addresses={addresses}"
            )
            _append_anomaly(
                "HIGH",
                "DHCP flood from one client",
                f"Client {top_mac} sent {top_count} DHCP messages at {top_pps:.1f}/s"
                + (f" from {addresses} different source addresses (spoofed)" if addresses > 5 else "")
                + ": a flood against the DHCP server (T1499.002 when it starves the pool).",
                top_mac,
                "-",
                start_ts or 0.0,
            )

    for client_mac, req_ips in client_requested_ips.items():
        unique_ip_count = len(req_ips)
        unique_xid_count = len(client_xids.get(client_mac, set()))
        req_count = summary.client_details.get(client_mac, 0)
        if req_count >= 40 and (unique_xid_count >= 25 or unique_ip_count >= 20):
            summary.attacks["DHCP Starvation"] += 1
            summary.threat_summary["DHCP Starvation"] += 1
            summary.brute_force_sources[client_mac] += req_count
            summary.risk_factors["High DHCP request/XID churn"] += 1
            deterministic_checks["starvation_exhaustion_behavior"].append(
                f"{client_mac} req={req_count} xids={unique_xid_count} requested_ips={unique_ip_count}"
            )
            _append_anomaly(
                "HIGH",
                "DHCP Starvation Pattern",
                f"Client {client_mac} issued {req_count} client messages with {unique_xid_count} XIDs and {unique_ip_count} requested addresses.",
                client_mac,
                "-",
                client_first_seen.get(client_mac, start_ts or 0.0),
            )

        if unique_ip_count >= 30:
            summary.attacks["Lease Brute Force/Enumeration"] += 1
            summary.threat_summary["Lease Brute Force/Enumeration"] += 1
            summary.brute_force_sources[client_mac] += unique_ip_count
            summary.risk_factors["Large requested-address spread"] += 1
            _append_anomaly(
                "MEDIUM",
                "DHCP Lease Brute Force",
                f"Client {client_mac} requested {unique_ip_count} distinct IP addresses.",
                client_mac,
                "-",
                client_first_seen.get(client_mac, start_ts or 0.0),
            )

    offer_servers = [
        server for server, count in summary.server_details.items() if count >= 3
    ]
    if len(offer_servers) >= 2:
        summary.attacks["Rogue DHCP Server"] += 1
        summary.threat_summary["Rogue DHCP Server"] += 1
        deterministic_checks["rogue_competing_server_evidence"].append(
            f"Competing servers observed: {', '.join(offer_servers[:8])}"
        )
        summary.risk_factors["Multiple active DHCP servers"] += 1
        _append_anomaly(
            "HIGH",
            "Multiple DHCP Servers Detected",
            f"Potential rogue/competing DHCP servers observed: {', '.join(offer_servers[:8])}",
            ", ".join(offer_servers[:4]),
            "-",
            start_ts or 0.0,
        )

    for server, count in nak_by_server.items():
        if count >= 20:
            summary.attacks["DHCP NAK Flooding"] += 1
            summary.threat_summary["DHCP NAK Flooding"] += 1
            summary.risk_factors["High NAK response volume"] += 1
            _append_anomaly(
                "HIGH",
                "DHCP NAK Flood",
                f"Server {server} sent {count} DHCP NAK responses.",
                server,
                "-",
                source_first_seen.get(server, start_ts or 0.0),
            )

    for src_ip, macs in src_unique_client_macs.items():
        if len(macs) >= 20:
            summary.attacks["DHCP Probing/Scanning"] += 1
            summary.threat_summary["DHCP Probing/Scanning"] += 1
            summary.probe_sources[src_ip] += len(macs)
            summary.risk_factors["One source touched many client MACs"] += 1
            _append_anomaly(
                "MEDIUM",
                "DHCP Client Sweep",
                f"Source {src_ip} carried DHCP traffic for {len(macs)} unique client MACs.",
                src_ip,
                "-",
                source_first_seen.get(src_ip, start_ts or 0.0),
            )

    for client_mac, intervals in discover_intervals.items():
        if len(intervals) < 8:
            continue
        avg = sum(intervals) / len(intervals)
        if avg <= 0:
            continue
        variance = sum((value - avg) ** 2 for value in intervals) / len(intervals)
        cv = math.sqrt(variance) / avg
        if 3.0 <= avg <= 180.0 and cv <= 0.2:
            summary.beacon_candidates[client_mac] += len(intervals)
            summary.threat_summary["DHCP Beaconing"] += 1
            deterministic_checks["beacon_periodic_dhcp"].append(
                f"{client_mac} avg={avg:.2f}s cv={cv:.2f} n={len(intervals)}"
            )
            _append_anomaly(
                "MEDIUM",
                "Periodic DHCP Beacon",
                f"Client {client_mac} shows periodic DHCP discover cadence (avg={avg:.2f}s, cv={cv:.2f}, n={len(intervals)}).",
                client_mac,
                "-",
                client_first_seen.get(client_mac, start_ts or 0.0),
            )

    for client_mac, signal_count in exfil_signals.items():
        # Data smuggled in options changes from message to message; a client
        # resending one odd value in every DISCOVER/REQUEST is not carrying any.
        distinct = len(exfil_values.get(client_mac, ()))
        if signal_count < 3 or distinct < 3:
            continue
        summary.attacks["DHCP Option Exfiltration"] += 1
        summary.threat_summary["DHCP Option Exfiltration"] += 1
        summary.risk_factors["High-entropy DHCP option payloads"] += 1
        _append_anomaly(
            "HIGH",
            "Potential DHCP Option Exfiltration",
            f"Client {client_mac} sent {distinct} distinct high-entropy/long DHCP option values "
            f"across {signal_count} options.",
            client_mac,
            "-",
            client_first_seen.get(client_mac, start_ts or 0.0),
        )

    for attack_name, count in summary.attacks.items():
        summary.artifacts.append(
            DhcpArtifact(
                kind="attack",
                detail=f"{attack_name}: {count}",
                src="-",
                dst="-",
                ts=end_ts or start_ts or 0.0,
            )
        )

    for file_name in summary.files_discovered[:20]:
        summary.artifacts.append(
            DhcpArtifact(
                kind="file",
                detail=file_name,
                src="-",
                dst="-",
                ts=end_ts or start_ts or 0.0,
            )
        )

    # Bonus endpoint details for public-facing DHCP relays/servers
    for ip_value in summary.server_details:
        if is_public_ip(ip_value):
            summary.threat_summary["Public DHCP Infrastructure Exposure"] += 1

    for yiaddr, clients in yiaddr_clients.items():
        if yiaddr == "0.0.0.0" or len(clients) < 2:
            continue
        clients_sorted = sorted(clients)
        summary.lease_conflicts.append(
            {"ip": yiaddr, "clients": clients_sorted, "count": len(clients_sorted)}
        )
        deterministic_checks["lease_conflict_duplicate_assignment"].append(
            f"{yiaddr} assigned to multiple clients: {', '.join(clients_sorted[:6])}"
        )
        summary.risk_factors["Duplicate lease assignment"] += 1

    for relay, servers in relay_to_servers.items():
        if len(servers) >= 3:
            clients = sorted(relay_to_clients.get(relay, set()))
            summary.relay_anomalies.append(
                {
                    "relay": relay,
                    "servers": sorted(servers),
                    "server_count": len(servers),
                    "clients": clients[:12],
                    "client_count": len(clients),
                }
            )
            deterministic_checks["relay_abuse_option82"].append(
                f"relay={relay} forwarded to {len(servers)} servers clients={len(clients)}"
            )
            summary.risk_factors["Relay mapped to many servers"] += 1

    dominant_by_policy: dict[str, str] = {}
    for policy in ("router", "dns", "domain", "wpad", "routes", "tftp", "bootfile"):
        aggregate: Counter[str] = Counter()
        for server, values in server_policy_values.items():
            policy_counter = values.get(policy, Counter())
            aggregate.update(policy_counter)
        if aggregate:
            dominant_by_policy[policy] = aggregate.most_common(1)[0][0]

    for server, policy_map in server_policy_values.items():
        profile: dict[str, object] = {"server": server}
        drift_hits: list[str] = []
        for policy, policy_counter in policy_map.items():
            if not policy_counter:
                continue
            top_value, top_count = policy_counter.most_common(1)[0]
            profile[f"{policy}_value"] = top_value
            profile[f"{policy}_count"] = top_count
            if len(policy_counter) >= 2:
                drift_hits.append(f"{policy} changed {len(policy_counter)}x")
            dominant = dominant_by_policy.get(policy)
            if dominant and top_value != dominant and top_count >= 2:
                drift_hits.append(f"{policy} diverges from baseline")

        if drift_hits:
            summary.policy_tampering.append(
                {
                    "server": server,
                    "drift": drift_hits,
                }
            )
            deterministic_checks["option_tampering_router_dns_routes_wpad_pxe"].append(
                f"server={server} " + "; ".join(drift_hits[:3])
            )
            summary.risk_factors["DHCP option policy drift"] += 1

        summary.server_policy_profiles.append(profile)

    for client_mac in set(summary.client_details.keys()):
        hostname_count = len(client_hostname_set.get(client_mac, set()))
        client_id_count = len(client_id_set.get(client_mac, set()))
        vendor_count = len(client_vendor_set.get(client_mac, set()))
        req_count = int(summary.client_details.get(client_mac, 0) or 0)
        profile = {
            "client_mac": client_mac,
            "requests": req_count,
            "hostname_count": hostname_count,
            "client_id_count": client_id_count,
            "vendor_class_count": vendor_count,
            "requested_ip_count": len(client_requested_ips.get(client_mac, set())),
            "xid_count": len(client_xids.get(client_mac, set())),
        }
        summary.client_abuse_profiles.append(profile)
        if hostname_count >= 4 or client_id_count >= 4 or vendor_count >= 3:
            deterministic_checks["starvation_exhaustion_behavior"].append(
                f"{client_mac} identity churn hostnames={hostname_count} client_ids={client_id_count} vendors={vendor_count}"
            )
        # Volumetric flood/DoS from a single MAC: a legitimate client sends only
        # a handful of DHCP messages per capture (lease + renewals hours apart),
        # so a high request count is anomalous even without identity churn.
        if req_count >= 100:
            deterministic_checks["starvation_exhaustion_behavior"].append(
                f"{client_mac} high DHCP request volume requests={req_count} (possible flood/DoS)"
            )

    potential_failover = (
        len(offer_servers) == 2
        and not summary.policy_tampering
        and not summary.lease_conflicts
        and len(summary.transaction_violations) < 5
    )
    if potential_failover:
        summary.attacks["Rogue DHCP Server"] = max(
            0, int(summary.attacks.get("Rogue DHCP Server", 0)) - 1
        )
        summary.threat_summary["Rogue DHCP Server"] = max(
            0, int(summary.threat_summary.get("Rogue DHCP Server", 0)) - 1
        )
        summary.risk_factors["Multiple active DHCP servers"] = max(
            0,
            int(summary.risk_factors.get("Multiple active DHCP servers", 0)) - 1,
        )
        deterministic_checks["rogue_competing_server_evidence"] = [
            item
            for item in deterministic_checks.get("rogue_competing_server_evidence", [])
            if "Competing servers observed" not in str(item)
        ]
        summary.anomalies = [
            item
            for item in summary.anomalies
            if getattr(item, "title", "") != "Multiple DHCP Servers Detected"
        ]
        deterministic_checks["likely_benign_failover_context"].append(
            "Dual DHCP servers with no policy drift or duplicate lease conflicts"
        )
        summary.benign_context.append(
            "Dual-server DHCP may reflect HA/failover behavior"
        )

    for violation in summary.transaction_violations[:120]:
        summary.timeline.append(
            {
                "ts": violation.get("ts", 0.0),
                "event": "transaction_violation",
                "detail": f"{violation.get('type')} xid={violation.get('xid')} client={violation.get('client_mac')}",
                "src": violation.get("src", "-"),
                "dst": violation.get("dst", "-"),
            }
        )

    for anomaly in summary.anomalies[:120]:
        summary.timeline.append(
            {
                "ts": anomaly.ts,
                "event": "anomaly",
                "detail": f"[{anomaly.severity}] {anomaly.title}",
                "src": anomaly.src,
                "dst": anomaly.dst,
            }
        )

    summary.timeline.sort(key=lambda item: float(item.get("ts", 0.0) or 0.0))
    summary.server_policy_profiles.sort(key=lambda item: str(item.get("server", "")))
    summary.client_abuse_profiles.sort(
        key=lambda item: (
            -int(item.get("requests", 0) or 0),
            -int(item.get("requested_ip_count", 0) or 0),
            -int(item.get("xid_count", 0) or 0),
            str(item.get("client_mac", "")),  # profiles are built from a set: ties by MAC
        ),
    )
    summary.deterministic_checks = {
        key: values[:50] for key, values in deterministic_checks.items()
    }
    summary.policy_tampering = summary.policy_tampering[:50]
    summary.transaction_violations = summary.transaction_violations[:120]
    summary.lease_conflicts = summary.lease_conflicts[:60]
    summary.relay_anomalies = summary.relay_anomalies[:50]
    summary.benign_context = summary.benign_context[:25]

    return summary


def merge_dhcp_summaries(summaries: Iterable[DhcpSummary]) -> DhcpSummary:
    summary_list = list(summaries)
    if not summary_list:
        return DhcpSummary(path=Path("ALL_PCAPS"))

    merged = DhcpSummary(path=Path("ALL_PCAPS"))

    deterministic_checks: dict[str, list[str]] = defaultdict(list)
    seen_check_values: dict[str, set[str]] = defaultdict(set)

    for item in summary_list:
        merged.duration += float(item.duration or 0.0)
        merged.total_packets += int(item.total_packets or 0)
        merged.dhcp_packets += int(item.dhcp_packets or 0)

        merged.message_types.update(item.message_types)
        merged.src_ips.update(item.src_ips)
        merged.dst_ips.update(item.dst_ips)
        merged.src_macs.update(item.src_macs)
        merged.dst_macs.update(item.dst_macs)
        merged.client_details.update(item.client_details)
        merged.server_details.update(item.server_details)
        merged.relay_agents.update(item.relay_agents)
        merged.requested_ips.update(item.requested_ips)
        merged.offered_ips.update(item.offered_ips)
        merged.hostnames.update(item.hostnames)
        merged.domains.update(item.domains)
        merged.vendor_classes.update(item.vendor_classes)
        merged.client_ids.update(item.client_ids)
        merged.lease_servers.update(item.lease_servers)
        merged.lease_time_buckets.update(item.lease_time_buckets)
        merged.plaintext_observed.update(item.plaintext_observed)
        merged.attacks.update(item.attacks)
        merged.threat_summary.update(item.threat_summary)
        merged.beacon_candidates.update(item.beacon_candidates)
        merged.exfil_candidates.update(item.exfil_candidates)
        merged.probe_sources.update(item.probe_sources)
        merged.brute_force_sources.update(item.brute_force_sources)
        merged.risk_factors.update(item.risk_factors)

        for key, values in (item.vendor_classes_by_mac or {}).items():
            merged.vendor_classes_by_mac.setdefault(key, Counter()).update(values)
        for key, values in (item.vendor_classes_by_ip or {}).items():
            merged.vendor_classes_by_ip.setdefault(key, Counter()).update(values)
        # Leases, per-MAC hostnames, option statistics and OS fingerprints
        # were left at their defaults, so the rolled-up report had no lease
        # table and no option analysis at all.
        merged.dhcp_option_counts.update(item.dhcp_option_counts or {})
        for key, values in (item.dhcp_option_values or {}).items():
            merged.dhcp_option_values.setdefault(key, Counter()).update(values)
        for mac, names in (item.client_hostnames_by_mac or {}).items():
            known = merged.client_hostnames_by_mac.setdefault(mac, [])
            for name in names or []:
                if name not in known:
                    known.append(name)
        for mac, fingerprint in (item.os_fingerprints or {}).items():
            merged.os_fingerprints.setdefault(mac, fingerprint)


        for check_key, values in (item.deterministic_checks or {}).items():
            for value in values or []:
                text = str(value).strip()
                if not text or text in seen_check_values[check_key]:
                    continue
                seen_check_values[check_key].add(text)
                deterministic_checks[check_key].append(text)

    # A row or string seen in several captures is listed once, its counts added.
    from .rollup import merge_benign_claims, merge_records

    merged.host_leases = merge_records([list(item.host_leases or []) for item in summary_list])
    merged.conversations = merge_records([list(item.conversations or []) for item in summary_list])
    merged.sessions = merge_records([list(item.sessions or []) for item in summary_list])
    merged.policy_tampering = merge_records([list(item.policy_tampering or []) for item in summary_list])
    merged.transaction_violations = merge_records([list(item.transaction_violations or []) for item in summary_list])
    merged.lease_conflicts = merge_records([list(item.lease_conflicts or []) for item in summary_list])
    merged.relay_anomalies = merge_records([list(item.relay_anomalies or []) for item in summary_list])
    merged.server_policy_profiles = merge_records([list(item.server_policy_profiles or []) for item in summary_list])
    merged.client_abuse_profiles = merge_records([list(item.client_abuse_profiles or []) for item in summary_list])
    merged.timeline = merge_records([list(item.timeline or []) for item in summary_list])
    merged.artifacts = merge_records([list(item.artifacts or []) for item in summary_list])
    merged.anomalies = merge_records([list(item.anomalies or []) for item in summary_list])
    merged.errors = list(dict.fromkeys(e for item in summary_list for e in (item.errors or []) if e))
    merged.files_discovered = merge_records([list(item.files_discovered or []) for item in summary_list])
    merged.benign_context = merge_benign_claims([list(item.benign_context or []) for item in summary_list])

    merged.conversations = sorted(
        merged.conversations, key=lambda row: row.packets, reverse=True
    )[:500]
    merged.sessions = sorted(
        merged.sessions,
        key=lambda row: (row.requests + row.offers + row.acks + row.naks),
        reverse=True,
    )[:500]
    # One lease row per (MAC, IP): the same client seen in several captures
    # keeps the earliest start and the latest sighting.
    leases_by_key: dict[tuple[str, str], DhcpHostLease] = {}
    for lease in merged.host_leases:
        key = (lease.client_mac, lease.client_ip)
        current = leases_by_key.get(key)
        if current is None:
            leases_by_key[key] = lease
            continue
        firsts = [v for v in (current.first_seen, lease.first_seen) if v is not None]
        lasts = [v for v in (current.last_seen, lease.last_seen) if v is not None]
        starts = [v for v in (current.lease_start, lease.lease_start) if v is not None]
        ends = [v for v in (current.lease_end_estimate, lease.lease_end_estimate) if v is not None]
        leases_by_key[key] = DhcpHostLease(
            client_mac=current.client_mac,
            client_ip=current.client_ip,
            hostname=current.hostname if current.hostname != "-" else lease.hostname,
            server=current.server if current.server != "-" else lease.server,
            lease_seconds=current.lease_seconds if current.lease_seconds is not None else lease.lease_seconds,
            lease_start=min(starts) if starts else None,
            lease_end_estimate=max(ends) if ends else None,
            first_seen=min(firsts) if firsts else None,
            last_seen=max(lasts) if lasts else None,
            message_count=current.message_count + lease.message_count,
        )
    merged.host_leases = sorted(
        leases_by_key.values(), key=lambda row: (row.client_mac, row.client_ip)
    )[:500]
    merged.timeline.sort(key=lambda row: float(row.get("ts", 0.0) or 0.0))
    merged.timeline = merged.timeline[:500]
    merged.policy_tampering = merged.policy_tampering[:200]
    merged.transaction_violations = merged.transaction_violations[:300]
    merged.lease_conflicts = merged.lease_conflicts[:200]
    merged.relay_anomalies = merged.relay_anomalies[:200]
    merged.server_policy_profiles = merged.server_policy_profiles[:300]
    merged.client_abuse_profiles = merged.client_abuse_profiles[:300]
    merged.artifacts = merged.artifacts[:400]
    merged.anomalies = merged.anomalies[:300]
    merged.files_discovered = sorted(set(merged.files_discovered))[:200]
    merged.benign_context = sorted(set(merged.benign_context))[:40]
    merged.deterministic_checks = {
        key: values[:120] for key, values in deterministic_checks.items()
    }

    from .rollup import merge_window

    merge_window(merged, summary_list)
    return merged
