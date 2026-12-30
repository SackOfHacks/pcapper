from __future__ import annotations


import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .lookups import LOOKUP_ERRORS, api_request, read_json
from .netbios import analyze_netbios, browser_role, collect_netbios_host_intel
from .pcap_cache import PcapMeta, iter_packets
from .services import answers_a_client, is_service_port
from .tls_wire import TlsSession, analyze_tls_sessions
from .utils import (
    LATERAL_HOSTS,
    LATERAL_PORTS,
    allow_plaintext_egress,
    arp_ends,
    counter_inc,
    env_int,
    ip_object,
    is_private_ip,
    is_public_ip,
    is_stand_in,
    lateral_reach,
    limit_note,
    memoize_analysis,
    network_egress_allowed,
    packet_length,
    plural,
    safe_read_text,
    set_add_cap,
    tcp_flags_int,
    time_of,
)
from .utils import vt_api_key

MAX_ENDPOINTS = env_int("PCAPPER_MAX_ENDPOINTS", 20000, minimum=1)
MAX_CONVERSATIONS = env_int("PCAPPER_MAX_CONVERSATIONS", 50000, minimum=1)
MAX_UNIQUE_IPS = env_int("PCAPPER_MAX_UNIQUE_IPS", 200000, minimum=1)
MAX_SET_VALUES = env_int("PCAPPER_MAX_SET_VALUES", 2000, minimum=1)

try:
    from scapy.layers.inet import ICMP, IP, TCP, UDP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import ARP, Ether  # type: ignore
except Exception:  # pragma: no cover
    IP = TCP = UDP = ICMP = IPv6 = ARP = Ether = None  # type: ignore

_IPV6_NH_ICMPV6 = 58

try:
    import geoip2.database  # type: ignore
except Exception:  # pragma: no cover
    geoip2 = None  # type: ignore


@dataclass(frozen=True)
class IpConversation:
    src: str
    dst: str
    protocol: str
    packets: int
    bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    ports: list[int]


@dataclass(frozen=True)
class IpEndpoint:
    ip: str
    packets_sent: int
    packets_recv: int
    bytes_sent: int
    bytes_recv: int
    protocols: list[str]
    peers: list[str]
    ports: list[int]
    first_seen: Optional[float]
    last_seen: Optional[float]
    geo: Optional[str]
    asn: Optional[str]
    # Bytes of packets the host addressed to itself (src == dst); they are
    # in both bytes_sent and bytes_recv. See ``bytes_total``.
    bytes_self: int = 0

    @property
    def bytes_total(self) -> int:
        """Bytes of the packets the host took part in, each counted once."""
        return self.bytes_sent + self.bytes_recv - self.bytes_self


@dataclass(frozen=True)
class IpSummary:
    path: Path
    total_packets: int
    total_bytes: int
    unique_ips: int
    unique_sources: int
    unique_destinations: int
    ipv4_count: int
    ipv6_count: int
    protocol_counts: Counter[str]
    src_counts: Counter[str]
    dst_counts: Counter[str]
    ip_category_counts: Counter[str]
    ip_mac_counts: dict[str, Counter[str]]
    ip_hostnames: dict[str, list[str]]  # the best name first
    endpoints: list[IpEndpoint]
    conversations: list[IpConversation]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    tls_client_hellos: int
    ja3_counts: Counter[str]
    ja4_counts: Counter[str]
    ja4s_counts: Counter[str]
    sni_counts: Counter[str]
    ja_reputation_hits: list[dict[str, object]]
    scanners: list[str]  # by the scan analysis
    askers: list[str]  # hosts that opened a connection or sent the first datagram
    lateral_movement_scores: list[dict[str, object]]
    intel_findings: list[dict[str, object]]
    detections: list[dict[str, object]]
    errors: list[str]
    confirmed_tcp_service_ports: dict[str, list[int]] = field(default_factory=dict)
    confirmed_udp_service_ports: dict[str, list[int]] = field(default_factory=dict)  # those that answered
    # Browser (MS-BRWS) announced identity per IP.
    ip_roles: dict[str, list[str]] = field(default_factory=dict)
    ip_os: dict[str, str] = field(default_factory=dict)
    # Per-IP geo/ASN/org enrichment (MaxMind DB and/or online lookup). Keyed by
    # IP -> {country, city, asn, org, hosting, proxy, source}.
    ip_enrichment: dict[str, dict[str, str]] = field(default_factory=dict)

    @cached_property
    def scanning(self) -> frozenset[str]:
        return frozenset(self.scanners)

    @cached_property
    def asking(self) -> frozenset[str]:
        return frozenset(self.askers)


def _enrich_ips_online(
    ips: list[str], timeout: float = 6.0
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Look up geo/ASN/org for public IPs via the free ip-api.com batch API
    (no key, <=100 IPs/request). Opt-in (--ip-geo) because it sends the observed
    public IPs to a third party. Flags hosting/proxy/mobile networks, which is
    high-value triage context (bulletproof hosting, VPN/anonymizer egress)."""
    out: dict[str, dict[str, str]] = {}
    errors: list[str] = []
    if not network_egress_allowed():
        return out, ["ip-api.com lookup skipped: network egress is disabled."]
    if not allow_plaintext_egress():
        return out, [
            "ip-api.com lookup skipped: provider endpoint is plaintext HTTP; "
            "set PCAPPER_ALLOW_PLAINTEXT_EGRESS=1 to allow this opt-in disclosure."
        ]
    fields = "status,country,countryCode,regionName,city,isp,org,as,asname,hosting,proxy,mobile,query"
    unique = [ip for ip in dict.fromkeys(ips) if ip]
    for i in range(0, len(unique), 100):
        batch = unique[i : i + 100]
        body = json.dumps(
            [{"query": ip, "fields": fields, "lang": "en"} for ip in batch]
        ).encode("utf-8")
        req = api_request(
            "http://ip-api.com/batch",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = read_json(resp)
        except LOOKUP_ERRORS as exc:
            errors.append(f"ip-api.com lookup failed: {exc}")
            break
        if not isinstance(payload, list):
            continue
        for entry in payload:
            if not isinstance(entry, dict) or entry.get("status") != "success":
                continue
            ip = str(entry.get("query", ""))
            if not ip:
                continue
            geo_parts = [
                str(p)
                for p in (entry.get("city"), entry.get("regionName"), entry.get("country"))
                if p
            ]
            asn_field = str(entry.get("as", "") or "")
            org = str(entry.get("org", "") or entry.get("isp", "") or entry.get("asname", "") or "")
            out[ip] = {
                "country": str(entry.get("country", "") or ""),
                "country_code": str(entry.get("countryCode", "") or ""),
                "geo": ", ".join(geo_parts),
                "asn": asn_field,
                "org": org,
                "hosting": "yes" if entry.get("hosting") else "",
                "proxy": "yes" if entry.get("proxy") else "",
                "mobile": "yes" if entry.get("mobile") else "",
                "source": "ip-api.com",
            }
    return out, errors


def _tcp_is_syn(flags: object) -> bool:
    value = tcp_flags_int(flags)
    return bool(value & 0x02) and not bool(value & 0x10)


def _tcp_is_synack(flags: object) -> bool:
    value = tcp_flags_int(flags)
    return bool(value & 0x02) and bool(value & 0x10)


def _is_unicast_host_address(addr: str) -> bool:
    """A real host address: not multicast/link-local/loopback/unspecified and
    not a .0/.255 network or broadcast literal (discovery chatter, not a peer)."""
    ip = ip_object(addr)
    if ip is None:
        return False
    if ip.is_multicast or ip.is_link_local or ip.is_loopback or ip.is_unspecified:
        return False
    return not (addr.endswith(".255") or addr.endswith(".0"))


def _is_internal_host_address(addr: str) -> bool:
    """An RFC1918-style unicast host (see :func:`_is_unicast_host_address`)."""
    ip = ip_object(addr)
    return ip is not None and is_private_ip(addr) and not ip.is_reserved and _is_unicast_host_address(addr)


def host_role(summary: IpSummary, ip: str) -> str:
    """What a host does here: what it calls itself in its announcements, else
    what the traffic shows."""
    announced = browser_role(summary.ip_roles.get(ip, []))
    if announced:
        return announced
    if ip in summary.scanning:
        return "scanner"
    if summary.confirmed_tcp_service_ports.get(ip) or summary.confirmed_udp_service_ports.get(ip):
        return "server"
    if ip in summary.asking:
        return "client"
    return "silent" if summary.src_counts.get(ip, 0) == 0 else "-"


def merge_ips_summaries(summaries: Iterable[IpSummary]) -> IpSummary:
    summary_list = list(summaries)
    if not summary_list:
        return IpSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            total_bytes=0,
            unique_ips=0,
            unique_sources=0,
            unique_destinations=0,
            ipv4_count=0,
            ipv6_count=0,
            protocol_counts=Counter(),
            src_counts=Counter(),
            dst_counts=Counter(),
            ip_category_counts=Counter(),
            ip_mac_counts={},
            ip_hostnames={},
            endpoints=[],
            conversations=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=0.0,
            tls_client_hellos=0,
            ja3_counts=Counter(),
            ja4_counts=Counter(),
            ja4s_counts=Counter(),
            sni_counts=Counter(),
            ja_reputation_hits=[],
            scanners=[],
            askers=[],
            lateral_movement_scores=[],
            intel_findings=[],
            detections=[],
            errors=[],
        )

    total_packets = 0
    total_bytes = 0
    tls_client_hellos = 0
    duration_seconds = 0.0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    protocol_counts: Counter[str] = Counter()
    src_counts: Counter[str] = Counter()
    dst_counts: Counter[str] = Counter()
    ip_category_counts: Counter[str] = Counter()
    ip_mac_counts: dict[str, Counter[str]] = {}
    ip_hostnames: dict[str, list[str]] = {}
    ip_roles: dict[str, list[str]] = {}
    ip_os: dict[str, str] = {}
    ja3_counts: Counter[str] = Counter()
    ja4_counts: Counter[str] = Counter()
    ja4s_counts: Counter[str] = Counter()
    sni_counts: Counter[str] = Counter()

    endpoint_map: dict[str, dict[str, object]] = {}
    conversation_map: dict[tuple[str, str, str], dict[str, object]] = {}
    all_ips: set[str] = set()

    lateral_movement_scores: list[dict[str, object]] = []
    intel_findings: list[dict[str, object]] = []

    error_seen: set[str] = set()
    errors: list[str] = []

    confirmed: dict[str, dict[str, set[int]]] = {"tcp": defaultdict(set), "udp": defaultdict(set)}

    for summary in summary_list:
        total_packets += summary.total_packets
        total_bytes += summary.total_bytes
        tls_client_hellos += summary.tls_client_hellos
        if summary.duration_seconds is not None:
            duration_seconds += summary.duration_seconds

        if summary.first_seen is not None:
            if first_seen is None or summary.first_seen < first_seen:
                first_seen = summary.first_seen
        if summary.last_seen is not None:
            if last_seen is None or summary.last_seen > last_seen:
                last_seen = summary.last_seen

        protocol_counts.update(summary.protocol_counts)
        src_counts.update(summary.src_counts)
        dst_counts.update(summary.dst_counts)
        ip_category_counts.update(summary.ip_category_counts)
        for ip_value, counter in summary.ip_mac_counts.items():
            existing = ip_mac_counts.setdefault(ip_value, Counter())
            existing.update(counter)
        for ip_value, names in summary.ip_hostnames.items():
            ip_hostnames[ip_value] = list(dict.fromkeys([*ip_hostnames.get(ip_value, ()), *names]))
        for ip_value, roles in (getattr(summary, "ip_roles", {}) or {}).items():
            ip_roles.setdefault(ip_value, list(roles))
        for ip_value, os_text in (getattr(summary, "ip_os", {}) or {}).items():
            ip_os.setdefault(ip_value, os_text)
        ja3_counts.update(summary.ja3_counts)
        ja4_counts.update(summary.ja4_counts)
        ja4s_counts.update(summary.ja4s_counts)
        sni_counts.update(summary.sni_counts)
        for carrier, told in (("tcp", summary.confirmed_tcp_service_ports), ("udp", summary.confirmed_udp_service_ports)):
            for ip_text, ports in told.items():
                confirmed[carrier][ip_text].update(ports)

        all_ips.update(summary.src_counts.keys())
        all_ips.update(summary.dst_counts.keys())

        for err in summary.errors:
            if err in error_seen:
                continue
            error_seen.add(err)
            errors.append(err)

        for endpoint in summary.endpoints:
            entry = endpoint_map.setdefault(
                endpoint.ip,
                {
                    "packets_sent": 0,
                    "packets_recv": 0,
                    "bytes_sent": 0,
                    "bytes_recv": 0,
                    "bytes_self": 0,
                    "protocols": set(),
                    "peers": set(),
                    "ports": set(),
                    "first_seen": None,
                    "last_seen": None,
                    "geo": None,
                    "asn": None,
                },
            )
            entry["packets_sent"] = int(entry["packets_sent"]) + endpoint.packets_sent
            entry["packets_recv"] = int(entry["packets_recv"]) + endpoint.packets_recv
            entry["bytes_sent"] = int(entry["bytes_sent"]) + endpoint.bytes_sent
            entry["bytes_recv"] = int(entry["bytes_recv"]) + endpoint.bytes_recv
            entry["bytes_self"] = int(entry["bytes_self"]) + endpoint.bytes_self
            entry["protocols"].update(endpoint.protocols)
            entry["peers"].update(endpoint.peers)
            entry["ports"].update(endpoint.ports)

            ep_first = endpoint.first_seen
            ep_last = endpoint.last_seen
            cur_first = entry["first_seen"]
            cur_last = entry["last_seen"]
            if ep_first is not None and (cur_first is None or ep_first < cur_first):
                entry["first_seen"] = ep_first
            if ep_last is not None and (cur_last is None or ep_last > cur_last):
                entry["last_seen"] = ep_last

            if entry["geo"] is None and endpoint.geo:
                entry["geo"] = endpoint.geo
            if entry["asn"] is None and endpoint.asn:
                entry["asn"] = endpoint.asn

        for conv in summary.conversations:
            key = (conv.src, conv.dst, conv.protocol)
            entry = conversation_map.setdefault(
                key,
                {
                    "packets": 0,
                    "bytes": 0,
                    "first_seen": None,
                    "last_seen": None,
                    "ports": set(),
                },
            )
            entry["packets"] = int(entry["packets"]) + conv.packets
            entry["bytes"] = int(entry["bytes"]) + conv.bytes
            entry["ports"].update(conv.ports)

            cur_first = entry["first_seen"]
            cur_last = entry["last_seen"]
            if conv.first_seen is not None and (
                cur_first is None or conv.first_seen < cur_first
            ):
                entry["first_seen"] = conv.first_seen
            if conv.last_seen is not None and (
                cur_last is None or conv.last_seen > cur_last
            ):
                entry["last_seen"] = conv.last_seen

    # A row several captures share is listed once, its counts added; a claim
    # of absence stands only when every capture makes it.
    from .rollup import merge_records

    ja_reputation_hits = merge_records([list(summary.ja_reputation_hits or []) for summary in summary_list])
    scanners = list(dict.fromkeys(ip for summary in summary_list for ip in summary.scanners))
    askers = {ip for summary in summary_list for ip in summary.askers}
    lateral_movement_scores = merge_records([list(summary.lateral_movement_scores or []) for summary in summary_list])
    intel_findings = merge_records([list(summary.intel_findings or []) for summary in summary_list])

    endpoint_rows: list[IpEndpoint] = []
    for ip_text, data in endpoint_map.items():
        endpoint_rows.append(
            IpEndpoint(
                ip=ip_text,
                packets_sent=int(data["packets_sent"]),
                packets_recv=int(data["packets_recv"]),
                bytes_sent=int(data["bytes_sent"]),
                bytes_recv=int(data["bytes_recv"]),
                bytes_self=int(data["bytes_self"]),
                protocols=sorted(list(data["protocols"])),
                peers=sorted(list(data["peers"])),
                ports=sorted(list(data["ports"])),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                geo=data["geo"],
                asn=data["asn"],
            )
        )

    conversation_rows: list[IpConversation] = []
    for (src, dst, proto), data in conversation_map.items():
        conversation_rows.append(
            IpConversation(
                src=src,
                dst=dst,
                protocol=proto,
                packets=int(data["packets"]),
                bytes=int(data["bytes"]),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                ports=sorted(list(data["ports"])),
            )
        )

    ipv4_count = 0
    ipv6_count = 0
    for ip_text in all_ips:
        addr = ip_object(ip_text)
        if addr is None:
            continue
        if addr.version == 4:
            ipv4_count += 1
        else:
            ipv6_count += 1

    ip_enrichment: dict[str, dict[str, str]] = {}
    for summary in summary_list:
        for ip_text, rec in (getattr(summary, "ip_enrichment", {}) or {}).items():
            ip_enrichment.setdefault(ip_text, dict(rec))

    # The rolled-up duration is the window the merged report spans (min
    # first_seen to max last_seen), as the base summary does; summing the
    # per-capture durations made one report show two different durations for
    # the same inputs, and undercounted every rate derived from it.
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, float(last_seen) - float(first_seen))
    return IpSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        total_packets=total_packets,
        total_bytes=total_bytes,
        unique_ips=len(all_ips),
        unique_sources=len(src_counts),
        unique_destinations=len(dst_counts),
        ipv4_count=ipv4_count,
        ipv6_count=ipv6_count,
        protocol_counts=protocol_counts,
        src_counts=src_counts,
        dst_counts=dst_counts,
        ip_category_counts=ip_category_counts,
        ip_mac_counts=ip_mac_counts,
        ip_hostnames=ip_hostnames,
        endpoints=endpoint_rows,
        conversations=conversation_rows,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        tls_client_hellos=tls_client_hellos,
        ja3_counts=ja3_counts,
        ja4_counts=ja4_counts,
        ja4s_counts=ja4s_counts,
        sni_counts=sni_counts,
        ja_reputation_hits=ja_reputation_hits,
        scanners=scanners,
        askers=sorted(askers),
        lateral_movement_scores=lateral_movement_scores,
        intel_findings=intel_findings,
        detections=merge_records([list(summary.detections) for summary in summary_list]),
        errors=errors,
        confirmed_tcp_service_ports={ip_text: sorted(ports) for ip_text, ports in confirmed["tcp"].items() if ports},
        confirmed_udp_service_ports={ip_text: sorted(ports) for ip_text, ports in confirmed["udp"].items() if ports},
        ip_roles=ip_roles,
        ip_os=ip_os,
        ip_enrichment=ip_enrichment,
    )


def _widen(row: dict[str, object], ts: Optional[float]) -> None:
    if ts is None:
        return
    if row["first_seen"] is None or ts < row["first_seen"]:  # type: ignore[operator]
        row["first_seen"] = ts
    if row["last_seen"] is None or ts > row["last_seen"]:  # type: ignore[operator]
        row["last_seen"] = ts


# NetBIOS names, SSDP, WS-Discovery, mDNS and LLMNR: hosts ask each other.
_PEER_PORTS = frozenset({137, 138, 1900, 3702, 5353, 5355})


def _packet_facts(pkt: object) -> Optional[tuple]:
    """``(source, destination, version, protocol, source port, destination port,
    TCP flags, (source MAC, destination MAC))`` of an IP or ARP packet. The ports
    are None without TCP or UDP, the MACs without an Ethernet header; UDP has
    the first bytes of its payload in the place of the flags. Version 0
    is ARP; a request reaches nobody by itself (the address it asks for is a host
    once it answers: a sweep of 254 addresses is no 254 hosts), so it has no
    destination."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        if l3 is None:
            return None
        l4 = pkt.lite_l4()
        ether = pkt.lite_first_ether()
        if l4 is not None and l4 is not UNSUPPORTED and ether is not UNSUPPORTED:
            src_ip, dst_ip = pkt.lite_endpoints()
            if l4[0]:
                flags = l4[4]
            else:  # without the padding of a short frame
                size = int.from_bytes(pkt.original[l4[7] - 4 : l4[7] - 2], "big") - 8
                flags = pkt.original[l4[7] : l4[7] + min(max(size, 0), 4)]
            return (src_ip, dst_ip, 4 if l3[0] == 4 else 6, "TCP" if l4[0] else "UDP", l4[1], l4[2], flags,
                    ether[1:3] if ether is not None else None)
        pkt = pkt.materialize()
    ether_layer = pkt.getlayer(Ether) if Ether is not None else None  # type: ignore[attr-defined]
    macs = (str(ether_layer.src), str(ether_layer.dst)) if ether_layer is not None else None
    ip_layer, version = pkt.getlayer(IP) if IP is not None else None, 4  # type: ignore[attr-defined]
    if ip_layer is None:
        ip_layer, version = pkt.getlayer(IPv6) if IPv6 is not None else None, 6  # type: ignore[attr-defined]
    if ip_layer is None:
        arp_layer = pkt.getlayer(ARP) if ARP is not None else None  # type: ignore[attr-defined]
        if arp_layer is None:
            return None
        src_ip, _, dst_ip, _ = arp_ends(arp_layer)
        if int(getattr(arp_layer, "op", 0) or 0) == 1:
            dst_ip = ""
        return src_ip, dst_ip, 0, _infer_other_protocol(pkt, arp_layer, True), None, None, 0, macs
    src_ip, dst_ip = str(getattr(ip_layer, "src", "")), str(getattr(ip_layer, "dst", ""))
    for layer, protocol in ((TCP, "TCP"), (UDP, "UDP")):
        found = pkt.getlayer(layer) if layer is not None else None  # type: ignore[attr-defined]
        if found is not None:
            sport, dport = getattr(found, "sport", None), getattr(found, "dport", None)
            known = sport is not None and dport is not None
            return (src_ip, dst_ip, version, protocol, int(sport) if known else None, int(dport) if known else None,
                    getattr(found, "flags", 0) if protocol == "TCP" else b"" if getattr(found, "len", None) == 8 else bytes(found.payload)[:4], macs)
    return src_ip, dst_ip, version, _infer_other_protocol(pkt, ip_layer, False), None, None, 0, macs


@lru_cache(maxsize=100000)
def _classify_ip(ip_text: str) -> list[str]:
    categories: list[str] = []
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return ["invalid"]

    if addr.version == 4 and ip_text == "255.255.255.255":
        categories.append("broadcast")
    if addr.is_multicast:
        categories.append("multicast")
    if addr.is_loopback:
        categories.append("loopback")
    if addr.is_link_local:
        categories.append("link_local")
    if is_private_ip(ip_text):
        categories.append("private")
    if addr.is_reserved:
        categories.append("reserved")
    if addr.is_unspecified:
        categories.append("unspecified")
    if addr.is_global or is_stand_in(ip_text):
        categories.append("public")

    if not categories:
        categories.append("unknown")
    return categories


def _load_reputation_list(path_value: Optional[str]) -> dict[str, str]:
    if not path_value:
        return {}
    path = Path(path_value)
    if not path.exists():
        return {}

    raw = safe_read_text(path, encoding="utf-8", errors="ignore")
    if not raw:
        return {}
    raw = raw.strip()
    if not raw:
        return {}

    if raw.lstrip().startswith("{"):
        try:
            data = json.loads(raw)
        except Exception:
            return {}
        if isinstance(data, dict):
            return {str(k).strip(): str(v) for k, v in data.items()}
        if isinstance(data, list):
            return {str(item).strip(): "listed" for item in data}
        return {}

    rep: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "," in line:
            key, label = line.split(",", 1)
            rep[key.strip()] = label.strip() or "listed"
        else:
            rep[line] = "listed"
    return rep


def _fingerprint_hits(sessions: list[TlsSession]) -> list[dict[str, object]]:
    """The TLS fingerprints that are on the analyst's own lists."""
    lists = {kind: _load_reputation_list(os.environ.get(f"PCAPPER_{kind}_REP")) for kind in ("JA3", "JA4", "JA4S")}
    rows: dict[tuple[str, str], dict[str, object]] = {}
    for session in sessions if any(lists.values()) else ():
        shown = [("JA3", session.hello.ja3), ("JA4", session.hello.ja4)] if session.hello else []
        shown += [("JA4S", session.answer.ja4s)] if session.answer else []
        for kind, fingerprint in shown:
            if fingerprint not in lists[kind]:
                continue
            row = rows.setdefault((kind, fingerprint), {
                "type": kind, "fingerprint": fingerprint, "label": lists[kind][fingerprint], "count": 0,
                "clients": Counter(), "servers": Counter(),
            })
            row["count"] += 1  # type: ignore[operator]
            row["clients"][session.client] += 1  # type: ignore[index]
            row["servers"][session.server] += 1  # type: ignore[index]
    return list(rows.values())


def _load_geoip_readers() -> tuple[object | None, object | None, list[str]]:
    errors: list[str] = []
    city_db = os.environ.get("PCAPPER_GEOIP_CITY_DB")
    asn_db = os.environ.get("PCAPPER_GEOIP_ASN_DB")

    if (city_db or asn_db) and ("geoip2" not in globals() or geoip2 is None):  # type: ignore[truthy-bool]
        errors.append(
            "GeoIP DB configured but geoip2 is not installed (pip install geoip2)."
        )
        return None, None, errors
    city_reader = None
    asn_reader = None

    if city_db:
        try:
            city_reader = geoip2.database.Reader(city_db)  # type: ignore[attr-defined]
        except Exception:
            city_reader = None
    if asn_db:
        try:
            asn_reader = geoip2.database.Reader(asn_db)  # type: ignore[attr-defined]
        except Exception:
            asn_reader = None
    return city_reader, asn_reader, errors


def _geoip_lookup(
    ip_text: str, city_reader: object | None, asn_reader: object | None
) -> tuple[Optional[str], Optional[str]]:
    geo_label = None
    asn_label = None

    if city_reader is not None:
        try:
            city_resp = city_reader.city(ip_text)  # type: ignore[attr-defined]
            country = getattr(getattr(city_resp, "country", None), "name", None)
            city = getattr(getattr(city_resp, "city", None), "name", None)
            region = None
            subdivisions = getattr(city_resp, "subdivisions", None)
            if subdivisions:
                try:
                    region = subdivisions.most_specific.name
                except Exception:
                    region = None
            parts = [p for p in [city, region, country] if p]
            if parts:
                geo_label = ", ".join(parts)
        except Exception:
            geo_label = None

    if asn_reader is not None:
        try:
            asn_resp = asn_reader.asn(ip_text)  # type: ignore[attr-defined]
            asn = getattr(asn_resp, "autonomous_system_number", None)
            org = getattr(asn_resp, "autonomous_system_organization", None)
            if asn or org:
                asn_label = f"AS{asn} {org}".strip()
        except Exception:
            asn_label = None

    return geo_label, asn_label


def _fetch_json(
    url: str, secrets: dict[str, str], timeout: float = 5.0
) -> Optional[dict[str, object]]:
    """The JSON object ``url`` answers with, or None; ``secrets`` are the
    headers carrying the API key."""
    if not network_egress_allowed():
        return None
    req = api_request(url, secrets=secrets, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = read_json(resp)
    except LOOKUP_ERRORS:
        return None
    return payload if isinstance(payload, dict) else None


def _abuseipdb_lookup(ip_text: str, api_key: str) -> Optional[dict[str, object]]:
    # Wire-derived text goes into a URL: percent-encode it (no path/query games).
    ip_text = urllib.parse.quote(ip_text, safe="")
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_text}&maxAgeInDays=90&verbose=true"
    data = _fetch_json(url, {"Key": api_key})
    if not data:
        return None
    payload = data.get("data")
    if not isinstance(payload, dict):
        return None
    return {
        "source": "AbuseIPDB",
        "score": payload.get("abuseConfidenceScore"),
        "reports": payload.get("totalReports"),
        "usage": payload.get("usageType"),
        "isp": payload.get("isp"),
        "country": payload.get("countryCode"),
    }


def _otx_lookup(ip_text: str, api_key: str) -> Optional[dict[str, object]]:
    ip_text = urllib.parse.quote(ip_text, safe="")
    url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip_text}/general"
    data = _fetch_json(url, {"X-OTX-API-KEY": api_key})
    if not data:
        return None
    pulse_info = data.get("pulse_info")
    if not isinstance(pulse_info, dict):
        return None
    pulse_count = pulse_info.get("count")
    if pulse_count is None:
        return None
    return {
        "source": "OTX",
        "pulses": pulse_count,
    }


def _virustotal_lookup(ip_text: str, api_key: str) -> Optional[dict[str, object]]:
    ip_text = urllib.parse.quote(ip_text, safe="")
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_text}"
    data = _fetch_json(url, {"x-apikey": api_key})
    if not data:
        return None
    data_obj = data.get("data")
    if not isinstance(data_obj, dict):
        return None
    attrs = data_obj.get("attributes")
    if not isinstance(attrs, dict):
        return None
    stats = attrs.get("last_analysis_stats")
    if not isinstance(stats, dict):
        return None
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0)
    return {
        "source": "VirusTotal",
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
    }


def _infer_other_protocol(pkt, ip_layer, is_arp: bool) -> str:
    """Protocol label for a packet that is neither TCP nor UDP.

    scapy has no single ``ICMPv6`` layer class (the old import of one silently
    failed, so ICMPv6 was always reported as OTHER); the IPv6 next-header
    field is the reliable test.
    """
    if is_arp:
        return "ARP"
    if ICMP is not None and pkt.getlayer(ICMP) is not None:
        return "ICMP"
    if ip_layer is not None and getattr(ip_layer, "nh", None) == _IPV6_NH_ICMPV6:
        return "ICMPv6"
    return "OTHER"


@memoize_analysis
def analyze_ips(
    path: Path,
    show_status: bool = True,
    geo_lookup: bool = False,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> IpSummary:
    errors: list[str] = []
    if IP is None and IPv6 is None and ARP is None:
        errors.append("Scapy IP layers unavailable; install scapy for IP analysis.")
        return IpSummary(
            path=path,
            total_packets=0,
            total_bytes=0,
            unique_ips=0,
            unique_sources=0,
            unique_destinations=0,
            ipv4_count=0,
            ipv6_count=0,
            protocol_counts=Counter(),
            src_counts=Counter(),
            dst_counts=Counter(),
            ip_category_counts=Counter(),
            ip_mac_counts={},
            ip_hostnames={},
            endpoints=[],
            conversations=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
            tls_client_hellos=0,
            ja3_counts=Counter(),
            ja4_counts=Counter(),
            ja4s_counts=Counter(),
            sni_counts=Counter(),
            ja_reputation_hits=[],
            scanners=[],
            askers=[],
            lateral_movement_scores=[],
            intel_findings=[],
            detections=[],
            errors=errors,
        )

    total_packets = 0
    total_bytes = 0
    protocol_counts: Counter[str] = Counter()
    src_counts: Counter[str] = Counter()
    dst_counts: Counter[str] = Counter()
    ip_category_counts: Counter[str] = Counter()
    ip_mac_counts: dict[str, Counter[str]] = defaultdict(Counter)

    endpoints: dict[str, dict[str, object]] = defaultdict(
        lambda: {
            "packets_sent": 0,
            "packets_recv": 0,
            "bytes_sent": 0,
            "bytes_recv": 0,
            "bytes_self": 0,
            "protocols": set(),
            "peers": set(),
            "ports": set(),
            "first_seen": None,
            "last_seen": None,
        }
    )

    conversations: dict[tuple[str, str, str], dict[str, object]] = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "ports": set(),
            "first_seen": None,
            "last_seen": None,
        }
    )

    unique_ips: set[str] = set()
    src_ips: set[str] = set()
    dst_ips: set[str] = set()

    ipv4_set: set[str] = set()
    ipv6_set: set[str] = set()

    # (client, server and their ports) of connections and exchanges
    tcp_asked: set[tuple[str, str, int, int]] = set()
    tcp_halves: set[tuple[str, str, int, int]] = set()  # one side of those opened before the capture
    askers: set[str] = set()  # hosts that opened any
    confirmed_tcp_service_ports: dict[str, set[int]] = defaultdict(set)
    udp_asked: set[tuple[str, str, int, int]] = set()
    confirmed_udp_service_ports: dict[str, set[int]] = defaultdict(set)
    admin_reach: dict[str, dict[int, set[str]]] = defaultdict(lambda: defaultdict(set))

    tls_client_hellos = 0
    ja3_counts: Counter[str] = Counter()
    ja4_counts: Counter[str] = Counter()
    ja4s_counts: Counter[str] = Counter()
    sni_counts: Counter[str] = Counter()

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    skipped_endpoints = 0
    skipped_conversations = 0

    def _record_mac(ip_text: str, mac: str) -> None:
        if not ip_text or not mac:
            return
        mac_value = mac.lower()
        if mac_value == "00:00:00:00:00:00":
            return
        counter = ip_mac_counts[ip_text]
        if mac_value in counter or len(counter) < MAX_SET_VALUES:
            counter[mac_value] += 1

    def _count_asker(pkt: object, ip_text: str) -> None:
        nonlocal total_packets, total_bytes, first_seen, last_seen, skipped_endpoints
        size = packet_length(pkt)
        total_packets += 1
        total_bytes += size
        counter_inc(protocol_counts, "ARP")
        ts = time_of(pkt)
        if ts is not None:
            first_seen = ts if first_seen is None else min(first_seen, ts)
            last_seen = ts if last_seen is None else max(last_seen, ts)
        if not ip_text or ip_text == "0.0.0.0":
            return  # a host that has no address yet
        for known in (ipv4_set, unique_ips, src_ips):
            set_add_cap(known, ip_text, max_size=MAX_UNIQUE_IPS)
        counter_inc(src_counts, ip_text)
        for category in _classify_ip(ip_text):
            counter_inc(ip_category_counts, category)
        eth_layer = pkt.getlayer(Ether) if Ether is not None else None  # type: ignore[attr-defined]
        if eth_layer is not None:
            _record_mac(ip_text, str(getattr(eth_layer, "src", "")))
        if ip_text not in endpoints and len(endpoints) >= MAX_ENDPOINTS:
            skipped_endpoints += 1
            return
        entry = endpoints[ip_text]
        entry["packets_sent"] = int(entry["packets_sent"]) + 1
        entry["bytes_sent"] = int(entry["bytes_sent"]) + size
        set_add_cap(entry["protocols"], "ARP", max_size=MAX_SET_VALUES)
        _widen(entry, ts)

    skipped_packets = 0
    first_skip_error: str | None = None

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        try:
            facts = _packet_facts(pkt)
            if facts is None:
                continue
            src_ip, dst_ip, version, protocol, sport, dport, flags, macs = facts
            if version == 0 and not dst_ip:  # an ARP request
                _count_asker(pkt, src_ip)
                continue
            family_set = ipv6_set if version == 6 else ipv4_set
            for ip_text in (src_ip, dst_ip):
                if ip_text:
                    set_add_cap(family_set, ip_text, max_size=MAX_UNIQUE_IPS)
            if not src_ip or not dst_ip:
                continue
            if macs is not None:
                _record_mac(src_ip, macs[0])
                _record_mac(dst_ip, macs[1])

            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len
            counter_inc(protocol_counts, protocol)
            set_add_cap(unique_ips, src_ip, max_size=MAX_UNIQUE_IPS)
            set_add_cap(unique_ips, dst_ip, max_size=MAX_UNIQUE_IPS)
            set_add_cap(src_ips, src_ip, max_size=MAX_UNIQUE_IPS)
            set_add_cap(dst_ips, dst_ip, max_size=MAX_UNIQUE_IPS)
            counter_inc(src_counts, src_ip)
            counter_inc(dst_counts, dst_ip)
            for ip_text in (src_ip, dst_ip):
                for category in _classify_ip(ip_text):
                    counter_inc(ip_category_counts, category)

            ts = time_of(pkt)
            if ts is not None:
                if first_seen is None or ts < first_seen:
                    first_seen = ts
                if last_seen is None or ts > last_seen:
                    last_seen = ts

            conv_key = (src_ip, dst_ip, protocol)
            if conv_key not in conversations and len(conversations) >= MAX_CONVERSATIONS:
                skipped_conversations += 1
            else:
                conv = conversations[conv_key]
                conv["packets"] = int(conv["packets"]) + 1
                conv["bytes"] = int(conv["bytes"]) + pkt_len
                _widen(conv, ts)
                if sport is not None:
                    set_add_cap(conv["ports"], sport, max_size=MAX_SET_VALUES)
                    set_add_cap(conv["ports"], dport, max_size=MAX_SET_VALUES)

            if sport is not None:
                flow_key, reverse_key = (src_ip, dst_ip, sport, dport), (dst_ip, src_ip, dport, sport)
                if protocol == "TCP":
                    if dport in LATERAL_PORTS:
                        admin_reach[src_ip][dport].add(dst_ip)
                    if _tcp_is_syn(flags):
                        askers.add(src_ip)
                        if len(tcp_asked) < MAX_CONVERSATIONS:
                            tcp_asked.add(flow_key)
                    elif _tcp_is_synack(flags):
                        confirmed_tcp_service_ports[src_ip].add(sport)
                    elif int(flags) & 0x04:
                        pass  # refused, or cut off
                    elif reverse_key in tcp_halves:  # both sides speak, and the opening came before the capture
                        if is_service_port(sport) != is_service_port(dport):
                            server, port, client = (src_ip, sport, dst_ip) if is_service_port(sport) else (dst_ip, dport, src_ip)
                            confirmed_tcp_service_ports[server].add(port)
                            askers.add(client)
                    elif flow_key not in tcp_asked and reverse_key not in tcp_asked and len(tcp_halves) < MAX_CONVERSATIONS:
                        tcp_halves.add(flow_key)
                elif sport in _PEER_PORTS or dport in _PEER_PORTS:
                    pass  # every host speaks these: they make none a server
                elif reverse_key in udp_asked:
                    confirmed_udp_service_ports[src_ip].add(sport)
                elif flow_key not in udp_asked and len(udp_asked) < MAX_CONVERSATIONS:
                    if answers_a_client(sport, dport, flags):
                        udp_asked.add(reverse_key)
                        askers.add(dst_ip)
                        confirmed_udp_service_ports[src_ip].add(sport)
                    else:
                        udp_asked.add(flow_key)
                        askers.add(src_ip)

            for ip_text, peer, port, way in ((src_ip, dst_ip, sport, "sent"), (dst_ip, src_ip, dport, "recv")):
                if ip_text not in endpoints and len(endpoints) >= MAX_ENDPOINTS:
                    skipped_endpoints += 1
                    continue
                entry = endpoints[ip_text]
                entry[f"packets_{way}"] = int(entry[f"packets_{way}"]) + 1
                entry[f"bytes_{way}"] = int(entry[f"bytes_{way}"]) + pkt_len
                if way == "recv" and src_ip == dst_ip:
                    entry["bytes_self"] = int(entry["bytes_self"]) + pkt_len
                set_add_cap(entry["protocols"], protocol, max_size=MAX_SET_VALUES)
                set_add_cap(entry["peers"], peer, max_size=MAX_SET_VALUES)
                if port is not None:
                    set_add_cap(entry["ports"], port, max_size=MAX_SET_VALUES)
                _widen(entry, ts)

        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)
    if skipped_packets:
        errors.append(
            f"{plural(skipped_packets, 'packet')} skipped after a parse error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if skipped_endpoints:
        errors.append(
            limit_note(MAX_ENDPOINTS, "hosts", "PCAPPER_MAX_ENDPOINTS", f"{plural(skipped_endpoints, 'packet')} of later ones not counted")
        )
    if skipped_conversations:
        errors.append(
            limit_note(MAX_CONVERSATIONS, "conversations", "PCAPPER_MAX_CONVERSATIONS", f"{plural(skipped_conversations, 'packet')} of later ones not counted")
        )
    if len(unique_ips) >= MAX_UNIQUE_IPS:
        errors.append(limit_note(MAX_UNIQUE_IPS, "addresses", "PCAPPER_MAX_UNIQUE_IPS", "the others are not counted"))
    if any(len(values) >= MAX_SET_VALUES for data in endpoints.values() for values in (data["peers"], data["ports"])):
        errors.append(limit_note(MAX_SET_VALUES, "peers or ports of one host", "PCAPPER_MAX_SET_VALUES", "its numbers are lower bounds"))

    endpoint_rows: list[IpEndpoint] = []
    for ip_text, data in endpoints.items():
        endpoint_rows.append(
            IpEndpoint(
                ip=ip_text,
                packets_sent=int(data["packets_sent"]),
                packets_recv=int(data["packets_recv"]),
                bytes_sent=int(data["bytes_sent"]),
                bytes_recv=int(data["bytes_recv"]),
                bytes_self=int(data["bytes_self"]),
                protocols=sorted(list(data["protocols"])),
                peers=sorted(list(data["peers"])),
                ports=sorted(list(data["ports"])),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                geo=None,
                asn=None,
            )
        )

    conversation_rows: list[IpConversation] = []
    for (src_ip, dst_ip, protocol), data in conversations.items():
        conversation_rows.append(
            IpConversation(
                src=src_ip,
                dst=dst_ip,
                protocol=protocol,
                packets=int(data["packets"]),
                bytes=int(data["bytes"]),
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                ports=sorted(list(data["ports"])),
            )
        )

    from .scan import analyze_scan, scans_over

    scanners = analyze_scan(path, show_status=False, packets=packets, meta=meta).scanners
    scan_findings, scan_errors = scans_over(("TCP", "UDP"), path, packets, meta)
    errors.extend(error for error in scan_errors if error not in errors)

    # One internal host in sessions with many others over the services that a
    # session moves with. A port that never answered is a sweep, not a session.
    lateral_movement_scores: list[dict[str, object]] = []
    for client, by_port in admin_reach.items():
        if not _is_internal_host_address(client):
            continue
        by_service: dict[str, set[str]] = defaultdict(set)
        for port, reached in by_port.items():
            by_service[LATERAL_PORTS[port]].update(
                host for host in reached if host != client and _is_internal_host_address(host) and port in confirmed_tcp_service_ports.get(host, ()))
        by_service = {service: reached for service, reached in by_service.items() if reached}
        hosts = set().union(*by_service.values()) if by_service else set()
        if len(hosts) >= LATERAL_HOSTS:
            lateral_movement_scores.append({
                "ip": client,
                "host_count": len(hosts),
                "hosts": sorted(hosts),
                "services": {service: sorted(reached) for service, reached in sorted(by_service.items())},
            })

    intel_findings: list[dict[str, object]] = []
    # Names and fingerprints from the one reader of TLS sessions.
    sessions = analyze_tls_sessions(path, show_status=False, packets=packets, meta=meta).sessions
    for session in sessions:
        if session.hello:
            tls_client_hellos += 1
            counter_inc(ja3_counts, session.hello.ja3)
            counter_inc(ja4_counts, session.hello.ja4)
        if session.answer:
            counter_inc(ja4s_counts, session.answer.ja4s)
        if session.name:
            counter_inc(sni_counts, session.name)
    ja_reputation_hits = _fingerprint_hits(sessions)
    geo_reader, asn_reader, geo_errors = _load_geoip_readers()
    errors.extend(geo_errors)

    abuse_key = os.environ.get("PCAPPER_ABUSEIPDB_KEY")
    otx_key = os.environ.get("PCAPPER_OTX_KEY")
    vt_key = vt_api_key()
    opt_in_raw = os.environ.get("PCAPPER_INTEL_OPT_IN", "0").strip().lower()
    opt_in = opt_in_raw in {"1", "true", "yes", "y"}
    if not opt_in:
        # The notice answers keys set for these lookups; a VT_API_KEY set for
        # -vt does not ask for IP reputation, so it does not raise it.
        if abuse_key or otx_key or os.environ.get("PCAPPER_VT_KEY"):
            errors.append(
                "External IP intelligence lookups disabled; set PCAPPER_INTEL_OPT_IN=1 to enable."
            )
        abuse_key = None
        otx_key = None
        vt_key = None
    intel_limit = env_int("PCAPPER_IP_INTEL_LIMIT", 10, minimum=0)

    top_endpoints = sorted(
        endpoint_rows,
        key=lambda e: e.bytes_total,
        reverse=True,
    )

    enriched: dict[str, tuple[Optional[str], Optional[str]]] = {}
    for endpoint in top_endpoints:
        if len(enriched) >= intel_limit:
            break
        if not is_public_ip(endpoint.ip) or is_stand_in(endpoint.ip):
            continue

        geo_label, asn_label = _geoip_lookup(endpoint.ip, geo_reader, asn_reader)
        enriched[endpoint.ip] = (geo_label, asn_label)

        if abuse_key:
            abuse_data = _abuseipdb_lookup(endpoint.ip, abuse_key)
            if abuse_data and abuse_data.get("score"):
                intel_findings.append(
                    {
                        "ip": endpoint.ip,
                        **abuse_data,
                    }
                )

        if otx_key:
            otx_data = _otx_lookup(endpoint.ip, otx_key)
            if otx_data and otx_data.get("pulses"):
                intel_findings.append(
                    {
                        "ip": endpoint.ip,
                        **otx_data,
                    }
                )

        if vt_key:
            vt_data = _virustotal_lookup(endpoint.ip, vt_key)
            if vt_data and (vt_data.get("malicious") or vt_data.get("suspicious")):
                intel_findings.append(
                    {
                        "ip": endpoint.ip,
                        **vt_data,
                    }
                )

    if enriched:
        updated_rows: list[IpEndpoint] = []
        for endpoint in endpoint_rows:
            geo_label, asn_label = enriched.get(endpoint.ip, (None, None))
            updated_rows.append(
                IpEndpoint(
                    ip=endpoint.ip,
                    packets_sent=endpoint.packets_sent,
                    packets_recv=endpoint.packets_recv,
                    bytes_sent=endpoint.bytes_sent,
                    bytes_recv=endpoint.bytes_recv,
                    bytes_self=endpoint.bytes_self,
                    protocols=endpoint.protocols,
                    peers=endpoint.peers,
                    ports=endpoint.ports,
                    first_seen=endpoint.first_seen,
                    last_seen=endpoint.last_seen,
                    geo=geo_label,
                    asn=asn_label,
                )
            )
        endpoint_rows = updated_rows

    # Build the per-IP geo/ASN/org enrichment map. MaxMind (offline) results come
    # first; the opt-in online ip-api.com lookup fills the rest (and adds org /
    # hosting / proxy context MaxMind alone does not provide).
    ip_enrichment: dict[str, dict[str, str]] = {}
    for ip_text, (geo_label, asn_label) in enriched.items():
        rec: dict[str, str] = {"source": "maxmind"}
        if geo_label:
            rec["geo"] = geo_label
        if asn_label:
            rec["asn"] = asn_label
        if rec.get("geo") or rec.get("asn"):
            ip_enrichment[ip_text] = rec
    if geo_lookup:
        # Prioritise the highest-volume public peers within the rate-limit window.
        public_ips = [
            e.ip
            for e in sorted(endpoint_rows, key=lambda e: e.bytes_total, reverse=True)
            if is_public_ip(e.ip) and not is_stand_in(e.ip)
        ][:100]
        online, online_errors = _enrich_ips_online(public_ips)
        errors.extend(online_errors)
        for ip_text, rec in online.items():
            existing = ip_enrichment.get(ip_text, {})
            # Online org/hosting/proxy augment MaxMind geo/asn.
            merged = {**rec, **{k: v for k, v in existing.items() if v}}
            ip_enrichment[ip_text] = merged

    if geo_reader is not None:
        try:
            geo_reader.close()  # type: ignore[attr-defined]
        except Exception:
            pass
    if asn_reader is not None:
        try:
            asn_reader.close()  # type: ignore[attr-defined]
        except Exception:
            pass

    from .hostname import analyze_hostname, names_by_address

    ip_hostnames = names_by_address(analyze_hostname(path, target_ip=None, show_status=False, packets=packets, meta=meta).findings)

    detections: list[dict[str, object]] = []
    if total_packets:
        detections += scan_findings
        for item in sorted(lateral_movement_scores, key=lambda row: row["host_count"], reverse=True):  # type: ignore[arg-type, return-value]
            client = str(item["ip"])
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Remote administration of many hosts",
                    "src": client,
                    "attack": "T1021",
                    "details": lateral_reach(client, {name: set(reached) for name, reached in item["services"].items()})  # type: ignore[attr-defined]
                    + ". An administrator, a backup or an inventory does this too.",
                }
            )

        for hit in ja_reputation_hits:
            detections.append(
                {
                    "severity": "warning",
                    "summary": "TLS fingerprint on the reputation list",
                    "details": f"{hit['label']}: {hit['type']} {hit['fingerprint']}, {plural(int(hit['count']), 'session')}",
                    "top_sources": hit["clients"].most_common(5),
                    "top_destinations": hit["servers"].most_common(5),
                }
            )

    # What Windows hosts say of themselves in their browser announcements.
    announced = collect_netbios_host_intel(analyze_netbios(path, show_status=False, packets=packets, meta=meta))
    ip_roles = {ip: [str(role) for role in facts["roles"]] for ip, facts in announced.items() if facts.get("roles")}  # type: ignore[attr-defined]
    ip_os = {ip: str(facts["os"]) for ip, facts in announced.items() if facts.get("os")}

    return IpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        unique_ips=len(unique_ips),
        unique_sources=len(src_ips),
        unique_destinations=len(dst_ips),
        ipv4_count=len(ipv4_set),
        ipv6_count=len(ipv6_set),
        protocol_counts=protocol_counts,
        src_counts=src_counts,
        dst_counts=dst_counts,
        ip_category_counts=ip_category_counts,
        ip_mac_counts=ip_mac_counts,
        ip_hostnames=ip_hostnames,
        endpoints=endpoint_rows,
        conversations=conversation_rows,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        tls_client_hellos=tls_client_hellos,
        ja3_counts=ja3_counts,
        ja4_counts=ja4_counts,
        ja4s_counts=ja4s_counts,
        sni_counts=sni_counts,
        ja_reputation_hits=ja_reputation_hits,
        scanners=scanners,
        askers=sorted(askers),
        lateral_movement_scores=lateral_movement_scores,
        intel_findings=intel_findings,
        detections=detections,
        errors=errors,
        confirmed_tcp_service_ports={ip_text: sorted(ports) for ip_text, ports in confirmed_tcp_service_ports.items() if ports},
        confirmed_udp_service_ports={ip_text: sorted(ports) for ip_text, ports in confirmed_udp_service_ports.items() if ports},
        ip_roles=ip_roles,
        ip_os=ip_os,
        ip_enrichment=ip_enrichment,
    )
