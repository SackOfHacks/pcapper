from __future__ import annotations


import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:
    from scapy.fields import FlagValue
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.packet import Packet, Raw
except ImportError:
    IP = TCP = UDP = Ether = IPv6 = ARP = ICMP = DNS = Raw = FlagValue = None

from .analyzer import _lite_layer_chain
from .confirmed_services import confirmed_tcp_endpoints
from .ot_ports import OT_PORT_PROTOCOLS
from .lite import LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import memoize_analysis, packet_length, safe_float

# --- Dataclasses ---


@dataclass
class ProtocolStat:
    name: str
    packets: int = 0
    bytes: int = 0
    sub_protocols: Dict[str, "ProtocolStat"] = field(default_factory=dict)


@dataclass
class Conversation:
    src: str
    dst: str
    protocol: str
    packets: int
    bytes: int
    start_ts: float
    end_ts: float
    ports: Set[int]
    # ``bytes`` by direction: what ``src`` sent, what ``dst`` sent.
    src_bytes: int = 0
    dst_bytes: int = 0


@dataclass
class Endpoint:
    address: str
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    protocols: Set[str] = field(default_factory=set)


@dataclass
class Anomaly:
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    type: str
    description: str
    packet_index: int
    src: Optional[str] = None
    dst: Optional[str] = None


@dataclass
class ProtocolSummary:
    path: Path
    total_packets: int
    duration: float
    hierarchy: ProtocolStat
    conversations: List[Conversation]
    endpoints: List[Endpoint]
    anomalies: List[Anomaly]
    top_protocols: List[Tuple[str, int]]
    port_protocols: List[Tuple[str, int]]
    ethertype_protocols: List[Tuple[str, int]]
    errors: List[str]
    analyst_verdict: str = ""
    analyst_confidence: str = "low"
    analyst_reasons: List[str] = field(default_factory=list)
    deterministic_checks: Dict[str, List[str]] = field(default_factory=dict)
    corroborated_findings: List[Dict[str, object]] = field(default_factory=list)
    sequence_profiles: List[Dict[str, object]] = field(default_factory=list)
    zone_protocol_profiles: List[Dict[str, object]] = field(default_factory=list)
    baseline_drift_profiles: List[Dict[str, object]] = field(default_factory=list)
    tunneling_profiles: List[Dict[str, object]] = field(default_factory=list)
    beacon_profiles: List[Dict[str, object]] = field(default_factory=list)
    role_inversion_profiles: List[Dict[str, object]] = field(default_factory=list)
    false_positive_context: List[str] = field(default_factory=list)
    # When the traffic starts and ends: -summarize spans them (a duration
    # alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None


def _build_protocol_enrichment(
    *,
    total_packets: int,
    duration: float,
    conversations: List[Conversation],
    endpoints: List[Endpoint],
    anomalies: List[Anomaly],
    top_protocols: List[Tuple[str, int]],
    port_protocols: List[Tuple[str, int]],
    ethertype_protocols: List[Tuple[str, int]],
) -> Dict[str, object]:
    _ = (
        total_packets,
        duration,
        conversations,
        endpoints,
        top_protocols,
        port_protocols,
        ethertype_protocols,
    )
    checks: Dict[str, List[str]] = defaultdict(list)

    crit_count = 0
    high_count = 0
    for anom in anomalies or []:
        sev = str(getattr(anom, "severity", "")).upper()
        atype = str(getattr(anom, "type", ""))
        desc = str(getattr(anom, "description", ""))
        blob = atype.lower()
        ev = f"{atype}: {desc}" + (
            f" ({anom.src}->{anom.dst})" if getattr(anom, "src", None) else ""
        )
        if sev == "CRITICAL":
            crit_count += 1
        elif sev == "HIGH":
            high_count += 1
        if any(t in blob for t in ("scan", "flood", "storm", "fragmentation")):
            checks["anomalous_protocol_sequence"].append(ev)
        elif "arp" in blob:
            checks["protocol_identity_mismatch"].append(ev)
        elif sev in ("HIGH", "CRITICAL"):
            # Cleartext creds / credential leakage / basic auth: a corroborating
            # finding surfaced in the protocol view (also caught by --creds).
            checks["cross_protocol_corroboration"].append(ev)

    provenance = []
    if anomalies:
        provenance.append(f"protocol anomalies ({len(anomalies)})")
    if top_protocols:
        provenance.append(f"protocols ({len(top_protocols)})")
    if provenance:
        checks["evidence_provenance"].append("; ".join(provenance))

    score = 0
    reasons: List[str] = []
    if crit_count:
        score += 3
        reasons.append(f"Critical protocol anomalies: {crit_count}")
    if high_count:
        score += 2
        reasons.append(f"High-severity protocol anomalies: {high_count} (e.g. cleartext credentials / ARP spoofing)")
    if checks.get("anomalous_protocol_sequence"):
        score += 1
        reasons.append("Scan/flood/storm protocol behavior observed")

    if score >= 6:
        verdict = "YES - high-confidence malicious protocol behavior is present."
        confidence = "high"
    elif score >= 4:
        verdict = "LIKELY - suspicious protocol behavior with attack indicators is present."
        confidence = "medium"
    elif score >= 2:
        verdict = "POSSIBLE - notable protocol anomalies observed; corroboration recommended."
        confidence = "low"
    elif score >= 1:
        verdict = "LOW SIGNAL - minor protocol anomalies present."
        confidence = "low"
    else:
        verdict = ""
        confidence = "low"
    if not reasons and verdict:
        reasons.append("Protocol anomaly heuristics crossed threshold")


    return {
        "analyst_verdict": verdict,
        "analyst_confidence": confidence,
        "analyst_reasons": reasons,
        "deterministic_checks": {k: list(dict.fromkeys(v)) for k, v in checks.items()},
    }

def _ranked(counter: Counter, limit: int) -> list[tuple[str, int]]:
    """Top ``limit`` by count, ties by name: Counter.most_common breaks ties
    by insertion order, which differs between a capture and a -summarize
    merge (and between captures named in another order)."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))[:limit]


def merge_protocols_summaries(
    summaries: List[ProtocolSummary]
    | Tuple[ProtocolSummary, ...]
    | Set[ProtocolSummary],
) -> ProtocolSummary:
    summary_list = list(summaries)
    if not summary_list:
        return ProtocolSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            duration=0.0,
            hierarchy=ProtocolStat("Root"),
            conversations=[],
            endpoints=[],
            anomalies=[],
            top_protocols=[],
            port_protocols=[],
            ethertype_protocols=[],
            errors=[],
            analyst_verdict="",
            analyst_confidence="low",
            analyst_reasons=[],
            deterministic_checks={},
            corroborated_findings=[],
            sequence_profiles=[],
            zone_protocol_profiles=[],
            baseline_drift_profiles=[],
            tunneling_profiles=[],
            beacon_profiles=[],
            role_inversion_profiles=[],
            false_positive_context=[],
        )

    def _merge_node(target: ProtocolStat, source: ProtocolStat) -> None:
        target.packets += source.packets
        target.bytes += source.bytes
        for name, child in source.sub_protocols.items():
            if name not in target.sub_protocols:
                target.sub_protocols[name] = ProtocolStat(name)
            _merge_node(target.sub_protocols[name], child)

    total_packets = 0
    duration = 0.0
    hierarchy = ProtocolStat("Root")
    conversations: List[Conversation] = []
    endpoints_map: Dict[str, Endpoint] = {}
    anomalies: List[Anomaly] = []
    top_counter: Counter[str] = Counter()
    port_counter: Counter[str] = Counter()
    eth_counter: Counter[str] = Counter()
    errors: List[str] = []

    for summary in summary_list:
        total_packets += summary.total_packets
        duration += float(summary.duration or 0.0)
        _merge_node(hierarchy, summary.hierarchy)
        errors.extend(summary.errors)

        for name, count in summary.top_protocols:
            top_counter[name] += int(count)
        for name, count in summary.port_protocols:
            port_counter[name] += int(count)
        for name, count in summary.ethertype_protocols:
            eth_counter[name] += int(count)

        for endpoint in summary.endpoints:
            existing = endpoints_map.get(endpoint.address)
            if existing is None:
                endpoints_map[endpoint.address] = Endpoint(
                    address=endpoint.address,
                    packets_sent=endpoint.packets_sent,
                    packets_recv=endpoint.packets_recv,
                    bytes_sent=endpoint.bytes_sent,
                    bytes_recv=endpoint.bytes_recv,
                    protocols=set(endpoint.protocols),
                )
            else:
                existing.packets_sent += endpoint.packets_sent
                existing.packets_recv += endpoint.packets_recv
                existing.bytes_sent += endpoint.bytes_sent
                existing.bytes_recv += endpoint.bytes_recv
                existing.protocols.update(endpoint.protocols)

    # A row or string seen in several captures is listed once, its counts added.
    from .rollup import merge_records, merge_undirected

    # Conversations are keyed by their endpoints either way round (as the
    # analyzer keys them): another capture may hold A<->B as B->A.
    # A capture holding the conversation the other way round swaps its
    # per-direction byte counts with its ends.
    conversations = merge_undirected([list(summary.conversations or []) for summary in summary_list],
                                     paired=(("src_bytes", "dst_bytes"),))
    anomalies = merge_records([list(summary.anomalies or []) for summary in summary_list])

    top_protocols = _ranked(top_counter, 10)
    port_protocols = _ranked(port_counter, 12)  # as the analyzer keeps
    ethertype_protocols = _ranked(eth_counter, 12)  # as the analyzer keeps

    context = _build_protocol_enrichment(
        total_packets=total_packets,
        duration=duration,
        conversations=conversations,
        endpoints=list(endpoints_map.values()),
        anomalies=anomalies,
        top_protocols=top_protocols,
        port_protocols=port_protocols,
        ethertype_protocols=ethertype_protocols,
    )

    merged = ProtocolSummary(
        path=Path("ALL_PCAPS"),
        total_packets=total_packets,
        duration=duration,
        hierarchy=hierarchy,
        conversations=conversations,
        endpoints=list(endpoints_map.values()),
        anomalies=anomalies,
        top_protocols=top_protocols,
        port_protocols=port_protocols,
        ethertype_protocols=ethertype_protocols,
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
        corroborated_findings=list(context.get("corroborated_findings", []) or []),
        sequence_profiles=list(context.get("sequence_profiles", []) or []),
        zone_protocol_profiles=list(context.get("zone_protocol_profiles", []) or []),
        baseline_drift_profiles=list(context.get("baseline_drift_profiles", []) or []),
        tunneling_profiles=list(context.get("tunneling_profiles", []) or []),
        beacon_profiles=list(context.get("beacon_profiles", []) or []),
        role_inversion_profiles=list(context.get("role_inversion_profiles", []) or []),
        false_positive_context=[
            str(v) for v in list(context.get("false_positive_context", []) or [])
        ],
    )
    from .rollup import merge_window

    merge_window(merged, summary_list)
    return merged


# --- Analysis ---

INDUSTRIAL_PORTS = {
    102: "S7/MMS/ICCP",
    319: "PTP Event",
    320: "PTP General",
    502: "Modbus/TCP",
    9600: "FINS",
    20000: "DNP3",
    2404: "IEC-104",
    47808: "BACnet/IP",
    44818: "EtherNet/IP",
    2222: "CIP/ENIP-IO",
    2221: "CIP Security",
    34962: "PROFINET",
    34963: "PROFINET",
    34964: "PROFINET",
    4840: "OPC UA",
    789: "Crimson",
    # --- Phone over IP ---
    1718: "H.323 Gatekeeper Discovery (RAS)",
    1719: "H.323 Gatekeeper RAS",
    1720: "H.323 Call Signalling (H.225)",
    2000: "Cisco SCCP/Skinny",
    2427: "MGCP Gateway",
    2443: "Cisco SCCP/Skinny (secure)",
    2727: "MGCP Call Agent",
    2944: "MEGACO/H.248 (text)",
    2945: "MEGACO/H.248 (binary)",
    3478: "STUN/TURN",
    4569: "IAX2",
    5060: "SIP",
    5061: "SIP-TLS",
    5349: "STUN/TURN over TLS",
    1911: "Niagara Fox",
    4911: "Niagara Fox",
    5094: "HART-IP",
    18245: "GE SRTP",
    18246: "GE SRTP",
    20547: "ProConOS",
    1962: "PCWorx",
    5006: "MELSEC",
    5007: "MELSEC",
    5683: "CoAP",
    5684: "CoAP",
    2455: "CODESYS",
    1217: "CODESYS",
    1883: "MQTT",
    8883: "MQTT-TLS",
    34378: "P-NET",
    34379: "P-NET",
    34380: "P-NET",
    5313: "Yokogawa Vnet/IP",
    55565: "Honeywell CDA",
    1153: "C12.22",
    1628: "LonTalk CN/IP",
    1629: "LonTalk CN/IP",
    2004: "XGT FEnet",
    2005: "XGT FEnet",
    3671: "KNXnet/IP",
    3819: "POWERLINK",
    4000: "ROC Plus",
    4059: "DLMS/COSEM",
    48898: "ADS/AMS",
    48899: "ADS/AMS",
}

ETHERTYPE_PROTOCOLS = {
    0x88A4: "EtherCAT",
    0x8892: "PROFINET RT",
    0x88CC: "LLDP",
    0x88B8: "IEC 61850 GOOSE",
    0x88BA: "IEC 61850 SV",
    0x88F7: "PTP",
}

KNOWN_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    514: "Syslog",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
    5353: "mDNS",
}
# Any OT port the registry knows that is not hand-labelled above: so --protocols
# names every port --services does, and a port added to the registry shows up
# here with no edit. The fuller labels above (S7/MMS/ICCP, GE SRTP, CIP/ENIP-IO)
# win where both have one, matching services.COMMON_PORTS.
for _ot_port, _ot_label in OT_PORT_PROTOCOLS.items():
    INDUSTRIAL_PORTS.setdefault(_ot_port, _ot_label)

KNOWN_PORTS.update(INDUSTRIAL_PORTS)
# Where a UDP port carries another protocol than the TCP one of that number.
UDP_PORT_NAMES = {443: "QUIC", 853: "DoQ"}


def udp_port_name(sport: object, dport: object) -> str | None:
    """The protocol a UDP port pair names: QUIC on 443, else KNOWN_PORTS."""
    return (UDP_PORT_NAMES.get(sport) or UDP_PORT_NAMES.get(dport)  # type: ignore[call-overload]
            or KNOWN_PORTS.get(sport) or KNOWN_PORTS.get(dport))  # type: ignore[call-overload]

OSCILLATION_REPEAT_CAP = 3

# ``layer.name`` of a dissected layer of each class (lite records).
_LAYER_NAMES: Dict[type, str] = {}
# Per 3-bit IP flags value: (bool(ip.flags), "mf" in str(ip.flags).lower()),
# taken from scapy's own FlagValue for the IP flags field.
_IP_FLAG_ANSWERS: Optional[Tuple[Tuple[bool, bool], ...]] = None


def _layer_name(cls: type) -> str:
    name = _LAYER_NAMES.get(cls)
    if name is None:
        name = _LAYER_NAMES[cls] = cls().name or cls.__name__  # type: ignore[attr-defined]
    return name


def _ip_flag_answers() -> Tuple[Tuple[bool, bool], ...]:
    global _IP_FLAG_ANSWERS
    answers = _IP_FLAG_ANSWERS
    if answers is None:
        names = next(f for f in IP.fields_desc if f.name == "flags").names
        answers = tuple(
            (bool(flags), str(flags).lower().find("mf") >= 0)
            for flags in (FlagValue(value, names) for value in range(8))
        )
        _IP_FLAG_ANSWERS = answers
    return answers


def _get_proto_name(
    pkt: Packet,
    ip_layer: object | None = None,
    ipv6_layer: object | None = None,
    arp_layer: object | None = None,
    tcp_layer: object | None = None,
    udp_layer: object | None = None,
    *,
    layers_resolved: bool = False,
) -> str:
    # Heuristic based on layers. Callers in hot loops pass pre-resolved layer
    # references (layers_resolved=True) to avoid re-walking the packet chain.
    if not layers_resolved:
        ip_layer = pkt.getlayer(IP)
        ipv6_layer = None if ip_layer is not None else pkt.getlayer(IPv6)
        arp_layer = (
            None
            if (ip_layer is not None or ipv6_layer is not None)
            else pkt.getlayer(ARP)
        )
        tcp_layer = pkt.getlayer(TCP)
        udp_layer = pkt.getlayer(UDP)
    if ip_layer is not None:
        proto_num = ip_layer.proto  # type: ignore[attr-defined]
        if proto_num == 6 and tcp_layer is not None:
            sport = tcp_layer.sport  # type: ignore[attr-defined]
            dport = tcp_layer.dport  # type: ignore[attr-defined]
            return KNOWN_PORTS.get(sport) or KNOWN_PORTS.get(dport) or "TCP"
        elif proto_num == 17 and udp_layer is not None:
            sport = udp_layer.sport  # type: ignore[attr-defined]
            dport = udp_layer.dport  # type: ignore[attr-defined]
            return udp_port_name(sport, dport) or "UDP"
        elif proto_num == 1:
            return "ICMP"
        return "IP"
    elif ipv6_layer is not None:
        if tcp_layer is not None:
            sport = tcp_layer.sport  # type: ignore[attr-defined]
            dport = tcp_layer.dport  # type: ignore[attr-defined]
            return KNOWN_PORTS.get(sport) or KNOWN_PORTS.get(dport) or "TCP"
        if udp_layer is not None:
            sport = udp_layer.sport  # type: ignore[attr-defined]
            dport = udp_layer.dport  # type: ignore[attr-defined]
            return udp_port_name(sport, dport) or "UDP"
        return "IPv6"
    elif arp_layer is not None:
        return "ARP"

    # Fallback to layer name
    try:
        # Try to find the highest layer
        layer = pkt
        while layer.payload and layer.payload.name != "NoPayload":
            layer = layer.payload
        return layer.name
    except Exception:
        return "Unknown"


MAX_TRACKED_TCP_FLOWS = 200_000


def _relabel_confirmed_flows(
    confirmed: dict[tuple[str, int], str],
    tcp_flows: dict[tuple, list],
    convs: dict,
    eps: dict,
    port_protocol_counts: Counter,
) -> None:
    """Move each TCP flow whose server endpoint a protocol analysis proved
    from payload onto that protocol's label: its packets in the port-protocol
    counts, the L4 child it was counted under in the hierarchy, and its
    conversation. The port table's label stays for every other flow."""
    if not confirmed:
        return
    by_pair: dict[tuple[str, str], list[tuple[tuple, list]]] = defaultdict(list)
    for flow_key, flow in tcp_flows.items():
        by_pair[tuple(sorted([flow[5], flow[6]]))].append((flow_key, flow))
    touched: set[str] = set()
    for (a, b), flow in tcp_flows.items():
        new = confirmed.get(a) or confirmed.get(b)
        old = flow[0]
        if not new or new == old:
            continue
        n, nbytes, first, last, src, dst, slots = flow[1], flow[2], flow[3], flow[4], flow[5], flow[6], flow[7]
        port_protocol_counts[old] -= n
        if port_protocol_counts[old] <= 0:
            del port_protocol_counts[old]
        port_protocol_counts[new] += n
        for node, child_label, sn, sb in slots.values():
            if child_label:
                child = node.sub_protocols.get(child_label)
                if child is not None:
                    child.packets -= sn
                    child.bytes -= sb
                    if child.packets <= 0:
                        del node.sub_protocols[child_label]
            target = node.sub_protocols.get(new)
            if target is None:
                target = node.sub_protocols[new] = ProtocolStat(new)
            target.packets += sn
            target.bytes += sb
        old_key = tuple(sorted([src, dst])) + (old,)
        conv = convs.get(old_key)
        if conv is not None:
            conv.packets -= n
            conv.bytes -= nbytes
            if conv.packets <= 0:
                del convs[old_key]
            else:
                still_used = {
                    port
                    for (fa, fb), other in by_pair[tuple(sorted([src, dst]))]
                    if other is not flow and other[0] == old
                    for port in (fa[1], fb[1])
                }
                conv.ports -= {a[1], b[1]} - still_used
        new_key = tuple(sorted([src, dst])) + (new,)
        target_conv = convs.get(new_key)
        if target_conv is None:
            target_conv = convs[new_key] = Conversation(
                src=src, dst=dst, protocol=new, packets=0, bytes=0, start_ts=first, end_ts=last, ports=set(),
            )
        target_conv.packets += n
        target_conv.bytes += nbytes
        target_conv.start_ts = min(target_conv.start_ts, first) if target_conv.start_ts is not None else first
        target_conv.end_ts = max(target_conv.end_ts, last) if target_conv.end_ts is not None else last
        target_conv.ports.update({a[1], b[1]})
        flow[0] = new
        touched.update({src, dst})
    # An endpoint's protocols are those of its conversations (both are
    # recorded together in the loop), so recompute them for the moved ones.
    for ip_text in touched:
        if ip_text in eps:
            eps[ip_text].protocols = {c.protocol for c in convs.values() if ip_text in (c.src, c.dst)}


@memoize_analysis
def analyze_protocols(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ProtocolSummary:
    if IP is None:
        return ProtocolSummary(
            path,
            0,
            0,
            ProtocolStat("Root"),
            [],
            [],
            [],
            [],
            [],
            [],
            ["Scapy not available"],
        )


    # Stats containers
    hierarchy = ProtocolStat("Root")
    convs: Dict[Tuple[str, str, str], Conversation] = {}
    eps: Dict[str, Endpoint] = defaultdict(lambda: Endpoint("", 0, 0, 0, 0, set()))
    anomalies: List[Anomaly] = []
    broadcast_frames = 0
    arp_ip_macs: Dict[str, Set[str]] = defaultdict(set)
    gratuitous_arp = 0
    tcp_syn_sources: Counter[str] = Counter()
    tcp_syn_ports: Dict[str, Set[int]] = defaultdict(set)
    tcp_rst_sources: Counter[str] = Counter()
    tcp_null_scan: Counter[str] = Counter()
    tcp_fin_scan: Counter[str] = Counter()
    tcp_xmas_scan: Counter[str] = Counter()
    ip_fragments = 0
    icmp_large_payloads: List[Tuple[str, str, int]] = []

    start_ts = None
    end_ts = None
    pkt_idx = 0
    port_protocol_counts: Counter[str] = Counter()
    ethertype_protocol_counts: Counter[str] = Counter()

    errors = []
    # Every TCP flow's tallies, so a flow a protocol analysis proves from its
    # payload (VNC on 5500 ...) is relabelled after the loop. Asked for after
    # the loop, not before: inside a shared pass a dependency taken first
    # would move this analysis to a read round of its own.
    tcp_flows: dict[tuple, list] = {}
    flows_capped = False

    def _note_tcp(src, sport, dst, dport, proto, l4_node, child_label, pkt_len, ts) -> None:
        nonlocal flows_capped
        a, b = (src, int(sport)), (dst, int(dport))
        key = (a, b) if a <= b else (b, a)
        flow = tcp_flows.get(key)
        if flow is None:
            if len(tcp_flows) >= MAX_TRACKED_TCP_FLOWS:
                flows_capped = True
                return
            # [label, packets, bytes, first, last, conv src, conv dst, {(node id, child): [node, child, n, bytes]}]
            flow = tcp_flows[key] = [proto, 0, 0, ts, ts, src, dst, {}]
        flow[1] += 1
        flow[2] += pkt_len
        flow[4] = ts
        if l4_node is not None:
            slot = flow[7].get((id(l4_node), child_label))
            if slot is None:
                slot = flow[7][(id(l4_node), child_label)] = [l4_node, child_label, 0, 0]
            slot[2] += 1
            slot[3] += pkt_len

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            pkt_idx += 1
            ts = safe_float(getattr(pkt, "time", 0))
            if start_ts is None:
                start_ts = ts
            end_ts = ts

            pkt_len = packet_length(pkt)
            if type(pkt) is LitePacket:
                chain = _lite_layer_chain(pkt)
                # A TCP payload goes through the credential checks below:
                # that packet is dissected. Everything else this loop records
                # for a plain TCP/UDP record is read from its bytes.
                if chain is not None and (not chain[1][0] or chain[1][6] <= chain[1][5]):
                    classes, l4, l3 = chain
                    data = pkt.original
                    ether = classes[0] is Ether
                    is_tcp, sport, dport = l4[0], l4[1], l4[2]
                    ipv4 = classes[-2] is IP
                    known = (KNOWN_PORTS.get(sport) or KNOWN_PORTS.get(dport)) if is_tcp else udp_port_name(sport, dport)
                    transport = "TCP" if is_tcp else "UDP"
                    if not ipv4:
                        port_protocol_counts[known or transport] += 1
                    elif data[l3 + 9] == (6 if is_tcp else 17):  # IP proto
                        port_protocol_counts[known or transport] += 1
                    elif data[l3 + 9] == 1:
                        port_protocol_counts["ICMP"] += 1
                    else:
                        port_protocol_counts["IP"] += 1
                    label = ether and ETHERTYPE_PROTOCOLS.get((data[12] << 8) | data[13])
                    if label:
                        ethertype_protocol_counts[label] += 1

                    current_node = hierarchy
                    current_node.packets += 1
                    current_node.bytes += pkt_len
                    prev_effective_layer = None
                    effective_path_layers = []
                    oscillation_repeats = 0
                    l4_node = None
                    for cls in classes:  # then only Raw and Padding, not counted
                        lname = _layer_name(cls)
                        if lname in {"802.1Q", "Dot1Q"}:
                            vlan_parent = current_node
                            if vlan_parent.name != "Ethernet":
                                vlan_parent = hierarchy.sub_protocols.get(
                                    "Ethernet", vlan_parent
                                )
                            if lname not in vlan_parent.sub_protocols:
                                vlan_parent.sub_protocols[lname] = ProtocolStat(lname)
                            vlan_node = vlan_parent.sub_protocols[lname]
                            vlan_node.packets += 1
                            vlan_node.bytes += pkt_len
                            continue
                        if lname == prev_effective_layer:
                            continue
                        if (
                            len(effective_path_layers) >= 3
                            and effective_path_layers[-3] == effective_path_layers[-1]
                            and effective_path_layers[-2] == lname
                            and effective_path_layers[-3] != effective_path_layers[-2]
                        ):
                            oscillation_repeats += 1
                            if oscillation_repeats >= OSCILLATION_REPEAT_CAP:
                                break
                        else:
                            oscillation_repeats = 0
                        if lname not in current_node.sub_protocols:
                            current_node.sub_protocols[lname] = ProtocolStat(lname)
                        current_node = current_node.sub_protocols[lname]
                        current_node.packets += 1
                        current_node.bytes += pkt_len
                        if lname in {"TCP", "UDP"}:
                            l4_node = current_node
                        prev_effective_layer = lname
                        effective_path_layers.append(lname)
                    lite_child = known if (l4_node is not None and known and known not in effective_path_layers) else None
                    if lite_child:
                        child = l4_node.sub_protocols.get(known)
                        if child is None:
                            child = ProtocolStat(known)
                            l4_node.sub_protocols[known] = child
                        child.packets += 1
                        child.bytes += pkt_len

                    src, dst = pkt.lite_endpoints()
                    proto = known or transport
                    ports = set()
                    ports.add(sport)
                    ports.add(dport)
                    if ether and data[:6] == b"\xff\xff\xff\xff\xff\xff":
                        broadcast_frames += 1
                    if src and dst:
                        e_src = eps[src]
                        e_src.address = src
                        e_src.packets_sent += 1
                        e_src.bytes_sent += pkt_len
                        e_src.protocols.add(proto)

                        e_dst = eps[dst]
                        e_dst.address = dst
                        e_dst.packets_recv += 1
                        e_dst.bytes_recv += pkt_len
                        e_dst.protocols.add(proto)

                        key = tuple(sorted([src, dst])) + (proto,)
                        if key not in convs:
                            convs[key] = Conversation(
                                src=src,
                                dst=dst,
                                protocol=proto,
                                packets=0,
                                bytes=0,
                                start_ts=ts,
                                end_ts=ts,
                                ports=set(),
                            )
                        c = convs[key]
                        c.packets += 1
                        c.bytes += pkt_len
                        if src == c.src:
                            c.src_bytes += pkt_len
                        else:
                            c.dst_bytes += pkt_len
                        c.end_ts = ts
                        c.ports.update(ports)
                        if is_tcp:
                            _note_tcp(src, sport, dst, dport, proto, l4_node, lite_child, pkt_len, ts)

                    if ipv4:
                        flags_frag = (data[l3 + 6] << 8) | data[l3 + 7]
                        frag = flags_frag & 0x1FFF
                        flags_set, more_fragments = _ip_flag_answers()[flags_frag >> 13]
                        if (frag or flags_set) and (frag > 0 or more_fragments):
                            ip_fragments += 1
                    if is_tcp:
                        bits = l4[4]  # int(tcp.flags)
                        syn = bool(bits & 0x02)
                        ack = bool(bits & 0x10)
                        fin = bool(bits & 0x01)
                        rst = bool(bits & 0x04)
                        psh = bool(bits & 0x08)
                        urg = bool(bits & 0x20)
                        if syn and not ack and src:
                            tcp_syn_sources[src] += 1
                            tcp_syn_ports[src].add(dport)
                        if rst and src:
                            tcp_rst_sources[src] += 1
                        if not (syn or ack or fin or rst or psh or urg) and src:
                            tcp_null_scan[src] += 1
                        if fin and not (syn or ack or rst) and src:
                            tcp_fin_scan[src] += 1
                        if fin and psh and urg and src:
                            tcp_xmas_scan[src] += 1
                    continue
                pkt = pkt.materialize()
            # Resolve each layer at most once per packet; scapy's
            # haslayer/__contains__/__getitem__ each re-walk the chain.
            ether_layer = pkt.getlayer(Ether)
            ip_layer = pkt.getlayer(IP)
            ipv6_layer = None if ip_layer is not None else pkt.getlayer(IPv6)
            arp_layer = (
                None
                if (ip_layer is not None or ipv6_layer is not None)
                else pkt.getlayer(ARP)
            )
            tcp_layer = pkt.getlayer(TCP)
            udp_layer = pkt.getlayer(UDP)
            icmp_layer = pkt.getlayer(ICMP)
            raw_layer = pkt.getlayer(Raw)
            port_protocol_counts[
                _get_proto_name(
                    pkt,
                    ip_layer,
                    ipv6_layer,
                    arp_layer,
                    tcp_layer,
                    udp_layer,
                    layers_resolved=True,
                )
            ] += 1
            if ether_layer is not None:
                try:
                    ethertype = int(ether_layer.type)
                except Exception:
                    ethertype = None
                if ethertype is not None:
                    label = ETHERTYPE_PROTOCOLS.get(ethertype)
                    if label:
                        ethertype_protocol_counts[label] += 1

            # 1. Hierarchy Update
            # Traverse layers while avoiding double-counting VLAN-tagged traffic.
            current_node = hierarchy
            current_node.packets += 1
            current_node.bytes += pkt_len

            layer = pkt
            prev_effective_layer: str | None = None
            effective_path_layers: List[str] = []
            oscillation_repeats = 0
            visited_layer_ids: Set[int] = set()
            depth = 0
            l4_node: ProtocolStat | None = None
            while layer:
                depth += 1
                if depth > 256:
                    break
                layer_id = id(layer)
                if layer_id in visited_layer_ids:
                    break
                visited_layer_ids.add(layer_id)
                try:
                    lname = layer.name
                    if not lname:  # Fallback
                        lname = layer.__class__.__name__
                except Exception:
                    lname = "Unknown"

                if lname not in {"NoPayload", "Raw", "Padding"}:
                    if lname in {"802.1Q", "Dot1Q"}:
                        # Count VLAN tags, but do not make them the parent of L3/L4.
                        vlan_parent = current_node
                        if vlan_parent.name != "Ethernet":
                            vlan_parent = hierarchy.sub_protocols.get(
                                "Ethernet", vlan_parent
                            )
                        if lname not in vlan_parent.sub_protocols:
                            vlan_parent.sub_protocols[lname] = ProtocolStat(lname)
                        vlan_node = vlan_parent.sub_protocols[lname]
                        vlan_node.packets += 1
                        vlan_node.bytes += pkt_len
                    else:
                        if lname == prev_effective_layer:
                            layer = layer.payload
                            continue
                        if (
                            len(effective_path_layers) >= 3
                            and effective_path_layers[-3] == effective_path_layers[-1]
                            and effective_path_layers[-2] == lname
                            and effective_path_layers[-3] != effective_path_layers[-2]
                        ):
                            oscillation_repeats += 1
                            if oscillation_repeats >= OSCILLATION_REPEAT_CAP:
                                break
                        else:
                            oscillation_repeats = 0
                        if lname not in current_node.sub_protocols:
                            current_node.sub_protocols[lname] = ProtocolStat(lname)
                        current_node = current_node.sub_protocols[lname]
                        current_node.packets += 1
                        current_node.bytes += pkt_len
                        if lname in {"TCP", "UDP"}:
                            l4_node = current_node
                        prev_effective_layer = lname
                        effective_path_layers.append(lname)
                layer = layer.payload

            # 1b. Inject port-based industrial protocol labels under L4 when no dissector exists.
            port_label = None
            if tcp_layer is not None:
                try:
                    port_label = KNOWN_PORTS.get(
                        int(tcp_layer.sport)
                    ) or KNOWN_PORTS.get(int(tcp_layer.dport))
                except Exception:
                    port_label = None
            elif udp_layer is not None:
                try:
                    port_label = udp_port_name(int(udp_layer.sport), int(udp_layer.dport))
                except Exception:
                    port_label = None
            scapy_child = None
            if (
                l4_node is not None
                and port_label
                and port_label not in effective_path_layers
            ):
                scapy_child = port_label
                child = l4_node.sub_protocols.get(port_label)
                if child is None:
                    child = ProtocolStat(port_label)
                    l4_node.sub_protocols[port_label] = child
                child.packets += 1
                child.bytes += pkt_len

            # 2. Extract Endpoints & Conversations
            src = None
            dst = None
            proto = "Ethernet"
            ports = set()

            if ip_layer is not None:
                src = ip_layer.src
                dst = ip_layer.dst
                proto = "IP"
                if tcp_layer is not None:
                    proto = (
                        KNOWN_PORTS.get(tcp_layer.sport)
                        or KNOWN_PORTS.get(tcp_layer.dport)
                        or "TCP"
                    )
                    ports.add(tcp_layer.sport)
                    ports.add(tcp_layer.dport)
                elif udp_layer is not None:
                    proto = udp_port_name(udp_layer.sport, udp_layer.dport) or "UDP"
                    ports.add(udp_layer.sport)
                    ports.add(udp_layer.dport)
                elif icmp_layer is not None:
                    proto = "ICMP"
            elif ipv6_layer is not None:
                src = ipv6_layer.src
                dst = ipv6_layer.dst
                if tcp_layer is not None:
                    proto = (
                        KNOWN_PORTS.get(tcp_layer.sport)
                        or KNOWN_PORTS.get(tcp_layer.dport)
                        or "TCP"
                    )
                    ports.add(tcp_layer.sport)
                    ports.add(tcp_layer.dport)
                elif udp_layer is not None:
                    proto = udp_port_name(udp_layer.sport, udp_layer.dport) or "UDP"
                    ports.add(udp_layer.sport)
                    ports.add(udp_layer.dport)
                else:
                    proto = "IPv6"
            elif arp_layer is not None:
                src = arp_layer.psrc
                dst = arp_layer.pdst
                proto = "ARP"
                try:
                    hwsrc = str(arp_layer.hwsrc)
                    psrc = str(arp_layer.psrc)
                    if psrc and hwsrc:
                        arp_ip_macs[psrc].add(hwsrc)
                    op = getattr(arp_layer, "op", None)
                    if op == 2 and psrc == dst:
                        gratuitous_arp += 1
                except Exception:
                    pass
            elif ether_layer is not None:
                # Fallback L2
                src = ether_layer.src
                dst = ether_layer.dst

            if ether_layer is not None:
                try:
                    eth_dst = str(ether_layer.dst).lower()
                    if eth_dst == "ff:ff:ff:ff:ff:ff":
                        broadcast_frames += 1
                except Exception:
                    pass

            if src and dst:
                # Endpoints
                e_src = eps[src]
                e_src.address = src
                e_src.packets_sent += 1
                e_src.bytes_sent += pkt_len
                e_src.protocols.add(proto)

                e_dst = eps[dst]
                e_dst.address = dst
                e_dst.packets_recv += 1
                e_dst.bytes_recv += pkt_len
                e_dst.protocols.add(proto)

                # Conversations (Order insensitive Key)
                key = tuple(sorted([src, dst])) + (proto,)
                if key not in convs:
                    convs[key] = Conversation(
                        src=src,
                        dst=dst,
                        protocol=proto,
                        packets=0,
                        bytes=0,
                        start_ts=ts,
                        end_ts=ts,
                        ports=set(),
                    )
                c = convs[key]
                c.packets += 1
                c.bytes += pkt_len
                if src == c.src:
                    c.src_bytes += pkt_len
                else:
                    c.dst_bytes += pkt_len
                c.end_ts = ts
                c.ports.update(ports)
                if tcp_layer is not None and (ip_layer is not None or ipv6_layer is not None):
                    _note_tcp(src, int(tcp_layer.sport), dst, int(tcp_layer.dport), proto, l4_node,
                              scapy_child, pkt_len, ts)

            # 3. Anomaly Detection (Basic)
            if ip_layer is not None:
                try:
                    if getattr(ip_layer, "frag", 0) or getattr(ip_layer, "flags", 0):
                        if (
                            getattr(ip_layer, "frag", 0) > 0
                            or str(getattr(ip_layer, "flags", "")).lower().find("mf")
                            >= 0
                        ):
                            ip_fragments += 1
                except Exception:
                    pass

            # Cleartext Credentials
            if tcp_layer is not None and raw_layer is not None:
                payload = bytes(raw_layer)
                # FTP/Telnet/HTTP Basic Auth check (very basic)
                if (tcp_layer.dport == 21 or tcp_layer.sport == 21) or (
                    tcp_layer.dport == 23 or tcp_layer.sport == 23
                ):
                    if b"USER" in payload or b"PASS" in payload:
                        anomalies.append(
                            Anomaly(
                                "HIGH",
                                "Cleartext Creds",
                                f"Potential {proto} cleartext credentials",
                                pkt_idx,
                                src,
                                dst,
                            )
                        )

                if b"Authorization: Basic" in payload:
                    anomalies.append(
                        Anomaly(
                            "MEDIUM",
                            "Basic Auth",
                            "HTTP Basic Auth used (Base64 cleartext)",
                            pkt_idx,
                            src,
                            dst,
                        )
                    )

                try:
                    text = payload.decode("utf-8", errors="ignore")
                except Exception:
                    text = ""

                if text:
                    # HTTP query/body credentials
                    cred_patterns = [
                        r"(?i)(password|passwd|pwd|pass)=([^&\s]{3,})",
                        r"(?i)(username|user|login|email)=([^&\s]{3,})",
                        r"(?i)(api[_-]?key|token|session)=([^&\s]{8,})",
                    ]
                    for pattern in cred_patterns:
                        match = re.search(pattern, text)
                        if match:
                            key = match.group(1)
                            anomalies.append(
                                Anomaly(
                                    "MEDIUM",
                                    "Credential Leakage",
                                    f"Potential {key} disclosure in cleartext payload",
                                    pkt_idx,
                                    src,
                                    dst,
                                )
                            )
                            break

                    # SMTP/IMAP/POP3 auth indicators
                    if re.search(r"(?i)AUTH\s+LOGIN", text) or re.search(
                        r"(?i)AUTH\s+PLAIN", text
                    ):
                        anomalies.append(
                            Anomaly(
                                "MEDIUM",
                                "Cleartext Auth",
                                "SMTP/IMAP auth sequence observed",
                                pkt_idx,
                                src,
                                dst,
                            )
                        )

                    # FTP explicit USER/PASS lines
                    if re.search(r"(?i)^USER\s+\S+", text) and re.search(
                        r"(?i)^PASS\s+\S+", text
                    ):
                        anomalies.append(
                            Anomaly(
                                "HIGH",
                                "Cleartext Creds",
                                "FTP USER/PASS observed",
                                pkt_idx,
                                src,
                                dst,
                            )
                        )

            if tcp_layer is not None:
                try:
                    flags = tcp_layer.flags
                except Exception:
                    flags = None

                syn = ack = fin = rst = psh = urg = False
                if isinstance(flags, str):
                    syn = "S" in flags
                    ack = "A" in flags
                    fin = "F" in flags
                    rst = "R" in flags
                    psh = "P" in flags
                    urg = "U" in flags
                elif flags is not None:
                    # scapy's TCP flags is a FlagValue, which is neither str nor
                    # int, so the old `elif isinstance(flags, int)` branch never
                    # ran and every flag stayed False -- SYN/RST/NULL/FIN/XMAS
                    # scan detection here was silently dead. int(flags) coerces
                    # FlagValue, int, and bool alike.
                    try:
                        bits = int(flags)
                    except Exception:
                        bits = 0
                    syn = bool(bits & 0x02)
                    ack = bool(bits & 0x10)
                    fin = bool(bits & 0x01)
                    rst = bool(bits & 0x04)
                    psh = bool(bits & 0x08)
                    urg = bool(bits & 0x20)

                if syn and not ack and src:
                    tcp_syn_sources[src] += 1
                    try:
                        tcp_syn_ports[src].add(int(tcp_layer.dport))
                    except Exception:
                        pass

                if rst and src:
                    tcp_rst_sources[src] += 1

                if (
                    flags is not None
                    and not (syn or ack or fin or rst or psh or urg)
                    and src
                ):
                    tcp_null_scan[src] += 1

                if fin and not (syn or ack or rst) and src:
                    tcp_fin_scan[src] += 1

                if fin and psh and urg and src:
                    tcp_xmas_scan[src] += 1

            if icmp_layer is not None and raw_layer is not None:
                payload = bytes(raw_layer)
                if len(payload) >= 512:
                    icmp_large_payloads.append((src or "-", dst or "-", len(payload)))

            # Non-Standard Ports for known protocols?
            # (Hard without deep inspection, skipping for now to keep it safe)

            # Syn Scan? (Lots of SYNs from one source) - post process

    except Exception as e:
        errors.append(str(e))

    duration = (end_ts - start_ts) if (start_ts and end_ts) else 0.0

    # Post-process anomalies
    for ip_addr, macs in arp_ip_macs.items():
        if len(macs) >= 2:
            anomalies.append(
                Anomaly(
                    "HIGH",
                    "ARP Spoofing",
                    f"Multiple MACs for {ip_addr}: {', '.join(sorted(macs))}",
                    0,
                    ip_addr,
                    None,
                )
            )

    if gratuitous_arp > 50:
        anomalies.append(
            Anomaly(
                "MEDIUM",
                "Gratuitous ARP",
                f"High gratuitous ARP volume: {gratuitous_arp} packets",
                0,
            )
        )

    # A high broadcast *share* is not a storm — on a quiet or OT/DCS segment,
    # broadcast (ARP resolution, NetBIOS/Mailslot, LLMNR) legitimately dominates
    # a low-volume capture. A storm is a *rate* phenomenon, so require the
    # broadcast rate to actually be elevated, not just its share of a slow span.
    _bcast_pps = (broadcast_frames / duration) if duration > 0 else float(broadcast_frames)
    if pkt_idx and broadcast_frames / pkt_idx > 0.3 and _bcast_pps >= 20.0:
        anomalies.append(
            Anomaly(
                "MEDIUM",
                "Broadcast Storm",
                f"Broadcast frames are {broadcast_frames}/{pkt_idx} packets "
                f"at {_bcast_pps:.0f}/s.",
                0,
            )
        )

    # TCP scan heuristics
    for ip, count in tcp_syn_sources.items():
        unique_ports = len(tcp_syn_ports.get(ip, set()))
        # A scan is breadth -- many ports. A busy client opens hundreds of
        # connections to a handful (603 SYNs to 8 ports, web and a dead C2
        # retried, was a "Port Scan").
        if unique_ports >= 50 or (count > 1000 and unique_ports >= 20):
            anomalies.append(
                Anomaly(
                    "MEDIUM",
                    "Port Scan",
                    f"Potential SYN scan activity ({count} SYNs, {unique_ports} ports) from {ip}",
                    0,
                    ip,
                    None,
                )
            )

    for ip, count in tcp_null_scan.items():
        if count >= 10:
            anomalies.append(
                Anomaly(
                    "MEDIUM",
                    "TCP Null Scan",
                    f"Null scan pattern observed ({count} packets) from {ip}",
                    0,
                    ip,
                    None,
                )
            )

    for ip, count in tcp_fin_scan.items():
        if count >= 10:
            anomalies.append(
                Anomaly(
                    "MEDIUM",
                    "TCP FIN Scan",
                    f"FIN scan pattern observed ({count} packets) from {ip}",
                    0,
                    ip,
                    None,
                )
            )

    for ip, count in tcp_xmas_scan.items():
        if count >= 10:
            anomalies.append(
                Anomaly(
                    "MEDIUM",
                    "TCP Xmas Scan",
                    f"Xmas scan pattern observed ({count} packets) from {ip}",
                    0,
                    ip,
                    None,
                )
            )

    for ip, count in tcp_rst_sources.items():
        if count > 500:
            anomalies.append(
                Anomaly(
                    "LOW",
                    "TCP Reset Flood",
                    f"High TCP RST volume ({count} packets) from {ip}",
                    0,
                    ip,
                    None,
                )
            )

    if ip_fragments > 50:
        anomalies.append(
            Anomaly(
                "MEDIUM",
                "IP Fragmentation",
                f"Elevated IP fragmentation observed ({ip_fragments} fragments)",
                0,
            )
        )

    if len(icmp_large_payloads) > 10:
        src, dst, size = max(icmp_large_payloads, key=lambda item: item[2])
        anomalies.append(
            Anomaly(
                "MEDIUM",
                "Large ICMP Payloads",
                f"Large ICMP payloads observed ({len(icmp_large_payloads)} packets, max {size} bytes)",
                0,
                src,
                dst,
            )
        )

    _relabel_confirmed_flows(
        confirmed_tcp_endpoints(path, packets=packets, meta=meta),
        tcp_flows, convs, eps, port_protocol_counts,
    )
    if flows_capped:
        errors.append(
            f"Payload-confirmed protocol labels applied to the first {MAX_TRACKED_TCP_FLOWS:,} TCP flows only."
        )

    # Calculate Top Protocols
    # Flatten hierarchy counts? Or just use root children?
    # Let's use layer occurrences
    layer_counts = Counter()

    def traverse(node):
        layer_counts[node.name] += node.packets
        for child in node.sub_protocols.values():
            traverse(child)

    traverse(hierarchy)
    # Remove Root
    del layer_counts["Root"]

    conversations = list(convs.values())
    endpoints = list(eps.values())
    top_protocols = _ranked(layer_counts, 10)
    port_protocols = _ranked(port_protocol_counts, 12)
    ethertype_protocols = _ranked(ethertype_protocol_counts, 12)
    context = _build_protocol_enrichment(
        total_packets=pkt_idx,
        duration=duration,
        conversations=conversations,
        endpoints=endpoints,
        anomalies=anomalies,
        top_protocols=top_protocols,
        port_protocols=port_protocols,
        ethertype_protocols=ethertype_protocols,
    )

    return ProtocolSummary(
        path=path,
        total_packets=pkt_idx,
        duration=duration,
        first_seen=start_ts or None,
        last_seen=end_ts or None,
        hierarchy=hierarchy,
        conversations=conversations,
        endpoints=endpoints,
        anomalies=anomalies,
        top_protocols=top_protocols,
        port_protocols=port_protocols,
        ethertype_protocols=ethertype_protocols,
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
        corroborated_findings=list(context.get("corroborated_findings", []) or []),
        sequence_profiles=list(context.get("sequence_profiles", []) or []),
        zone_protocol_profiles=list(context.get("zone_protocol_profiles", []) or []),
        baseline_drift_profiles=list(context.get("baseline_drift_profiles", []) or []),
        tunneling_profiles=list(context.get("tunneling_profiles", []) or []),
        beacon_profiles=list(context.get("beacon_profiles", []) or []),
        role_inversion_profiles=list(context.get("role_inversion_profiles", []) or []),
        false_positive_context=[
            str(v) for v in list(context.get("false_positive_context", []) or [])
        ],
    )
