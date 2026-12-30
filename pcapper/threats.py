"""Every finding of every report, once, the worst first (``--threats``).

Nothing is judged here. Each finding is told as its own report tells it -- the
same title, grade, hosts, technique and evidence -- with the name of that
report, whose flag shows the rest. What an analysis takes over from another
one is left to that one, so a fact stands here a single time."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple, Optional

from .aim import analyze_aim
from .arp import analyze_arp
from .bacnet import analyze_bacnet
from .beacon import analyze_beacons
from .bsap import analyze_bsap
from .carving import analyze_carving
from .certificates import analyze_certificates
from .cip import analyze_cip
from .coap import analyze_coap
from .codesys import analyze_codesys
from .coloring import severity_rank
from .command_lines import analyze_command_lines
from .control_loop import control_loop_of
from .creds import analyze_creds
from .crimson import analyze_crimson
from .csp import analyze_csp
from .df1 import analyze_df1
from .dhcp import analyze_dhcp
from .dnp3 import analyze_dnp3
from .dns import analyze_dns
from .email import analyze_email
from .encrypted_dns import analyze_encrypted_dns
from .enip import analyze_enip
from .ethercat import analyze_ethercat
from .exfil import analyze_exfil
from .files import analyze_files
from .findings import SEVERITIES, host_of, read, told_elsewhere
from .fins import analyze_fins
from .ftp import analyze_ftp
from .genisys import analyze_genisys
from .goose import analyze_goose
from .hart import analyze_hart
from .health import analyze_health
from .honeywell import analyze_honeywell
from .http import analyze_http
from .http2 import analyze_http2
from .iccp import analyze_iccp
from .icmp import analyze_icmp
from .iec101_103 import analyze_iec101_103
from .iec104 import analyze_iec104
from .ips import analyze_ips
from .kerberos import analyze_kerberos
from .ldap import analyze_ldap
from .lldp_dcp import analyze_lldp_dcp
from .malware import analyze_malware
from .melsec import analyze_melsec
from .mms import analyze_mms
from .modbus import analyze_modbus
from .modicon import analyze_modicon
from .mqtt import analyze_mqtt
from .netbios import analyze_netbios, collect_netbios_host_intel
from .nfs import analyze_nfs
from .niagara import analyze_niagara
from .ntlm import analyze_ntlm
from .ntp import analyze_ntp
from .obfuscation import analyze_obfuscation
from .opc import analyze_opc
from .opc_classic import analyze_opc_classic
from .ot_extra import OT_EXTRA
from .pcap_cache import PcapMeta, iter_packets
from .pcapmeta import Ending
from .pccc import analyze_pccc
from .pcworx import analyze_pcworx
from .port_heuristics import auto_decode
from .powershell import analyze_powershell
from .prconos import analyze_prconos
from .profinet import analyze_profinet
from .progress import run_with_busy_status
from .ptp import analyze_ptp
from .quic import analyze_quic
from .rdp import analyze_rdp
from .remote_access import analyze_remote_access
from .rollup import merge_records, merge_window, rollup_path
from .routing import analyze_routing
from .rpc import analyze_rpc
from .s7 import analyze_s7
from .safety import analyze_safety
from .scan import analyze_scan
from .secrets import analyze_secrets
from .services import analyze_services
from .smb import analyze_smb
from .snmp import analyze_snmp
from .socks import analyze_socks
from .srtp import analyze_srtp
from .ssdp import analyze_ssdp
from .ssh import analyze_ssh
from .sv import analyze_sv
from .synchrophasor import analyze_synchrophasor
from .syslog import analyze_syslog
from .tcp import analyze_tcp
from .teamviewer import analyze_teamviewer
from .telnet import analyze_telnet
from .tls import analyze_tls
from .udp import analyze_udp
from .utils import call_with_packet_view, fan_out, memoize_analysis, packet_length, safe_float, time_of
from .vlan import analyze_vlans
from .vnc import analyze_vnc
from .voip import analyze_voip
from .vpn import analyze_vpn
from .winrm import analyze_winrm
from .wlan import analyze_wlan
from .vendor_hosts import TUNNEL_AGENT, TUNNEL_ASKED, TUNNEL_REACHED, tunnels_in
from .wmi import analyze_wmi, tells_of
from .yokogawa import analyze_yokogawa


class Source(NamedTuple):
    """A report whose findings are told here."""

    name: str  # its title
    flag: str
    analyze: Callable[..., object]
    protocol: str = ""  # the OT protocol it decodes
    packets: str = "protocol_packets"  # ... and the count of its packets
    only: frozenset[str] = frozenset()  # the findings told here, when some are no threat


def _ot(name: str, flag: str, analyze: Callable[..., object], packets: str = "protocol_packets", protocol: str = "") -> Source:
    return Source(name, flag, analyze, protocol or name, packets)


# What somebody may have caused on purpose; how well a network works is for --health.
_DISTURBANCES = frozenset({"Forged segment in a connection", "Packets go in circles", "Cyclic data interrupted"})
_SOURCES = (
    Source("ICMP", "--icmp", analyze_icmp),
    Source("DNS", "--dns", analyze_dns),
    Source("Beacons", "--beacon", analyze_beacons),
    Source("Remote access", "--timeline", analyze_remote_access),
    Source("Files", "--files", analyze_files),
    Source("Obfuscation", "--obfuscation", analyze_obfuscation),
    Source("Stream carving", "--carve", analyze_carving),
    Source("HTTP", "--http", analyze_http),
    Source("HTTP/2", "--http2", analyze_http2),
    Source("Credentials", "--creds", analyze_creds),
    Source("Web tokens", "--secrets", analyze_secrets),
    Source("Services", "--services", analyze_services),
    Source("Health", "--health", analyze_health, only=_DISTURBANCES),
    Source("TLS", "--tls", analyze_tls),
    Source("Certificates", "--certificates", analyze_certificates),
    Source("LDAP", "--ldap", analyze_ldap),
    Source("Kerberos", "--kerberos", analyze_kerberos),
    Source("NTLM", "--ntlm", analyze_ntlm),
    Source("Syslog", "--syslog", analyze_syslog),
    Source("ARP", "--arp", analyze_arp),
    Source("NetBIOS", "--netbios", analyze_netbios),
    Source("DHCP", "--dhcp", analyze_dhcp),
    Source("Exfiltration", "--exfil", analyze_exfil),
    Source("QUIC", "--quic", analyze_quic),
    Source("Encrypted DNS", "--encrypted-dns", analyze_encrypted_dns),
    Source("VPN", "--vpn", analyze_vpn),
    Source("SOCKS", "--socks", analyze_socks),
    Source("SMB", "--smb", analyze_smb),
    Source("RDP", "--rdp", analyze_rdp),
    Source("WinRM", "--winrm", analyze_winrm),
    Source("WMI", "--wmi", analyze_wmi),
    Source("PowerShell", "--powershell", analyze_powershell),
    Source("SSH", "--ssh", analyze_ssh),
    Source("FTP", "--ftp", analyze_ftp),
    Source("NFS", "--nfs", analyze_nfs),
    Source("Malware", "--malware", analyze_malware),
    Source("Commands", "--malware", analyze_command_lines),
    Source("Email", "--email", analyze_email),
    Source("Telnet", "--telnet", analyze_telnet),
    Source("VNC", "--vnc", analyze_vnc),
    Source("VoIP", "--voip", analyze_voip),
    Source("Routing", "--routing", analyze_routing),
    Source("RPC", "--rpc", analyze_rpc),
    Source("SNMP", "--snmp", analyze_snmp),
    Source("TCP", "--tcp", analyze_tcp),
    Source("UDP", "--udp", analyze_udp),
    Source("Scan", "--scan", analyze_scan),
    Source("IP intelligence", "--ips", analyze_ips),
    Source("AIM", "--aim", analyze_aim),
    Source("VLAN", "--vlan", analyze_vlans),
    Source("LLDP/CDP/DCP", "--lldp", analyze_lldp_dcp),
    Source("WLAN", "--wlan", analyze_wlan),
    Source("NTP", "--ntp", analyze_ntp),
    Source("SSDP", "--ssdp", analyze_ssdp),
    Source("TeamViewer", "--teamviewer", analyze_teamviewer),
    Source("PTP", "--ptp", analyze_ptp),
    _ot("Triconex", "--safety", analyze_safety),
    _ot("GOOSE", "--goose", analyze_goose, "goose_packets"),
    _ot("Sampled Values", "--sv", analyze_sv, "sv_packets"),
    _ot("OPC Classic", "--opc-classic", analyze_opc_classic),
    _ot("C37.118", "--synchrophasor", analyze_synchrophasor),
    _ot("IEC-101/103", "--iec101-103", analyze_iec101_103),
    _ot("Modbus", "--modbus", analyze_modbus, "modbus_packets"),
    _ot("DNP3", "--dnp3", analyze_dnp3),
    _ot("IEC-104", "--iec104", analyze_iec104),
    _ot("BACnet", "--bacnet", analyze_bacnet),
    _ot("EtherNet/IP", "--enip", analyze_enip, "enip_packets"),
    _ot("PROFINET", "--profinet", analyze_profinet),
    _ot("S7", "--s7", analyze_s7),
    _ot("OPC UA", "--opc", analyze_opc),
    _ot("EtherCAT", "--ethercat", analyze_ethercat),
    _ot("FINS", "--fins", analyze_fins),
    _ot("Crimson V3", "--crimson", analyze_crimson),
    _ot("PCWorx", "--pcworx", analyze_pcworx),
    _ot("MELSEC", "--melsec", analyze_melsec),
    _ot("CIP", "--cip", analyze_cip, "cip_packets"),
    _ot("CODESYS", "--codesys", analyze_codesys),
    _ot("Niagara Fox", "--niagara", analyze_niagara),
    _ot("MMS", "--mms", analyze_mms),
    _ot("GE SRTP", "--srtp", analyze_srtp),
    _ot("DF1", "--df1", analyze_df1),
    _ot("PCCC", "--pccc", analyze_pccc),
    _ot("CSP", "--csp", analyze_csp),
    _ot("Modicon UMAS", "--modicon", analyze_modicon),
    _ot("Yokogawa Vnet/IP", "--yokogawa", analyze_yokogawa),
    _ot("Honeywell CDA", "--honeywell", analyze_honeywell),
    _ot("MQTT", "--mqtt", analyze_mqtt),
    _ot("CoAP", "--coap", analyze_coap),
    _ot("HART-IP", "--hart", analyze_hart),
    _ot("ProConOS", "--prconos", analyze_prconos),
    _ot("ICCP/TASE.2", "--iccp", analyze_iccp),
    _ot("BSAP", "--bsap", analyze_bsap),
    _ot("Genisys", "--genisys", analyze_genisys),
)
_LOOKUPS = frozenset({analyze_dns, analyze_http, analyze_tls})  # they can ask VirusTotal


@lru_cache(maxsize=1)
def sources() -> tuple[Source, ...]:
    """The reports asked, those of the table-driven OT analyzers among them."""
    return _SOURCES + tuple(_ot(spec.label, spec.flag, spec.analyzer()) for spec in OT_EXTRA)


@lru_cache(maxsize=1)
def _flags() -> dict[str, str]:
    return {**{source.name: source.flag for source in sources()}, "Control loop": "--control-loop"}


def flag_of(name: object) -> str:
    """The option that prints the report a finding came from ("" for none)."""
    return _flags().get(str(name or ""), "")


@dataclass(frozen=True)
class ThreatSummary:
    path: Path
    detections: list[dict[str, object]]  # the worst first
    errors: list[str]
    total_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    # OT protocols the capture holds, with their packets.
    ot_protocol_counts: dict[str, int] = field(default_factory=dict)
    # Address -> name ("" when unknown) of the hosts that answer a domain's
    # logons or announce themselves as its controllers.
    domain_controllers: dict[str, str] = field(default_factory=dict)


def told(name: str, record: object) -> dict[str, object]:
    """One finding of a report, in the form all of them have here."""
    found = read(record)
    row: dict[str, object] = {
        "source": name,
        "severity": SEVERITIES[severity_rank(found.severity)],
        "summary": found.title,
        "details": found.detail,
    }
    for key, value in (
        ("src", "" if found.more_sources else found.src),
        ("dst", "" if found.more_destinations else found.dst),
        ("ts", found.ts),
        ("attack", found.attack),
        ("evidence", found.evidence),
        ("top_sources", found.sources),
        ("top_destinations", found.destinations),
        ("proxy", record.get("proxy") if isinstance(record, dict) else ""),
    ):
        if value:
            row[key] = value
    return row


def hosts_of(row: dict[str, object]) -> set[str]:
    """Every address a finding names, at either end."""
    found = read(row)
    ends = (found.src, found.dst, *(host for host, _n in found.sources + found.destinations))
    return {host_of(end) for end in ends if end}


def _ranked(rows: Iterable[dict[str, object]], controllers: Iterable[str]) -> list[dict[str, object]]:
    """The worst first; within a grade what touches a domain controller, then
    what an attacker does before what is merely weak, then by time."""
    important = set(controllers)
    return sorted(rows, key=lambda row: (
        -severity_rank(row.get("severity")),
        not (important and important & hosts_of(row)),
        not row.get("attack"),
        safe_float(row.get("ts")) or float("inf"),
        str(row.get("summary")),
    ))


def merge_threats_summaries(summaries: Iterable[ThreatSummary]) -> ThreatSummary:
    """Several captures' findings as one list."""
    items = list(summaries)
    counts: dict[str, int] = {}
    controllers: dict[str, str] = {}
    for item in items:
        for name, packets in item.ot_protocol_counts.items():
            counts[name] = counts.get(name, 0) + packets
        for address, name in item.domain_controllers.items():
            controllers[address] = controllers.get(address) or name
    merged = ThreatSummary(
        path=rollup_path(len(items)),
        detections=_ranked(merge_records([item.detections for item in items]), controllers),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        total_packets=sum(item.total_packets for item in items),
        ot_protocol_counts=counts,
        domain_controllers=controllers,
    )
    merge_window(merged, items)
    return merged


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
            path, True, "Threats", analyze_threats, path, show_status=False, vt_lookup=vt_lookup, packets=packets, meta=meta)

    said: dict[str, list[str]] = {}

    def _note(name: str, texts: Iterable[object]) -> None:
        for text in map(str, texts):
            said.setdefault(text, []).append(name)

    # OT protocols on moved ports are registered before their analyzers run.
    try:
        auto_decode(path, packets=packets, meta=meta)
    except Exception as exc:  # noqa: BLE001 - reported
        _note("Port detection", [f"{type(exc).__name__}: {exc}"])

    # This loop comes first: in a shared pass it reads along with the analyses
    # below instead of after them.
    total = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    ending = Ending()
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=False, lite=True):
        total += 1
        ending.add(packet_length(pkt), pkt)
        ts = time_of(pkt)
        if ts is not None:
            first_seen = ts if first_seen is None or ts < first_seen else first_seen
            last_seen = ts if last_seen is None or ts > last_seen else last_seen
    if damage := ending.told(path):
        _note("The file", [damage[0].upper() + damage[1:]])

    # Every analysis is asked, whatever the others found, so that one read of
    # the capture serves them all (pcapper.sharedpass finds them by a dry run).
    summaries: dict[str, object] = {}
    for source in sources():
        lookup = {"vt_lookup": vt_lookup} if source.analyze in _LOOKUPS else {}
        try:
            summaries[source.name] = call_with_packet_view(
                source.analyze, path, packets=packets, meta=meta, show_status=False, **lookup)
        except Exception as exc:  # noqa: BLE001 - one report that fails must not cost the others
            _note(source.name, [f"stopped by an error ({type(exc).__name__}: {exc})"])
    try:
        summaries["Control loop"] = control_loop_of(path, summaries)
    except Exception as exc:  # noqa: BLE001
        _note("Control loop", [f"stopped by an error ({type(exc).__name__}: {exc})"])

    rows: list[dict[str, object]] = []
    limited = {source.name: source.only for source in sources() if source.only}
    for name, summary in summaries.items():
        _note(name, getattr(summary, "errors", None) or [])
        records = [*(getattr(summary, "detections", None) or []), *(getattr(summary, "anomalies", None) or [])]
        # Plain texts are notes of an analysis, not findings.
        found = [told(name, record) for record in records if not isinstance(record, str) and not told_elsewhere(record)]
        rows += [row for row in found if name not in limited or row["summary"] in limited[name]]
    by_wmi = [act for act in getattr(summaries.get("WMI"), "acts", ()) if act.starts]
    rows = [row for row in rows if row["source"] != "Commands" or not tells_of(by_wmi, row)]
    # That a name was looked up says no more where the connection to it is told of.
    reached = {(row.get("src"), service) for row in rows if row["summary"] in (TUNNEL_REACHED, TUNNEL_AGENT) for service in tunnels_in(row)}
    rows = [row for row in rows if row["summary"] != TUNNEL_ASKED or {(row.get("src"), service) for service in tunnels_in(row)} - reached]
    # A silent server asked on a schedule is told of as a beacon already.
    kept_up = {(row.get("src"), row.get("dst")) for row in rows if row["source"] == "Beacons"}
    rows = [row for row in rows if severity_rank(row["severity"]) > 0 and not (
        row["summary"] == "Closed or silent service retried"
        and {(row.get("src"), host) for host, _n in row.get("top_destinations", ())} <= kept_up)]  # type: ignore[attr-defined]

    counts = {source.protocol: int(getattr(summaries[source.name], source.packets))
              for source in sources() if source.protocol and source.name in summaries}
    # An analysis carries the errors of those it asked: whose they are is known only where one has them.
    errors = [text if len(names) > 1 or text.lower().startswith(names[0].lower()) else f"{names[0]}: {text}" for text, names in said.items()]
    controllers = dict.fromkeys(getattr(summaries.get("Kerberos"), "kdcs", None) or {}, "")
    if "NetBIOS" in summaries:
        for address, facts in collect_netbios_host_intel(summaries["NetBIOS"]).items():  # type: ignore[arg-type]
            if facts["is_dc"] or address in controllers:
                controllers[address] = str(facts["hostname"] or "")
    return ThreatSummary(
        path=path,
        detections=_ranked(rows, controllers),
        errors=errors,
        total_packets=total,
        first_seen=first_seen,
        last_seen=last_seen,
        ot_protocol_counts={name: n for name, n in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])) if n},
        domain_controllers=controllers,
    )
