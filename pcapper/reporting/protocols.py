"""``--protocols``: which protocols a capture holds, which of them anyone on
the way can read, and who speaks them with whom. ``-v`` adds what is carried in
what, the EtherTypes and every host."""

from __future__ import annotations

from ..protocols import NO_DATA, Conversation, ProtocolStat, ProtocolSummary
from ..services import is_service_port
from . import _style as st

# What someone who listens on the way learns from a protocol without encryption.
_IN_CLEAR = {
    "Telnet": "logons and everything typed",
    "FTP": "logons and file names",
    "FTP-Data": "file contents",
    "TFTP": "files; there is no logon at all",
    "HTTP": "pages, forms and cookies",
    "HTTP-Alt": "pages, forms and cookies",
    "HTTP-Proxy": "pages, forms and cookies",
    "POP3": "logons and mail, unless it switches to TLS",
    "IMAP": "logons and mail, unless it switches to TLS",
    "SMTP": "mail, unless it switches to TLS",
    "SNMP": "community strings, unless it is version 3",
    "SNMP-Trap": "community strings, unless it is version 3",
    "LDAP": "queries, and passwords of simple binds",
    "Syslog": "log lines",
    "VNC": "the screen and the keys pressed",
    "Redis": "commands, data and the password",
}
# The report on a protocol, by the name it has here.
_SHOWN_BY = {
    "ARP": "--arp", "AIM": "--aim", "DHCP": "--dhcp", "DHCP client": "--dhcp", "DHCPv6": "--dhcp", "DNS": "--dns", "mDNS": "--dns", "LLMNR": "--dns",
    "DoT": "--encrypted-dns", "DoQ": "--encrypted-dns", "FTP": "--ftp", "FTP-Data": "--ftp", "HTTP": "--http", "HTTP-Alt": "--http",
    "HTTP-Proxy": "--http", "HTTPS": "--tls", "HTTPS-Alt": "--tls", "QUIC": "--quic", "ICMP": "--icmp", "ICMPv6": "--icmp",
    "Kerberos": "--kerberos", "LDAP": "--ldap", "LDAPS": "--tls", "LDAP-GC": "--ldap", "NetBIOS": "--netbios", "NetBIOS names": "--netbios",
    "NetBIOS datagrams": "--netbios", "NFS": "--nfs", "NTP": "--ntp", "RDP": "--rdp", "RPC": "--rpc", "WMI": "--wmi", "OPC Classic": "--opc-classic", "SIP": "--voip", "SIP-TLS": "--voip",
    "SMB": "--smb", "SMTP": "--email", "SMTP-Submission": "--email", "SMTPS": "--tls", "IMAP": "--email", "POP3": "--email", "IMAPS": "--tls",
    "POP3S": "--tls", "SNMP": "--snmp", "SNMP-Trap": "--snmp", "SSDP": "--ssdp", "SSH": "--ssh", "Syslog": "--syslog", "Telnet": "--telnet",
    "TFTP": "--files", "VNC": "--vnc", "WinRM": "--winrm", "WinRM-HTTPS": "--winrm", "OpenVPN": "--vpn", "WireGuard": "--vpn", "IKE": "--vpn",
    "IPsec NAT-T": "--vpn", "ESP": "--vpn", "GRE": "--vpn", "L2TP": "--vpn", "PPTP": "--vpn", "OSPF": "--routing", "BGP": "--routing",
    "RIP": "--routing", "EIGRP": "--routing", "HSRP": "--routing", "VRRP": "--routing", "IGMP": "--routing", "PIM": "--routing",
    "LLDP": "--lldp", "STUN/TURN": "--voip",
    "Modbus/TCP": "--modbus", "DNP3": "--dnp3", "IEC-104": "--iec104", "BACnet/IP": "--bacnet", "EtherNet/IP": "--enip", "ENIP-IO": "--enip",
    "CIP Security": "--cip", "PROFINET": "--profinet", "S7/MMS/ICCP": "--s7", "OPC UA": "--opc", "EtherCAT": "--ethercat", "FINS": "--fins",
    "Crimson": "--crimson", "PCWorx": "--pcworx", "MELSEC": "--melsec", "CODESYS": "--codesys", "Niagara Fox": "--niagara",
    "GE SRTP": "--srtp", "MQTT": "--mqtt", "MQTT-TLS": "--mqtt", "CoAP": "--coap", "HART-IP": "--hart", "ProConOS": "--prconos",
    "Yokogawa Vnet/IP": "--yokogawa", "Honeywell CDA": "--honeywell", "ADS/AMS": "--ads", "KNXnet/IP": "--knx", "XGT FEnet": "--xgt",
    "ROC Plus": "--rocplus", "DLMS/COSEM": "--dlms", "C12.22": "--c1222", "LonTalk CN/IP": "--lontalk", "POWERLINK": "--powerlink",
    "GOOSE": "--goose", "SV": "--sv", "PTP": "--ptp", "PTP Event": "--ptp", "PTP General": "--ptp", "Triconex": "--safety",
    "Synchrophasor": "--synchrophasor", "PROFINET RT": "--profinet", "IEC 61850 GOOSE": "--goose", "IEC 61850 SV": "--sv",
    "TCP": "--tcp", f"TCP {NO_DATA}": "--tcp", "UDP": "--udp", f"UDP {NO_DATA}": "--udp", "TLS": "--tls",
    "SOCKS": "--socks", "TeamViewer": "--teamviewer", "WinRM TLS": "--winrm", "LDAPS-GC": "--tls", "Kpasswd": "--kerberos",
    "DHCPv6 client": "--dhcp", "IPP": "--http", "WS-Discovery": "--http", "Elasticsearch": "--http", "CouchDB": "--http", "HTTP proxy": "--http",
    **dict.fromkeys(("IAX2", "MGCP Gateway", "MGCP Call Agent", "MEGACO/H.248 (text)", "MEGACO/H.248 (binary)", "Cisco SCCP/Skinny",
                     "Cisco SCCP/Skinny (secure)", "H.323 Call Signalling (H.225)", "H.323 Gatekeeper RAS", "H.323 Gatekeeper Discovery (RAS)",
                     "STUN/TURN over TLS"), "--voip"),
    **dict.fromkeys(("VXLAN", "Geneve", "GTP", "Teredo", "AH", "IP-in-IP"), "--vpn"),
    **dict.fromkeys(("Wi-Fi management", "Wi-Fi control", "Wi-Fi data", "Wi-Fi data, encrypted", "Wi-Fi extension", "EAPOL"), "--wlan"),
}


def shown_by(protocol: str) -> str:
    """The option that reports on a protocol ("" when none does)."""
    return _SHOWN_BY.get(protocol, "")


def protocol_table(summary: ProtocolSummary, limit: int | None = st.DEFAULT_ROWS) -> list[str]:
    """Each protocol with its share of the packets, its bytes and hosts, and
    the report that shows it."""
    sizes: dict[str, int] = {}
    hosts: dict[str, set[str]] = {}
    for talk in summary.conversations:
        sizes[talk.protocol] = sizes.get(talk.protocol, 0) + talk.bytes
        hosts.setdefault(talk.protocol, set()).update((talk.src, talk.dst))
    total = summary.total_packets or 1
    return st.table(
        ["Protocol", "Packets", "Share", "Bytes", "Hosts", "Shown by"],
        [[name, st.count(count), st.share(count, total), st.size(sizes[name]) if name in sizes else "-",
          st.count(len(hosts[name])) if name in hosts else "-", shown_by(name) or "-"] for name, count in summary.port_protocols],
        align="lrrrrl", max_rows=limit, noun="protocol",
    )


def _server_ports(talk: Conversation) -> str:
    """The server's ports; a client's change with every connection."""
    ports = talk.ports
    known = sorted(talk.server_ports or {port for port in ports if is_service_port(port)}) or sorted(ports)[:1]
    rest = len(ports) - len(known)
    return (", ".join(map(str, known)) + (f" +{rest:,}" if rest else "")) or "-"


def _tree(node: ProtocolStat, depth: int = 0) -> list[list[str]]:
    """What is carried in what, the most first."""
    rows = []
    for child in sorted(node.sub_protocols.values(), key=lambda n: (-n.packets, n.name)):
        rows.append(["  " * depth + child.name, st.count(child.packets), st.size(child.bytes)])
        rows += _tree(child, depth + 1)
    return rows


def render_protocols_summary(summary: ProtocolSummary) -> str:
    rep = st.Report("Protocols", summary.path)
    if not summary.total_packets:
        return rep.absent("packets", summary.errors)
    total = summary.total_packets
    name, packets = summary.port_protocols[0]
    rep.headline(False, f"{st.plural(len(summary.port_protocols), 'protocol')}, {packets / total:.0%} of the packets are {name}", st.join([
        st.plural(total, "packet"), st.duration(summary.duration), st.plural(len(summary.endpoints), "host"),
        st.plural(len(summary.conversations), "conversation"), st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
    ]))
    rep.errors(summary.errors)
    rep.section("Protocols", protocol_table(summary))
    rep.section("Readable on the way", st.table(
        ["Protocol", "Packets", "What a listener learns"],
        [[name, st.count(count), _IN_CLEAR[name]] for name, count in summary.port_protocols if name in _IN_CLEAR],
        align="lrl", noun="protocol",
    ))
    rep.section("Conversations", st.table(
        ["Host", "Peer", "Protocol", "Packets", "Sent", "Received", "Duration", "Ports"],
        [[talk.src, talk.dst, talk.protocol, st.count(talk.packets), st.size(talk.src_bytes), st.size(talk.dst_bytes),
          st.duration(talk.end_ts - talk.start_ts) if talk.start_ts is not None and talk.end_ts is not None else "-",
          _server_ports(talk)]
         for talk in sorted(summary.conversations, key=lambda talk: (-talk.bytes, talk.src, talk.dst, talk.protocol))],
        align="lllrrrrl", max_rows=st.TOP_ROWS, tail=st.TOP_ROWS, widths=(None, None, None, None, None, None, None, 24), noun="conversation",
    ))
    rep.section("What is carried in what", st.table(
        ["Protocol", "Packets", "Bytes"], _tree(summary.hierarchy), align="lrr", max_rows=None), detail=True)
    rep.section("EtherTypes", st.table(
        ["Protocol", "Packets", "Share"], [[name, st.count(count), st.share(count, total)] for name, count in summary.ethertype_protocols],
        align="lrr", max_rows=None), detail=True)
    rep.section("Hosts", st.table(
        ["Address", "Packets sent", "Packets received", "Sent", "Received", "Protocols"],
        [[host.address, st.count(host.packets_sent), st.count(host.packets_recv), st.size(host.bytes_sent), st.size(host.bytes_recv),
          ", ".join(sorted(host.protocols)) or "-"]
         for host in sorted(summary.endpoints, key=lambda host: (-(host.bytes_sent + host.bytes_recv), host.address))],
        align="lrrrrl", max_rows=None), detail=True)
    named: dict[str, str] = {}  # by the report: the most frequent protocol that it shows
    for name, _count in summary.port_protocols:
        if NO_DATA not in name and shown_by(name):
            named.setdefault(shown_by(name), name)
    rep.chain(
        *((flag, f"what the {name} traffic holds") for flag, name in list(named.items())[:3]),
        ("--ips", "every host, its role and what it serves"),
        ("--services", "the servers behind the protocols"),
    )
    return rep.render()
