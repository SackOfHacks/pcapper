"""The services that a capture shows at work (``--services``): which ports
answered whom, with which software, since when; which of them answer the
internet, and which run software that its makers no longer mend. The names of
ports, Ethernet types and IP protocols for all reports are here, too.

A port that was only asked is no service: the server has to take the connection,
or to send something back. What a port of RPC is for, no number tells, since
Windows picks one at random: the interfaces do that its clients ask for."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import dns_wire
from .frame_heads import is_empty_radio_frame
from .lite import UNSUPPORTED, LitePacket
from .opc_classic_wire import INTERFACES as OPC_INTERFACES
from .openvpn import openvpn_tcp_session_start
from .ot_ports import COAP_PORTS, OT_CONNECTIONS_ONLY, OT_DATAGRAMS_ONLY, OT_PORT_PROTOCOLS, PTP_PORTS
from .pcap_cache import PcapMeta, iter_packets
from .rollup import rollup_path
from .rpc_names import WMI_INTERFACES, interface
from .rpc_wire import SMB_PORTS, WBEM_SERVICES, RpcBind, RpcReader, is_wmi
from .socks import analyze_socks
from .utils import (
    call_with_packet_view,
    env_int,
    is_public_ip,
    is_unicast_host_ip,
    memoize_analysis,
    packet_length,
    plural,
    some,
    text_of,
    time_of,
    transport_of,
)

# OT/ICS service ports: the registry's, less PTP and CoAP. A PTP clock or a
# CoAP device is as common on IT and IoT networks as in an OT zone. scan.py
# counts the same set as OT ports probed.
_OT_SERVICE_PORTS = frozenset(OT_PORT_PROTOCOLS) - PTP_PORTS - COAP_PORTS

# IT, VoIP and IoT service ports. OT/ICS ports are not listed here: they come
# from the registry (ot_ports.OT_PORT_PROTOCOLS) below, so every port an OT
# analyzer decodes has its name in --services, --hostdetails and the overview.
_IT_SERVICE_PORTS = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    # The DHCP server port only: a client's 68 would make the both-ports-known
    # UDP rule below take every DHCP client for a server.
    67: "DHCP",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    # Session service only: NetBIOS name and datagram traffic (UDP 137/138)
    # goes to the subnet broadcast address, which would be listed as a host.
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    # Not "SNMP": a trap receiver is no UDP amplifier.
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    464: "Kpasswd",
    465: "SMTPS",
    587: "SMTP-Submission",
    514: "Syslog",
    636: "LDAPS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3268: "LDAP-GC",
    3269: "LDAPS-GC",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    27017: "MongoDB",
    27018: "MongoDB",
    11211: "Memcached",
    5984: "CouchDB",
    9042: "Cassandra",
    500: "IKE",
    4500: "IPsec NAT-T",
    1194: "OpenVPN",
    51820: "WireGuard",
    1701: "L2TP",
    1723: "PPTP",
    853: "DoT",
    784: "QUIC",
    4433: "QUIC",
    5353: "mDNS",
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
    1883: "MQTT",
    8883: "MQTT-TLS",
}

# Registry ports this table names more fully than the registry's protocol
# label: TCP/102 carries S7comm, MMS and ICCP, and the overview's OT inventory
# matches these names ("s7/mms/iccp" marks both S7 and MMS, "enip-io" CIP I/O).
_OT_SERVICE_LABELS = {
    102: "S7/MMS/ICCP",
    502: "Modbus/TCP",
    2222: "ENIP-IO",
    18245: "GE SRTP",
    18246: "GE EGD",
    44818: "EtherNet/IP",
    47808: "BACnet/IP",
}

COMMON_PORTS = {
    **_IT_SERVICE_PORTS,
    **{port: _OT_SERVICE_LABELS.get(port, label) for port, label in OT_PORT_PROTOCOLS.items()},
}

# Services in this table that only take datagrams: what answers on TCP/4433 is
# anything but QUIC. And those that only take connections.
_DATAGRAMS_ONLY = PTP_PORTS | OT_DATAGRAMS_ONLY | {67, 69, 123, 784, 1701, 1718, 1719, 4433, 4569, 5353, 51820}
_CONNECTIONS_ONLY = OT_CONNECTIONS_ONLY | {20, 21, 22, 23, 25, 80, 110, 135, 139, 143, 445, 465, 587, 636, 993, 995, 1433, 1521, 1720, 1723, 2000, 2443, 3268, 3269,
                     3306, 5061, 5432, 5900, 5984, 6379, 8000, 8080, 8443, 8883, 9042, 9200, 9300, 27017, 27018}
# Names of further ports. They stay out of COMMON_PORTS, which --services takes
# for proof of a server: most of these are asked by sending to everybody.
_FURTHER_TCP = {
    7: "Echo", 9: "Discard", 13: "Daytime", 37: "Time", 199: "SMUX", 79: "Finger", 111: "RPC portmapper", 113: "Ident", 119: "NNTP", 179: "BGP",
    194: "IRC", 427: "SLP", 515: "LPD", 548: "AFP", 554: "RTSP",
    631: "IPP", 873: "rsync", 1080: "SOCKS", 1352: "Lotus Notes", 2049: "NFS", 5222: "XMPP", 5269: "XMPP", 5357: "WS-Discovery", 5672: "AMQP",
    5938: "TeamViewer", 5985: "WinRM", 5986: "WinRM TLS", 6667: "IRC", 7680: "Windows Update sharing", 8081: "HTTP-Alt", 8888: "HTTP-Alt",
    9092: "Kafka", 9100: "Printer",
}
_FURTHER_UDP = {
    7: "Echo", 9: "Discard", 13: "Daytime", 37: "Time", 17: "Quote of the day", 19: "Chargen", 68: "DHCP client", 102: "R-GOOSE/R-SV",
    111: "RPC portmapper",
    137: "NetBIOS names", 138: "NetBIOS datagrams", 443: "QUIC",
    520: "RIP", 546: "DHCPv6 client", 547: "DHCPv6", 623: "IPMI", 853: "DoQ", 1434: "MSSQL browser", 1812: "RADIUS", 1813: "RADIUS accounting",
    1900: "SSDP", 2049: "NFS", 2123: "GTP control", 2152: "GTP", 3544: "Teredo", 3702: "WS-Discovery", 4789: "VXLAN", 5355: "LLMNR",
    5938: "TeamViewer", 6081: "Geneve", 6343: "sFlow",
}


# Ports that give a name where nothing else does, as IANA or Wireshark have
# them. They say nothing of who the server is: a client may have been given them.
_SELDOM_TCP = {
    43: "Whois", 49: "TACACS+", 70: "Gopher", 104: "DICOM", 512: "rexec", 513: "rlogin", 639: "MSDP", 646: "LDP", 647: "DHCP failover", 1089: "FF HSE",
    1090: "FF HSE", 1091: "FF HSE", 1099: "Java RMI", 1414: "IBM MQ", 1494: "Citrix ICA", 1935: "RTMP", 2575: "HL7", 2628: "DICT", 2775: "SMPP",
    3205: "iSNS", 3225: "FCIP", 3260: "iSCSI", 3493: "NUT", 3632: "distcc", 3690: "Subversion", 3868: "Diameter", 4222: "NATS", 4369: "Erlang EPMD",
    5631: "pcAnywhere", 5671: "AMQPS", 6514: "Syslog over TLS", 6633: "OpenFlow", 6653: "OpenFlow", 9418: "Git",
    10000: "NDMP", 10050: "Zabbix", 10051: "Zabbix", 11112: "DICOM", 13400: "DoIP", 17225: "TRDP", 20256: "Unitronics PCOM",
}
_SELDOM_UDP = {
    49: "TACACS", 177: "XDMCP", 427: "SLP", 434: "Mobile IP", 513: "rwho", 521: "RIPng", 646: "LDP", 698: "OLSR", 862: "TWAMP", 1089: "FF HSE", 1090: "FF HSE",
    1091: "FF HSE", 1645: "RADIUS", 1646: "RADIUS accounting", 1985: "HSRP", 2029: "HSRP", 2048: "WCCP", 2055: "NetFlow", 3222: "GLBP", 3386: "GTP'",
    3503: "MPLS echo", 3784: "BFD", 3785: "BFD echo", 3799: "RADIUS CoA", 4011: "PXE", 4341: "LISP data", 4342: "LISP", 4739: "IPFIX", 4784: "BFD",
    5050: "S-Bus", 5246: "CAPWAP", 5247: "CAPWAP data", 5351: "NAT-PMP", 5678: "MNDP", 6060: "Ether-S-I/O", 6696: "Babel", 6784: "BFD", 8611: "BJNP",
    8612: "BJNP", 8805: "PFCP", 12222: "LWAPP", 12223: "LWAPP", 13400: "DoIP", 17224: "TRDP", 17225: "TRDP", 17500: "Dropbox LAN sync",
}
_GIVEN_TO_CLIENTS = 32768  # from here on


# What an Ethernet frame carries, for the protocols that need no IP: the
# industrial ones first.
ETHERTYPE_PROTOCOLS = {
    0x88A4: "EtherCAT",
    0x8892: "PROFINET RT",
    0x88CC: "LLDP",
    0x88B8: "IEC 61850 GOOSE",
    0x88BA: "IEC 61850 SV",
    0x88F7: "PTP",
}
_FURTHER_ETHERTYPES = {
    0x0800: "IPv4", 0x0806: "ARP", 0x8035: "RARP", 0x86DD: "IPv6", 0x8809: "Slow Protocols (LACP)", 0x8847: "MPLS", 0x8848: "MPLS",
    0x8863: "PPPoE discovery", 0x8864: "PPPoE", 0x888E: "802.1X", 0x88AB: "POWERLINK", 0x88B9: "IEC 61850 GSE", 0x88CD: "SERCOS III",
    0x88E3: "MRP", 0x88E5: "MACsec", 0x88E7: "802.1ah (MAC-in-MAC)", 0x88FB: "PRP/HSR supervision", 0x892F: "HSR", 0xF1C1: "FRER (802.1CB)", 0x8902: "CFM", 0x8906: "FCoE", 0x8926: "VN-Tag",
    0x9000: "Loopback", 0x6002: "DEC MOP", 0x6003: "DECnet", 0x88B5: "experimental", 0x88B6: "experimental", 0x88B7: "vendor protocol",
    0x8903: "Cisco FabricPath", 0x0842: "Wake-on-LAN", 0x22EA: "MSRP", 0x22F0: "AVTP (IEEE 1722)", 0x22F3: "TRILL", 0x3E3F: "POWERLINK v1",
    0x4305: "B.A.T.M.A.N.", 0x809A: "IEEE 802.15.4", 0x809B: "AppleTalk", 0x80E1: "DLR", 0x80F3: "AppleTalk ARP", 0x8137: "IPX", 0x887B: "HomePlug",
    0x88A2: "ATA over Ethernet", 0x88CA: "TIPC", 0x88D9: "LLTD", 0x88DC: "WSMP", 0x88E1: "HomePlug AV", 0x88F5: "MVRP", 0x88F6: "MMRP",
    0x8914: "FCoE Initialization", 0x8915: "RoCE", 0x891D: "TTEthernet", 0x893A: "IEEE 1905", 0x894F: "NSH", 0xAEFE: "eCPRI",
}
# Without a type field: behind the header of ISO 8802-2, by the access point; the numbers of OSI's network layer; and Cisco's and others' own.
_ACCESS_POINTS = {0x04: "SNA", 0x42: "STP", 0x82: "BACnet Ethernet", 0xBC: "Banyan VINES", 0xE0: "IPX", 0xF0: "NetBEUI"}
_OSI = {0x81: "CLNP", 0x82: "ES-IS", 0x83: "IS-IS"}
_BY_MAKER = {
    b"\x00\x00\x0c": {0x0104: "PAgP", 0x0108: "STP", 0x010B: "PVST+", 0x0111: "UDLD", 0x2000: "CDP", 0x2001: "CGMP", 0x2003: "VTP", 0x2004: "DTP"},
    b"\x00\x10\x90": {0x0001: "BACnet MS/TP"}, b"\x00\xe0\x2b": {0x00BB: "EDP"}, b"\x00\xe0\x52": {0x2000: "FDP"}, b"\x08\x00\x07": {0x809B: "AppleTalk"},
}
# Recordings of something else than a network.
_LINKS = {
    9: "PPP", 50: "PPP", 104: "Cisco HDLC", 107: "Frame Relay", 129: "ARCNET", 7: "ARCNET", 140: "MTP2", 141: "MTP3", 142: "SCCP", 165: "BACnet MS/TP", 177: "LAPD",
    187: "Bluetooth", 201: "Bluetooth", 189: "USB", 220: "USB", 249: "USB", 251: "Bluetooth Low Energy", 256: "Bluetooth Low Energy", 254: "Bluetooth",
    195: "IEEE 802.15.4", 215: "IEEE 802.15.4", 230: "IEEE 802.15.4", 283: "IEEE 802.15.4", 190: "CAN", 227: "CAN", 253: "Netlink", 3: "AX.25", 202: "AX.25",
}
_IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6",
                 59: "IPv6 without payload", 88: "EIGRP",
                 89: "OSPF", 103: "PIM", 112: "VRRP", 115: "L2TPv3", 132: "SCTP", 9: "IGRP", 33: "DCCP", 46: "RSVP", 54: "NHRP", 97: "EtherIP", 108: "IPComp",
                 113: "PGM", 135: "Mobile IPv6", 136: "UDP-Lite", 137: "MPLS", 139: "HIP", 143: "Ethernet"}


def ethertype_name(number: int) -> str:
    """What a frame's type field stands for; a small number is a length, as
    spanning tree and the like have it."""
    return ETHERTYPE_PROTOCOLS.get(number) or _FURTHER_ETHERTYPES.get(number) or ("LLC" if number < 0x600 else f"EtherType 0x{number:04X}")


def link_name(linktype: int) -> str:
    """What a capture recorded instead of a network's packets, "" when it did."""
    return _LINKS.get(linktype, "")


def length_frame_name(behind: bytes) -> str:
    """The protocol of an Ethernet frame that has a length where others have
    their type, by what stands ``behind`` that."""
    if behind[:3] == b"\xaa\xaa\x03" and len(behind) >= 8:
        maker, number = behind[3:6], int.from_bytes(behind[6:8], "big")
        return _BY_MAKER.get(maker, {}).get(number) or (ethertype_name(number) if maker == bytes(3) else "SNAP")
    if behind[:2] == b"\xfe\xfe" and len(behind) > 3:
        return _OSI.get(behind[3], "OSI")
    if behind[:2] == b"\xff\xff":
        return "IPX"  # Novell's own way, without any header
    return _ACCESS_POINTS.get(behind[0], "LLC") if behind else "LLC"


def ip_protocol_name(number: int) -> str:
    return _IP_PROTOCOLS.get(number, f"IP protocol {number}")


def port_name(port: int, tcp: bool) -> Optional[str]:
    """The service one expects on a TCP or UDP port, None when there is none."""
    further, other = (_FURTHER_TCP, _DATAGRAMS_ONLY) if tcp else (_FURTHER_UDP, _CONNECTIONS_ONLY)
    return further.get(port) or (None if port in other else COMMON_PORTS.get(port))


def seldom_name(sport: int, dport: int, tcp: bool) -> Optional[str]:
    """The name for packets whose ports have none in :func:`port_name`."""
    names = _SELDOM_TCP if tcp else _SELDOM_UDP
    return names.get(dport) or (names.get(sport) if dport >= _GIVEN_TO_CLIENTS or dport == sport else None)


def datagram_name(data: bytes, at: int) -> Optional[str]:
    """The protocol of a datagram that says so itself, whatever its ports."""
    size = len(data) - at
    if size >= 20 and data[at + 4 : at + 8] == b"\x21\x12\xa4\x42" and data[at] < 4 and int.from_bytes(data[at + 2 : at + 4], "big") <= size - 20:
        return "STUN/TURN"
    if size >= 20 and data[at : at + 4] in (b"RTPS", b"RTPX"):
        return "RTPS (DDS)"
    if size >= 12 and data[at : at + 8] == b"Art-Net\0":
        return "Art-Net"
    if size >= 16 and data[at : at + 4] == b"\xff\xff\x81\x00" and data[at + 12] == 1:
        return "SOME/IP discovery"
    if size >= 32 and data[at + 1 : at + 4] == b"\0\0\0" and {1: size == 148, 2: size == 92, 4: size % 16 == 0}.get(data[at]):
        return "WireGuard"
    if size >= 13 and 20 <= data[at] <= 26 and data[at + 1 : at + 3] in (b"\xfe\xff", b"\xfe\xfd"):
        return "DTLS"
    if size >= 32 and data[at : at + 8] == b"r6fnvWj8":
        return "DNSCrypt"
    return None


def is_service_port(port: int) -> bool:
    """A port that servers wait on, rather than one of a client (DHCP's have a
    fixed one)."""
    return port not in (68, 546) and (port < 1024 or port in COMMON_PORTS or port in _FURTHER_TCP or port in _FURTHER_UDP)


def answers_a_client(sport: int, dport: int, payload: bytes) -> bool:
    """A datagram that must be an answer whose question the capture lacks: from
    a service to a client's port. Scanners send from port 53 too, to pass
    firewalls, but nothing there, or no DNS answer."""
    return bool(payload) and is_service_port(sport) and not is_service_port(dport) \
        and (sport != 53 or (len(payload) > 2 and payload[2] & 0x80 != 0))


@dataclass
class ServiceAsset:
    """A service that answered."""

    ip: str
    port: int
    protocol: str  # TCP or UDP
    service_name: str = ""  # what it speaks, else what its port is for ("not HTTP" when it begins otherwise), else "TCP/5000"
    software: Optional[str] = None  # what it says it runs, the commonest answer
    packets: int = 0
    bytes: int = 0
    connections: int = 0  # of TCP; pairs of ports for UDP
    clients: set[str] = field(default_factory=set)
    banners: Counter[str] = field(default_factory=Counter)
    # On the port of a plant protocol: connections that carry something else (True), and the others.
    fits: Counter[bool] = field(default_factory=Counter, repr=False, metadata={"export": False})
    heard: Counter[str] = field(default_factory=Counter)  # protocols told by its first bytes; "" for others -> connections
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    handshake_confirmed: bool = False  # it took a connection from its start
    discovery_method: str = "answer"  # or "handshake"
    calls: Counter[str] = field(default_factory=Counter)  # RPC: what the interfaces are for that clients bound and called here
    open_door: str = ""  # how it let somebody in without a password
    guests: Counter[str] = field(default_factory=Counter)  # public clients of a server of this network -> connections
    guests_since: Optional[float] = None


@dataclass
class ServiceSummary:
    path: Path
    assets: list[ServiceAsset] = field(default_factory=list)
    # Connections by their two sockets, the lower first, with the protocol that their calls of RPC make up: WMI, OPC Classic.
    within_rpc: dict[tuple, str] = field(default_factory=dict, repr=False, metadata={"export": False})
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# ---- what a server says about itself ----

_VERSION = re.compile(r"server_version\0([^\0]{1,60})\0")
_REDIS = re.compile(r"redis_version:([\w.]+)")
_SERVER = re.compile(r"(?im)^server:[ \t]*([^\r\n]{1,120})")
_POWERED = re.compile(r"(?im)^x-powered-by:[ \t]*([^\r\n]{1,60})")
_IRCD = re.compile(r"running version ([^\s,]{2,40})")
_MAIL = re.compile(r"(?i)e?smtp|\bmail\b|postfix|exim|sendmail")
_REPEATER = re.compile(rb"^ID:(\d{1,12})\0")


def _line(text: str) -> str:
    return " ".join(text.splitlines()[0].split())[:120] if text.strip() else ""


def spoken(data: bytes, port: int) -> tuple[str, str]:
    """(protocol, software) that the first bytes of a server tell; "" for what
    they don't."""
    if data.startswith(b"SSH-") or b"\nSSH-" in data:  # lines may stand before it
        return "SSH", _line(text_of(data[data.index(b"SSH-"):])).split("-", 2)[-1]
    if data[:5].upper() in (b"HTTP/", b"RTSP/") or data.startswith(b"SIP/2.0"):
        text = text_of(data[:4096]).partition("\r\n\r\n")[0]
        found = [match[1].strip() for match in (_SERVER.search(text), _POWERED.search(text)) if match]
        return {b"H": "HTTP", b"R": "RTSP", b"S": "SIP"}[data[:1].upper()], ", ".join(found)
    if data.lstrip()[:14].lower().startswith((b"<!doctype html", b"<html", b"<head")):  # a page without a header, as HTTP/0.9 had it
        return "HTTP", ""
    if data.startswith(b"RFB "):
        return "VNC", _line(text_of(data[:12]))
    if data.startswith((b"220 ", b"220-")):
        text = _line(text_of(data[4:]))
        name = ""
        if _MAIL.search(text) or port in (25, 465, 587, 2525):
            name = "SMTP"
        elif re.search(r"(?i)ftp|filezilla", text) or port in (21, 2121):
            name = "FTP"
        return name, text.strip("-= *")
    if data.startswith(b"+OK "):
        return "POP3", _line(text_of(data[4:]))
    if data.startswith(b"* OK "):
        return "IMAP", _line(re.sub(r"\[CAPABILITY[^\]]*\]", "", text_of(data[5:])))
    if len(data) > 12 and data[3:5] == b"\0\x0a" and data[5:6].isdigit():  # MySQL's greeting
        version = text_of(data[5:].partition(b"\0")[0])[:60]
        maria = "mariadb" in version.lower()
        return "MariaDB" if maria else "MySQL", version.removeprefix("5.5.5-") if maria else version
    if len(data) > 20 and data[:2] == b"\x04\x01" and data[8:9] == b"\0":  # what a SQL Server says before the logon
        at = 8 + int.from_bytes(data[9:11], "big")
        if at + 4 <= len(data):
            return "MSSQL", f"SQL Server {data[at]}.{data[at + 1]}.{int.from_bytes(data[at + 2:at + 4], 'big')}"
        return "MSSQL", ""
    if data[:1] == b"R" and data[1:4] == b"\0\0\0" and 8 <= data[4] <= 200:
        match = _VERSION.search(text_of(data[:4096]))
        return "PostgreSQL", f"PostgreSQL {match[1]}" if match else ""
    if data.startswith((b"+PONG", b"-NOAUTH ", b"-DENIED Redis")) or (data[:1] == b"$" and b"redis_version:" in data):
        match = _REDIS.search(text_of(data[:4096]))
        return "Redis", f"Redis {match[1]}" if match else ""
    if data.startswith((b"VERSION ", b"STAT pid ")):
        return "Memcached", f"Memcached {_line(text_of(data[8:]))}" if data[:1] == b"V" else ""
    if data[:1] == b"\xff" and len(data) > 2 and data[1] in (251, 252, 253, 254):
        return "Telnet", ""
    if data[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return "SMB", ""
    if data[:2] == b"\x05\0" and data[2:3] in (b"\x02", b"\x03", b"\x0c", b"\x0d"):
        return "RPC", ""
    if data[:1] in (b"\x14", b"\x15", b"\x16", b"\x17") and data[1:2] == b"\x03" or (data[:1] >= b"\x80" and data[2:5] == b"\x04\0\x01"):
        return "TLS", ""  # the latter as SSL 2.0 had it
    if data[:2] == b"\0\0" and data[3:4] == b"\x04" and data[5:9] == bytes(4) and data[2] % 6 == 0:  # HTTP/2 begins with its settings
        return "HTTP", ""
    if data[:4] == b"\x03\0\0\x13" and data[5:6] == b"\xd0" and data[13:15] == b"\x08\0":
        return "RDP", ""
    if data[:2] == b"\x05\x64":
        return "DNP3", ""
    if data.startswith(b"\x13BitTorrent protocol"):
        return "BitTorrent", ""
    if data.startswith((b":", b"NOTICE ")) and (b" NOTICE " in data or b" 001 " in data or data[:1] == b"N"):
        match = _IRCD.search(text_of(data[:4096]))
        return "IRC", match[1] if match else ""
    if data[:1] == b"*" and data[1:2] in (b"\x01", b"\x02") and 6 <= len(data) and data[4] <= 0x20:
        return "AIM", ""
    if openvpn_tcp_session_start(data):
        return "OpenVPN", ""
    return "", ""


_ENCRYPTED = frozenset({"HTTPS", "HTTPS-Alt", "SMTPS", "LDAPS", "IMAPS", "POP3S", "LDAPS-GC", "SIP-TLS", "MQTT-TLS", "DoT", "RDP", "WinRM TLS",
                        "MSSQL",
                        "STUN/TURN over TLS", "Cisco SCCP/Skinny (secure)"})
_WEB_PORTS = frozenset({"HTTP", "HTTP-Alt", "HTTP-Proxy"})
_WEB = frozenset({"HTTP", "WinRM", "IPP", "Elasticsearch", "CouchDB", "WS-Discovery"})
_BEGIN_ALIKE = _WEB_PORTS | _ENCRYPTED - {"RDP", "WinRM TLS", "MSSQL"} | {"SSH", "VNC"}  # servers of these can't begin with anything unknown
_AS_USUAL = re.compile(rb"(?:GET|POST|HEAD|PUT|OPTIONS|PROPFIND) [/h*]|SSH-")  # a client that gets on with HTTP or SSH
_RELAYED = re.compile(rb"CONNECT |[A-Z]{3,9} (?:https?|ftp)://")  # what a client asks a proxy for


def _called(port_says: str, speaks: str) -> str:
    """The name of a service: what it speaks, unless its port only says more
    exactly what that is for."""
    if not speaks or not port_says:
        return speaks or port_says
    if speaks == "TLS" or (speaks == "HTTP" and port_says in _WEB) or (speaks == "RPC" and port_says == "RPC"):
        return port_says if speaks != "TLS" or port_says in _ENCRYPTED else "TLS"
    if speaks in ("SMTP", "MariaDB") and port_says.startswith(("SMTP", "MySQL")):
        return speaks if speaks == "MariaDB" else port_says
    return speaks


# Protocols of their own that travel as calls of RPC, by the interfaces; those in the other set are called at the client.
_WITHIN_RPC = {**dict.fromkeys(WMI_INTERFACES, "WMI"), **dict.fromkeys(OPC_INTERFACES, "OPC Classic")}
_AT_THE_CLIENT = frozenset({"IWbemObjectSink", *(known.name for known in OPC_INTERFACES.values() if known.of_client)})
_CALL_BYTES = 256  # of the parameters, which tell a call of WMI whose bind the capture lacks


def _name(asset: ServiceAsset) -> str:
    port_says = port_name(asset.port, asset.protocol == "TCP") or ""
    if within := next((name for name in _WITHIN_RPC.values() if name in asset.calls), ""):
        return within
    known = {name: count for name, count in asset.heard.items() if name}
    if known:
        return _called(port_says, "HTTP proxy" if "HTTP proxy" in known else min(known, key=lambda name: (-known[name], name)))
    if asset.fits[True] and not asset.fits[False]:
        return f"{asset.protocol}/{asset.port}"
    if asset.heard and port_says in _BEGIN_ALIKE:
        return f"not {'HTTP' if port_says in _WEB_PORTS else port_says}"
    return port_says or f"{asset.protocol}/{asset.port}"


def _lets_in(name: str, asked: bytes, data: bytes) -> str:
    """How a database shows that it wants no password: it does what a client
    asks that has shown none."""
    if name == "Redis" and data[:1] in b"+$*:" and not re.search(rb"(?i)\bAUTH\b",
                                                                 asked) and re.search(rb"(?i)\b(INFO|KEYS|GET|SET|CONFIG|DBSIZE|SCAN)\b", asked):
        return "it answered a command of a client that had shown none"
    if name == "Memcached" and asked[:4] in (b"stat", b"get ", b"set ", b"vers"):
        return "its text protocol knows none"
    if name == "Elasticsearch" and data.startswith(b"HTTP/1.1 200") and b"\nauthorization:" not in asked.lower():
        return "it answered a request without one"
    return ""


# ---- old software ----

# When the makers stopped mending a release line (endoflife.date, 2026-12-28).
_ENDS: tuple[tuple[re.Pattern[str], str, dict[str, str]], ...] = (
    (re.compile(r"\bApache/(\d+\.\d+)"), "Apache", {"1.3": "2010-02-03", "2.0": "2013-07-10", "2.2": "2017-07-11"}),
    (re.compile(r"\bPHP/(\d+\.\d+)"), "PHP", {
        "4.3": "2005-03-31", "4.4": "2008-08-07", "5.0": "2005-09-05", "5.1": "2006-08-24", "5.2": "2011-01-06", "5.3": "2014-08-14",
        "5.4": "2015-09-14",
        "5.5": "2016-07-21", "5.6": "2018-12-31", "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30", "7.3": "2021-12-06",
        "7.4": "2022-11-28",
        "8.0": "2023-11-26", "8.1": "2025-12-31"}),
    (re.compile(r"\bMicrosoft-IIS/(\d+\.\d+)"), "IIS", {  # with the Windows Server it belongs to
        "5.0": "2010-07-13", "6.0": "2015-07-14", "7.0": "2020-01-14", "7.5": "2020-01-14", "8.0": "2023-10-10", "8.5": "2023-10-10"}),
    (re.compile(r"\bSQL Server (\d+\.\d+)"), "SQL Server", {
        "8.0": "2013-04-09", "9.0": "2016-04-12", "10.0": "2019-07-09", "10.50": "2019-07-09", "11.0": "2022-07-12", "12.0": "2024-07-09",
        "13.0": "2026-07-14"}),
    (re.compile(r"\bPostgreSQL (9\.\d+|8\.\d+|\d+)"), "PostgreSQL", {
        "8.3": "2013-02-07", "8.4": "2014-07-24", "9.0": "2015-10-08", "9.1": "2016-10-27", "9.2": "2017-11-09", "9.3": "2018-11-08",
        "9.4": "2020-02-13",
        "9.5": "2021-02-11", "9.6": "2021-11-11", "10": "2022-11-10", "11": "2023-11-09", "12": "2024-11-21", "13": "2025-11-13"}),
)
_MYSQL = {"5.0": "2011-12-31", "5.1": "2013-12-31", "5.5": "2018-12-31", "5.6": "2021-02-28", "5.7": "2023-10-31", "8.0": "2026-04-30"}
# A distributor's package keeps its number and is mended for years more: that number tells nothing.
_DISTRIBUTED = re.compile(r"(?i)ubuntu|debian|[+~]deb\d|red ?hat|centos|fedora|suse|\.el\d")
# Releases whose number alone says what is wrong with them.
_FLAWED: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bApache/2\.4\.49\b"), "hands out files outside its folders, and runs commands where CGI is on (CVE-2021-41773)"),
    (re.compile(r"\bApache/2\.4\.50\b"), "hands out files outside its folders, and runs commands where CGI is on (CVE-2021-42013)"),
    (re.compile(r"(?i)\bvsftpd 2\.3\.4\b"), "was handed out with a back door on port 6200 for some days in 2011 (CVE-2011-2523)"),
    (re.compile(r"(?i)\bproftpd 1\.3\.5\b(?!\w)"), "copies files for anybody by SITE CPFR and CPTO where mod_copy is on (CVE-2015-3306)"),
    (re.compile(r"(?i)\blibssh[-_]0\.(?:6\.|7\.[0-5]\b|8\.[0-3]\b)"), "takes a client that merely claims to be logged on (CVE-2018-10933)"),
    (re.compile(r"(?i)\bUnreal3\.2\.8\.1\b"), "was handed out with a back door by some mirrors in 2009 and 2010 (CVE-2010-2075)"),
)


def _mended_until(asset: ServiceAsset, banner: str) -> Optional[tuple[str, str]]:
    """(product and release line, day of its last correction)."""
    if _DISTRIBUTED.search(banner):
        return None
    for pattern, product, ends in _ENDS:
        for match in pattern.finditer(banner):
            if match[1] in ends:
                return f"{product} {match[1]}", ends[match[1]]
    line = ".".join(banner.split(".")[:2]) if asset.service_name == "MySQL" else ""
    return (f"MySQL {line}", _MYSQL[line]) if line in _MYSQL else None


# Services that a network keeps to itself: to run its machines, and its data.
_ADMINISTRATION = frozenset({"SSH", "Telnet", "RDP", "VNC", "SMB", "NetBIOS", "RPC", "WMI", "WinRM", "WinRM TLS", "rsync", "IPMI", "SNMP", "TFTP", "NFS",
                             "RPC portmapper", "LDAP", "LDAP-GC", "Kerberos", "Kpasswd"})
_DATABASES = frozenset({"MSSQL", "MySQL", "MariaDB", "PostgreSQL", "Oracle", "Redis", "MongoDB", "Elasticsearch", "Memcached", "CouchDB",
                        "Cassandra"})


# Reports that say so themselves when their protocol answers the internet. SSH's tells only of logons.
_TOLD_BY = {"Telnet": "Telnet", "RDP": "RDP", "VNC": "VNC", "RPC": "RPC", "WMI": "RPC", "WinRM": "WinRM", "WinRM TLS": "WinRM", "NetBIOS": "NetBIOS",
            "SNMP": "SNMP",
            "LDAP": "LDAP", "LDAP-GC": "LDAP", "Kerberos": "Kerberos"}


def is_outside(asset: ServiceAsset) -> bool:
    """A server on the internet that this network uses."""
    return is_public_ip(asset.ip) and any(not is_public_ip(client) for client in asset.clients)


def _ranked(counts: Counter[str]) -> list[tuple[str, int]]:
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def _findings(assets: Iterable[ServiceAsset]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for asset in assets:
        if is_public_ip(asset.ip):
            continue  # its owner's business
        place, name = f"port {asset.port}", asset.service_name
        guests = asset.guests
        if guests and name in _ADMINISTRATION | _DATABASES:
            row: dict[str, object] = {
                "severity": "high" if asset.open_door else "warning", "summary": f"{name} answers the internet",
                "src": next(iter(guests)) if len(guests) == 1 else "", "dst": asset.ip, "ts": asset.guests_since,
                "details": (f"{place} took {plural(sum(guests.values()), 'connection')} from" if asset.protocol == "TCP" else f"UDP {place} answered")
                           + f" {plural(len(guests), 'public address', 'public addresses')}: {some([guest for guest, _count in _ranked(guests)])}"
                           + (f", and {asset.open_door}" if asset.open_door else ""),
            }
            if len(guests) > 1:
                row["top_sources"] = _ranked(guests)[:8]
            if name in _TOLD_BY:
                row["from"] = _TOLD_BY[name]
            out.append(row)
        elif asset.open_door and asset.clients - {asset.ip}:
            out.append({
                "severity": "warning", "summary": "Database without a password", "src": next(iter(asset.clients)) if len(asset.clients) == 1 else "",
                "dst": asset.ip, "ts": asset.first_seen, "details": f"{name} on {place}: {asset.open_door}",
            })
        for banner in asset.banners:
            flaw = next((text for pattern, text in _FLAWED if pattern.search(banner)), "")
            if flaw:
                out.append({"severity": "warning", "summary": "Vulnerable server software", "dst": asset.ip, "ts": asset.first_seen,
                            "details": f"{name} on {place} runs {banner[:60]}, which {flaw}"})
                break
            ended = _mended_until(asset, banner)
            if ended and asset.last_seen is not None:
                day = datetime.fromtimestamp(min(asset.last_seen, 4e9), timezone.utc).strftime("%Y-%m-%d")
                if day > ended[1]:
                    out.append({"severity": "low", "summary": "Outdated server software", "dst": asset.ip, "ts": asset.first_seen,
                                "details": f"{ended[0]} on {place} got its last correction on {ended[1]} (it says {banner[:60]})"})
                    break
    return out


# ---- the capture ----


class _Talk:
    """One pair of sockets."""

    __slots__ = ("client", "client_port", "server", "port", "tcp", "packets", "bytes", "first", "last", "opened", "answered", "asked", "said",
                 "start", "torn", "fit")

    def __init__(self, client: str, client_port: int, server: str, port: int, tcp: bool) -> None:
        self.client, self.client_port, self.server, self.port, self.tcp = client, client_port, server, port, tcp
        self.packets = self.bytes = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.opened = self.answered = False
        self.asked = self.said = b""  # how both sides begin
        self.start = -1  # the server's first sequence number for data
        self.torn = False  # its first bytes are not in the capture, or not in their place
        from .port_heuristics import fit_of

        self.fit = fit_of(tcp, port)


def _sender_serves(sport: int, dport: int, payload: bytes) -> Optional[bool]:
    """Whether a datagram is a server's, by its ports and, where both ends use
    the same, by what it says."""
    from .transport import sender_serves

    if 123 in (sport, dport) and payload:
        mode = payload[0] & 7
        return {3: False, 4: True, 5: True}.get(mode)
    if 53 in (sport, dport) and len(payload) > 2:
        return bool(payload[2] & 0x80)
    if payload.startswith(b"SIP/2.0"):
        return True
    if dns_wire.may_be_dns(payload) and 137 not in (sport, dport) and (message := dns_wire.alone(payload)) is not None:
        return message.answers
    return sender_serves(sport, dport)


class _Reader:
    def __init__(self, only: Optional[str]) -> None:
        self.only = only
        self.most = env_int("PCAPPER_MAX_SERVICE_TALKS", 200_000, minimum=1000)
        self.talks: dict[tuple[bool, str, int, str, int], _Talk] = {}  # by client, its port, server, port
        self.assets: dict[tuple[str, int, str], ServiceAsset] = {}
        self.listening: set[tuple[str, int]] = set()  # took a TCP connection
        self.vain: dict[tuple[str, int, str], list] = {}  # what services were sent that left unanswered: [packets, bytes]
        self.within_rpc: dict[tuple, str] = {}
        self._rpc = RpcReader(_CALL_BYTES)
        self._calls: dict[tuple[str, int], Counter[str]] = {}  # (server, port): what its interfaces are for

    def packet(self, found: tuple, size: int, ts: Optional[float]) -> None:
        tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        if tcp and payload and sport not in SMB_PORTS and dport not in SMB_PORTS and self._rpc.wants(sport, dport, payload, 0):
            self._called(self._rpc.feed(src, dst, sport, dport, seq, payload, lost=lost, flags=flags))
        by_client = True
        talk = self.talks.get((tcp, src, sport, dst, dport))
        if talk is None:
            talk = self.talks.get((tcp, dst, dport, src, sport))
            by_client = talk is None
        if talk is None or (tcp and flags & 0x12 == 0x02 and not by_client):
            if tcp and flags & 0x02:
                serves: Optional[bool] = bool(flags & 0x10)
            elif not is_unicast_host_ip(dst) or not is_unicast_host_ip(src):
                return
            else:
                serves = _sender_serves(sport, dport, payload)
                if serves is None and not tcp and sport != dport:
                    return
            by_client = not serves
            talk = self._begin(tcp, *((src, sport, dst, dport) if by_client else (dst, dport, src, sport)))
        talk.packets += 1
        talk.bytes += size
        if ts is not None:
            talk.first = ts if talk.first is None or ts < talk.first else talk.first
            talk.last = ts if talk.last is None or ts > talk.last else talk.last
        if tcp and flags & 0x12 == 0x12 and not by_client:
            talk.opened = talk.answered = True
            talk.start = (seq + 1) % (1 << 32)
            self.listening.add((src, sport))
        if payload:
            if talk.fit is not None:
                talk.fit.see(payload, len(payload) + lost, by_client)
            if by_client:
                if len(talk.asked) < 400:
                    talk.asked += payload[:400]
            else:
                talk.answered = True
                if not talk.said:
                    talk.torn = seq != talk.start
                if len(talk.said) < 1500:
                    talk.said += payload[:1500]

    def _called(self, events: Iterable[object]) -> None:
        """What clients bind and call at the ports of RPC."""
        for event in events:
            uuid = event.interface or (WBEM_SERVICES if is_wmi(event) else "")  # type: ignore[attr-defined, arg-type]
            if not uuid or type(event) is RpcBind and event.refused:
                continue
            place, name = (event.server, event.server_port), _WITHIN_RPC.get(uuid, "")  # type: ignore[attr-defined]
            if name and len(self.within_rpc) < self.most:
                ends = ((event.client, event.client_port), place)  # type: ignore[attr-defined]
                self.within_rpc[ends if ends[0] < ends[1] else ends[::-1]] = name
            known = OPC_INTERFACES.get(uuid) or interface(uuid)
            about = f"callbacks of {name}" if known.name in _AT_THE_CLIENT else name or known.purpose.partition(":")[0] or known.name  # type: ignore[union-attr]
            self._calls.setdefault(place, Counter())[about] += 1

    def _begin(self, tcp: bool, client: str, client_port: int, server: str, port: int) -> _Talk:
        if len(self.talks) >= self.most:
            for key in list(self.talks)[:self.most // 5]:
                self._settle(self.talks.pop(key))
        old = self.talks.get((tcp, client, client_port, server, port))
        if old is not None:
            self._settle(old)
        talk = self.talks[(tcp, client, client_port, server, port)] = _Talk(client, client_port, server, port, tcp)
        return talk

    def _settle(self, talk: _Talk) -> None:
        """Adds a finished talk to its service, if there is one."""
        if self.only and self.only not in (talk.client, talk.server):
            return
        here, there = (talk.server, talk.port), (talk.client, talk.client_port)
        if talk.tcp and here not in self.listening and there in self.listening:  # taken for the client, its opening not being captured
            talk.client, talk.client_port, talk.server, talk.port = *here, *there
            talk.asked, talk.said, talk.answered = talk.said, talk.asked, bool(talk.asked)
        transport = "TCP" if talk.tcp else "UDP"
        key = (talk.server, talk.port, transport)
        if not talk.answered:
            row = self.vain.get(key)
            if row is None:
                if len(self.vain) >= self.most:
                    return
                row = self.vain[key] = [0, 0]
            row[0] += talk.packets
            row[1] += talk.bytes
            return
        asset = self.assets.get(key)
        if asset is None:
            asset = self.assets[key] = ServiceAsset(talk.server, talk.port, transport)
        asset.packets += talk.packets
        asset.bytes += talk.bytes
        asset.connections += 1
        asset.clients.add(talk.client)
        if is_public_ip(talk.client) and not is_public_ip(talk.server):
            asset.guests[talk.client] += 1
            if talk.first is not None and (asset.guests_since is None or talk.first < asset.guests_since):
                asset.guests_since = talk.first
        if talk.opened:
            asset.handshake_confirmed, asset.discovery_method = True, "handshake"
        for ts in (talk.first, talk.last):
            if ts is not None:
                asset.first_seen = ts if asset.first_seen is None or ts < asset.first_seen else asset.first_seen
                asset.last_seen = ts if asset.last_seen is None or ts > asset.last_seen else asset.last_seen
        speaks, software = spoken(talk.said, talk.port)
        if speaks == "HTTP" and talk.said[9:10] == b"2" and _RELAYED.match(talk.asked) and (talk.asked[:3] == b"CON"
                                                                                            or not is_public_ip(talk.client)):
            speaks = "HTTP proxy"  # an answer to somebody from outside may as well be a web server's to a scanner
        hello = _REPEATER.match(talk.asked)
        if hello and not speaks:
            speaks, software = "VNC", f"UltraVNC repeater ID {text_of(hello[1])}"
        if speaks or (len(talk.said) >= 5 and talk.tcp and not talk.torn and not _AS_USUAL.match(talk.asked)):
            asset.heard[speaks] += 1
        if software and not _RELAYED.match(talk.asked):  # else it is what the site runs that a proxy was asked for
            asset.banners[software] += 1
        if talk.fit is not None:
            asset.fits[talk.fit.is_another] += 1
        asset.open_door = asset.open_door or _lets_in(_called(port_name(talk.port, talk.tcp) or "", speaks), talk.asked, talk.said)

    def finish(self, proxies: Counter[tuple[str, int]], names: dict[tuple[str, int], int]) -> list[ServiceAsset]:
        """``proxies``: where SOCKS was spoken, and in how many connections;
        ``names``: name servers on ports of their own, and of how many clients."""
        self._called(self._rpc.finish())
        for talk in self.talks.values():
            self._settle(talk)
        for (server, port), count in proxies.items():
            if (asset := self.assets.get((server, port, "TCP"))) is not None:
                asset.heard["SOCKS"] += count
        for (server, port), count in names.items():
            if (asset := self.assets.get((server, port, "UDP"))) is not None:
                asset.heard["DNS"] += count
        for (server, port), calls in self._calls.items():
            if (asset := self.assets.get((server, port, "TCP"))) is not None:
                asset.calls = calls
        for key, (count, size) in self.vain.items():
            asset = self.assets.get(key)
            if asset is not None:
                asset.packets += count
                asset.bytes += size
        return _finished(self.assets.values())


def _finished(assets: Iterable[ServiceAsset]) -> list[ServiceAsset]:
    out = sorted(assets, key=lambda one: (one.ip, one.port, one.protocol))
    for asset in out:
        asset.service_name = _name(asset)
        if asset.banners:
            asset.software = min(asset.banners, key=lambda text: (-asset.banners[text], text))
    return out


@memoize_analysis
def analyze_services(
    path: Path,
    show_status: bool = True,
    filter_ip: Optional[str] = None,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ServiceSummary:
    """The services that answered; with ``filter_ip`` those of that host and
    those it used."""
    from .dns import analyze_dns_traffic  # it asks this module about ports

    summary = ServiceSummary(path=path)
    read = _Reader(filter_ip)
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None and pkt.lite_l4() is None and pkt.headers()[1] is not UNSUPPORTED or l4 is UNSUPPORTED and is_empty_radio_frame(pkt):
                    continue
            found = transport_of(pkt)
            if found is not None:
                read.packet(found, packet_length(pkt), time_of(pkt))
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        summary.errors.append(f"{type(exc).__name__}: {exc}")
    socks = call_with_packet_view(analyze_socks, path, packets=packets, meta=meta, show_status=False)
    proxies = Counter((row.client, row.client_port) if row.dialled_out else (row.server, row.port) for row in socks.connections)
    proxies.update((worm.server, worm.port) for worm in socks.worms)  # who answers there is the user's side of the proxy
    names = call_with_packet_view(analyze_dns_traffic, path, packets=packets, meta=meta, show_status=False).elsewhere
    summary.assets, summary.within_rpc = read.finish(proxies, names), read.within_rpc
    _judge(summary)
    return summary


def _judge(summary: ServiceSummary) -> None:
    summary.first_seen = min((one.first_seen for one in summary.assets if one.first_seen is not None), default=None)
    summary.last_seen = max((one.last_seen for one in summary.assets if one.last_seen is not None), default=None)
    summary.detections = _findings(summary.assets)


def merge_services_summaries(summaries: Iterable[ServiceSummary]) -> ServiceSummary:
    items = list(summaries)
    merged: dict[tuple[str, int, str], ServiceAsset] = {}
    for item in items:
        for asset in item.assets:
            key = (asset.ip, asset.port, asset.protocol)
            have = merged.get(key)
            if have is None:
                have = merged[key] = ServiceAsset(asset.ip, asset.port, asset.protocol)
            have.packets += asset.packets
            have.bytes += asset.bytes
            have.connections += asset.connections
            have.clients |= asset.clients
            have.banners.update(asset.banners)
            have.heard.update(asset.heard)
            have.calls.update(asset.calls)
            have.guests.update(asset.guests)
            if asset.guests_since is not None and (have.guests_since is None or asset.guests_since < have.guests_since):
                have.guests_since = asset.guests_since
            have.open_door = have.open_door or asset.open_door
            if asset.handshake_confirmed:
                have.handshake_confirmed, have.discovery_method = True, "handshake"
            for ts in (asset.first_seen, asset.last_seen):
                if ts is not None:
                    have.first_seen = ts if have.first_seen is None or ts < have.first_seen else have.first_seen
                    have.last_seen = ts if have.last_seen is None or ts > have.last_seen else have.last_seen
    summary = ServiceSummary(path=rollup_path(len(items)), assets=_finished(merged.values()),
                             errors=list(dict.fromkeys(error for item in items for error in item.errors)))
    _judge(summary)
    return summary
