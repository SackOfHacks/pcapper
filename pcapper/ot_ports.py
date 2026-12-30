"""Canonical OT/ICS port -> protocol-label map.

Single source of truth for every module that names or classes OT/ICS ports:
hostname.py (OT host/role detection), timeline.py (event categorisation),
services.py (service names and the OT service set), hosts.py, beacon.py,
exfil.py, remote_access.py and baseline_profile.py. Kept as a dependency-free
leaf module of literal port numbers so it can be imported from anywhere without
circular imports (industrial_helpers / the protocol modules import each other,
so this map cannot live there). Labels are display strings only -- no logic
branches on their exact value.

Every port an OT analyzer decodes as that protocol belongs here, with that
analyzer's label. Left out on purpose: UDP/1234 (bsap.py claims it by port
alone, with no frame check, and it is the default port of IPTV/VLC multicast
streams), TCP/10001 (genisys.py matches the Genisys frame on any port; 10001
is not Genisys-specific), UDP/1500 (Triconex's TSAA, which safety.py knows by
the shape of its messages) and MQTT 1883/8883 (IoT messaging, not OT).
"""

from __future__ import annotations

OT_PORT_PROTOCOLS: dict[int, str] = {
    102: "S7",
    319: "PTP Event",
    320: "PTP General",
    502: "Modbus",
    789: "Crimson",
    1200: "CODESYS",  # V2 runtime (Redpoint codesys-v2-discover)
    1217: "CODESYS",
    1502: "Triconex",
    1911: "Niagara Fox",
    1962: "PCWorx",
    2221: "CIP Security",
    2222: "CIP",
    2404: "IEC-104",
    2455: "CODESYS",
    4840: "OPC UA",
    4911: "Niagara Fox",
    5006: "MELSEC",
    5007: "MELSEC",
    5094: "HART-IP",
    5313: "Yokogawa Vnet/IP",
    5413: "SuiteLink",  # AVEVA (Wonderware) between its servers and stations
    55565: "Honeywell CDA",
    5683: "CoAP",
    5684: "CoAP",
    9600: "FINS",
    18245: "SRTP",
    18246: "SRTP",
    20000: "DNP3",
    20547: "ProConOS",
    34378: "P-NET",
    41100: "PCWorx",  # ILC 15x/17x CPU start/stop (Metasploit phoenix_command)
    34379: "P-NET",
    34380: "P-NET",
    34962: "PROFINET",
    34963: "PROFINET",
    34964: "PROFINET",
    34980: "EtherCAT",
    44818: "ENIP",
    47808: "BACnet",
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
    # CODESYS V3 gateway/runtime (codesys.py CODESYS_TCP_PORTS / _UDP_PORTS).
    1740: "CODESYS",
    1741: "CODESYS",
    1742: "CODESYS",
    1743: "CODESYS",
    11740: "CODESYS",
    11741: "CODESYS",
    11742: "CODESYS",
    11743: "CODESYS",
    # IEEE C37.118 PMU/PDC frames (synchrophasor.py SYNCHROPHASOR_PORTS).
    4712: "Synchrophasor",
    4713: "Synchrophasor",
    # HART-IP UDP handover port (hart.py HART_UDP_HANDOVER_PORT).
    5095: "HART-IP",
    # MELSOFT engineering connection, decoded by melsec.py (UDP 5560, TCP 5562).
    5560: "MELSEC",
    5562: "MELSEC",
}

# Those that a protocol uses on one transport alone. The same number on the
# other one belongs to somebody else: a client of 1743 is no CODESYS.
OT_CONNECTIONS_ONLY = frozenset({
    789, 1200, 1217, 1911, 1962, 2004, 2221, 2404, 2455, 4911, 5413, 5562, *range(11740, 11744), 18245, 20547, 41100, 48898, 55565,
})
OT_DATAGRAMS_ONLY = frozenset({1502, *range(1740, 1744), 2005, 3819, 5095, 5313, 5560, 18246, 34378, 34379, 34380, 47808, 48899})

# Registry ports whose protocol is not specific to OT networks. PTP (IEEE
# 1588) also times data-centre, trading, broadcast and telecom networks and
# Windows hosts; CoAP is a general IoT protocol (baseline_profile classes it as
# IoT). Port sets derived from the registry subtract what does not fit the
# question they answer -- see services._OT_SERVICE_PORTS, beacon.OT_PORTS.
PTP_PORTS = frozenset({319, 320})
COAP_PORTS = frozenset({5683, 5684})


def foreign_service_reply(sport: int, server_ports) -> bool:
    """A reply from another service: the source is a well-known or OT
    service port that is not one of ``server_ports``, so a destination equal
    to one of them is the peer's ephemeral port by coincidence -- a Modbus
    slave on 502 answering a master whose source port is 2222, 3671 or 20000
    is not EtherNet/IP, KNXnet/IP or DNP3."""
    return sport not in server_ports and (sport < 1024 or sport in OT_PORT_PROTOCOLS)


# Server ports above 1023 that IT traffic uses: a destination port on this
# list is a service, not the client port of the OT flow being matched.
_IT_SERVICE_PORTS = frozenset({
    1080, 1194, 1352, 1433, 1434, 1521, 1701, 1723, 1812, 1813, 1883, 1900, 2049, 2181, 2375, 2376, 3128, 3268, 3269,
    3306, 3389, 3478, 5060, 5061, 5222, 5353, 5355, 5432, 5601, 5672, 5900, 5901, 5938, 5985, 5986, 6379, 6443, 6667,
    8000, 8008, 8080, 8081, 8443, 8883, 8888, 9000, 9090, 9092, 9200, 9300, 11211, 27017,
})


def on_server_port(sport: int, dport: int, server_ports) -> bool:
    """Whether a packet belongs to the service on ``server_ports``, by port
    alone: a request to it, or its reply to a client port.

    A client port is anything from 1024 up, not only the modern 32768+ range:
    the Windows 2000/XP/2003 stations that run older HMIs count up from 1025,
    and a PLC's replies to them were dropped as "not ephemeral". A source port
    above 1023 may itself be a client port that equals an OT port by
    coincidence, so there the destination must not be another service."""
    if dport in server_ports:
        return not foreign_service_reply(sport, server_ports)
    if sport not in server_ports or dport < 1024:
        return False
    return sport < 1024 or dport >= 32768 or not (dport in OT_PORT_PROTOCOLS or dport in _IT_SERVICE_PORTS)
