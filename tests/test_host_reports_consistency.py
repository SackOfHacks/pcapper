"""The host reports agree with the protocol reports: the name an ADS discovery
gives (--ads) is a --hostnames name, an EtherNet/IP product (--enip) is the
--hostdetails device, --overview names hosts from DHCP, ADS and ENIP and calls
a capture with FINS in it an OT/ICS capture (but not one whose client port is
9600)."""

from __future__ import annotations

from pathlib import Path


from pcapper.hostdetails import analyze_hostdetails
from pcapper.hostname import analyze_hostname
from pcapper.overview import analyze_overview
from pcapper.reporting import render_overview_summary
from test_review_batches import T0, _tcp, _udp, _write

CLIENT = "192.0.2.10"
PLC = "192.0.2.20"


def _timed(packets: list) -> list:
    for index, pkt in enumerate(packets):
        pkt.time = T0 + index * 0.1
    return packets


def _handshake(client: str, server: str, cport: int, sport: int) -> list:
    return [
        _tcp(client, server, cport, sport, seq=100, flags="S"),
        _tcp(server, client, sport, cport, seq=500, flags="SA"),
        _tcp(client, server, cport, sport, seq=101, flags="A"),
    ]


# --- a TwinCAT device ---------------------------------------------------------------


def _twincat(service: int, tags: list[tuple[int, bytes]], netid: bytes = bytes((192, 0, 2, 10, 1, 1))) -> bytes:
    body = b"".join(tag.to_bytes(2, "little") + len(value).to_bytes(2, "little") + value for tag, value in tags)
    return (
        b"\x03\x66\x14\x71" + b"\x00\x00\x00\x00" + service.to_bytes(4, "little")
        + netid + (10000).to_bytes(2, "little") + len(tags).to_bytes(4, "little") + body
    )


def _twincat_capture(tmp_path: Path) -> Path:
    netid = bytes((192, 0, 2, 10, 1, 1))
    return _write(tmp_path, "twincat.pcap", _timed([
        _udp(CLIENT, PLC, 48899, 48899, _twincat(1, [])),
        _udp(PLC, CLIENT, 48899, 48899, _twincat(0x80000001, [(5, b"CX_TEST01\x00")], bytes((192, 0, 2, 20, 1, 1)))),
        _udp(CLIENT, PLC, 48899, 48899, _twincat(6, [
            (12, b"ENG-WS01\x00"), (7, netid), (13, b"Administrator\x00"), (2, b"Sup3rS3cret\x00"), (5, b"192.0.2.10\x00"),
        ])),
        _udp(PLC, CLIENT, 48899, 48899, _twincat(0x80000006, [(1, b"\x00\x00\x00\x00")])),
    ]))


# --- ADS and ENIP names reach the host reports ------------------------------


def test_ads_discovery_name_is_a_hostname(tmp_path: Path) -> None:
    capture = _twincat_capture(tmp_path)
    findings = analyze_hostname(capture, None, show_status=False).findings
    named = {(f.hostname, f.mapped_ip, f.method, f.confidence) for f in findings}
    assert ("cx_test01", PLC, "TwinCAT", "HIGH") in named
    assert ("eng-ws01", CLIENT, "TwinCAT route", "LOW") in named
    assert not any("Sup3rS3cret" in f.details for f in findings)
    scoped = analyze_hostname(capture, PLC, show_status=False).findings
    assert {f.hostname for f in scoped} == {"cx_test01"}


def _enip(command: int, data: bytes = b"") -> bytes:
    return command.to_bytes(2, "little") + len(data).to_bytes(2, "little") + b"\x00" * 20 + data


def _list_identity(product: bytes) -> bytes:
    identity = (
        b"\x01\x00" + b"\x00" * 16
        + (1).to_bytes(2, "little") + (12).to_bytes(2, "little") + (58).to_bytes(2, "little")
        + bytes((4, 3)) + b"\x00\x00" + (5393806).to_bytes(4, "little")
        + bytes((len(product),)) + product + b"\x03"
    )
    return b"\x01\x00" + b"\x0c\x00" + len(identity).to_bytes(2, "little") + identity


def test_enip_list_identity_is_the_device_in_host_details_and_overview(tmp_path: Path) -> None:
    capture = _write(tmp_path, "enip_identity.pcap", _timed([
        _udp(CLIENT, PLC, 50000, 44818, _enip(0x0063)),
        _udp(PLC, CLIENT, 44818, 50000, _enip(0x0063, _list_identity(b"1756-ENBT/A"))),
    ]))

    details = analyze_hostdetails(capture, PLC, show_status=False)
    assert details.operating_system.startswith("1756-ENBT/A ("), details.operating_system
    assert any(e.startswith("EtherNet/IP identity: 1756-ENBT/A") and "serial number 00524D8E" in e for e in details.os_evidence)

    overview = analyze_overview(capture, show_status=False)
    assert [host.system for host in overview.hosts if host.address == PLC] == ["1756-ENBT/A (Rockwell Automation)"]


# --- the overview's names and capture type -----------------------------------


def _dhcp(message: str, src: str, dst: str, yiaddr: str, options: list) -> object:
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP, UDP
    from scapy.layers.l2 import Ether

    client = message in ("discover", "request")
    return (
        Ether(src="02:00:00:00:00:aa" if client else "02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")
        / IP(src=src, dst=dst)
        / UDP(sport=68 if client else 67, dport=67 if client else 68)
        / BOOTP(op=1 if client else 2, chaddr=bytes.fromhex("0200000000aa"), xid=0x1234, yiaddr=yiaddr)
        / DHCP(options=[("message-type", message), *options, "end"])
    )


def test_overview_names_dhcp_clients_and_ads_devices(tmp_path: Path) -> None:
    leased = "192.0.2.77"
    server = [("server_id", "192.0.2.1"), ("lease_time", 3600)]
    packets = [
        _dhcp("discover", "0.0.0.0", "255.255.255.255", "0.0.0.0", [("hostname", b"eng-ws07")]),
        _dhcp("offer", "192.0.2.1", leased, leased, server),
        _dhcp("request", "0.0.0.0", "255.255.255.255", "0.0.0.0",
              [("requested_addr", leased), ("server_id", "192.0.2.1"), ("hostname", b"eng-ws07")]),
        _dhcp("ack", "192.0.2.1", leased, leased, server),
        *_handshake(leased, "192.0.2.80", 50000, 443),
    ]
    twincat = _twincat_capture(tmp_path)
    from scapy.all import rdpcap  # type: ignore

    capture = _write(tmp_path, "names.pcap", _timed(packets + list(rdpcap(str(twincat)))))

    overview = analyze_overview(capture, show_status=False)
    names = {host.address: host.names for host in overview.hosts}
    assert names[leased] == ["eng-ws07"] and names[PLC] == ["cx_test01"]


def _fins(icf: int, command: int, data: bytes) -> bytes:
    return bytes((icf, 0x00, 0x02, 0x00, 0x14, 0x00, 0x00, 0x0A, 0x00, 0x01)) + command.to_bytes(2, "big") + data


def test_a_fins_capture_is_an_ot_capture(tmp_path: Path) -> None:
    capture = _write(tmp_path, "fins_read.pcap", _timed([
        _udp(CLIENT, PLC, 50002, 9600, _fins(0x80, 0x0101, b"\x82\x00\x64\x00\x00\x01")),
        _udp(PLC, CLIENT, 9600, 50002, _fins(0xC0, 0x0101, b"\x00\x00\x12\x34")),
    ]))

    overview = analyze_overview(capture, show_status=False)
    assert "FINS" in overview.ot_protocols, overview.ot_protocols
    assert "OT protocols: FINS (2)" in render_overview_summary(overview)


def test_a_goose_capture_is_an_ot_capture_and_lldp_alone_is_not(tmp_path: Path) -> None:
    """GOOSE is Layer 2: no port or service label names it, but the GOOSE
    analyzer the threat correlation ran found it. LLDP, which every managed
    switch sends, is counted with the OT protocols but is not OT by itself."""
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw

    from ot_talk import ether, goose, save

    overview = analyze_overview(save(tmp_path, ether(0x88B8, [("*", goose(1, n)) for n in range(4)])), show_status=False)
    assert "GOOSE" in overview.ot_protocols

    tlvs = (
        (1 << 9 | 7).to_bytes(2, "big") + b"\x04\x02\x00\x00\x00\x00\x99"
        + (2 << 9 | 5).to_bytes(2, "big") + b"\x05eth0"
        + (3 << 9 | 2).to_bytes(2, "big") + (120).to_bytes(2, "big")
        + b"\x00\x00"
    )
    lldp = _write(tmp_path, "lldp.pcap", _timed([
        Ether(src="02:00:00:00:00:99", dst="01:80:c2:00:00:0e", type=0x88CC) / Raw(load=tlvs) for _ in range(3)
    ]))
    overview = analyze_overview(lldp, show_status=False)
    assert not overview.ot_protocols, overview.ot_protocols


def test_an_ot_port_number_on_a_client_does_not_make_an_ot_capture(tmp_path: Path) -> None:
    """DNS replies to client source ports 9600 (FINS), 18245 (SRTP) and 55565
    (Honeywell CDA): the services inventory files each as a UDP service and
    the threat correlation counts each by port, but no analyzer finds the
    protocol and no host accepted a connection there."""
    resolver = "192.0.2.53"
    packets = []
    for port in (9600, 18245, 55565):
        packets.append(_udp(CLIENT, resolver, port, 53, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"))
        packets.append(_udp(resolver, CLIENT, 53, port, b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"))
    capture = _write(tmp_path, "dns_coincidence.pcap", _timed(packets))

    overview = analyze_overview(capture, show_status=False)
    assert not overview.ot_protocols, overview.ot_protocols
    assert "OT protocols" not in render_overview_summary(overview)
