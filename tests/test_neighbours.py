"""--lldp: the equipment that announces itself by LLDP, CDP and PROFINET's DCP.
On the cdp-v1 sample the decode matches Wireshark's (R1, cisco 1601, Version
11.2(12)P, Ethernet0, 192.168.10.1), as do the frames of all 36 captures with
such announcements."""

from __future__ import annotations

from ot_talk import CLIENT_MAC, DEVICE_MAC, T0, dcp, ether
from scapy.all import Raw, wrpcap

from pcapper.hostname import analyze_hostname
from pcapper.lldp_dcp import analyze_lldp_dcp, announcement, parse_cdp
from pcapper.reporting import render_lldp_dcp_summary

SWITCH = "00:19:e7:aa:bb:01"


def _tlv(kind: int, value: bytes) -> bytes:
    return kind.to_bytes(2, "big") + (4 + len(value)).to_bytes(2, "big") + value


def _cdp_frame(device: bytes, sender: str = SWITCH, port: bytes = b"GigabitEthernet0/1") -> bytes:
    address = (1).to_bytes(4, "big") + b"\x01\x01\xcc" + (4).to_bytes(2, "big") + bytes([10, 0, 0, 2])
    pdu = b"\x02\xb4\x00\x00" + b"".join((
        _tlv(0x0001, device), _tlv(0x0002, address), _tlv(0x0003, port),
        _tlv(0x0004, (0x28).to_bytes(4, "big")),  # switch + IGMP
        _tlv(0x0005, b"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)\nCopyright"),
        _tlv(0x0006, b"cisco WS-C2960-24TT-L"), _tlv(0x000A, (10).to_bytes(2, "big")),
    ))
    snap = bytes.fromhex("aaaa0300000c2000")
    return bytes.fromhex("01000ccccccc") + bytes.fromhex(sender.replace(":", "")) + (len(snap) + len(pdu)).to_bytes(2, "big") + snap + pdu


def _lldp(*parts: tuple[int, bytes]) -> bytes:
    return b"".join((kind << 9 | len(value)).to_bytes(2, "big") + value for kind, value in parts) + b"\0\0"


def _save(folder, *frames: bytes, every: float = 1.0, name: str = "talk.pcap"):
    packets = []
    for index, frame in enumerate(frames):
        packet = Raw(frame)
        packet.time = T0 + index * every
        packets.append(packet)
    path = folder / name
    wrpcap(str(path), packets, linktype=1)
    return path


def _neighbours(path):
    return analyze_lldp_dcp(path, show_status=False).neighbours


def _frame(kind: bytes, payload: bytes, sender: str = DEVICE_MAC) -> bytes:
    return bytes.fromhex("0180c200000e") + bytes.fromhex(sender.replace(":", "")) + kind + payload


# ---- CDP ----


def test_cdp_tlvs_are_decoded() -> None:
    info = parse_cdp(_cdp_frame(b"SW1")[22:])
    assert (info["device_id"], info["port"], info["platform"], info["native_vlan"]) == (
        "SW1", "GigabitEthernet0/1", "cisco WS-C2960-24TT-L", 10)
    assert info["addresses"] == ["10.0.0.2"] and info["capabilities"] == ["switch", "IGMP"]


def test_a_switch_on_two_ports(tmp_path) -> None:
    path = _save(tmp_path, _cdp_frame(b"SW1"), _cdp_frame(b"SW1"), _cdp_frame(b"SW1", "00:19:e7:aa:bb:02", b"GigabitEthernet0/2"))
    rows = _neighbours(path)
    assert [(row.protocol, row.name, row.port, row.mac, row.frames, row.vlan, row.addresses) for row in rows] == [
        ("CDP", "SW1", "GigabitEthernet0/1", SWITCH, 2, 10, ["10.0.0.2"]), ("CDP", "SW1", "GigabitEthernet0/2", "00:19:e7:aa:bb:02", 1, 10, ["10.0.0.2"])]
    assert rows[0].software == "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"
    summary = analyze_lldp_dcp(path, show_status=False)
    text = render_lldp_dcp_summary(summary)
    assert "3 CDP frames" in text and "1 device by name · 2 ports seen" in text and "no findings" in text
    assert text.count("cisco WS-C2960-24TT-L") == 1  # said once for both ports
    assert "switch, IGMP" in text and "--vlan" in text


def test_made_up_neighbours_in_a_moment_are_a_flood(tmp_path) -> None:
    frames = [_cdp_frame(f"spoof{index:02d}".encode()) for index in range(30)]
    summary = analyze_lldp_dcp(_save(tmp_path, *frames, every=0.01), show_status=False)
    (flood,) = summary.detections
    assert (flood["summary"], flood["severity"], flood["src"]) == ("CDP neighbour-table flood", "warning", SWITCH)
    assert flood["details"] == "30 device names from 1 sender within 0.3 s: they fill the neighbour table of a switch"


def test_a_floor_full_of_telephones_is_none(tmp_path) -> None:
    """Each announces itself about once a minute."""
    frames = [_cdp_frame(f"SEP{index:012X}".encode(), f"00:19:e7:00:00:{index:02x}") for index in range(60)]
    summary = analyze_lldp_dcp(_save(tmp_path, *frames, every=1.0), show_status=False)
    assert len(summary.neighbours) == 60 and not summary.detections


# ---- LLDP ----


def test_an_lldp_announcement() -> None:
    said = announcement(_frame(b"\x88\xcc", _lldp(
        (1, b"\4" + bytes(6)), (2, b"\7port-006"), (3, b"\0\x78"), (4, b"Module: 1 Port: 6"), (5, b"MAR-1"), (6, b"Hirschmann MAR\r\nSW: L2P-09.0.00"),
        (7, b"\0\x14\0\4"), (8, b"\5\1" + bytes((10, 0, 0, 14)) + b"\2\0\0\0\1\0"), (127, b"\0\x80\xc2\1\0\x0c"))))
    assert said is not None and said[:4] == ("LLDP", "MAR-1", "port-006", "Hirschmann MAR SW: L2P-09.0.00")
    assert (said.addresses, said.vlan, said.roles) == (("10.0.0.14",), 12, ("bridge",))


def test_addresses_are_no_names() -> None:
    """A chassis or a port that is known only by its MAC address."""
    said = announcement(_frame(b"\x88\xcc", _lldp((1, b"\4\2\0\0\0\0\x09"), (2, b"\3\2\0\0\0\0\x09"), (4, b"Port 1"), (8, b"\5\1\0\0\0\0\1" + bytes(4) + b"\0"))))
    assert said is not None and (said.name, said.port, said.addresses) == ("", "Port 1", ())


def test_a_profinet_station_names_itself_as_the_chassis() -> None:
    said = announcement(_frame(b"\x88\xcc", _lldp((1, b"\7pump-7"), (2, b"\7port-001"))))
    assert said is not None and (said.name, said.port) == ("pump-7", "port-001")


def test_the_inventory_of_a_telephone() -> None:
    media = [(127, b"\0\x12\xbb" + bytes((kind,)) + text) for kind, text in ((7, b"7.5.2"), (8, b"CCQ1"), (9, b"Cisco Systems, Inc."), (10, b"SPA508G"))]
    said = announcement(_frame(b"\x88\xcc", _lldp((1, b"\5\1\0\0\0\0"), (2, b"\3" + bytes(6)), *media)))
    assert said is not None and (said.system, said.software, said.serial) == ("Cisco Systems, Inc. SPA508G", "7.5.2", "CCQ1")


def test_a_frame_that_ends_early() -> None:
    whole = _frame(b"\x88\xcc", _lldp((1, b"\7pump-7"), (5, b"MAR-1"), (6, b"Hirschmann")))
    for end in range(len(whole)):
        announcement(whole[:end])  # raises nothing
    for end in range(len(_cdp_frame(b"SW1"))):
        announcement(_cdp_frame(b"SW1")[:end])


# ---- DCP ----


def test_a_profinet_device_that_was_looked_for(tmp_path) -> None:
    packets = ether(0x8892, [
        ("*", dcp(5, (255, 255, b""))),
        ("d", dcp(5, (2, 2, b"\0\0abc"), (2, 1, b"\0\0ET200SP"), (2, 4, b"\0\0\1\0"), (1, 2, b"\0\1" + bytes((10, 0, 0, 9, 255, 255, 255, 0, 10, 0, 0, 1))),
                  answer=True)),
        ("c", dcp(4, (2, 2, b"\0\1xyz"))), ("d", dcp(4, (5, 4, b"\2\2\0"), answer=True)),
    ], vlan=True)
    path = tmp_path / "talk.pcap"
    wrpcap(str(path), packets)
    summary = analyze_lldp_dcp(path, show_status=False)
    (row,) = summary.neighbours
    assert (row.protocol, row.name, row.mac, row.system, row.addresses, row.roles) == ("DCP", "abc", DEVICE_MAC, "ET200SP", ["10.0.0.9"], ["IO device"])
    assert summary.dcp_packets == 1 and not summary.detections  # who renames a device stands in --profinet
    text = render_lldp_dcp_summary(summary)
    assert "--profinet" in text and "ET200SP · IO device" in text


def test_the_names_reach_the_host_names(tmp_path) -> None:
    lldp = _frame(b"\x88\xcc", _lldp((1, b"\4" + bytes(6)), (2, b"\7p1"), (5, b"MAR-1"), (8, b"\5\1" + bytes((10, 0, 0, 14)) + b"\2\0\0\0\1\0")))
    path = _save(tmp_path, lldp, _cdp_frame(b"SW1(SERIAL)"))
    found = {(row.hostname.lower(), row.mapped_ip) for row in analyze_hostname(path, "", show_status=False).findings}
    assert found == {("mar-1", "10.0.0.14"), ("sw1", "10.0.0.2")}


def test_nothing_announced(tmp_path) -> None:
    path = tmp_path / "talk.pcap"
    wrpcap(str(path), ether(0x8892, [("*", dcp(5, (2, 2, b"gone")))], client=CLIENT_MAC))
    summary = analyze_lldp_dcp(path, show_status=False)
    assert not summary.neighbours and "no LLDP, CDP or PROFINET DCP announcements in this capture" in render_lldp_dcp_summary(summary)
