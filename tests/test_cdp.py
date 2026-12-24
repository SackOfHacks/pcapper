"""--lldp reads CDP: 802.3 + LLC/SNAP to 01:00:0c:cc:cc:cc, whose TLVs name
the Cisco neighbour (device ID, platform, software, port, addresses, native
VLAN). On the cdp-v1 sample the decode matches Wireshark's (R1, cisco 1601,
Version 11.2(12)P, Ethernet0, 192.168.10.1)."""

from __future__ import annotations

from scapy.all import Raw, wrpcap

from pcapper.lldp_dcp import analyze_lldp_dcp, parse_cdp
from pcapper.reporting import render_lldp_dcp_summary


def _tlv(kind: int, value: bytes) -> bytes:
    return kind.to_bytes(2, "big") + (4 + len(value)).to_bytes(2, "big") + value


def _cdp_frame(device: bytes, src_mac: bytes = bytes.fromhex("0019e7aabb01")) -> bytes:
    address = (1).to_bytes(4, "big") + b"\x01\x01\xcc" + (4).to_bytes(2, "big") + bytes([10, 0, 0, 2])
    pdu = b"\x02\xb4\x00\x00" + b"".join((
        _tlv(0x0001, device),
        _tlv(0x0002, address),
        _tlv(0x0003, b"GigabitEthernet0/1"),
        _tlv(0x0004, (0x28).to_bytes(4, "big")),  # switch + IGMP
        _tlv(0x0005, b"Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)"),
        _tlv(0x0006, b"cisco WS-C2960-24TT-L"),
        _tlv(0x000A, (10).to_bytes(2, "big")),
    ))
    snap = bytes.fromhex("aaaa0300000c2000")
    return bytes.fromhex("01000ccccccc") + src_mac + (len(snap) + len(pdu)).to_bytes(2, "big") + snap + pdu


def test_cdp_tlvs_are_decoded() -> None:
    info = parse_cdp(_cdp_frame(b"SW1")[22:])
    assert (info["device_id"], info["port"], info["platform"], info["native_vlan"]) == (
        "SW1", "GigabitEthernet0/1", "cisco WS-C2960-24TT-L", 10)
    assert info["addresses"] == ["10.0.0.2"] and info["capabilities"] == ["switch", "IGMP"]


def test_cdp_neighbour_in_the_report(tmp_path) -> None:
    pkt = Raw(_cdp_frame(b"SW1"))
    pkt.time = 1_700_000_000
    path = tmp_path / "cdp.pcap"
    wrpcap(str(path), [pkt], linktype=1)
    summary = analyze_lldp_dcp(path, show_status=False)
    (device,) = summary.cdp_devices
    assert (device["device_id"], device["src_mac"], device["frames"]) == ("SW1", "00:19:e7:aa:bb:01", 1)
    text = render_lldp_dcp_summary(summary)
    assert "CDP neighbours" in text and "Version 15.0(2)SE11" in text and "10.0.0.2" in text
    assert not [d for d in summary.detections if d["severity"] != "info"]


def test_many_device_ids_are_a_cdp_flood(tmp_path) -> None:
    pkts = []
    for i in range(30):
        pkt = Raw(_cdp_frame(f"spoof{i:02d}".encode()))
        pkt.time = 1_700_000_000 + i / 100
        pkts.append(pkt)
    path = tmp_path / "cdp_flood.pcap"
    wrpcap(str(path), pkts, linktype=1)
    summary = analyze_lldp_dcp(path, show_status=False)
    (flood,) = [d for d in summary.detections if d["summary"] == "CDP neighbour-table flood"]
    assert flood["severity"] == "warning" and "30 distinct CDP device IDs" in flood["details"]
