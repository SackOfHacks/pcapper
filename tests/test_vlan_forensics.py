"""--vlan: who is in each VLAN, which devices stand in several, and the ways
out of a segment: a tag within a tag, a trunk opened on request (DTP)."""

from __future__ import annotations

import struct

from scapy.all import ARP, IP, TCP, UDP, Dot1Q, Ether, Raw, rdpcap, wrpcap

from pcapper.reporting import render_vlan_summary
from pcapper.vlan import analyze_vlans, in_several

T0 = 1_700_000_000.0
A, B, ROUTER, PORT = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:01", "00:1f:6d:68:76:c7"


def _analyze(tmp_path, frames):
    for n, frame in enumerate(frames):
        frame.time = T0 + n
    path = tmp_path / "vlan.pcap"
    wrpcap(str(path), frames)
    return analyze_vlans(path, show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst")) for item in summary.detections]


def _tagged(src: str, dst: str, *vlans: int, ip=("10.1.10.5", "10.1.10.9"), dport: int = 502, sport: int = 40000):
    frame = Ether(src=src, dst=dst)
    for vlan in vlans:
        frame = frame / Dot1Q(vlan=vlan)
    return frame / IP(src=ip[0], dst=ip[1]) / TCP(sport=sport, dport=dport, flags="PA", ack=1) / Raw(load=b"x")


def _dtp(status: int, sender: str = PORT):
    def tlv(kind: int, value: bytes) -> bytes:
        return struct.pack("!HH", kind, 4 + len(value)) + value

    body = b"\x01" + tlv(1, b"\0") + tlv(2, bytes([status])) + tlv(3, b"\xa5") + tlv(4, bytes.fromhex(sender.replace(":", "")))
    data = b"\xaa\xaa\x03\x00\x00\x0c\x20\x04" + body
    return Ether(bytes.fromhex("01000ccccccc") + bytes.fromhex(sender.replace(":", "")) + struct.pack("!H", len(data)) + data)


def _cdp(native: int, sender: str = PORT):
    def tlv(kind: int, value: bytes) -> bytes:
        return struct.pack("!HH", kind, 4 + len(value)) + value

    data = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + b"\x02\xb4\0\0" + tlv(1, b"cicswitch") + tlv(3, b"FastEthernet0/7") + tlv(10, struct.pack("!H", native))
    return Ether(bytes.fromhex("01000ccccccc") + bytes.fromhex(sender.replace(":", "")) + struct.pack("!H", len(data)) + data)


def test_each_vlan_with_its_devices_hosts_and_protocols(tmp_path) -> None:
    summary = _analyze(tmp_path, [
        _tagged(A, B, 10), _tagged(B, A, 10, ip=("10.1.10.9", "10.1.10.5"), sport=502, dport=40000),
        Ether(src=A, dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=10) / ARP(op=1, hwsrc=A, psrc="10.1.10.5", pdst="10.1.10.77"),
        _tagged(A, B, 20, ip=("10.1.20.5", "10.1.20.9"), dport=443), _tagged(A, B, 0), _tagged(A, B),
    ])
    assert (summary.total_packets, summary.total_tagged_packets, summary.priority_packets) == (6, 4, 1)
    ten, twenty = summary.vlan_stats
    assert (ten.vlan_id, ten.packets, ten.devices, ten.hosts) == (10, 3, {A, B}, {"10.1.10.5", "10.1.10.9"})  # nobody holds the address asked for
    assert dict(ten.protocols) == {"Modbus/TCP": 2, "ARP": 1}
    assert dict(twenty.protocols) == {"HTTPS": 1}
    assert not summary.detections
    text = render_vlan_summary(summary)
    assert "4 tagged frames of 6" in text and "1 frame tagged with a priority only" in text


def test_a_router_lends_its_own_address_only(tmp_path) -> None:
    frames = [_tagged(ROUTER, B, 10, ip=(f"10.9.{n}.7", "10.1.10.9")) for n in range(3)]
    frames.append(Ether(src=ROUTER, dst=B) / Dot1Q(vlan=10) / ARP(op=2, hwsrc=ROUTER, psrc="10.1.10.1", hwdst=B, pdst="10.1.10.9"))
    frames += [_tagged(ROUTER, B, 20, ip=("10.1.10.9", "10.1.20.4")), _tagged(B, ROUTER, 10, ip=("10.1.10.9", "10.1.20.4"))]
    summary = _analyze(tmp_path, frames)
    assert {row.vlan_id: row.hosts for row in summary.vlan_stats} == {10: {"10.1.10.1", "10.1.10.9"}, 20: {"10.1.10.1"}}
    assert in_several(summary.vlan_stats) == [(ROUTER, ["10", "20"])]
    assert "Devices in several VLANs" in render_vlan_summary(summary)


def test_a_double_tag_with_the_native_vlan_outside_is_hopping(tmp_path) -> None:
    summary = _analyze(tmp_path, [_tagged(A, B, 1, 20), _tagged(A, B, 1, 20)])
    assert _titles(summary) == [("high", "VLAN hopping by a double tag", "10.1.10.5", "10.1.10.9")]
    assert f"2 frames from {A} tagged VLAN 1 and VLAN 20" in summary.detections[0]["details"]
    assert summary.vlan_stats[0].label == "1 / 20"


def test_a_providers_trunk_is_no_hopping(tmp_path) -> None:
    both_ways = [_tagged(A, B, 1, 20), _tagged(B, A, 1, 20, ip=("10.1.10.9", "10.1.10.5"))]
    summary = _analyze(tmp_path, [*both_ways, _tagged(A, B, 3704, 2474)])
    assert not summary.detections
    assert "3 frames with a tag within a tag" in render_vlan_summary(summary)


def test_the_native_vlan_comes_from_cdp(tmp_path) -> None:
    summary = _analyze(tmp_path, [_cdp(99), _tagged(A, B, 99, 20)])
    assert [title for _s, title, _src, _dst in _titles(summary)] == ["VLAN hopping by a double tag"]


def test_dtp_by_its_mode_and_by_who_sends_it(tmp_path) -> None:
    summary = _analyze(tmp_path, [_cdp(1), _dtp(0x03), _dtp(0x81, "00:1e:f6:73:59:8b")])
    assert _titles(summary) == [("warning", "Switch port opens a trunk on request", PORT, None)]  # a port that is set to trunk asks nobody
    assert summary.detections[0]["details"].startswith("cicswitch FastEthernet0/7, DTP mode dynamic desirable")
    spoofed = _analyze(tmp_path / "..", [_tagged(A, B, ip=("10.1.10.5", "10.1.10.9")), _dtp(0x03, A), _tagged(A, B, 20, ip=("10.1.10.5", "10.1.20.9"))])
    assert _titles(spoofed) == [("high", "Host asks the switch for a trunk (DTP)", A, None)]
    assert "it has sent into VLAN 20" in spoofed.detections[0]["details"]


def test_hosts_in_the_default_vlan(tmp_path) -> None:
    summary = _analyze(tmp_path, [_tagged(A, B, 1), _tagged(B, A, 1, ip=("10.1.10.9", "10.1.10.5"))])
    assert _titles(summary) == [("low", "Hosts in the default VLAN", None, None)]
    assert "2 hosts: 10.1.10.5, 10.1.10.9" in summary.detections[0]["details"]


def test_a_short_frame_and_a_vn_tag(tmp_path) -> None:
    inner = bytes(Ether(src=A, dst=B) / Dot1Q(vlan=30) / IP(src="10.1.30.5", dst="10.1.30.9") / UDP(sport=40000, dport=161) / Raw(load=b"0"))
    vn = Ether(inner[:12] + b"\x89\x26\x00\x01\x00\x02" + inner[12:])
    summary = _analyze(tmp_path, [vn, Ether(inner[:16])])
    assert [(row.label, row.packets) for row in summary.vlan_stats] == [("30", 1)]
    assert dict(summary.vlan_stats[0].protocols) == {"SNMP": 1}


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _analyze(tmp_path, [_tagged(A, B, 10), _tagged(A, B, 1, 20), _dtp(0x04), _tagged(A, B)])
    path = tmp_path / "vlan.pcap"
    assert analyze_vlans(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk
