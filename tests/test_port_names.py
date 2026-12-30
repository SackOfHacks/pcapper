"""What a conversation is called: a port names a protocol only on the transport
that it uses, and only as long as the content fits."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, iec104, save, tcp, udp
from scapy.all import IP, UDP, Ether, Raw, wrpcap

from pcapper.port_heuristics import fit_of
from pcapper.protocols import analyze_protocols
from pcapper.services import datagram_name, length_frame_name, port_name, seldom_name
from pcapper.transport import sender_serves


def _names(path: Path) -> dict[str, int]:
    return dict(analyze_protocols(path, show_status=False).port_protocols)


def _rtp(number: int, kind: int = 96) -> bytes:
    return struct.pack(">BBHII", 0x80, kind, number, 160 * number, 7) + bytes(range(100))


@pytest.mark.parametrize("port, tcp_name, udp_name", [
    (1743, None, "CODESYS"), (11740, "CODESYS", None), (5413, "SuiteLink", None), (47808, None, "BACnet/IP"), (102, "S7/MMS/ICCP", "R-GOOSE/R-SV"),
    (789, "Crimson", None), (4840, "OPC UA", "OPC UA"), (20000, "DNP3", "DNP3"), (18246, None, "GE EGD"), (4433, None, "QUIC"),
])
def test_a_port_on_either_transport(port: int, tcp_name: str | None, udp_name: str | None) -> None:
    assert (port_name(port, True), port_name(port, False)) == (tcp_name, udp_name)


@pytest.mark.parametrize("port, carrier, says, name", [
    (20000, udp, [_rtp(number) for number in range(5)], "UDP"), (5006, udp, [_rtp(number) for number in range(5)], "UDP"),
    (4000, tcp, [b"8=FIX.4.2\x0135=0\x01" * 3] * 5, "TCP"), (41100, tcp, [b"plain words, "] * 5, "TCP"), (1217, tcp, [b"MSG 1 N 100\r\nhello\r\n"] * 5, "TCP"),
    (443, udp, [bytes((0x38, number)) + bytes(40) for number in range(5)], "UDP"), (443, udp, [b"\1\0\0\0" + bytes(144)] * 4, "UDP"),
    (443, udp, [b"\xc3Q046\x50" + bytes(40)] + [b"\x40" + bytes(30)] * 4, "QUIC"), (443, udp, [b"\x41" + bytes(30)] * 9, "QUIC"),
    (443, udp, [b"\xc0\0\0\0\1" + bytes(40)] + [b"\0" + bytes(30)] * 9, "QUIC"),
])
def test_content_that_does_not_fit(tmp_path: Path, port: int, carrier, says: list[bytes], name: str) -> None:
    """QUIC's later packets show nothing, so that nothing is held against them."""
    assert _names(save(tmp_path, carrier(port, [("c", data) for data in says]))) in ({name: len(says)}, {name: len(says) + 3})


def test_a_message_in_two_segments_fits(tmp_path: Path) -> None:
    """The head of 7 bytes on its own, as some controllers send it."""
    whole = b"LSIS-XGT\0\0\0\0\xa0\x33\0\0" + struct.pack("<H", 10) + b"\0\0" + bytes(10)
    said = [("c", part) for _ in range(4) for part in (whole[:9], whole[9:])]
    assert _names(save(tmp_path, tcp(2004, said))) == {"XGT FEnet": 11}


def test_a_damaged_message_for_a_controller_stays_its_own(tmp_path: Path) -> None:
    for port, name in ((502, "Modbus/TCP"), (102, "S7/MMS/ICCP"), (2404, "IEC-104"), (20000, "DNP3")):
        assert set(_names(save(tmp_path, tcp(port, [("c", b"\xff" * 20)] * 6), name=f"{port}.pcap"))) == {name}
    assert set(_names(save(tmp_path, tcp(2404, [("c", iec104(45, 6, (7, b"\1")))]), name="good.pcap"))) == {"IEC-104"}


def test_the_server_of_nfs() -> None:
    """Its clients take a port below 1024, the number of another service or not."""
    assert sender_serves(2049, 789) is True and sender_serves(789, 2049) is False and sender_serves(1002, 2049) is False
    assert sender_serves(2049, 995) is False and sender_serves(2049, 445) is False


def test_nfs_of_a_client_on_such_a_port(tmp_path: Path) -> None:
    packets = [Ether() / IP(src=CLIENT, dst=DEVICE) / UDP(sport=789, dport=2049) / Raw(bytes(40)), Ether() / IP(src=DEVICE, dst=CLIENT) / UDP(sport=2049, dport=789) / Raw(bytes(30))]
    path = tmp_path / "nfs.pcap"
    wrpcap(str(path), packets)
    assert _names(path) == {"NFS": 2}


@pytest.mark.parametrize("data, name", [
    (b"\0\1\0\0\x21\x12\xa4\x42" + bytes(12), "STUN/TURN"), (b"RTPS\2\3" + bytes(20), "RTPS (DDS)"), (b"Art-Net\0\0\x50\0\x0e", "Art-Net"),
    (b"\xff\xff\x81\0\0\0\0\x30\0\0\0\0\1\1\2\0", "SOME/IP discovery"), (b"\1\0\0\0" + bytes(144), "WireGuard"), (b"\2\0\0\0" + bytes(88), "WireGuard"),
    (b"\x16\xfe\xfd" + bytes(20), "DTLS"), (b"r6fnvWj8" + bytes(40), "DNSCrypt"), (b"\1\0\0\0" + bytes(100), None), (b"any text", None), (b"", None),
])
def test_datagrams_that_say_what_they_are(data: bytes, name: str | None) -> None:
    for before in (b"", b"head of the frame"):
        assert datagram_name(before + data, len(before)) == name


def test_names_of_last_resort() -> None:
    assert seldom_name(40000, 13400, True) == "DoIP" and seldom_name(13400, 40000, True) == "DoIP" and seldom_name(13400, 2000, True) is None
    assert seldom_name(1985, 1985, False) == "HSRP" and seldom_name(1985, 1024, False) is None


@pytest.mark.parametrize("behind, name", [
    (b"\xaa\xaa\x03\0\0\x0c\x20\0", "CDP"), (b"\xaa\xaa\x03\0\0\x0c\x01\x0b", "PVST+"), (b"\xfe\xfe\x03\x83", "IS-IS"), (b"\xaa\xaa\x03\0\0\0\x88\xcc", "LLDP"),
])
def test_frames_with_a_length(behind: bytes, name: str) -> None:
    assert length_frame_name(behind + bytes(20)) == name


def test_remote_shells_and_syslog_share_a_port(tmp_path: Path) -> None:
    shell = [("c", b"1022\0"), ("c", b"ann\0root\0uptime\0"), ("d", b"\0"), ("d", b"up 3 days\n")]
    assert _names(save(tmp_path, tcp(514, shell))) == {"rsh": 7}
    for number, message in enumerate((b"<13>Jan  1 00:00:00 host app: text\n", b"42 <13>1 2026-01-01T00:00:00Z host app - - - text")):
        assert _names(save(tmp_path, tcp(514, [("c", message)] * 4), name=f"{number}.pcap")) == {"Syslog": 7}


def test_what_the_check_knows() -> None:
    assert fit_of(True, 502) is None and fit_of(True, 80, 443) is None
    fit = fit_of(False, 40000, 20000)
    assert fit is not None and not fit.is_another
    for number in range(3):
        assert not fit.is_another
        fit.see(_rtp(number), 112, OTHER)
    assert fit.is_another
