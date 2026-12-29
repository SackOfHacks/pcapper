"""--enip: the devices with what they say they are, the sessions, the
connections with their rhythm, and the I/O data that flows through them."""

from __future__ import annotations

import struct

from ot_talk import CLIENT, DEVICE, cip_ask, cip_path, cip_say, enip, enip_items, save, tcp, udp

from pcapper.enip import analyze_enip
from pcapper.reporting import render_enip_summary
from pcapper.threats import analyze_threats

LIST_IDENTITY, REGISTER = 0x63, 0x65


def identity(product: bytes = b"Test PLC", *, vendor: int = 1, kind: int = 12, code: int = 185, serial: int = 0x12345678) -> bytes:
    """The item by which a device answers a List Identity."""
    body = (b"\1\0" + bytes(16) + struct.pack("<HHH", vendor, kind, code) + bytes((2, 3)) + bytes(2) + serial.to_bytes(4, "little")
            + bytes((len(product),)) + product + b"\3")
    return b"\1\0" + struct.pack("<HH", 0x0C, len(body)) + body


def _titles(analysis) -> list[tuple[str, str]]:
    return [(row.severity, row.title) for row in analysis.anomalies]


def test_what_a_device_says_it_is(tmp_path) -> None:
    analysis = analyze_enip(save(tmp_path, udp(44818, [("c", enip(LIST_IDENTITY, session=0)), ("d", enip(LIST_IDENTITY, identity(), session=0))])), show_status=False)
    (device,) = analysis.identities
    assert (device.src_ip, device.product_name, device.vendor_id, device.device_type, device.product_code, device.revision, device.serial_number) == (
        DEVICE, "Test PLC", 1, 12, 185, "2.3", 0x12345678)
    assert device.device_type_name == "Communications Adapter" and "Rockwell" in device.vendor_name
    assert "Test PLC" in render_enip_summary(analysis)


def test_an_identity_that_is_cut_short_names_nobody(tmp_path) -> None:
    said = [("c", enip(LIST_IDENTITY, session=0)), ("d", enip(LIST_IDENTITY, identity()[:-6], session=0))]
    assert not analyze_enip(save(tmp_path, udp(44818, said)), show_status=False).identities


def test_a_session_and_one_that_is_refused(tmp_path) -> None:
    opened = [("c", enip(REGISTER, b"\1\0\0\0", session=0)), ("d", enip(REGISTER, b"\1\0\0\0", session=7))]
    refused = [("c", enip(REGISTER, b"\2\0\0\0", session=0)), ("d", enip(REGISTER, b"\2\0\0\0", session=0, status=0x69))]
    analysis = analyze_enip(save(tmp_path, tcp(44818, opened), tcp(44818, refused, sport=41_000, at=1_600_000_100.0)), show_status=False)
    ((client, device, port, count, refusals),) = [
        (row.client, row.device, row.port, row.opened_count, row.refused_count) for row in analysis.sessions]
    assert (client, device, port, count, refusals) == (CLIENT, DEVICE, 44818, 1, 1)
    assert _titles(analysis) == [("LOW", "EtherNet/IP session refused")]


def _forward_open(points: int = 100, every_us: int = 20_000) -> bytes:
    return (bytes((5, 157)) + struct.pack("<II", 0x11, 0x22) + struct.pack("<HHI", 1, 1, 0x1234) + b"\0" + bytes(3)
            + struct.pack("<IH", every_us, 0x4600 | 20) + struct.pack("<IH", every_us, 0x4600 | 10) + b"\1"
            + bytes((3,)) + bytes((0x20, 4, 0x24, 1, 0x2C, points)))


def test_a_connection_for_io_data(tmp_path) -> None:
    answer = struct.pack("<II", 0x11, 0x22) + bytes(18)
    asked = [cip_ask(0x54, cip_path(6), _forward_open()), cip_say(0x54, answer)]
    data = enip_items((0x8002, struct.pack("<II", 0x22, 1)), (0xB1, b"\1\0" + bytes(10)))[6:]
    flow = udp(2222, [("d", data)] * 10, answers_from=2222, sport=2222, at=1_600_000_010.0)
    analysis = analyze_enip(save(tmp_path, tcp(44818, asked), flow), show_status=False)
    (connection,) = analysis.connections
    assert (connection.originator, connection.target, connection.open_count, connection.refused_count) == (CLIENT, DEVICE, 1, 0)
    (stream,) = analysis.io_flows
    assert (stream.producer, stream.consumer, stream.packets) == (DEVICE, CLIENT, 10)
    text = render_enip_summary(analysis)
    assert "--control-loop" in text and DEVICE in text


def test_another_port_is_told_once(tmp_path) -> None:
    said = [("c", enip(REGISTER, b"\1\0\0\0", session=0)), ("d", enip(REGISTER, b"\1\0\0\0"))]
    for number in range(1, 4):
        said += [cip_ask(0x0E, cip_path(1, 1, 7), number=number), cip_say(0x0E, b"\3abc", number=number)]
    path = save(tmp_path, tcp(5555, said))
    assert _titles(analyze_enip(path, show_status=False)) == [("MEDIUM", "EtherNet/IP on an unusual port")]
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections if "unusual port" in str(row["summary"])] == [
        "EtherNet/IP on an unusual port"]


def test_no_such_traffic(tmp_path) -> None:
    assert "no EtherNet/IP traffic" in render_enip_summary(analyze_enip(save(tmp_path, tcp(80, [("c", b"GET /")])), show_status=False))
