"""Genisys, told by its frames: function, station, pairs, CRC-16 and 0xF6."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, asked, done, save, tcp, told, udp

from pcapper.genisys import GenisysFrame, _signature, analyze_genisys, parse_genisys
from pcapper.rocplus import crc16_modbus


def _frame(function: int, *body: int, crc: bool = True, start: int = 0xFFFF) -> bytes:
    data = bytes(body)
    if crc:
        data += crc16_modbus(bytes((function,)) + data, start).to_bytes(2, "little")
    sent = b"".join(bytes((0xF0, byte & 0x0F)) if byte >= 0xF0 else bytes((byte,)) for byte in data)
    return bytes((function,)) + sent + b"\xf6"


def test_the_checksum() -> None:
    assert crc16_modbus(b"123456789", 0) == 0xBB3D and crc16_modbus(b"123456789") == 0x4B37
    poll = GenisysFrame(0xFB, 1, ())
    assert parse_genisys(bytes.fromhex("fb018340f6")) == [poll] == parse_genisys(_frame(0xFB, 1, start=0))  # CISA's capture has the first
    assert parse_genisys(bytes.fromhex("f20101061e042d040cfdf6"))[0].values == ((1, 6), (0x1E, 4), (0x2D, 4))  # and this one
    value = next(value for value in range(0xF0) if 0xF6 in crc16_modbus(bytes((0xFC, 1, 2, value))).to_bytes(2, "little"))
    raw = bytes((0xFC, 1, 2, value))
    assert parse_genisys((raw + crc16_modbus(raw).to_bytes(2, "little") + b"\xf6") * 2) == [GenisysFrame(0xFC, 1, ((2, value),))] * 2


def test_frames_are_read_with_their_escaped_bytes() -> None:
    control = _frame(0xFC, 1, 0x00, 0x5A, 0xE0, 0xF6)
    assert b"\xf0\x06" in control
    assert [tuple(frame) for frame in parse_genisys(control + _frame(0xFB, 1, crc=False) + _frame(0xF1, 1, crc=False))] == [
        (0xFC, 1, ((0x00, 0x5A), (0xE0, 0xF6))), (0xFB, 1, ()), (0xF1, 1, ())]


@pytest.mark.parametrize("payload", [
    b"\xfc\x01\x00\xf6",  # no CRC
    _frame(0xFC, 1, 0, 1)[:-1],  # no end
    _frame(0xFC, 1, 0, 1) + b"\x00",  # more than frames
    _frame(0xF4, 1),  # not a function
    b"\xf1\xde\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\xf6",  # a DNS answer
    b"\xf1\xe2\xa5\xc6\xb4\x65\xf6",  # SSH ciphertext
    b"",
])
def test_what_only_starts_and_ends_like_a_frame_is_none(payload: bytes) -> None:
    assert not _signature(payload)


OFFICE_PORT = 10_001


def _read(folder, *said: tuple[str, bytes], port: int = OFFICE_PORT, name: str = "talk.pcap"):
    return analyze_genisys(save(folder, tcp(port, said), name=name), show_status=False)


def test_controls_a_station_takes_at_once(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", _frame(0xFB, 7, crc=False)), ("d", _frame(0xF1, 7, crc=False)), ("c", _frame(0xFC, 7, 0, 0x5A, 1, 0xF0)),
                     ("d", _frame(0xF1, 7, crc=False)))
    assert done(analysis) == [("Points switched", "station 7 bytes 0, 1: 5a f0", "accepted")]
    assert told(analysis) == [("MEDIUM", "Points switched over Genisys", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T1692.001"
    assert asked(analysis) == {"Poll": ("read", 1, 0, 0), "Control data": ("control", 1, 0, 0)}
    assert [(row.place, row.last_value, row.write_count) for row in analysis.values] == [("station 7 control byte 0", 90.0, 1),
        ("station 7 control byte 1", 240.0, 1)]
    assert [item.detail for item in analysis.artifacts] == ["station 7"]


def test_controls_with_a_checkback(tmp_path) -> None:
    order = [("c", _frame(0xFC, 7, 0, 0x5A)), ("d", _frame(0xF3, 7, 0, 0x5A))]
    analysis = _read(tmp_path, *order, ("c", _frame(0xFE, 7)), ("d", _frame(0xF2, 7, 1, 0x10, 0xE0, 2)), ("c", _frame(0xFD, 7)),
                     ("d", _frame(0xF2, 7, 1, 0x30, 0xE0, 2)))
    assert done(analysis) == [("Point switched", "station 7 byte 0: 5a", "accepted")] and len(told(analysis)) == 1
    assert [(row.place, row.min_value, row.max_value) for row in analysis.values] == [("station 7 control byte 0", 90.0, 90.0),
        ("station 7 indication byte 1", 16.0, 48.0)]
    armed = _read(tmp_path, *order, name="armed.pcap")
    assert told(armed) == [("LOW", "Points armed, not switched, over Genisys", CLIENT, DEVICE)] and not armed.values


def test_controls_nobody_answers(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", _frame(0xFC, 7, 0, 0x5A)), ("c", _frame(0xFE, 7)), ("c", _frame(0xF9, 0, 3, 1)))
    assert done(analysis) == [("Point switched", "station 7 byte 0: 5a", "no answer captured"), ("Point switched", "station 7", "no answer captured"),
                              ("Command to all stations", "byte 3: 01", "sent (no answer asked for)")]
    assert ("HIGH", "Command to all stations over Genisys", CLIENT, DEVICE) in told(analysis) and not analysis.artifacts


def test_stations_tried_in_vain(tmp_path) -> None:
    analysis = _read(tmp_path, *[("c", _frame(0xFB, station, crc=False)) for station in range(1, 13)])
    assert told(analysis) == [("MEDIUM", "Genisys stations tried in vain", CLIENT, DEVICE)]


def test_any_port_and_nothing_else(tmp_path) -> None:
    said = [("c", _frame(0xFC, 7, 0, 0x5A)), ("d", _frame(0xF1, 7, crc=False))]
    moved = analyze_genisys(save(tmp_path, udp(51_820, said, sport=60_000)), show_status=False)
    assert moved.protocol_packets == 2 and done(moved)[0][0] == "Point switched"
    assert not _read(tmp_path, ("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"), name="other.pcap").protocol_packets
