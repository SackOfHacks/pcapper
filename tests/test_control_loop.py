"""--control-loop: what the points of a process stood at, who wrote them, and
the one thing that is a finding: a value taken far from where it always was."""

from __future__ import annotations

import struct
from collections import Counter
from pathlib import Path

import pytest

from ot_talk import CLIENT, DEVICE, OTHER, T0, dnp3_ask, dnp3_say, save, tcp, udp
from pcapper.control_loop import PROTOCOLS, analyze_control_loop, control_loop_of, merge_control_loop_summaries, number_text
from pcapper.process_values import Values
from pcapper.reporting import render_control_loop_summary


def modbus(*steps: tuple[str, int, int], client: str = CLIENT, at: float = T0, sport: int = 40_000) -> list:
    """("read" or "write", register, value), each answered."""
    said = []
    for number, (what, place, value) in enumerate(steps, 1):
        def adu(pdu: bytes, number: int = number) -> bytes:
            return struct.pack(">HHHB", number, 0, len(pdu) + 1, 1) + pdu
        if what == "read":
            said += [("c", adu(struct.pack(">BHH", 3, place, 1))), ("d", adu(struct.pack(">BBH", 3, 2, value)))]
        else:
            said += [("c", adu(struct.pack(">BHH", 6, place, value))), ("d", adu(struct.pack(">BHH", 6, place, value)))]
    return tcp(502, said, client=client, at=at, sport=sport)


def watched(place: int, *values: int) -> list[tuple[str, int, int]]:
    return [("read", place, value) for value in values]


def analyze(folder: Path, *conversations: list):
    return analyze_control_loop(save(folder, *conversations), show_status=False)


# -- the tracker -------------------------------------------------------------
def test_a_point_keeps_its_range_its_writers_and_when(tmp_path: Path) -> None:
    values = Values(lambda number: f"register {number}")
    for ts, value in enumerate((40.0, 40.0, 55.0, 38.0), 1):
        values.saw((DEVICE, 7), value, ts)
    values.wrote((DEVICE, 7), 60, CLIENT, (9, 5.0))
    values.wrote((DEVICE, 7), 60, OTHER, (10, 6.0))  # writes what already stands there
    values.saw((DEVICE, 8), 1, 7.0)  # never moves, and nobody writes it
    values.saw((DEVICE, 9), float("nan"), 7.0)
    (row,) = values.rows()
    assert (row.device, row.place, row.min_value, row.max_value, row.last_value) == (DEVICE, "register 7", 38, 60, 60)
    assert (row.seen_count, row.change_count, row.write_count, row.first_seen, row.last_seen) == (6, 3, 2, 1, 6.0)
    assert row.writers == Counter({CLIENT: 1, OTHER: 1})
    (write,) = values.writes
    assert (write.packet, write.client, write.old, write.new, write.min_value, write.max_value, write.seen_count) == (9, CLIENT, 38, 60, 38, 55, 4)
    assert (values.points[(DEVICE, 7)].low_ts, values.points[(DEVICE, 7)].high_ts) == (4, 5.0)


def test_too_many_points_are_said_to_be_missing() -> None:
    values = Values(most=2)
    for number in range(4):
        values.saw((DEVICE, f"point {number}"), 1, 0.0)
    assert (len(values.points), values.full) == (2, True)


# -- the finding -------------------------------------------------------------
USUAL = (90, 100, 110, 95, 105, 100, 90, 110, 100, 100)


@pytest.mark.parametrize("before, written, found", [
    (USUAL, 9_000, True),
    (USUAL, 200, False),  # 200 is outside, not far outside
    (USUAL[:9], 9_000, False),  # too few readings to say where it usually is
    ((0, 1) * 10, 1, False),  # a switch
    ((0,) * 20, 90, False),  # the first setting of a point that stood at zero
    ((0,) * 20, 9_000, True),
    ((1_000,) * 20, 1_900, False), ((1_000,) * 20, 2_100, True),
])
def test_only_a_value_far_outside_its_range_is_a_finding(tmp_path: Path, before: tuple[int, ...], written: int, found: bool) -> None:
    summary = analyze(tmp_path, modbus(*watched(5, *before), ("write", 5, written)))
    assert [(row.severity, row.title, row.src, row.dst, row.attack) for row in summary.anomalies] == (
        [("MEDIUM", "Value written far outside its range", CLIENT, DEVICE, "T0836")] if found else [])


def test_the_finding_says_from_where_to_where_and_where_it_had_been(tmp_path: Path) -> None:
    summary = analyze(tmp_path, modbus(*watched(5, *USUAL), ("write", 5, 9_000), ("write", 5, 9_100)))
    (row,) = summary.anomalies  # one for the point, though it was written twice
    assert row.description == "unit 1 holding register 5: 100 to 9,000, had been between 90 and 110 all 10 times it was seen"
    assert row.evidence == ["packet 24"]
    text = render_control_loop_summary(summary)
    assert "written values to check" in text and "90 to 9,100" in text and f"--timeline -ip {CLIENT}" in text


# -- every protocol whose messages carry values ------------------------------
def test_dnp3_values_of_two_outstations_stay_apart(tmp_path: Path) -> None:
    def reading(value: int) -> bytes:  # analog input 0, 16 bits
        return b"\x1e\x02\x00\x00\x00\x01" + struct.pack("<h", value)

    said = []
    for number, (station, value) in enumerate(((4, 100), (5, 7), (4, 120), (5, 7))):
        said += [dnp3_ask(number, 1, b"\x1e\x02\x06", station), dnp3_say(number, reading(value), station=station)]
    summary = analyze(tmp_path, tcp(20000, said))
    assert [(row.protocol, row.place, row.min_value, row.max_value) for row in summary.values] == [
        ("DNP3", "outstation 4 analog input 0", 100, 120)]  # that of station 5 never moved
    assert "no value was written" in render_control_loop_summary(summary)


def test_iec104_measured_values_and_setpoints(tmp_path: Path) -> None:
    def frame(asdu: bytes) -> bytes:
        return bytes([0x68, len(asdu) + 4, 0, 0, 0, 0]) + asdu

    def unit(code: int, cause: int, address: int, element: bytes) -> bytes:
        return frame(bytes([code, 1, cause, 0]) + struct.pack("<H", 3) + address.to_bytes(3, "little") + element)

    setpoint = struct.pack("<f", 12.5) + b"\0"
    said = [("c", b"\x68\x04\x07\0\0\0"), ("d", b"\x68\x04\x0b\0\0\0"),
            ("d", unit(13, 3, 700, struct.pack("<f", 20.0) + b"\0")), ("d", unit(36, 3, 700, struct.pack("<f", 21.5) + b"\0" + bytes(7))),
            ("d", unit(13, 3, 700, struct.pack("<f", 99.0) + b"\x80")),  # called invalid by the station itself
            ("d", unit(1, 3, 1, b"\0")), ("d", unit(1, 3, 1, b"\1")), ("d", unit(11, 3, 9, struct.pack("<h", -40) + b"\0")),
            ("c", unit(50, 6, 5020, setpoint)), ("d", unit(50, 7, 5020, setpoint))]
    summary = analyze(tmp_path, tcp(2404, said))
    assert [(row.place, row.min_value, row.max_value, row.write_count) for row in summary.values] == [
        ("station 3 point 5020", 12.5, 12.5, 1), ("station 3 point 1", 0, 1, 0), ("station 3 point 700", 20.0, 21.5, 0)]


def test_s7_variables_of_a_type(tmp_path: Path) -> None:
    def job(function: int, reference: int, item: bytes, data: bytes = b"") -> bytes:
        params = bytes([function, 1]) + item
        body = struct.pack(">BBHHHH", 0x32, 1, 0, reference, len(params), len(data)) + params + data
        return struct.pack(">BBH", 3, 0, len(body) + 7) + b"\x02\xf0\x80" + body

    def answer(function: int, reference: int, data: bytes) -> bytes:
        body = struct.pack(">BBHHHHBB", 0x32, 3, 0, reference, 2, len(data), 0, 0) + bytes([function, 1]) + data
        return struct.pack(">BBH", 3, 0, len(body) + 7) + b"\x02\xf0\x80" + body

    real, word = (b"\x12\x0a\x10" + bytes([kind]) + struct.pack(">HHB", 1, 7, 0x84) + (8 * byte).to_bytes(3, "big") for kind, byte in ((8, 4), (6, 8)))
    summary = analyze(tmp_path, tcp(102, [
        ("c", job(4, 1, real)), ("d", answer(4, 1, b"\xff\x07\x00\x04" + struct.pack(">f", 1.5))),
        ("c", job(5, 2, real, b"\0\x07\x00\x04" + struct.pack(">f", 2.5))), ("d", answer(5, 2, b"\xff")),
        ("c", job(5, 3, real, b"\0\x07\x00\x04" + struct.pack(">f", 9.5))), ("d", answer(5, 3, b"\x05")),  # refused: nothing moved
        ("c", job(5, 4, word, b"\0\x04\x00\x20" + bytes(4))), ("d", answer(5, 4, b"\xff")),  # a DWORD doesn't say what it holds
    ]))
    assert [(row.place, row.min_value, row.max_value, row.write_count) for row in summary.values] == [("DB7.DBD4", 1.5, 2.5, 1)]


def test_cip_tags_that_hold_one_number(tmp_path: Path) -> None:
    from pcapper.cip_names import amount

    assert amount(0x4C, b"\1\0", b"\xca\0" + struct.pack("<f", 7.5)) == 7.5  # read
    assert amount(0x4D, b"\xc4\0\1\0" + struct.pack("<i", -3), b"") == -3  # written
    assert amount(0x4C, b"\2\0", b"\xc4\0" + bytes(8)) is None  # an array
    assert amount(0x4C, b"\1\0", b"\xa0\x02\xce\x0f" + bytes(88)) is None  # a text


def test_fins_words_and_bits(tmp_path: Path) -> None:
    def frame(command: int, number: int, data: bytes, answers: bool = False) -> bytes:
        return bytes([0xC0 if answers else 0x80, 0, 2, 0, 1, 0, 0, 2, 0, number]) + struct.pack(">H", command) + data

    d100, w1 = b"\x82" + struct.pack(">HBH", 100, 0, 2), b"\x31" + struct.pack(">HBH", 1, 15, 2)
    summary = analyze(tmp_path, udp(9600, [
        ("c", frame(0x0101, 1, d100)), ("d", frame(0x0101, 1, b"\0\0" + struct.pack(">2H", 7, 8), True)),
        ("c", frame(0x0102, 2, d100 + struct.pack(">2H", 7, 9))), ("d", frame(0x0102, 2, b"\0\0", True)),
        ("c", frame(0x0102, 3, w1 + b"\1\0")), ("d", frame(0x0102, 3, b"\0\0", True)),
    ]))
    assert [(row.place, row.min_value, row.max_value, row.write_count) for row in summary.values] == [
        ("D101", 8, 9, 1), ("D100", 7, 7, 1), ("W 1.15", 1, 1, 1), ("W 2.00", 0, 0, 1)]


# -- the report --------------------------------------------------------------
def test_points_are_listed_by_how_much_they_moved(tmp_path: Path) -> None:
    summary = analyze(tmp_path, modbus(
        *watched(40, 1, 2, 3, 4), *watched(9, 1, 2), ("write", 10, 5), ("write", 9, 5), ("write", 10, 6), ("write", 100, 1), ("write", 20, 1)))
    assert [row.place.removeprefix("unit 1 holding register ") for row in summary.values] == ["9", "10", "20", "100", "40"]
    text = render_control_loop_summary(summary)
    assert "4 points written by 1 client" in text and "1 other point moved" in text
    assert text.index("Points written") < text.index("Other points that moved")


def test_no_such_traffic_is_said_in_one_line(tmp_path: Path) -> None:
    text = render_control_loop_summary(analyze(tmp_path, tcp(80, [("c", b"GET / HTTP/1.0\r\n\r\n")])))
    *most, last = PROTOCOLS
    assert f"no {', '.join(most)} or {last} traffic in this capture" in " ".join(text.split())


def test_merged_captures_are_one_history(tmp_path: Path) -> None:
    parts = [analyze_control_loop(save(tmp_path, modbus(*steps, at=T0 + 100 * number, client=client), name=f"{number}.pcap"), show_status=False)
             for number, (client, steps) in enumerate(((CLIENT, [("write", 5, 10), ("write", 5, 80)]), (OTHER, [("write", 5, 15), ("write", 5, 90)])))]
    merged = merge_control_loop_summaries(parts[::-1])
    (row,) = merged.values
    assert (row.min_value, row.max_value, row.last_value, row.write_count, row.writers) == (10, 90, 90, 4, Counter({CLIENT: 2, OTHER: 2}))
    assert [write.new for write in merged.writes] == [10, 80, 15, 90]
    assert parts[0].values[0].write_count == 2  # the parts are left as they were
    assert "1 point written by 2 clients" in render_control_loop_summary(merged)


def test_threats_takes_the_finding_over(tmp_path: Path) -> None:
    from pcapper.threats import analyze_threats

    path = save(tmp_path, modbus(*watched(5, *USUAL), ("write", 5, 9_000)))
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "Control loop"]
    assert [(row["severity"], row["summary"]) for row in rows] == [("warning", "Value written far outside its range")]


def test_a_protocol_that_was_not_found_costs_nothing() -> None:
    assert control_loop_of(Path("x.pcap"), {}).values == []
    assert [number_text(value) for value in (None, 5.0, 1234567, 0.5035400390625, 1.5185e35)] == ["-", "5", "1,234,567", "0.50354", "1.5185e+35"]
