"""--iec104: what a control center commanded at which points, and whether the
stations confirmed it."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, T0, asked, done, iec104, save, tcp, told

from pcapper.iec104 import analyze_iec104
from pcapper.reporting import render_iec104_summary
from pcapper.threats import analyze_threats

ON, OFF, ARM = b"\1", b"\0", b"\x81"
START, STARTED, CONFIRM = b"\x68\x04\x07\0\0\0", b"\x68\x04\x0b\0\0\0", b"\x68\x04\x01\0\x02\0"
ACTIVATE, CONFIRMED, REFUSED, CANCEL, CANCELLED, ENDED = 6, 7, 0x47, 8, 9, 10
NO_STATION, NO_POINT = 46, 47


def _read(folder, *said, name: str = "talk.pcap"):
    return analyze_iec104(save(folder, tcp(2404, said), name=name), show_status=False)


def _ordered(kind: int, *points, answer: int = CONFIRMED, station: int = 3) -> tuple:
    return ("c", iec104(kind, ACTIVATE, *points, station=station)), ("d", iec104(kind, answer, *points, station=station))


def test_a_command_with_its_confirmation(tmp_path) -> None:
    analysis = _read(tmp_path, *_ordered(45, (7, ON)), ("d", iec104(45, ENDED, (7, ON))))
    assert done(analysis) == [("Point switched", "station 3 point 7: ON", "accepted")]
    assert told(analysis) == [("MEDIUM", "Points switched over IEC-104", CLIENT, DEVICE)]
    assert asked(analysis) == {"Single command": ("control", 1, 0, 0)}  # neither the confirmation nor the end is a command
    assert analysis.targets == {f"{DEVICE} station 3 point 7": 1}


def test_double_commands_know_four_values(tmp_path) -> None:
    analysis = _read(tmp_path, *[part for value in range(4) for part in _ordered(46, (8, bytes((value,))))])
    assert sorted(done(analysis)) == [
        ("Point switched", "station 3 point 8: OFF", "accepted"), ("Point switched", "station 3 point 8: ON", "accepted"),
        ("Point switched", "station 3 point 8: neither ON nor OFF", "2 accepted")]


def test_a_command_that_the_station_refuses(tmp_path) -> None:
    analysis = _read(tmp_path, *_ordered(45, (7, ON), answer=REFUSED))
    assert done(analysis) == [("Point switched", "station 3 point 7: ON", "refused (negative confirmation)")]
    assert told(analysis) == [("LOW", "Points switched over IEC-104 refused", CLIENT, DEVICE)] and not analysis.anomalies[0].attack


def test_a_select_changes_nothing(tmp_path) -> None:
    armed = _read(tmp_path, *_ordered(45, (7, ARM)))
    assert told(armed) == [("LOW", "Points armed, not switched, over IEC-104", CLIENT, DEVICE)]
    assert asked(armed) == {"Single command, select": ("setup", 1, 0, 0)}
    switched = _read(tmp_path, *_ordered(45, (7, ARM)), *_ordered(45, (7, ON)), name="switched.pcap")
    assert done(switched) == [("Point switched", "station 3 point 7: ON", "accepted")] and len(switched.anomalies) == 1
    cancelled = _read(tmp_path, ("c", iec104(45, CANCEL, (7, ARM))), ("d", iec104(45, CANCELLED, (7, ARM))), name="cancelled.pcap")
    assert not cancelled.actions and not cancelled.anomalies


def test_the_same_with_a_time_tag(tmp_path) -> None:
    assert done(_read(tmp_path, *_ordered(58, (7, ON + bytes(7))))) == [("Point switched", "station 3 point 7: ON", "accepted")]


def test_several_commands_before_the_first_answer(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", iec104(45, ACTIVATE, (7, ON)) + iec104(45, ACTIVATE, (8, OFF))),
                     ("d", iec104(45, REFUSED, (8, OFF)) + iec104(45, CONFIRMED, (7, ON))))
    assert sorted(done(analysis)) == [("Point switched", "station 3 point 7: ON", "accepted"),
                                      ("Point switched", "station 3 point 8: OFF", "refused (negative confirmation)")]


def test_a_frame_over_two_segments(tmp_path) -> None:
    frame = iec104(45, ACTIVATE, (7, ON))
    analysis = _read(tmp_path, ("c", frame[:5]), ("c", frame[5:]), ("d", iec104(45, CONFIRMED, (7, ON))))
    assert done(analysis) == [("Point switched", "station 3 point 7: ON", "accepted")]


def test_points_that_the_frame_does_not_hold_are_not_made_up(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", iec104(45, ACTIVATE, (7, ON), count=3)))
    assert done(analysis) == [("Points switched", "station 3", "no answer captured")] or done(analysis) == [
        ("Point switched", "station 3", "no answer captured")]


def test_clock_and_restart_go_to_the_station(tmp_path) -> None:
    analysis = _read(tmp_path, *_ordered(103, (0, bytes(7))), *_ordered(105, (0, b"\1")))
    assert done(analysis) == [("Clock set", "station 3", "accepted"), ("Station restarted", "station 3: general reset", "accepted")]
    assert sorted(told(analysis)) == [("HIGH", "Station restarted over IEC-104", CLIENT, DEVICE), ("LOW", "Station clock set over IEC-104", CLIENT, DEVICE)]


def test_asking_for_values_changes_nothing(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", START), ("d", STARTED), *_ordered(100, (0, b"\x14")), ("d", iec104(1, 20, (1, ON), (2, OFF))), ("c", CONFIRM))
    assert asked(analysis) == {"Interrogation": ("read", 1, 0, 0)} and not analysis.actions and not analysis.anomalies


def test_points_and_stations_tried_in_vain(tmp_path) -> None:
    points = _read(tmp_path, *[part for n in range(12) for part in _ordered(45, (n, ON), answer=NO_POINT)])
    assert ("MEDIUM", "IEC-104 points tried in vain", CLIENT, DEVICE) in told(points)
    stations = _read(tmp_path, *[part for n in range(12) for part in _ordered(100, (0, b"\x14"), answer=NO_STATION, station=n + 1)], name="stations.pcap")
    assert told(stations) == [("MEDIUM", "IEC-104 stations tried in vain", CLIENT, DEVICE)] and stations.anomalies[0].attack == "T0846"


def test_more_points_than_an_operator_switches(tmp_path) -> None:
    analysis = _read(tmp_path, *[part for n in range(25) for part in _ordered(45, (n, ON))])
    assert told(analysis) == [("HIGH", "Many points switched over IEC-104", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0831"


def test_garbage_and_wrong_lengths(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", b"\x68\x01" + bytes(3)), ("d", b"hello"))
    assert not analysis.operations and not analysis.actions


def test_the_report_and_the_threats(tmp_path) -> None:
    path = save(tmp_path, tcp(2404, _ordered(45, (7, ON))))
    text = render_iec104_summary(analyze_iec104(path, show_status=False))
    for piece in ("IEC-104", "Points switched over IEC-104", "Point switched", "station 3 point 7: ON", "--ot-commands"):
        assert piece in text
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections if row["source"] == "IEC-104"] == ["Points switched over IEC-104"]


def _switched(count: int, every: float = 1.0, value: bytes = OFF, first: int = 1258, at: float = T0) -> list:
    """One point after the other, each once, as Industroyer2 did it."""
    packets = []
    for number in range(count):
        packets += tcp(2404, _ordered(46, (first + number, value)), at=at + number * every, opened=False, first=1_000 + 100 * number)
    return packets


@pytest.mark.parametrize("count, every, title", [
    (8, 4.0, "Points switched one after another over IEC-104"), (16, 3.8, "Points switched one after another over IEC-104"),
    (7, 4.0, "Points switched over IEC-104"), (16, 8.0, "Points switched over IEC-104"), (20, 8.0, "Many points switched over IEC-104"),
])
def test_points_at_the_pace_of_a_program(tmp_path, count, every, title) -> None:
    analysis = analyze_iec104(save(tmp_path, _switched(count, every)), show_status=False)
    (finding,) = analysis.anomalies
    assert finding.title == title and finding.attack == {True: "T0806", False: finding.attack}["one after" in title]
    assert finding.severity == ("MEDIUM" if title == "Points switched over IEC-104" else "HIGH")


def test_what_is_no_such_row(tmp_path) -> None:
    here_and_there = [part for number in range(12) for part in _switched(1, value=ON if number % 2 else OFF, first=50 + number, at=T0 + 4 * number)]
    again = [part for number in range(12) for part in _switched(1, first=50 + number % 4, at=T0 + 4 * number)]
    for number, packets in enumerate((here_and_there, again)):
        analysis = analyze_iec104(save(tmp_path, packets, name=f"{number}.pcap"), show_status=False)
        assert [row.title for row in analysis.anomalies] == ["Points switched over IEC-104"]
