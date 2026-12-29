"""Beckhoff ADS/AMS: requests with their answers, routes, and what a
TwinCAT device says about itself."""

from __future__ import annotations

import struct

import pytest

from pcapper.ads import analyze_ads, credentials, parse_udp
from pcapper.ot_extra import BY_STEP
from pcapper.reporting import render_ot_extra_summary
from tests.ot_talk import CLIENT, DEVICE, asked, done, save, tcp, told, udp

PC, PLC = bytes([10, 0, 0, 5, 1, 1]), bytes([5, 1, 2, 3, 1, 1])
INFO, READ, WRITE, STATE, CONTROL, NOTIFY, NOTIFICATION, READWRITE = 1, 2, 3, 4, 5, 6, 8, 9
RUNTIME, SYSTEM = 801, 10000


def _ams(command: int, data: bytes, invoke: int = 1, port: int = RUNTIME, answers: bool = False, error: int = 0) -> bytes:
    ends = (PC + struct.pack("<H", 32800), PLC + struct.pack("<H", port))
    header = b"".join(ends if answers else ends[::-1]) + struct.pack("<HHIII", command, 5 if answers else 4, len(data), error, invoke)
    return b"\0\0" + struct.pack("<I", len(header) + len(data)) + header + data


def _ask(command: int, data: bytes = b"", invoke: int = 1, port: int = RUNTIME) -> tuple[str, bytes]:
    return "c", _ams(command, data, invoke, port)


def _say(command: int, data: bytes = b"\0\0\0\0", invoke: int = 1, port: int = RUNTIME, error: int = 0) -> tuple[str, bytes]:
    return "d", _ams(command, data, invoke, port, answers=True, error=error)


def _write(group: int, offset: int, value: bytes) -> bytes:
    return struct.pack("<III", group, offset, len(value)) + value


def _readwrite(group: int, offset: int, content: bytes, expect: int = 4) -> bytes:
    return struct.pack("<IIII", group, offset, expect, len(content)) + content


def _tagged(service: int, tags: list[tuple[int, bytes]], sender: bytes = PC) -> bytes:
    return (b"\x03\x66\x14\x71" + b"\0" * 4 + struct.pack("<I", service) + sender + struct.pack("<HI", 10000, len(tags))
            + b"".join(struct.pack("<HH", number, len(value)) + value for number, value in tags))


ROUTE = _tagged(6, [(12, b"EWS-7\0"), (7, PC), (13, b"operator\0"), (2, b"made-up\0"), (5, b"10.0.0.5\0")])


def _route_answer(code: int) -> bytes:
    return _tagged(0x80000006, [(1, struct.pack("<I", code))], PLC)


def _analyze(tmp_path, *conversations, name="talk.pcap"):
    return analyze_ads(save(tmp_path, *conversations, name=name), show_status=False)


@pytest.mark.parametrize("answer, grade, title, outcome", [
    (_route_answer(0), "HIGH", "Route added to a TwinCAT device", "accepted"),
    (_route_answer(0x704), "MEDIUM", "Route added to a TwinCAT device refused", "refused (logon refused)"),
    (None, "HIGH", "Route added to a TwinCAT device", "no answer captured"),
])
def test_a_route_is_told_with_its_answer(tmp_path, answer, grade, title, outcome) -> None:
    said = [("c", ROUTE)] + ([("d", answer)] if answer else [])
    found = _analyze(tmp_path, udp(48899, said, sport=48899))
    assert told(found) == [(grade, title, CLIENT, DEVICE)]
    assert done(found) == [("Route added", "EWS-7 at 10.0.0.5, logon of 'operator' in clear", outcome)]
    assert "made-up" not in found.anomalies[0].description, "the password belongs to --creds"
    assert found.anomalies[0].attack == ("" if "refused" in title else "T0859")


def test_a_route_carries_a_logon_for_creds() -> None:
    assert credentials(ROUTE) == [("ADS AddRoute Credential", "operator", "made-up", "user 'operator' password 'made-up'")]
    assert credentials(_route_answer(0)) == [] and credentials(b"\0" * 60) == []


def test_a_device_found_by_the_search_is_named(tmp_path) -> None:
    system = struct.pack("<IIIII", 276, 6, 0, 0, 3) + b"\0" * 256
    answer = _tagged(0x80000001, [(5, b"CX-1\0"), (4, system), (3, bytes([2, 11]) + struct.pack("<H", 2228))], PLC)
    assert parse_udp(answer) == ("Discovery", True, {
        "AMS NetId": "5.1.2.3.1.1", "host/address": "CX-1", "OS info": "Windows CE 6.0", "TwinCAT version": "2.11.2228"})
    found = _analyze(tmp_path, udp(48899, [("c", _tagged(1, [])), ("d", answer)], sport=48899))
    assert [(row.kind, row.detail, row.src) for row in found.artifacts] == [
        ("device", "CX-1: TwinCAT 2.11.2228, Windows CE 6.0, NetId 5.1.2.3.1.1", DEVICE)]
    assert asked(found) == {"Discovery": ("read", 1, 0, 0)} and not found.anomalies


@pytest.mark.parametrize("state, port, title, attack, what, detail", [
    (6, RUNTIME, "Controller stopped over ADS", "T0858", "Controller stopped", "PLC runtime 1: STOP"),
    (5, 851, "Controller started over ADS", "T0858", "Controller started", "PLC runtime 1: RUN"),
    (16, SYSTEM, "Controller mode changed over ADS", "T0858", "Mode changed", "TwinCAT system: RECONFIG"),
    (12, SYSTEM, "Controller shut down over ADS", "T0816", "Controller shut down", "TwinCAT system: SHUTDOWN"),
])
def test_a_mode_change_names_the_state_and_what_it_goes_to(tmp_path, state, port, title, attack, what, detail) -> None:
    found = _analyze(tmp_path, tcp(48898, [_ask(CONTROL, struct.pack("<HHI", state, 0, 0), port=port), _say(CONTROL, port=port)]))
    assert told(found) == [("HIGH", title, CLIENT, DEVICE)] and found.anomalies[0].attack == attack
    assert done(found) == [(what, detail, "accepted")]


def test_a_write_names_the_variable_its_handle_stands_for(tmp_path) -> None:
    found = _analyze(tmp_path, tcp(48898, [
        _ask(READWRITE, _readwrite(0xF003, 0, b"MAIN.setpoint\0"), 1), _say(READWRITE, struct.pack("<III", 0, 4, 0x1234), 1),
        _ask(WRITE, _write(0xF005, 0x1234, struct.pack("<H", 80)), 2), _say(WRITE, invoke=2),
        _ask(WRITE, _write(0x4020, 7, b"\x01"), 3), _say(WRITE, struct.pack("<I", 0x704), 3)]))
    assert done(found) == [("Values written", "MAIN.setpoint: 80, %MB7: 1", "1 accepted, 1 refused (reading or writing not permitted)")]
    assert told(found) == [("MEDIUM", "Values written over ADS", CLIENT, DEVICE)]
    assert found.targets == {f"{DEVICE} MAIN.setpoint": 1, f"{DEVICE} %MB7": 1}
    assert asked(found)["Write, value by symbol handle"] == ("write", 1, 0, 0)


def test_outputs_written_past_the_program_are_graded_higher(tmp_path) -> None:
    found = _analyze(tmp_path, tcp(48898, [_ask(WRITE, _write(0xF031, 17, b"\x01")), _say(WRITE)]))
    assert told(found) == [("HIGH", "Inputs or outputs written over ADS", CLIENT, DEVICE)]
    assert done(found) == [("I/O written", "%QX2.1: 1", "accepted")]


def test_several_writes_in_one_request_have_a_result_each(tmp_path) -> None:
    entries = struct.pack("<III", 0x4020, 0, 2) + struct.pack("<III", 0x4020, 2, 2) + struct.pack("<HH", 5, 6)
    answer = struct.pack("<IIII", 0, 8, 0, 0x703)
    found = _analyze(tmp_path, tcp(48898, [_ask(READWRITE, _readwrite(0xF081, 2, entries, 8)), _say(READWRITE, answer)]))
    assert done(found) == [("Values written", "%MB0: 5, %MB2: 6", "1 accepted, 1 refused (no such index offset)")]


def test_files_and_programs_of_the_system_service(tmp_path) -> None:
    start = struct.pack("<III", 7, 0, 0) + b"cmd.exe\0\0\0"
    found = _analyze(tmp_path, tcp(48898, [
        _ask(READWRITE, _readwrite(120, 2, b"C:\\Boot\\a.wbp\0"), 1, SYSTEM), _say(READWRITE, struct.pack("<III", 0, 4, 9), 1, SYSTEM),
        _ask(READWRITE, _readwrite(123, 9, b"\0" * 40), 2, SYSTEM), _say(READWRITE, invoke=2, port=SYSTEM),
        _ask(READWRITE, _readwrite(131, 0, b"C:\\old.log\0"), 3, SYSTEM), _say(READWRITE, struct.pack("<I", 2), 3, SYSTEM),
        _ask(WRITE, _write(500, 0, start), 4, SYSTEM), _say(WRITE, invoke=4, port=SYSTEM)]))
    assert done(found) == [("File written", "C:\\Boot\\a.wbp", "accepted"), ("File deleted", "C:\\old.log", "refused (not found)"),
                           ("Program started", "cmd.exe", "accepted")]
    assert {(row.severity, row.title, row.attack) for row in found.anomalies} == {
        ("HIGH", "File written over ADS", "T0867"), ("MEDIUM", "File deleted over ADS refused", ""), ("HIGH", "Program started over ADS", "T0871")}


def test_reading_changes_nothing(tmp_path) -> None:
    info = struct.pack("<IBBH", 0, 3, 1, 4024) + b"Plc30 App".ljust(16, b"\0")
    found = _analyze(tmp_path, tcp(48898, [
        _ask(STATE, invoke=1), _say(STATE, struct.pack("<IHH", 0, 5, 0), 1), _ask(INFO, invoke=2), _say(INFO, info, 2),
        _ask(READ, struct.pack("<III", 0x4020, 0, 4), 3), _say(READ, struct.pack("<II", 0, 4) + b"\0" * 4, 3),
        _ask(READ, struct.pack("<III", 0x4020, 0, 4), 4), _say(READ, b"", 4, error=6),
        _ask(NOTIFY, struct.pack("<IIIIII", 0x4020, 0, 4, 4, 0, 0) + b"\0" * 16, 5), _say(NOTIFY, struct.pack("<II", 0, 1), 5),
        ("d", _ams(NOTIFICATION, b"\0" * 24, 0)), _ask(STATE, invoke=6)]))
    assert not found.anomalies and not found.actions
    assert asked(found) == {
        "Read, PLC memory (%M)": ("read", 2, 1, 0), "ReadState": ("read", 2, 0, 1), "ReadDeviceInfo": ("read", 1, 0, 0),
        "AddDeviceNotification, PLC memory (%M)": ("read", 1, 0, 0)}
    assert [row.detail for row in found.artifacts] == ["Plc30 App 3.1.4024, AMS port 801"]
    assert found.commands["DeviceNotification"] == 1


def test_a_request_from_the_device_s_side_is_turned_round(tmp_path) -> None:
    """Both routers may ask over one connection, whoever opened it."""
    theirs = _ams(STATE, b"", 7)
    ours = _ams(STATE, struct.pack("<IHH", 0, 5, 0), 7, answers=True)
    found = _analyze(tmp_path, tcp(48898, [("d", theirs), ("c", ours)]))
    assert asked(found) == {"ReadState": ("read", 1, 0, 0)}
    assert dict(found.operations[0].flows) == {f"{DEVICE} -> {CLIENT}": 1}


def test_messages_split_over_segments(tmp_path) -> None:
    whole = _ams(WRITE, _write(0x4020, 0, b"\x05\0")) + _ams(STATE, b"", 2)
    found = _analyze(tmp_path, tcp(48898, [("c", whole[:20]), ("c", whole[20:60]), ("c", whole[60:]), _say(WRITE), _say(STATE, b"\0" * 8, 2)]))
    assert asked(found) == {"Write, PLC memory (%M)": ("write", 1, 0, 0), "ReadState": ("read", 1, 0, 0)}


def test_something_else_on_the_port(tmp_path) -> None:
    talk = [("c", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]
    found = _analyze(tmp_path, tcp(48898, talk))
    assert told(found) == [("MEDIUM", "Something other than ADS/AMS on port 48898", CLIENT, DEVICE)]


def test_the_report(tmp_path) -> None:
    found = _analyze(tmp_path, tcp(48898, [_ask(WRITE, _write(0x4020, 0, b"\x05")), _say(WRITE)]))
    text = render_ot_extra_summary(BY_STEP["ads"], found)
    assert "1 request" in text and "1 that changes something" in text and "Values written" in text
