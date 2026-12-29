"""Schneider's UMAS: requests with their answers, what changed in the
controller, and what stays plain Modbus."""

from __future__ import annotations

import struct

import pytest

from ot_talk import CLIENT, DEVICE, OTHER, asked, done, save, tcp, told, umas
from pcapper import port_overrides
from pcapper.modbus import analyze_modbus
from pcapper.modicon import analyze_modicon
from pcapper.ot_commands import analyze_ot_commands
from pcapper.reporting import render_modbus_summary, render_modicon_summary
from pcapper.threats import analyze_threats

DONE, FAILED = 0xFE, 0xFD


def _analyze(folder, *said, name="talk.pcap", **how):
    return analyze_modicon(save(folder, tcp(502, said, **how), name=name), show_status=False)


def _pair(function, data=b"", answer=b"", number=1, status=DONE):
    return [("c", umas(function, data, number=number)), ("d", umas(status, answer, number=number))]


def _block(number, content, first=b"\0\1"):
    return first + struct.pack("<HH", number, len(content)) + content


def test_a_program_written_into_the_controller(tmp_path) -> None:
    said = [*_pair(0x30, b"\0\1"), *_pair(0x31, _block(1, b"A" * 64), number=2), *_pair(0x31, _block(2, b"B" * 200), number=3),
            *_pair(0x32, b"\0\1\2\0", number=4)]
    found = _analyze(tmp_path, *said)
    (row,) = found.anomalies
    assert (row.severity, row.title, row.attack, row.src, row.dst) == ("HIGH", "Program downloaded over UMAS", "T0843", CLIENT, DEVICE)
    assert row.description == "2 blocks, 264 bytes; accepted"
    assert done(found) == [("Program downloaded", "2 blocks, 264 bytes", "accepted")]
    assert asked(found) == {"Begin download": ("control", 1, 0, 0), "Download block": ("control", 2, 0, 0), "End download": ("control", 1, 0, 0)}


def test_a_program_read_out_changes_nothing(tmp_path) -> None:
    """Schneider calls this direction a download; ATT&CK an upload. The first
    block is asked for twice."""
    def block(number, content, last=0):
        return _pair(0x34, b"\0\1" + struct.pack("<H", number), bytes((last, 0)) + struct.pack("<H", len(content)) + content, number=number + 10)

    said = [*_pair(0x03, b"\0", bytes(38) + b"\x05PlantX\0"), *_pair(0x33, b"\0\1\xfb\0", number=2),
            *block(1, b"APX" + bytes(61)), *block(1, b"APX" + bytes(61)), *block(2, b"PK" + bytes(98), 1), *_pair(0x35, b"\0\1\2\0", number=9)]
    found = _analyze(tmp_path, *said)
    assert told(found) == [("MEDIUM", "Program uploaded over UMAS", CLIENT, DEVICE)] and found.anomalies[0].attack == "T0845"
    assert found.anomalies[0].description == '"Plant", 2 blocks, 164 bytes; accepted'
    assert done(found) == [] and {kind for kind, *_counts in asked(found).values()} == {"read"}


def test_a_transfer_that_breaks_off(tmp_path) -> None:
    found = _analyze(tmp_path, *_pair(0x30, b"\0\1"), *_pair(0x31, _block(1, b"A" * 64), number=2))
    assert found.anomalies[0].description == "1 block, 64 bytes, not complete; accepted"


def test_a_download_the_controller_refuses(tmp_path) -> None:
    held = bytes.fromhex("818080511200040000 00")
    found = _analyze(tmp_path, *_pair(0x30, b"\0\1", held, status=FAILED))
    (row,) = found.anomalies
    assert (row.severity, row.title, row.attack) == ("MEDIUM", "Program downloaded over UMAS refused", "")
    assert row.description == "refused (reserved by another station)"
    assert asked(found) == {"Begin download": ("control", 1, 1, 0)}


def test_stop_and_start_are_one_finding(tmp_path) -> None:
    found = _analyze(tmp_path, *_pair(0x41, b"\xff\0"), *_pair(0x40, b"\xff\0", number=2))
    (row,) = found.anomalies
    assert (row.severity, row.title, row.attack) == ("HIGH", "Controller stopped and started over UMAS", "T0858")
    assert row.description == "stopped for 2.0 s; accepted"
    assert done(found) == [("Controller stopped", "", "accepted"), ("Controller started", "", "accepted")]


@pytest.mark.parametrize("function, data, severity, title, attack, detail", [
    (0x25, bytes.fromhex("0100030100000002002323 5632"), "MEDIUM", "Values written over UMAS", "T0836", "holding registers 1-2: 0x2323 0x5632"),
    (0x25, bytes.fromhex("0100020700000001 0001"), "MEDIUM", "Values written over UMAS", "T0836", "coil 7: 0x01"),
    (0x23, bytes.fromhex("aabbccdd 01 02 2b00 5000 00000001"), "MEDIUM", "Values written over UMAS", "T0836", "system words offset 80"),
    (0x23, bytes.fromhex("aabbccdd 03 02 1700 0400 00000001"), "MEDIUM", "Values written over UMAS", "T0836", "block 0x17 offset 4 and 2 more"),
    (0x21, bytes(20), "MEDIUM", "Memory written over UMAS", "T0836", "20 bytes"),
    (0x71, bytes(6), "HIGH", "Inputs or outputs written over UMAS", "T0835", "6 bytes"),
])
def test_writes_name_their_place(tmp_path, function, data, severity, title, attack, detail) -> None:
    found = _analyze(tmp_path, *_pair(function, data))
    (row,) = found.anomalies
    assert (row.severity, row.title, row.attack, row.description) == (severity, title, attack, f"{detail}; accepted")
    assert found.targets == {f"{DEVICE} {detail.partition(': ')[0]}": 1}


@pytest.mark.parametrize("first, expected", [
    (1, [("MEDIUM", "Program copied to card over UMAS", "T0889")]),
    (2, [("HIGH", "Program restored from card over UMAS", "T0889")]),
    (3, []),
    (4, [("HIGH", "Program on card deleted over UMAS", "T0809")]),
])
def test_the_program_on_the_memory_card(tmp_path, first, expected) -> None:
    found = _analyze(tmp_path, *_pair(0x36, bytes((first, 0, 0))))
    assert [(row.severity, row.title, row.attack) for row in found.anomalies] == expected


def test_what_a_controller_says_about_itself(tmp_path) -> None:
    name = b"BMX P34 2020"
    identity = bytes(8) + b"\x70\x02" + bytes(12) + bytes((len(name),)) + name + b"\0"
    found = _analyze(tmp_path, *_pair(0x02, b"", identity), *_pair(0x03, b"\0", bytes(38) + b"\x04Pump", number=2))
    assert [(row.src, row.detail) for row in found.artifacts] == [(DEVICE, 'BMX P34 2020, firmware 2.70, project "Pump"')]
    assert not found.anomalies


def test_a_reservation_is_listed_with_its_holder(tmp_path) -> None:
    said = [*_pair(0x10, b"\1\2\3\4\6ENG-01", b"\x5b"), *_pair(0x12, number=2), *_pair(0x11, number=3)]
    found = _analyze(tmp_path, *said)
    assert not found.anomalies
    assert done(found) == [("Controller reserved", 'by "ENG-01"', "accepted"), ("Reservation released", "", "accepted")]
    assert {kind for kind, *_counts in asked(found).values()} == {"setup"}


def test_what_a_request_does_is_said_only_when_known(tmp_path) -> None:
    """Monitoring can write, too: only the short form is sure to read."""
    said = [*_pair(0x50, bytes.fromhex("1500010b")), *_pair(0x50, bytes.fromhex("150003010100000d00030100000c001501002a003f000000"), number=2),
            *_pair(0x5C, b"\1", number=3), *_pair(0x58, b"\3\1\0", number=4)]
    found = _analyze(tmp_path, *said)
    assert {name: kind for name, (kind, *_counts) in asked(found).items()} == {
        "Read monitored variables": "read", "Monitor variables": "other", "Function 0x5C": "other", "Acknowledge diagnostic error": "control"}
    assert "2 whose effect is not known" in render_modicon_summary(found)


def test_plain_modbus_on_the_same_connection_does_not_count(tmp_path) -> None:
    plain = umas(0, bytes((0, 0, 0, 2)), number=7, modbus=3)
    told_back = umas(0, bytes((4, 0, 1, 0, 2)), number=7, modbus=3)
    found = _analyze(tmp_path, *_pair(0x02), ("c", plain), ("d", told_back))
    assert found.protocol_packets == 2 and [flow.packets for flow in found.flows] == [2]
    assert _analyze(tmp_path, ("c", plain), ("d", told_back), name="plain.pcap").protocol_packets == 0


def test_a_probe_of_function_90_is_no_umas(tmp_path) -> None:
    """A scan of the functions of Modbus asks for 90, too, and is refused."""
    refused = umas(0, b"\1", modbus=0xDA)
    probes = [umas(0, b"", modbus=0x5A)[:7] + b"\x5a", umas(0, bytes(3))]
    for index, probe in enumerate(probes):
        probe = probe[:4] + (len(probe) - 6).to_bytes(2, "big") + probe[6:]
        path = save(tmp_path, tcp(502, [("c", probe), ("d", refused)]), name=f"{index}.pcap")
        assert analyze_modicon(path, show_status=False).protocol_packets == 0
        assert analyze_modbus(path, show_status=False).refused_count == 1


def test_a_device_without_umas_refuses_it(tmp_path) -> None:
    said = []
    for number, function in enumerate((1, 2, 3, 4, 6, 0x20, 0x22, 0x24, 0x39), 1):
        said += [("c", umas(function, b"\0", number=number)), ("d", umas(0, b"\1", number=number, modbus=0xDA))]
    found = _analyze(tmp_path, *said)
    assert told(found) == [("MEDIUM", "UMAS commands tried in vain", CLIENT, DEVICE)]
    assert sum(row.refused_count for row in found.operations) == 9 and found.protocol_packets == 18


def test_messages_over_segments(tmp_path) -> None:
    """A UMAS message may be longer than Modbus allows, and need not begin
    where a segment does."""
    whole = umas(0x31, _block(1, b"A" * 900))
    plain = umas(0, bytes((0, 0, 0, 2)), number=7, modbus=3)
    found = _analyze(tmp_path, ("c", plain + whole[:300]), ("c", whole[300:600]), ("c", whole[600:]), ("d", umas(DONE)))
    assert asked(found) == {"Download block": ("control", 1, 0, 0)} and found.protocol_packets == 4


def test_only_an_answer_was_captured(tmp_path) -> None:
    found = _analyze(tmp_path, ("d", umas(DONE, bytes(4))))
    assert found.commands == {"Answer": 1} and not found.operations and not found.anomalies


def test_damaged_messages_are_not_read(tmp_path) -> None:
    whole = umas(0x41, b"\xff\0")
    for index, said in enumerate((whole[:-1], whole[:4] + b"\0\1" + whole[6:], whole[:2] + b"\0\1" + whole[4:])):
        assert not _analyze(tmp_path, ("c", said), name=f"{index}.pcap").operations


def test_modbus_and_umas_tell_each_thing_once(tmp_path) -> None:
    """--modbus tells about the connection, --modicon what UMAS did on it."""
    path = save(tmp_path, tcp(502, _pair(0x41, b"\xff\0"), device="93.184.216.34"))
    ours = analyze_modicon(path, show_status=False)
    assert {(row.title, row.told_by) for row in ours.anomalies} == {
        ("Controller stopped over UMAS", ""), ("Modicon UMAS exposure to a public IP", "Modbus")}
    titles = [row["summary"] for row in analyze_threats(path, show_status=False).detections]
    assert titles.count("Controller stopped over UMAS") == 1 and "Modicon UMAS exposure to a public IP" not in titles
    assert titles.count("Modbus exposure to a public IP") == 1
    commands = analyze_ot_commands(path, show_status=False).commands
    assert [(row.protocol, row.name, row.request_count) for row in commands] == [("Modicon UMAS", "Stop PLC", 1)]
    text = render_modbus_summary(analyze_modbus(path, show_status=False))
    assert "1 whose effect is not known" in text and "--modicon" in text


def test_modbus_on_a_port_of_its_own_is_searched_for_umas(tmp_path) -> None:
    path = save(tmp_path, tcp(5020, _pair(0x41, b"\xff\0")))
    try:
        for transport, port, steps in port_overrides.parse_decode_as("tcp/5020=modbus"):
            for step in steps:
                port_overrides.register(transport, port, step, scope=path)
        assert told(analyze_modicon(path, show_status=False)) == [("HIGH", "Controller stopped over UMAS", CLIENT, DEVICE)]
    finally:
        port_overrides.clear()


def test_two_stations_and_the_report(tmp_path) -> None:
    path = save(tmp_path, tcp(502, _pair(0x40, b"\xff\0")), tcp(502, _pair(0x02), client=OTHER, sport=41_000, at=1_600_000_100.0))
    text = render_modicon_summary(analyze_modicon(path, show_status=False))
    assert "MODICON UMAS" in text and "2 clients -> 1 device" in text and "1 that changes something" in text
    assert "Controller started over UMAS" in text and "Read PLC identity" in text
    assert "no Modicon UMAS traffic" in render_modicon_summary(_analyze(tmp_path, ("c", b"GET / HTTP/1.1\r\n\r\n"), name="web.pcap"))
