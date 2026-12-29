"""PROFINET: what is set at the devices by DCP and by RPC, what they answer,
their cyclic data and alarms. The layouts were checked with Wireshark: it reads
every message built here as it is meant."""

from __future__ import annotations

import pytest
from ot_talk import (
    CLIENT,
    CLIENT_MAC,
    DEVICE,
    DEVICE_MAC,
    OTHER_MAC,
    T0,
    asked,
    dcp,
    done,
    ether,
    pn_alarm,
    pn_block,
    pn_call,
    pn_connect,
    pn_connected,
    pn_control,
    pn_cyclic,
    pn_end,
    pn_record,
    save,
    tcp,
    told,
    udp,
)

from pcapper import profinet_wire as wire
from pcapper.profinet import analyze_profinet
from pcapper.reporting import render_profinet_summary

PN = 0x8892
NETWORK = "Network settings changed over PROFINET"
ADDRESS = bytes((10, 0, 0, 9, 255, 255, 255, 0, 10, 0, 0, 1))
OK = b"\0"


def _set(option: int, suboption: int, value: bytes, number: int = 1) -> tuple[str, bytes]:
    return "c", dcp(4, (option, suboption, value), number=number)


def _result(option: int, suboption: int, code: bytes = OK, number: int = 1) -> tuple[str, bytes]:
    return "d", dcp(4, (5, 4, bytes((option, suboption)) + code), answer=True, number=number)


def _analyze(folder, *conversations):
    return analyze_profinet(save(folder, *conversations), show_status=False)


def _devices(analysis) -> dict[str, str]:
    return {item.src: item.detail for item in analysis.artifacts if item.kind == "device"}


# ---- DCP ----


def test_a_new_name_with_the_answer_of_the_device(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [
        _set(2, 2, b"\0\1pump-7"), _result(2, 2),
        _set(2, 2, b"\0\1x", 2), _result(2, 2, b"\x07", 2),
        _set(2, 2, b"\0\1y", 3),
    ]))
    assert done(analysis) == [
        ("Network settings changed", 'name: "pump-7", name: "x", name: "y"', "1 accepted, 1 refused (not possible by security reasons), 1 unanswered")]
    assert told(analysis) == [("HIGH", NETWORK, CLIENT_MAC, DEVICE_MAC)] and analysis.anomalies[0].attack == "T0836"
    assert asked(analysis) == {"Set": ("write", 3, 1, 1)}


@pytest.mark.parametrize("kept, grade, action, detail", [
    (1, "HIGH", "Network settings changed", "IP address: 10.0.0.9/24, gateway 10.0.0.1"),
    (0, "MEDIUM", "Address assigned", "IP address: 10.0.0.9/24, gateway 10.0.0.1 (until it is switched off)"),
])
def test_a_new_address(tmp_path, kept, grade, action, detail) -> None:
    analysis = _analyze(tmp_path, ether(PN, [_set(1, 2, bytes((0, kept)) + ADDRESS), _result(1, 2)]))
    assert told(analysis) == [(grade, NETWORK, CLIENT_MAC, DEVICE_MAC)] and done(analysis) == [(action, detail, "accepted")]


def test_a_controller_that_gives_its_device_the_address_only_connects(tmp_path) -> None:
    analysis = _analyze(
        tmp_path, ether(PN, [_set(1, 2, b"\0\0" + ADDRESS), _result(1, 2)]), udp(34964, [("c", pn_connect()), ("d", pn_connected())], at=T0 + 5))
    assert not told(analysis) and not done(analysis)
    assert asked(analysis) == {"Assign address": ("setup", 1, 0, 0), "Connect": ("setup", 1, 0, 0)}


@pytest.mark.parametrize("block, grade, title, detail", [
    ((5, 6, b"\0\x10"), "CRITICAL", "Device reset to factory settings", "factory values"),
    ((5, 6, b"\0\x04"), "CRITICAL", "Device reset to factory settings", "communication parameters"),
    ((5, 5, b"\0\0"), "CRITICAL", "Device reset to factory settings", "factory values"),
    ((5, 6, b"\0\x02"), "HIGH", "Device settings reset over PROFINET", "application data"),
])
def test_a_reset_and_what_it_covers(tmp_path, block, grade, title, detail) -> None:
    analysis = _analyze(tmp_path, ether(PN, [("c", dcp(4, block)), _result(*block[:2])]))
    assert told(analysis) == [(grade, title, CLIENT_MAC, DEVICE_MAC)]
    assert [row[1:] for row in done(analysis)] == [(detail, "accepted")]
    assert asked(analysis) == {"Reset": ("control", 1, 0, 0)}


def test_a_refused_reset_is_one_grade_lower(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [("c", dcp(4, (5, 6, b"\0\x10"))), _result(5, 6, b"\5")]))
    assert told(analysis) == [("HIGH", "Device reset to factory settings refused", CLIENT_MAC, DEVICE_MAC)]
    assert analysis.anomalies[0].attack == "" and done(analysis)[0][2] == "refused (not possible by local reasons)"


def test_a_flashing_led_is_no_finding(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [("c", dcp(4, (5, 3, b"\0\0\1\0"))), _result(5, 3)]))
    assert not told(analysis) and done(analysis) == [("LED flashed", "", "accepted")]


def test_a_transaction_around_a_setting_is_not_told_apart(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [
        ("c", dcp(4, (5, 1, b"\0\0"), (2, 2, b"\0\1pump-7"), (5, 2, b"\0\0"))),
        ("d", dcp(4, (5, 4, b"\x02\x02\0"), (5, 4, b"\x05\x02\0"), answer=True)),
    ]))
    assert done(analysis) == [("Network settings changed", 'name: "pump-7"', "accepted")]


def test_a_block_of_odd_length_is_filled_up(tmp_path) -> None:
    """What stands behind a name of an odd number of letters."""
    analysis = _analyze(tmp_path, ether(PN, [
        ("*", dcp(5, (255, 255, b""))),
        ("d", dcp(5, (2, 2, b"\0\0abc"), (2, 1, b"\0\0ET200SP"), (2, 4, b"\0\0\1\0"), (2, 3, b"\0\0\0\x2a\3\x13"), (1, 2, b"\0\1" + ADDRESS), answer=True)),
    ]))
    assert _devices(analysis) == {
        DEVICE_MAC: '"abc", ET200SP, IO device, IP 10.0.0.9/24, gateway 10.0.0.1, vendor 0x002A, device 0x0313'}


def test_who_lists_all_devices(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [
        ("*", dcp(5, (255, 255, b""))), ("d", dcp(5, (2, 2, b"\0\0a1"), answer=True)), ("d", dcp(5, (2, 2, b"\0\0a1"), answer=True)),
    ]))
    assert told(analysis) == [("LOW", "PROFINET devices listed", CLIENT_MAC, "")]
    assert analysis.anomalies[0].description == "asked all to identify themselves; 1 answer captured"
    assert asked(analysis) == {"Identify": ("read", 1, 0, 0)}


def test_a_search_by_name_with_and_without_an_answer(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [
        ("*", dcp(5, (2, 2, b"here"), number=1)), ("d", dcp(5, (2, 2, b"\0\0here"), answer=True, number=1)),
        ("*", dcp(5, (2, 2, b"gone"), number=2)), ("*", dcp(5, (2, 2, b"gone"), number=3)),
    ]))
    assert told(analysis) == [("LOW", "PROFINET devices do not answer", CLIENT_MAC, "")]
    assert analysis.anomalies[0].description == "looked for by name: gone; no answer captured"
    assert dict(analysis.server_ips) == {DEVICE_MAC: 1}  # the group address is no device


def test_a_get_request_names_options_without_a_length(tmp_path) -> None:
    said = wire.read_dcp(b"\xfe\xfd\3\0\0\0\0\7\0\0\0\4\2\1\2\2")
    assert said is not None and [block.option for block in said.blocks] == [wire.TYPE, wire.NAME] and said.whole
    analysis = _analyze(tmp_path, ether(PN, [
        ("c", b"\xfe\xfd\3\0\0\0\0\7\0\0\0\4\2\1\2\2"), ("d", dcp(3, (2, 1, b"\0\0ET200SP"), answer=True, number=7))]))
    assert asked(analysis) == {"Get": ("read", 1, 0, 0)} and not told(analysis)


def test_a_message_that_ends_early_sets_nothing(tmp_path) -> None:
    whole = dcp(4, (2, 2, b"\0\1" + b"n" * 80))
    analysis = _analyze(tmp_path, ether(PN, [("c", whole[:60])]))
    assert analysis.commands == {"Damaged message": 1} and not told(analysis) and not done(analysis)


def test_only_the_declared_length_is_read() -> None:
    said = wire.read_dcp(b"\xfe\xfd\4\0\0\0\0\1\0\0\0\0" + b"\2\2\0\6\0\1PLC1")
    assert said is not None and said.blocks == [] and said.whole


def test_frames_with_a_priority_tag(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [_set(2, 2, b"\0\1pump-7"), _result(2, 2)], vlan=True))
    assert told(analysis) == [("HIGH", NETWORK, CLIENT_MAC, DEVICE_MAC)]


# ---- the calls ----


def test_a_connection_from_its_set_up_to_its_release(tmp_path) -> None:
    """The device answers in its own byte order and from a port of its own,
    to which the controller then goes on talking."""
    little = {"little": True}
    analysis = _analyze(
        tmp_path,
        udp(34964, [("c", pn_connect(0)), ("c", pn_connect(0)), ("d", pn_connected(0, **little))], answers_from=49161),
        udp(49161, [
            ("c", pn_call(3, pn_record(0x0008, 0x01F4, b"\1\3"), number=1)),
            ("d", pn_call(3, pn_record(0x8008, 0x01F4, length=2), number=1, answer=True, **little)),
            ("c", pn_control(0x0110, 2)), ("d", pn_control(0x8110, 2, **little)),
        ], at=T0 + 10),
        udp(34964, [("c", pn_control(0x0112, 0, to_device=False, **little)), ("d", pn_control(0x8112, 0, to_device=False))],
            client=DEVICE, device=CLIENT, sport=49162, at=T0 + 20),
        udp(49161, [("c", pn_control(0x0114, 3)), ("d", pn_control(0x8114, 3, **little))], at=T0 + 30),
    )
    assert asked(analysis) == {
        "Connect": ("setup", 1, 0, 0), "Start-up parameters": ("setup", 1, 0, 0), "End of parameters": ("setup", 1, 0, 0),
        "Application ready": ("setup", 1, 0, 0), "Release": ("setup", 1, 0, 0)}
    assert not told(analysis) and not done(analysis)
    (row,) = analysis.connections
    assert (row.client, row.device, row.name, row.role, row.attempt_count, row.refused_count) == (CLIENT, DEVICE, "plc-1", "IO controller", 1, 0)
    assert [(flow.client, flow.server, flow.port, flow.packets) for flow in analysis.flows] == [(CLIENT, DEVICE, 34964, 11)]
    assert _devices(analysis) == {
        CLIENT: f'"plc-1", IO controller, vendor 0x015A, device 0x0003, MAC {CLIENT_MAC}', DEVICE: f"vendor 0x015A, device 0x0003, MAC {DEVICE_MAC}"}


@pytest.mark.parametrize("little", [False, True])
def test_a_refused_connection_and_why(tmp_path, little) -> None:
    analysis = _analyze(tmp_path, udp(34964, [
        ("c", pn_connect(0)), ("d", pn_connected(0, refused=b"\xdb\x81\x01\x04", little=little)),
        ("c", pn_connect(1)), ("d", pn_connected(1, refused=b"\xdb\x81\x40\x04", little=little)), ("c", pn_connect(2)),
    ]))
    (row,) = analysis.connections
    assert (row.attempt_count, row.refused_count, row.unanswered_count) == (3, 2, 1)
    (operation,) = analysis.operations
    assert operation.refusals == {"faulty ARBlockReq": 1, "out of AR resources": 1}


def test_a_record_written_outside_the_start_up(tmp_path) -> None:
    write = pn_record(0x0008, wire.MULTIPLE, slot=0, subslot=0, length=152) + pn_record(0x0008, 0x01F4, b"\1\3", slot=2) + b"\0\0" + pn_record(
        0x0008, 0x802F, bytes(20), subslot=0x8001)
    results = pn_record(0x8008, wire.MULTIPLE, slot=0, subslot=0) + pn_record(0x8008, 0x01F4, slot=2) + pn_record(
        0x8008, 0x802F, subslot=0x8001, status=b"\xdf\x80\xb6\0")
    analysis = _analyze(tmp_path, udp(34964, [
        ("c", pn_connect(0, kind=6, name="eng")), ("d", pn_connected(0)), ("c", pn_call(3, write, number=1)), ("d", pn_call(3, results, number=1, answer=True)),
    ]))
    assert told(analysis) == [("MEDIUM", "Records written over PROFINET", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0836"
    assert done(analysis) == [(
        "Records written", "slot 2/1 index 0x01F4: 0x0103, slot 1/0x8001 index 0x802F (PDPortDataAdjust): 20 bytes",
        "1 accepted, 1 refused (access denied)")]
    assert analysis.targets == {f"{DEVICE} slot 2/1": 1, f"{DEVICE} slot 1/0x8001": 1}


def test_a_message_in_fragments(tmp_path) -> None:
    whole = pn_connect(0, name="plc-with-a-long-name")
    body = whole[80:]
    parts = [pn_call(0, body[at:at + 40], number=0, part=index, last=at + 40 >= len(body), raw=True) for index, at in enumerate(range(0, len(body), 40))]
    assert len(parts) == 3
    analysis = _analyze(tmp_path, udp(34964, [*(("c", part) for part in parts), ("d", pn_connected(0))]))
    assert [(row.name, row.unanswered_count) for row in analysis.connections] == [("plc-with-a-long-name", 0)]
    assert analysis.commands == {"Fragment": 2, "Connect": 1, "Connect (answer)": 1}


def test_what_a_device_says_it_is(tmp_path) -> None:
    """Its identification comes by IP, its name by Ethernet: one row."""
    record = pn_block(0x0020, b"\0\x2a" + b"6ES7 155-6AU01-0BN0".ljust(20) + b"S C-X4U421302009".ljust(16) + b"\0\5V\4\2\1" + bytes(14))
    analysis = _analyze(
        tmp_path,
        ether(PN, [("*", dcp(5, (255, 255, b""))), ("d", dcp(5, (2, 2, b"\0\0dev-1"), (1, 2, b"\0\1" + ADDRESS), answer=True))]),
        udp(34964, [
            ("c", pn_call(2, pn_record(0x0009, 0xAFF0, length=4096), number=1)), ("d", pn_call(2, pn_record(0x8009, 0xAFF0, record), number=1, answer=True)),
        ], at=T0 + 9))
    assert _devices(analysis) == {
        DEVICE: f'"dev-1", 6ES7 155-6AU01-0BN0, serial S C-X4U421302009, hardware 5, software V4.2.1, MAC {DEVICE_MAC}'}
    assert dict(analysis.server_ips) == {DEVICE: 3} and asked(analysis)["Read"] == ("read", 1, 0, 0)


def test_records_that_are_not_there(tmp_path) -> None:
    said = []
    for number in range(12):
        said += [("c", pn_call(2, pn_record(0x0009, 0x0100 + number, length=64), number=number)),
                 ("d", pn_call(2, b"", number=number, answer=True, status=b"\xde\x80\xb0\0"))]
    analysis = _analyze(tmp_path, udp(34964, said))
    assert ("MEDIUM", "PROFINET addresses tried in vain", CLIENT, DEVICE) in told(analysis)
    assert asked(analysis) == {"Read": ("read", 12, 12, 0)}


def test_a_status_without_a_name_is_shown_by_its_number() -> None:
    assert wire.status_text(b"\xde\x80\xb0\0") == "invalid index" and wire.status_text(bytes(4)) == ""
    assert wire.status_text(b"\xde\x82\x11\x22") == "error 0xDE821122"


# ---- cyclic data and alarms ----


def test_a_controller_that_stops(tmp_path) -> None:
    analysis = _analyze(
        tmp_path, udp(34964, [("c", pn_connect(0)), ("d", pn_connected(0))]),
        ether(PN, [("c", pn_cyclic()), ("c", pn_cyclic(False)), ("c", pn_cyclic(False)), ("d", pn_cyclic(healthy=False, frame=0x8002))], at=T0 + 9))
    assert told(analysis) == [("MEDIUM", "Controller went to STOP", DEVICE_MAC, CLIENT_MAC)]
    rows = {row.frame_id: (row.src, row.dst, row.frames, row.stop_count, row.problem_count, row.size) for row in analysis.streams}
    assert rows == {"0x8001": (CLIENT_MAC, DEVICE_MAC, 3, 1, 0, "40 bytes"), "0x8002": (DEVICE_MAC, CLIENT_MAC, 1, 0, 1, "40 bytes")}


def test_alarms_and_how_a_connection_ends(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [("d", pn_alarm(1, slot=3)), ("d", pn_alarm(4)), ("d", pn_end(5)), ("c", pn_end(15))]))
    assert told(analysis) == [
        ("MEDIUM", "PROFINET connection broke off", CLIENT_MAC, DEVICE_MAC), ("LOW", "Device reports a fault over PROFINET", CLIENT_MAC, DEVICE_MAC)]
    assert [anomaly.description for anomaly in analysis.anomalies] == ["AR consumer DHT/WDT expired", "slot 3/1: Diagnosis"]
    assert analysis.commands == {"Alarm": 2, "End of a connection": 2}


def test_an_address_that_somebody_else_has(tmp_path) -> None:
    analysis = _analyze(tmp_path, ether(PN, [
        ("*", dcp(5, (2, 2, b"dev-1"))), ("d", dcp(5, (2, 2, b"\0\0dev-1"), (1, 2, b"\0\x81" + ADDRESS), answer=True))]))
    assert told(analysis) == [("MEDIUM", "Device reports an address conflict", CLIENT_MAC, DEVICE_MAC)]


@pytest.mark.parametrize("number, kind", [
    (0x0080, "Clock"), (0x0100, "Cyclic data"), (0x8000, "Cyclic data"), (0xC000, "Cyclic data"), (0xFBFF, "Cyclic data"), (0xFC01, "Alarm"),
    (0xFE01, "Alarm"), (0xFE02, "Reserved frame"), (0xFEFC, "DCP"), (0xFEFF, "DCP"), (0xFF00, "Clock"), (0xFF43, "Clock"), (0xFF80, "Fragment"),
])
def test_what_a_frame_is_by_its_number(number, kind) -> None:
    assert wire.frame_kind(number) == kind


# ---- the report ----


def test_other_traffic_is_none_of_it(tmp_path) -> None:
    analysis = _analyze(tmp_path, tcp(34964, [("c", pn_connect())]), udp(53, [("c", b"\4\0" + bytes(90))]), ether(0x88CC, [("c", bytes(50))]))
    assert analysis.protocol_packets == 0
    assert "no PROFINET traffic in this capture" in render_profinet_summary(analysis)


def test_the_report(tmp_path) -> None:
    analysis = _analyze(
        tmp_path, ether(PN, [_set(2, 2, b"\0\1pump-7"), _result(2, 2), ("c", pn_cyclic()), ("c", pn_cyclic())]),
        ether(PN, [("*", dcp(5, (2, 2, b"gone")))], client=OTHER_MAC, at=T0 + 9),
        udp(34964, [("c", pn_connect(0)), ("d", pn_connected(0))], at=T0 + 20))
    text = render_profinet_summary(analysis)
    for part in ('name: "pump-7"; accepted', "Changes to the devices", "Connections", "plc-1", "Cyclic data", "0x8001", "1.0 s", "running",
                 "looked for by name: gone; no answer captured", "--ot-commands"):
        assert part in text, part
