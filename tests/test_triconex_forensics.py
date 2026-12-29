"""Triconex safety controllers: TriStation and TSAA with their answers, and
code of the TRITON malware."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Optional

import pytest

from ot_talk import (
    CLIENT, DEVICE, OTHER, T0, asked, done, save, tcp, told, tri, tri_ask, tri_code, tri_say, tri_status, triton, tsaa, tsaa_write, udp)
from pcapper import triconex_wire as wire
from pcapper.control_loop import analyze_control_loop
from pcapper.port_heuristics import auto_decode, clear_detections
from pcapper.port_overrides import clear
from pcapper.reporting import render_safety_summary
from pcapper.reporting._common import set_verbose_output
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.safety import analyze_safety
from pcapper.threats import analyze_threats

TRISTATION, TSAA = 1502, 1500
CODE = bytes(range(48))


def talk(*exchanges: tuple[int, bytes, Optional[tuple[int, bytes]]], start: int = 1) -> list[tuple[str, bytes]]:
    """(command, data, answer) of each; the answer is its code and data, or None."""
    said = []
    for number, (code, data, answer) in enumerate(exchanges, start):
        said.append(tri_ask(code, number, data))
        if answer is not None:
            said.append(tri_say(answer[0], number, answer[1]))
    return said


def refused(reason: int) -> tuple[int, bytes]:
    return 0x64, bytes((reason,))


def tristation(tmp_path: Path, *exchanges: Any, name: str = "talk.pcap") -> Any:
    return analyze_safety(save(tmp_path, udp(TRISTATION, talk(*exchanges)), name=name), show_status=False)


def over_tsaa(tmp_path: Path, *said: tuple[str, bytes]) -> Any:
    return analyze_safety(save(tmp_path, udp(TSAA, said)), show_status=False)


def details(analysis: Any) -> dict[str, str]:
    return {row.title: row.description for row in analysis.anomalies}


def parts(code: int, ident: int, body: bytes, answer: int, words: int = 0) -> list[tuple[int, bytes, Any]]:
    """The requests that carry a program or function into a controller."""
    return [(code, piece, (answer, b"")) for piece in tri_code(ident, body, words)]


# ---- the messages ----


def test_a_datagram_holds_one_whole_message() -> None:
    ask, say = tri_ask(0x41, 7, b"\0" * 8)[1], tri_say(0xA2, 7, b"\x03")[1]
    assert wire.read(ask) == wire.Message(5, False, 0x41, 7, b"\0" * 8) and wire.read(say) == wire.Message(5, True, 0xA2, 7, b"\x03")
    assert wire.message_size(ask) == len(ask)
    assert wire.read(ask + b"\0") is None and wire.read(ask[:-1]) is None  # another length than it says
    assert wire.read(b"\x0c" + ask[1:]) is None  # no such type
    assert wire.read(b"\x05\x00\xff\x00garbage") is None
    assert [wire.read(tri(kind)).answer for kind in (1, 2, 4, 6, 8, 10)] == [False, True, False, False, True, True]


def test_both_protocols_are_told_apart_by_their_lengths() -> None:
    frame = tsaa(3, tsaa_write((12, 0, "f", [1.5])), number=9)
    assert wire.read(frame) is None and wire.read_tsaa(frame) == wire.Frame(3, 9, tsaa_write((12, 0, "f", [1.5])))
    assert wire.read_tsaa(frame + b"\0") is None and wire.read_tsaa(b"\x20" + frame[1:]) is None
    assert wire.read_tsaa(tri_ask(0x13)[1]) is None
    assert wire.message_size(frame) == len(frame) and wire.message_size(b"GET / HTTP/1.1\r\n\r\n") == 0


def test_code_is_put_together_from_its_pieces() -> None:
    pieces = [wire.block(piece) for piece in tri_code(4, CODE, 5)]
    assert [(piece.ident, piece.total, piece.offset, len(piece.body)) for piece in pieces] == [(4, 12, 0, 20), (4, 12, 5, 20), (4, 12, 10, 8)]
    assert b"".join(piece.body for piece in pieces) == CODE
    assert wire.block(tri_code(4, CODE)[0][:-1]) is None


def test_only_code_of_the_malware_carries_its_signature() -> None:
    signed = triton(CODE)
    assert wire.is_triton(signed)
    assert not wire.is_triton(signed[:4] + b"\xff" + signed[5:]) and not wire.is_triton(CODE) and not wire.is_triton(b"")


# ---- TriStation ----


def test_an_answer_belongs_to_the_request_of_its_number(tmp_path) -> None:
    analysis = analyze_safety(save(tmp_path, udp(TRISTATION, [
        ("c", tri(1)), ("d", tri(2)), tri_ask(0x15, 1), tri_ask(0x20, 2), tri_say(0x82, 2), tri_say(0x64, 1, b"\xd4"), tri_ask(0x4D, 3)])), show_status=False)
    assert asked(analysis) == {
        "Connect": ("setup", 1, 0, 0), "Halt program": ("control", 1, 1, 0), "Clear module alarms": ("control", 1, 0, 0),
        "Command 0x4D": ("other", 1, 0, 1)}
    assert done(analysis) == [
        ("Controller stopped", "", "refused (key setting prohibits this operation)"), ("Module alarms cleared", "", "accepted")]
    assert told(analysis) == [("MEDIUM", "Controller stopped over TriStation refused", CLIENT, DEVICE)]


def test_reading_and_polling_raise_nothing(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(0x13, b"", (0x6C, b"\0\0" + tri_status()))] * 6, (0x24, b"", (0x89, b"")), (0x0D, b"", (0x6A, b"")))
    assert told(analysis) == [] and done(analysis) == []
    assert asked(analysis) == {
        "Get CP status": ("read", 6, 0, 0), "Get SOE data": ("read", 1, 0, 0), "Attach TRICON": ("setup", 1, 0, 0)}


def test_the_controllers_say_what_they_run(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x0D, b"", (0x6A, b"\0\0\0\x0a\x03")), (0x13, b"", (0x6C, b"\0\0" + tri_status(state=1))),
                          (0x18, b"", (0x77, bytes(3) + b"\x01\x02" + bytes(27) + b"PLANT\0\0\0\0\0")))
    row, = analysis.controllers
    assert (row.device, row.project, row.version, row.loaded, row.loaded_by) == (DEVICE, "PLANT", "11.4", "2020-09-13 12:26:40", "engineer")
    assert row.key_switch == {"RUN": 2} and row.states == {"halted": 2} and row.max_disabled == 0
    assert [artifact.detail for artifact in analysis.artifacts if artifact.kind == "device"] == [
        'Tricon v10.3, project "PLANT" 11.4, loaded 2020-09-13 12:26:40 by "engineer"']
    assert told(analysis) == []


def test_a_program_loaded_meanwhile_gets_a_row_of_its_own(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(0x13, b"", (0x6C, b"\0\0" + tri_status(project=name))) for name in ("PLANT", "PLANT", "TEST")])
    assert [(row.project, sum(row.states.values()), row.first_seen, row.last_seen) for row in analysis.controllers] == [
        ("PLANT", 2, T0 + 1, T0 + 3), ("TEST", 1, T0 + 5, T0 + 5)]


@pytest.mark.parametrize(("keys", "detail"), [
    ([1], "key switch in PROGRAM, which allows changes over the network"),
    ([3, 3], "key switch in REMOTE, which allows changes over the network; in all 2 answers"),
    ([2, 3, 1, 2], "key switch in PROGRAM and REMOTE, which allows changes over the network; in 2 of 4 answers"),
])
def test_a_key_switch_that_allows_changes_is_told(tmp_path, keys, detail) -> None:
    analysis = tristation(tmp_path, *[(0x13, b"", (0x6C, b"\0\0" + tri_status(key))) for key in keys])
    assert told(analysis) == [("MEDIUM", "Safety controller open to changes", "", DEVICE)]
    assert analysis.anomalies[0].description == detail and analysis.anomalies[0].attack == ""


def test_forced_points_are_told_by_the_controllers_own_count(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(0x13, b"", (0x6C, b"\0\0" + tri_status(disabled=count))) for count in (0, 3, 2)])
    assert told(analysis) == [("MEDIUM", "Points forced in a safety controller", "", DEVICE)]
    assert details(analysis)["Points forced in a safety controller"] == "3 points disabled, which the field no longer changes"
    assert analysis.controllers[0].max_disabled == 3


@pytest.mark.parametrize("size", [184, 180, 190, 400])
def test_the_programs_password_is_never_shown(tmp_path, size, capsys) -> None:
    secret = "Pa55word!!"
    analysis = tristation(tmp_path, (0x13, b"", (0x6C, b"\0\0" + tri_status(1, password=secret, size=size))))
    set_verbose_output(True)
    try:
        shown = render_safety_summary(analysis)
    finally:
        set_verbose_output(False)
    assert secret not in shown and secret not in repr(analysis)
    assert analysis.controllers[0].project == "PLANT" and analysis.controllers[0].loaded_by == ("engineer" if size == 184 else "")


@pytest.mark.parametrize(("code", "data", "answer", "grade", "title", "attack", "change"), [
    (0x14, b"", 0x6D, "HIGH", "Controller started over TriStation", "T0858", ("Controller started", "")),
    (0x15, b"", 0x6E, "HIGH", "Controller stopped over TriStation", "T0858", ("Controller stopped", "")),
    (0x16, b"", 0x6F, "HIGH", "Controller stopped over TriStation", "T0858", ("Controller stopped", "paused")),
    (0x17, b"", 0x70, "HIGH", "Controller mode changed over TriStation", "T0858", ("Mode changed", "single scan")),
    (0x50, b"", 0x67, "HIGH", "Controller mode changed over TriStation", "T0858", ("Mode changed", "download mode")),
    (0x10, b"", 0x67, "HIGH", "Values written over TriStation", "T0836", ("Values written", "points")),
    (0x1B, b"", 0x67, "HIGH", "Inputs or outputs written over TriStation", "T0835", ("I/O written", "I/O points")),
    (0x11, b"", 0x67, "MEDIUM", "Forced points released over TriStation", "T0831", ("Forced points released", "all points")),
    (0x28, b"", 0x86, "HIGH", "Safety diagnostics disabled over TriStation", "T0880",
     ("Safety diagnostics disabled", "output voter diagnostics of all modules")),
    (0x09, b"", 0x72, "MEDIUM", "Settings changed over TriStation", "T0836", ("Settings changed", "scan time")),
    (0x07, b"", 0x7A, "LOW", "Clock set over TriStation", "", ("Clock set", "")),
])
def test_what_a_command_does(tmp_path, code, data, answer, grade, title, attack, change) -> None:
    analysis = tristation(tmp_path, (code, data, (answer, b"")))
    assert told(analysis) == [(grade, title, CLIENT, DEVICE)] and analysis.anomalies[0].attack == attack
    assert done(analysis) == [(*change, "accepted")]
    analysis = tristation(tmp_path, (code, data, refused(0xD4)), name="refused.pcap")
    lower = {"HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}[grade]
    assert told(analysis) == [(lower, f"{title} refused", CLIENT, DEVICE)] and analysis.anomalies[0].attack == ""


@pytest.mark.parametrize(("code", "change"), [
    (0x25, ("Safety diagnostics enabled", "output voter diagnostics")), (0x27, ("Safety diagnostics enabled", "output voter diagnostics of all modules")),
    (0x20, ("Module alarms cleared", "")),
])
def test_what_is_only_listed(tmp_path, code, change) -> None:
    analysis = tristation(tmp_path, (code, b"", (0x85, b"")))
    assert told(analysis) == [] and done(analysis) == [(*change, "accepted")]


def test_a_stop_and_the_start_after_it_are_one_finding(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x15, b"", (0x6E, b"")), (0x14, b"", (0x6D, b"")))
    assert told(analysis) == [("HIGH", "Controller stopped and started over TriStation", CLIENT, DEVICE)]
    assert [action for action, _detail, _outcome in done(analysis)] == ["Controller stopped", "Controller started"]


# ---- programs ----

DOWNLOAD = [(0x37, tri_code(3, CODE)[0], (0x99, b"")), *parts(0x38, 9, CODE, 0x9A, words=5), (0x3F, b"", (0xA0, b""))]


@pytest.mark.parametrize(("begin", "end", "title", "action", "attack"), [
    ((0x00, b"", (0x65, b"")), (0x0A, b"", (0x69, b"")), "Program downloaded over TriStation", "Program downloaded", "T0843.001"),
    ((0x3B, bytes(10) + b"PLANT\0\0\0\0\0", (0x65, b"")), (0x0A, b"", (0x69, b"")), "Program downloaded over TriStation", "Program downloaded", "T0843.001"),
    ((0x01, b"PLANT\0\0\0\0\0", (0x66, b"")), (0x0B, b"", (0x69, b"")), "Program changed online over TriStation", "Program changed online", "T0843.002"),
])
def test_a_download_is_one_act(tmp_path, begin, end, title, action, attack) -> None:
    analysis = tristation(tmp_path, begin, *DOWNLOAD, (0x39, b"", (0x9B, b"")), end)
    assert told(analysis) == [("HIGH", title, CLIENT, DEVICE)] and analysis.anomalies[0].attack == attack
    name = '"PLANT": ' if begin[1] else ""  # where the request to download everything has it isn't known
    assert done(analysis) == [(action, f"{name}1 program and 1 function, 96 bytes", "accepted")]
    assert analysis.actions[0].packet == 1 and asked(analysis)["Allocate function"] == ("control", 3, 0, 0)


@pytest.mark.parametrize(("exchanges", "row", "finding", "attack"), [
    ([(0x00, b"", (0x65, b"")), *DOWNLOAD], ("Program downloaded", "1 program and 1 function, 96 bytes, not complete", "accepted"),
     ("HIGH", "Program downloaded over TriStation"), "T0843.001"),
    ([*DOWNLOAD, (0x0A, b"", (0x69, b""))], ("Program downloaded", "1 program and 1 function, 96 bytes", "accepted"),
     ("HIGH", "Program downloaded over TriStation"), "T0843"),
    ([(0x01, b"PLANT", (0x66, b"")), *DOWNLOAD, (0x0C, b"", (0x68, b""))],
     ("Program download cancelled", '"PLANT": 1 program and 1 function, 96 bytes', "cancelled"),
     ("MEDIUM", "Program download cancelled over TriStation"), ""),
    ([(0x01, b"PLANT", (0x66, b"")), (0x0B, b"", (0x69, b""))], ("Program changed online", '"PLANT", no program captured', "accepted"),
     ("HIGH", "Program changed online over TriStation"), "T0843.002"),
    ([(0x01, b"PLANT", refused(0xD4))], ("Program changed online", '"PLANT"', "refused (key setting prohibits this operation)"),
     ("MEDIUM", "Program changed online over TriStation refused"), ""),
])
def test_how_a_download_ends(tmp_path, exchanges, row, finding, attack) -> None:
    analysis = tristation(tmp_path, *exchanges)
    assert done(analysis) == [row]
    assert told(analysis) == [(*finding, CLIENT, DEVICE)] and analysis.anomalies[0].attack == attack


def test_settings_of_a_download_are_part_of_it(tmp_path) -> None:
    settings = [(code, b"", (0x67, b"")) for code in (0x02, 0x04, 0x05, 0x09, 0x0F, 0x2C)]
    analysis = tristation(tmp_path, (0x13, b"", (0x6C, b"\0\0" + tri_status())), (0x00, b"", (0x65, b"")), *settings, *DOWNLOAD,
                          (0x0A, b"", (0x69, b"")), settings[0])
    assert done(analysis) == [("Program downloaded", '"PLANT": 1 program and 1 function, 96 bytes', "accepted"),
                              ("Settings changed", "configuration", "accepted")]


def test_two_downloads_are_two_acts(tmp_path) -> None:
    once = [(0x01, b"PLANT", (0x66, b"")), (0x37, tri_code(3, CODE)[0], (0x99, b"")), (0x0B, b"", (0x69, b""))]
    analysis = tristation(tmp_path, *once, *once)
    assert done(analysis) == [("Program changed online", '"PLANT": 1 program, 48 bytes', "accepted")] * 2
    assert told(analysis) == [("HIGH", "Program changed online over TriStation", CLIENT, DEVICE)] * 2


def test_a_program_read_out_is_one_finding_and_no_change(tmp_path) -> None:
    upload = [(0x41, b"\x03\0", (0xA2, piece)) for piece in tri_code(3, CODE, 7)] + [(0x42, b"\x09\0", (0xA3, tri_code(9, CODE)[0]))]
    analysis = tristation(tmp_path, (0x13, b"", (0x6C, b"\0\0" + tri_status())), *upload, (0x42, b"\x0a\0", refused(0xD0)))
    assert told(analysis) == [("MEDIUM", "Program uploaded over TriStation", CLIENT, DEVICE)] and done(analysis) == []
    assert details(analysis)["Program uploaded over TriStation"] == '"PLANT": 1 program and 1 function, 96 bytes; accepted'
    assert analysis.anomalies[0].attack == "T0845"  # a list ends with the controller saying that there is no more


def test_a_refused_read_out_is_a_grade_lower(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(0x41, b"\x03\0", refused(0xF1))] * 3)
    assert told(analysis) == [("LOW", "Program uploaded over TriStation refused", CLIENT, DEVICE)]


# ---- TRITON ----

SIGNED = triton(CODE)


def test_code_of_the_malware_on_its_way_into_a_controller(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x01, b"PLANT", (0x66, b"")), *parts(0x37, 3, SIGNED, 0x99, words=9), (0x0B, b"", (0x69, b"")),
                          *[(0x41, b"\x03\0", (0xA2, piece)) for piece in tri_code(3, SIGNED)])
    assert told(analysis) == [
        ("CRITICAL", "TRITON code written to a safety controller", CLIENT, DEVICE),  # and not told again where it is read back
        ("HIGH", "Program changed online over TriStation", CLIENT, DEVICE), ("MEDIUM", "Program uploaded over TriStation", CLIENT, DEVICE)]
    assert analysis.anomalies[0].description == "the malware's signature in program 3 (56 bytes, packet 5); accepted"
    assert analysis.anomalies[0].attack == "T0843.003"
    shown = render_safety_summary(analysis)
    assert "TRITON code written to a safety controller" in shown.splitlines()[3]


def test_code_of_the_malware_that_stands_in_a_controller(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(0x42, b"\x07\0", (0xA3, piece)) for piece in tri_code(7, SIGNED, 4)])
    assert told(analysis)[0] == ("CRITICAL", "TRITON code in a safety controller", "", DEVICE)
    assert analysis.anomalies[0].description == "the malware's signature in function 7 (56 bytes, packet 8), read out by 10.0.0.5; accepted"
    assert analysis.anomalies[0].attack == "T0889"


def test_code_of_the_malware_that_the_controller_refuses(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x37, tri_code(3, SIGNED)[0], refused(0xD4)))
    assert told(analysis)[0] == ("HIGH", "TRITON code written to a safety controller refused", CLIENT, DEVICE)


def test_ordinary_code_is_not_the_malwares(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x37, tri_code(3, CODE + bytes(8))[0], (0x99, b"")), (0x41, b"\x03\0", (0xA2, tri_code(3, CODE + bytes(8))[0])))
    assert not any("TRITON" in title for _grade, title, _src, _dst in told(analysis))


def test_a_program_with_a_missing_piece_is_not_judged(tmp_path) -> None:
    first, _second, third = tri_code(3, SIGNED, 5)
    analysis = tristation(tmp_path, (0x37, first, (0x99, b"")), (0x37, third, (0x99, b"")))
    assert told(analysis) == [("HIGH", "Program downloaded over TriStation", CLIENT, DEVICE)]
    assert done(analysis) == [("Program downloaded", "no program captured, not complete", "accepted")]


# ---- the connection ----


@pytest.mark.parametrize(("answer", "why"), [(7, "connection limit reached"), (8, "not connected"), (9, "MPs are dead"), (10, "access denied")])
def test_a_refused_connection_says_why(tmp_path, answer, why) -> None:
    analysis = analyze_safety(save(tmp_path, udp(TRISTATION, [("c", tri(1)), ("d", tri(answer))])), show_status=False)
    assert asked(analysis) == {"Connect": ("setup", 1, 1, 0)} and list(analysis.operations[0].refusals) == [why]


def test_a_request_on_a_lost_connection_is_answered_by_that(tmp_path) -> None:
    analysis = analyze_safety(save(tmp_path, udp(TRISTATION, [tri_ask(0x15, 1), ("d", tri(8))])), show_status=False)
    assert done(analysis) == [("Controller stopped", "", "refused (not connected)")]


def test_commands_that_the_controller_does_not_know(tmp_path) -> None:
    analysis = tristation(tmp_path, *[(code, b"", refused(0xF6)) for code in range(0x60, 0x68)])
    assert told(analysis) == [("MEDIUM", "TriStation commands tried in vain", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0888"


# ---- TSAA ----


@pytest.mark.parametrize(("number", "form", "values", "text"), [
    (0, "B", [1], "alias 00001: on"), (1, "B", [0, 1], "aliases 02001-02002: off on"), (4, "i", [-7], "alias 30001: -7"),
    (6, "f", [2.5], "alias 32001: 2.5"), (10, "i", [1, 2, 3], "aliases 40001-40003: 1 2 3"), (12, "f", [1.5] * 8, "aliases 41001-41008: 1.5 1.5 1.5 1.5 1.5 1.5 …"),
])
def test_what_tsaa_writes_and_where(tmp_path, number, form, values, text) -> None:
    analysis = over_tsaa(tmp_path, ("c", tsaa(3, tsaa_write((number, 0, form, values)))), ("d", tsaa(4, bytes(4))))
    outputs = number in (0, 10)
    assert done(analysis) == [("I/O written" if outputs else "Values written", text, "accepted")]
    assert told(analysis) == [("HIGH", "Inputs or outputs written over TSAA", CLIENT, DEVICE) if outputs else
                              ("MEDIUM", "Values written over TSAA", CLIENT, DEVICE)]
    assert analysis.anomalies[0].attack == ("T0835" if outputs else "T0836")
    assert asked(analysis) == {"TSAA Write data": ("write", 1, 0, 0)}


def test_one_message_that_writes_several_blocks(tmp_path) -> None:
    data = tsaa_write((0, 2, "B", [1, 0]), (12, 4, "f", [72.5]))
    analysis = over_tsaa(tmp_path, ("c", tsaa(3, data)), ("d", tsaa(4, bytes(4))))
    assert done(analysis) == [("I/O written", "aliases 00003-00004: on off", "accepted"), ("Values written", "alias 41005: 72.5", "accepted")]
    assert asked(analysis) == {"TSAA Write data": ("write", 1, 0, 0)}  # one request all the same


@pytest.mark.parametrize(("code", "why"), [
    (b"\x05\0", "rejected by the MPs"), (b"\x05\x07", "rejected by the MPs (reason 7)"), (b"\x0b\0", "read-only port"), (b"\x63\0", "response code 99")])
def test_why_a_controller_refuses_over_tsaa(tmp_path, code, why) -> None:
    analysis = over_tsaa(tmp_path, ("c", tsaa(3, tsaa_write((12, 0, "f", [1.5])))), ("d", tsaa(4, code + bytes(2))))
    assert done(analysis) == [("Values written", "alias 41001: 1.5", f"refused ({why})")]
    assert told(analysis) == [("LOW", "Values written over TSAA refused", CLIENT, DEVICE)]


def test_the_clock_over_tsaa(tmp_path) -> None:
    analysis = over_tsaa(tmp_path, ("c", tsaa(7, struct.pack(">II", 1_600_000_000, 0))), ("d", tsaa(8, bytes(4))),
                         ("c", tsaa(9, struct.pack(">ii", -2, 500), 2)), ("d", tsaa(10, bytes(4), 2)))
    assert done(analysis) == [("Clock set", "2020-09-13 12:26:40, by -1.5 s", "2 accepted")]
    assert told(analysis) == [("LOW", "Clock set over TSAA", CLIENT, DEVICE)]


def test_one_broadcast_answers_everybody_who_asked(tmp_path) -> None:
    ask = [("c", tsaa(2, bytes(12)))]
    everybody = udp(TSAA, [("d", tsaa(1, bytes(20)))], client="10.0.0.255", at=T0 + 5)
    analysis = analyze_safety(save(tmp_path, udp(TSAA, ask), udp(TSAA, ask, client=OTHER, at=T0 + 1), everybody), show_status=False)
    assert asked(analysis) == {"TSAA Read bins at intervals": ("read", 2, 0, 0)}
    assert sorted(analysis.client_ips) == sorted([CLIENT, OTHER]) and told(analysis) == []


def test_a_status_over_tsaa_names_no_numbers(tmp_path) -> None:
    analysis = over_tsaa(tmp_path, ("c", tsaa(15)), ("d", tsaa(16, bytes(4) + tri_status(1, disabled=5))))
    row, = analysis.controllers
    assert (row.project, row.loaded_by, row.key_switch, row.states) == ("PLANT", "engineer", {"PROGRAM": 1}, {"running": 1})
    assert (row.version, row.loaded, row.max_disabled) == ("", "", 0)  # the order of their bytes isn't documented
    assert told(analysis) == [("MEDIUM", "Safety controller open to changes", "", DEVICE)]


def test_what_was_written_over_tsaa_is_followed_as_a_value(tmp_path) -> None:
    said = []
    for number, value in enumerate((1.5, 2.5), 1):
        said += [("c", tsaa(3, tsaa_write((12, 0, "f", [value])), number)), ("d", tsaa(4, bytes(4), number))]
    path = save(tmp_path, udp(TSAA, said))
    assert [(row.place, row.last_value, row.write_count) for row in analyze_safety(path, show_status=False).values] == [("alias 41001", 2.5, 2)]
    row, = analyze_control_loop(path, show_status=False).values
    assert (row.protocol, row.device, row.place, row.last_value) == ("Triconex", DEVICE, "alias 41001", 2.5)


# ---- what isn't Triconex ----


def test_other_traffic_on_its_ports_is_not_counted(tmp_path) -> None:
    web = tcp(TRISTATION, [("c", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")])
    voice = udp(40_002, [("d", b"\x80\x00" + bytes(170))] * 5, sport=TSAA)  # a client whose own port happens to be 1500
    analysis = analyze_safety(save(tmp_path, web, voice), show_status=False)
    assert analysis.protocol_packets == 0 and told(analysis) == [] and "no Triconex traffic in this capture" in render_safety_summary(analysis)


def test_the_port_must_be_the_controllers(tmp_path) -> None:
    analysis = analyze_safety(save(tmp_path, udp(443, [("c", b"\x16\x03\x01")], sport=TRISTATION)), show_status=False)
    assert analysis.protocol_packets == 0


def test_tristation_proves_itself_on_another_port(tmp_path) -> None:
    said = talk(*[(0x13, b"", (0x6C, b"\0\0" + tri_status()))] * 4, (0x15, b"", (0x6E, b"")))
    path = save(tmp_path, udp(1503, said))
    try:
        found, = auto_decode(path)
        assert (found.transport, found.port, found.step, found.hits, found.total) == ("udp", 1503, "safety", 10, 10)
        analysis = analyze_safety(path, show_status=False)
        assert told(analysis) == [("HIGH", "Controller stopped over TriStation", CLIENT, DEVICE), ("MEDIUM", "Triconex on an unusual port", CLIENT, DEVICE)]
        assert details(analysis)["Triconex on an unusual port"] == "UDP port 1503: 10/10 payloads frame as TriStation (Triconex)"
    finally:
        clear_detections()
        clear()


def test_datagrams_that_only_look_like_it_prove_nothing(tmp_path) -> None:
    said = [("c", bytes((number, 0, 0, 0, 7, 7))) for number in range(1, 12)] + [("c", b"\x05\x00\x0a\x00" + bytes(8) + b"\x09\x00" + bytes(2))] * 5
    assert auto_decode(save(tmp_path, udp(1503, said))) == []


# ---- the reports ----


def test_the_report_shows_controllers_changes_and_requests(tmp_path) -> None:
    analysis = tristation(tmp_path, (0x13, b"", (0x6C, b"\0\0" + tri_status(3, disabled=2))), (0x01, b"PLANT", (0x66, b"")), *DOWNLOAD, (0x0B, b"", (0x69, b"")))
    shown = render_safety_summary(analysis)
    assert shown.startswith("\nTRICONEX · talk.pcap") and max(map(len, shown.splitlines())) <= 120
    for text in ("Program changed online over TriStation", "Safety controller open to changes", "Points forced in a safety controller", "Controllers",
                 "PLANT", "REMOTE", "engineer", "--ot-commands"):
        assert text in shown


def test_two_captures_in_one_report(tmp_path) -> None:
    poll = (0x13, b"", (0x6C, b"\0\0" + tri_status(1)))
    merged = merge_generic_rollup_summaries([tristation(tmp_path, poll, poll), tristation(tmp_path, poll, name="second.pcap")])
    row, = merged.controllers
    assert row.key_switch == {"PROGRAM": 3} and row.states == {"running": 3}
    assert asked(merged) == {"Get CP status": ("read", 3, 0, 0)}


def test_every_finding_reaches_the_threats_once(tmp_path) -> None:
    said = talk((0x13, b"", (0x6C, b"\0\0" + tri_status(1))), (0x01, b"PLANT", (0x66, b"")), (0x37, tri_code(3, SIGNED)[0], (0x99, b"")), (0x0B, b"", (0x69, b"")))
    path = save(tmp_path, udp(TRISTATION, said))
    rows = [(row["summary"], row["source"]) for row in analyze_threats(path, show_status=False).detections]
    assert sorted(rows) == sorted((title, "Triconex") for _grade, title, _src, _dst in told(analyze_safety(path, show_status=False)))
    assert rows[0][0] == "TRITON code written to a safety controller"
