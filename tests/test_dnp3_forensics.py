"""--dnp3: what a control center commanded at which points of which
outstations, and what they answered. The bits are those of IEEE 1815 as
Wireshark reads them."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from scapy.all import Ether, wrpcap

from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, dnp3, dnp3_ask, dnp3_say, done, save, tcp, told, udp
from pcapper import dnp3_wire as wire
from pcapper.dnp3 import analyze_dnp3
from pcapper.reporting import render_dnp3_summary

READ, WRITE, SELECT, OPERATE, DIRECT, DIRECT_SILENT = 1, 2, 3, 4, 5, 6
LATCH_ON, LATCH_OFF, PULSE_TRIP = 3, 4, 0x81


def output(index: int, code: int = LATCH_ON, status: int = 0) -> bytes:
    """A control relay output block, group 12 variation 1."""
    return b"\x0c\x01\x17\x01" + struct.pack("<BBBIIB", index, code, 1, 100, 0, status)


def setpoint(index: int, value: float, status: int = 0) -> bytes:
    return b"\x29\x03\x17\x01" + struct.pack("<BfB", index, value, status)


def analyze(folder: Path, *conversations: list):
    return analyze_dnp3(save(folder, *conversations), show_status=False)


def talk(folder: Path, *said: tuple[str, bytes]):
    return analyze(folder, tcp(20000, said))


# -- commands ----------------------------------------------------------------
def test_a_command_with_the_status_the_outstation_gives_it(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, DIRECT, output(7)), dnp3_say(1, output(7)),
                   dnp3_ask(2, DIRECT, output(8, PULSE_TRIP)), dnp3_say(2, output(8, PULSE_TRIP, status=7)),
                   dnp3_ask(3, DIRECT, setpoint(2, 48.5)), dnp3_say(3, setpoint(2, 48.5)))
    assert done(summary) == [
        ("Point switched", "outstation 4 output 7: latch on", "accepted"),
        ("Point switched", "outstation 4 output 8: pulse on, trip, 100 ms", "refused (switched to local)"),
        ("Setpoint written", "outstation 4 analog output 2: 48.5", "accepted")]
    assert told(summary) == [
        ("MEDIUM", "Points switched over DNP3", CLIENT, DEVICE), ("MEDIUM", "Setpoints written over DNP3", CLIENT, DEVICE)]
    assert [row.attack for row in summary.anomalies] == ["T1692.001", "T0836"]
    assert asked(summary) == {"Direct Operate": ("control", 3, 1, 0)}
    assert summary.targets == {f"{DEVICE} outstation 4 output 7": 1, f"{DEVICE} outstation 4 output 8": 1, f"{DEVICE} outstation 4 analog output 2": 1}


def test_select_and_operate_is_one_command(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, SELECT, output(7)), dnp3_say(1, output(7)), dnp3_ask(2, OPERATE, output(7)), dnp3_say(2, output(7)))
    assert done(summary) == [("Point switched", "outstation 4 output 7: latch on", "accepted")]
    assert asked(summary) == {"Select": ("setup", 1, 0, 0), "Operate": ("control", 1, 0, 0)}


def test_a_select_alone_switches_nothing(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, SELECT, output(7)), dnp3_say(1, output(7)))
    assert told(summary) == [("LOW", "Points armed, not switched, over DNP3", CLIENT, DEVICE)]
    assert done(summary) == [("Points armed", "outstation 4 output 7", "accepted")]


def test_a_command_that_asks_for_no_answer(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, DIRECT_SILENT, output(7)))
    assert done(summary) == [("Point switched", "outstation 4 output 7: latch on", "sent (no answer asked for)")]
    assert summary.stations[0].unanswered_count == 0  # none was due


def test_a_broadcast_commands_every_outstation(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, DIRECT_SILENT, output(7), station=0xFFFF), dnp3_ask(2, READ, b"\x3c\x02\x06"), dnp3_say(2))
    assert told(summary) == [("HIGH", "Command to all outstations over DNP3", CLIENT, DEVICE)]
    assert done(summary) == [("Command to all outstations", "Direct Operate (No Ack)", "sent (no answer asked for)")]
    assert [row.address for row in summary.stations] == [4]


def test_many_points_are_more_than_an_operator_switches(tmp_path: Path) -> None:
    said = [part for n in range(20) for part in (dnp3_ask(n % 16, DIRECT, output(n)), dnp3_say(n % 16, output(n)))]
    assert told(talk(tmp_path, *said)) == [("HIGH", "Many points switched over DNP3", CLIENT, DEVICE)]


def test_restarts_and_a_stopped_application(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, 13), dnp3_say(1, b"\x34\x02\x07\x01\x10\x27"), dnp3_ask(2, 14), dnp3_say(2, indications=1),
                   dnp3_ask(3, 18), dnp3_say(3))
    assert told(summary) == [("HIGH", "Outstation restarted over DNP3", CLIENT, DEVICE), ("HIGH", "Application stopped over DNP3", CLIENT, DEVICE)]
    assert [row.attack for row in summary.anomalies] == ["T0816", "T0881"]
    assert done(summary) == [("Outstation restarted", "outstation 4: cold restart", "accepted"), ("Outstation restarted", "outstation 4: warm restart", "refused (function not supported)"),
                             ("Stop Application", "outstation 4", "accepted")]


# -- what an outstation says of itself ---------------------------------------
def test_the_restart_bit_is_a_state_and_its_change_an_event(tmp_path: Path) -> None:
    always = talk(tmp_path, dnp3_ask(1, READ), dnp3_say(1, indications=0x8000), dnp3_ask(2, READ), dnp3_say(2, indications=0x8000))
    assert told(always) == [] and always.stations[0].indications == {"restarted": 2}
    path = save(tmp_path, tcp(20000, [dnp3_ask(1, READ), dnp3_say(1), dnp3_ask(2, READ), dnp3_say(2, indications=0x8000)]), name="later.pcap")
    assert told(analyze_dnp3(path, show_status=False)) == [("MEDIUM", "Outstation restarted without a command", DEVICE, CLIENT)]


def test_a_restart_that_was_commanded_is_told_once(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, READ), dnp3_say(1), dnp3_ask(2, 13), dnp3_say(2), dnp3_ask(3, READ), dnp3_say(3, indications=0x8000))
    assert told(summary) == [("HIGH", "Outstation restarted over DNP3", CLIENT, DEVICE)]


def test_trouble_and_a_corrupt_configuration(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, READ), dnp3_say(1, indications=0x4020), dnp3_ask(2, READ), dnp3_say(2, indications=0x4020))
    assert told(summary) == [("LOW", "Outstation reports trouble", DEVICE, CLIENT), ("MEDIUM", "Outstation's configuration is corrupt", DEVICE, CLIENT)]


def test_its_attributes_say_what_it_is(tmp_path: Path) -> None:
    def text(variation: int, words: bytes) -> bytes:
        return bytes([0, variation, 0, 0, 0, 1, len(words)]) + words

    summary = talk(tmp_path, dnp3_ask(1, READ, b"\0\xfe\x00\0\0"), dnp3_say(1, text(252, b"Acme") + text(250, b"RTU 7") + text(242, b"2.1")))
    assert summary.stations[0].identity == "Acme, RTU 7, 2.1"
    assert "Acme, RTU 7, 2.1" in render_dnp3_summary(summary)


# -- writes that are routine, and those that are not -------------------------
def test_clearing_the_restart_bit_and_setting_the_clock(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, WRITE, b"\x50\x01\x00\x07\x07\x00"), dnp3_say(1),
                   dnp3_ask(2, WRITE, b"\x32\x01\x07\x01" + bytes(6)), dnp3_say(2), dnp3_ask(3, WRITE), dnp3_say(3))
    assert {name: row[0] for name, row in asked(summary).items()} == {
        "Write: internal indication": "setup", "Write: clock": "control", "Write": "setup"}
    assert told(summary) == [("LOW", "Outstation clock set over DNP3", CLIENT, DEVICE), ("LOW", "Empty writes over DNP3", CLIENT, DEVICE)]


def test_files_are_told_by_the_files_report(tmp_path: Path) -> None:
    def opened(name: bytes, mode: int) -> bytes:  # group 70 variation 3, free format
        body = struct.pack("<HH6sHIIHHH", 26, len(name), bytes(6), 0, 0, 0, mode, 1024, 1) + name
        return b"\x46\x03\x5b\x01" + struct.pack("<H", len(body)) + body

    summary = talk(tmp_path, dnp3_ask(1, 25, opened(b"app.bin", 2)), dnp3_say(1), dnp3_ask(2, 25, opened(b"log.txt", 1)), dnp3_say(2),
                   dnp3_ask(3, 27, opened(b"old.cfg", 0)), dnp3_say(3))
    assert [(row.title, row.severity, row.attack, row.told_by) for row in summary.anomalies] == [
        ("File written over DNP3", "HIGH", "T0867", "Files"), ("File deleted over DNP3", "HIGH", "T0809", "Files")]
    assert [detail for _what, detail, _outcome in done(summary)] == ['"app.bin" of outstation 4', '"old.cfg" of outstation 4']


def test_reports_turned_off_count_only_where_there_were_any(tmp_path: Path) -> None:
    off = dnp3_ask(1, 21, b"\x3c\x02\x06"), dnp3_say(1)
    assert told(talk(tmp_path, *off)) == []
    path = save(tmp_path, tcp(20000, [dnp3_say(5, function=130), *off]), name="muted.pcap")
    assert told(analyze_dnp3(path, show_status=False)) == [("LOW", "Reports of its own turned off over DNP3", CLIENT, DEVICE)]
    path = save(tmp_path, tcp(20000, [dnp3_say(5, function=130), *off, dnp3_ask(2, 20, b"\x3c\x02\x06"), dnp3_say(2)]), name="on.pcap")
    assert told(analyze_dnp3(path, show_status=False)) == []


# -- looking around ----------------------------------------------------------
def test_functions_outstations_and_points_tried_in_vain(tmp_path: Path) -> None:
    functions = [part for n, code in enumerate((7, 9, 11, 15, 16, 17, 22, 23)) for part in (dnp3_ask(n, code), dnp3_say(n, indications=1))]
    stations = [dnp3_ask(n, READ, station=100 + n) for n in range(12)]
    points = [part for n in range(12) for part in (dnp3_ask(n, READ, bytes([30, 2, 0, n, n])), dnp3_say(n, indications=2))]
    summary = analyze(tmp_path, tcp(20000, functions), tcp(20000, stations, client=OTHER, sport=40_001),
                      tcp(20000, points, client="10.0.0.7", sport=40_002))
    assert {(row.src, row.severity, row.title, row.attack) for row in summary.anomalies if "in vain" in row.title} == {
        (CLIENT, "MEDIUM", "DNP3 functions tried in vain", "T0888"), (OTHER, "MEDIUM", "DNP3 stations tried in vain", "T0846"),
        ("10.0.0.7", "MEDIUM", "DNP3 points tried in vain", "T0861")}


# -- the bits ----------------------------------------------------------------
@pytest.mark.parametrize("header, index", [
    (b"\x07\x01", None), (b"\x08\x01\x00", None), (b"\x09\x01\x00\x00\x00", None),  # a count
    (b"\x00\x05\x05", 5), (b"\x01\x05\x00\x05\x00", 5), (b"\x02\x05\x00\x00\x00\x05\x00\x00\x00", 5),  # first and last
    (b"\x17\x01\x05", 5), (b"\x28\x01\x00\x05\x00", 5), (b"\x39\x01\x00\x00\x00\x05\x00\x00\x00", 5),  # each with its index
])
def test_every_way_to_say_which_objects(header: bytes, index: int | None) -> None:
    fragment = wire.read_fragment(b"\xc0\x81\0\0" + b"\x1e\x01" + header + b"\x01" + struct.pack("<i", -123))
    assert fragment is not None
    (block,) = fragment.blocks
    assert (block.name, block.count, block.objects) == ("analog input", 1, [(index, b"\x01" + struct.pack("<i", -123))])
    assert (wire.value(30, 1, block.objects[0][1]), fragment.rest) == (-123, 0)


def test_all_objects_and_a_header_that_promises_too_much() -> None:
    whole = wire.read_fragment(b"\xc0\x01\x3c\x02\x06")
    assert whole is not None and [(block.name, block.count, block.objects) for block in whole.blocks] == [("class 1 data", None, [])]
    cut = wire.read_fragment(b"\xc0\x81\0\0\x1e\x02\x07\x05\x01\x07\x00")  # five objects, one of them there
    assert cut is not None and (cut.blocks, cut.rest) == ([], 7)


def test_a_binary_state_is_the_highest_bit_of_its_flags() -> None:
    assert [wire.value(1, 2, bytes([flags])) for flags in (0x01, 0x81, 0x80)] == [False, True, True]  # 0x01 only says "online"
    assert [wire.value(3, 2, bytes([flags])) for flags in (0x41, 0x81)] == ["off", "on"]
    packed = wire.read_fragment(b"\xc0\x81\0\0\x01\x01\x00\x00\x09\x05\x02")
    assert packed is not None and [wire.value(1, 1, data) for _index, data in packed.blocks[0].objects] == [
        True, False, True, False, False, False, False, False, False, True]


def test_a_message_over_several_segments(tmp_path: Path) -> None:
    reading = b"\x1e\x02\x00\x00\x3b" + b"".join(b"\x01" + struct.pack("<h", n) for n in range(60))
    whole = b"\xc1\x81\0\0" + reading
    parts = [whole[:120], whole[120:]]
    first, last = 0x40 | 63, 0x80 | 0  # first segment number 63; the count goes on at 0, and this one is the last
    summary = talk(tmp_path, dnp3_ask(1, READ, b"\x1e\x02\x06"),
                   *(("d", dnp3(bytes([head]) + part, to=1, by=4, control=0x44)) for head, part in zip((first, last), parts)))
    assert asked(summary) == {"Read": ("read", 1, 0, 0)} and summary.errors == []
    assert summary.commands == {"Read": 1, "Response": 1}


def test_a_missing_segment_costs_the_message_and_is_said(tmp_path: Path) -> None:
    summary = talk(tmp_path, dnp3_ask(1, READ), ("d", dnp3(b"\x41\xc1\x81\0\0", to=1, by=4, control=0x44)),
                   ("d", dnp3(b"\x83\x05\x64", to=1, by=4, control=0x44)))
    assert summary.errors == ["1 DNP3 message not read: a segment is missing."]


# -- the stream --------------------------------------------------------------
def test_frames_split_joined_and_damaged(tmp_path: Path) -> None:
    (_c, one), (_c, two) = dnp3_ask(1, READ, b"\x3c\x02\x06"), dnp3_ask(2, DIRECT, output(7))
    summary = talk(tmp_path, ("c", one[:7]), ("c", one[7:] + two[:12]), ("c", two[12:]), ("d", dnp3_say(1)[1] + dnp3_say(2, output(7))[1]))
    assert asked(summary) == {"Read": ("read", 1, 0, 0), "Direct Operate": ("control", 1, 0, 0)}
    damaged = bytearray(two)
    damaged[-1] ^= 0xFF
    path = save(tmp_path, tcp(20000, [("c", one), ("c", bytes(damaged))]), name="damaged.pcap")
    summary = analyze_dnp3(path, show_status=False)
    assert told(summary) == [("LOW", "Damaged DNP3 frames", CLIENT, DEVICE)] and done(summary) == []


def test_link_frames_padding_and_a_bare_ack(tmp_path: Path) -> None:
    link = dnp3(b"", control=0xC9)  # asks for the link's status
    padded = udp(20000, [("c", link)])[0]
    raw = Ether(bytes(padded) + bytes(8))
    raw.time = T0
    path = tmp_path / "padded.pcap"
    wrpcap(str(path), [raw, *tcp(20000, [])])
    summary = analyze_dnp3(path, show_status=False)
    assert (summary.protocol_packets, summary.commands, summary.anomalies) == (1, {"Link: Request link status": 1}, [])


def test_the_function_tells_who_asks_when_only_an_answer_was_captured(tmp_path: Path) -> None:
    summary = analyze(tmp_path, tcp(20000, [dnp3_say(1)], opened=False))
    assert (summary.client_ips, summary.server_ips) == ({CLIENT: 1}, {DEVICE: 1}) and summary.commands == {"Response": 1}


def test_bytes_that_only_look_like_a_frame_on_another_port(tmp_path: Path) -> None:
    summary = analyze(tmp_path, tcp(8080, [("c", b"GET /x\x05\x64abc\x05"), ("d", b"\x05\x64" + bytes(20))]))
    assert (summary.protocol_packets, summary.anomalies, summary.errors) == (0, [], [])


def test_an_unusual_port_and_a_master_on_the_internet(tmp_path: Path) -> None:
    said = [dnp3_ask(1, READ), dnp3_say(1)]
    assert told(analyze(tmp_path, tcp(20001, said))) == [("MEDIUM", "DNP3 on an unusual port", CLIENT, DEVICE)]
    path = save(tmp_path, tcp(20000, said, client="93.184.216.34"), name="public.pcap")
    assert told(analyze_dnp3(path, show_status=False)) == [("HIGH", "DNP3 exposure to a public IP", "93.184.216.34", DEVICE)]


def test_merged_captures_add_up(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    parts = [analyze_dnp3(save(tmp_path, tcp(20000, [dnp3_ask(1, DIRECT, output(7)), dnp3_say(1, output(7))], at=T0 + 100 * n), name=f"{n}.pcap"),
                          show_status=False) for n in range(2)]
    merged = merge_generic_rollup_summaries(parts)
    assert (merged.requests, merged.protocol_packets, len(merged.stations), merged.stations[0].request_count) == (2, 4, 1, 2)
    assert "outstation 4 output 7: latch on" in render_dnp3_summary(merged)


def test_the_report_names_station_command_and_answer(tmp_path: Path) -> None:
    text = render_dnp3_summary(talk(tmp_path, dnp3_ask(1, DIRECT, output(7)), dnp3_say(1, output(7)), ("d", dnp3(b"", to=1, by=4, control=0x0B))))
    for words in ("Points switched over DNP3", f"{CLIENT} -> {DEVICE}", "T1692.001", "outstation 4 output 7: latch on", "accepted", "Outstations"):
        assert words in text, words


def test_a_frame_with_the_checksum_of_a_real_one() -> None:
    frame = bytes.fromhex("056405c001000004e921")
    assert wire.frame_size(frame) == 10 and wire.opens_frame(frame)
    assert wire.read_frame(frame) == wire.Frame(0xC0, 1, 1024, b"", True) and dnp3(b"", control=0xC0, to=1, by=1024) == frame
