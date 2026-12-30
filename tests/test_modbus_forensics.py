"""--modbus: each request with the device's answer to it. What was written where
and whether the device took it, who disturbed a device, and who only looked
around. The rules follow the Modbus application protocol V1.1b."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, done, save, tcp, told, udp
from pcapper.modbus import analyze_modbus, median_interval
from pcapper.reporting import render_modbus_summary

READ, READ_INPUT, WRITE_COIL, WRITE_REGISTER, DIAGNOSTICS, WRITE_REGISTERS = 3, 4, 5, 6, 8, 16


def adu(number: int, pdu: bytes, unit: int = 1) -> bytes:
    """A Modbus/TCP message: transaction number, protocol 0, length, unit."""
    return struct.pack(">HHHB", number, 0, len(pdu) + 1, unit) + pdu


def words(function: int, *values: int) -> bytes:
    return bytes([function]) + struct.pack(f">{len(values)}H", *values)


def write(place: int, value: int) -> bytes:
    return words(WRITE_REGISTER, place, value)


def readout(*values: int, function: int = READ) -> bytes:
    return bytes([function, 2 * len(values)]) + struct.pack(f">{len(values)}H", *values)


def talk(*exchanges: tuple[bytes, bytes | None], unit: int = 1, **ends: object) -> list:
    """Requests with their answers (None: none captured), numbered from 1."""
    said = []
    for number, (request, answer) in enumerate(exchanges, 1):
        said.append(("c", adu(number, request, unit)))
        if answer is not None:
            said.append(("d", adu(number, answer, unit)))
    return tcp(502, said, **ends)  # type: ignore[arg-type]


def analyze(folder: Path, *conversations: list):
    return analyze_modbus(save(folder, *conversations), show_status=False)


# -- writes ------------------------------------------------------------------
def test_a_write_is_told_with_its_value_and_the_devices_answer(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk(
        (write(5, 11), write(5, 11)),
        (words(WRITE_COIL, 3, 0xFF00), words(WRITE_COIL, 3, 0xFF00)),
        (write(900, 1), b"\x86\x02"),
        (words(WRITE_REGISTERS, 7, 2) + b"\x04" + struct.pack(">2H", 21, 22), words(WRITE_REGISTERS, 7, 2)),
    ))
    assert done(summary) == [
        ("Registers written", "register 5: 11, register 900: 1, registers 7-8: 21 22, unit 1", "2 accepted, 1 refused (illegal data address)"),
        ("Coils written", "coil 3: on, unit 1", "accepted"),
    ]
    assert told(summary) == [
        ("MEDIUM", "Registers written over Modbus", CLIENT, DEVICE), ("MEDIUM", "Coils written over Modbus", CLIENT, DEVICE)]
    assert [row.attack for row in summary.anomalies] == ["T0836", "T1692.001"]
    assert summary.targets == {f"{DEVICE} unit 1 holding register {n}": 1 for n in (5, 900)} | {
        f"{DEVICE} unit 1 holding registers 7-8": 1, f"{DEVICE} unit 1 coil 3": 1}
    # The time and packet are those of the first request, not of its answer.
    assert (summary.anomalies[0].ts, summary.anomalies[0].evidence) == (T0 + 3, ["packet 4"])


def test_a_refused_write_changed_nothing(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk((write(900, 1), b"\x86\x02"), (words(WRITE_COIL, 900, 0), b"\x85\x02")))
    assert told(summary) == [
        ("LOW", "Registers written over Modbus refused", CLIENT, DEVICE), ("LOW", "Coils written over Modbus refused", CLIENT, DEVICE)]
    assert [row.attack for row in summary.anomalies] == ["", ""]  # and it isn't told again as "requests refused"
    assert summary.value_writes == []


def test_acknowledge_is_no_refusal_and_busy_is_one(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk((write(1, 1), b"\x86\x05"), (write(2, 1), b"\x86\x06")))
    assert asked(summary)["Write Single Register"] == ("write", 2, 1, 0)
    assert done(summary)[0][2] == "1 accepted, 1 refused (device busy)"


def test_writes_to_several_units_name_each(tmp_path: Path) -> None:
    said = [part for number, unit in ((1, 1), (2, 2)) for part in (("c", adu(number, write(5, 9), unit)), ("d", adu(number, write(5, 9), unit)))]
    summary = analyze(tmp_path, tcp(502, said))
    assert done(summary) == [("Registers written", "unit 1 register 5: 9, unit 2 register 5: 9", "2 accepted")]


@pytest.mark.parametrize("answers, title, grade", [
    (False, "Broadcast write over Modbus", "HIGH"),  # as every device behind a gateway takes it, none answers
    (True, "Registers written over Modbus", "MEDIUM"),  # a device of its own answers to unit 0 as to any other
])
def test_unit_0_is_everyone_only_when_nobody_answers(tmp_path: Path, answers: bool, title: str, grade: str) -> None:
    said = [("c", adu(1, words(READ, 0, 1), 7)), ("d", adu(1, readout(5), 7)), ("c", adu(2, write(5, 9), 0))]
    said += [("d", adu(2, write(5, 9), 0))] if answers else []
    summary = analyze(tmp_path, tcp(502, said))
    assert told(summary) == [(grade, title, CLIENT, DEVICE)]
    if not answers:
        assert done(summary) == [("Written to all devices", "register 5: 9, unit 0; for every device behind the gateway", "no answer, as when it works")]


def test_writes_that_nothing_answers_are_no_broadcast_when_nothing_ever_answers(tmp_path: Path) -> None:
    said = [("c", adu(1, words(READ, 0, 1), 7)), ("c", adu(2, write(5, 9), 0))]
    assert told(analyze(tmp_path, tcp(502, said))) == [("MEDIUM", "Registers written over Modbus", CLIENT, DEVICE)]


# -- diagnostics that disturb a device ---------------------------------------
def test_listen_only_mode_works_when_no_answer_comes(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk((words(READ, 0, 1), readout(1)), (words(DIAGNOSTICS, 4, 0), None)))
    assert told(summary) == [("HIGH", "Device silenced over Modbus", CLIENT, DEVICE)]
    assert done(summary) == [("Device silenced", "unit 1; answers no more until it is restarted", "no answer, as when it works")]
    refused = analyze_modbus(save(tmp_path, talk((words(DIAGNOSTICS, 4, 0), b"\x88\x01")), name="refused.pcap"), show_status=False)
    assert told(refused) == [("MEDIUM", "Device silenced over Modbus refused", CLIENT, DEVICE)]


def test_restart_and_cleared_counters(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk(
        (words(DIAGNOSTICS, 1, 0xFF00), words(DIAGNOSTICS, 1, 0xFF00)), (words(DIAGNOSTICS, 10, 0), words(DIAGNOSTICS, 10, 0)),
        (words(DIAGNOSTICS, 0, 0x1234), words(DIAGNOSTICS, 0, 0x1234))))
    assert told(summary) == [
        ("HIGH", "Device port restarted over Modbus", CLIENT, DEVICE), ("MEDIUM", "Device counters cleared over Modbus", CLIENT, DEVICE)]
    assert [action for action, _detail, _outcome in done(summary)] == ["Port restarted", "Counters cleared"]
    assert {name: row[0] for name, row in asked(summary).items()} == {
        "Restart Communications Option": "control", "Clear Counters and Diagnostic Register": "control", "Return Query Data": "read"}


# -- looking around ----------------------------------------------------------
def test_functions_addresses_and_units_tried_in_vain(tmp_path: Path) -> None:
    functions = talk(*((bytes([code, 0, 0, 0, 1]), bytes([0x80 | code, 1])) for code in (1, 2, 3, 4, 7, 11, 12, 17)))
    places = talk(*((words(READ, 1000 * n, 1), b"\x83\x02") for n in range(12)), client=OTHER, sport=40_001)
    asks_units = [("c", adu(unit, words(READ, 0, 1), unit)) for unit in range(1, 13)]
    asks_units.insert(1, ("d", adu(1, readout(4), 1)))
    units = tcp(502, asks_units, client="10.0.0.7", sport=40_002)
    findings = {row.src: (row.severity, row.title, row.description, row.attack)
                for row in analyze(tmp_path, functions, places, units).anomalies if "in vain" in row.title}
    assert findings[CLIENT][:2] == ("MEDIUM", "Modbus functions tried in vain") and findings[CLIENT][2].startswith("8 different ones: ")
    assert findings[OTHER] == ("MEDIUM", "Modbus addresses tried in vain", "12 coils or registers that the device does not have; "
                               "12 requests refused: illegal data address", "T0861")
    assert findings["10.0.0.7"] == ("MEDIUM", "Modbus units tried in vain", "11 of 12 unit numbers did not answer", "T0846")


def test_one_wrong_address_polled_all_day_is_no_probing(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk(*[(words(READ, 900, 1), b"\x83\x02")] * 40))
    assert told(summary) == [("LOW", "Modbus requests refused", CLIENT, DEVICE)]


def test_identity_is_read_from_the_objects_the_device_declares(tmp_path: Path) -> None:
    ask = b"\x2b\x0e\x01\x00"
    one = b"\x2b\x0e\x01\x01\x00\x00\x01" + b"\x00\x06vendor" + b"\x01\x07product"  # says 1, sends 2
    summary = analyze(tmp_path, talk((ask, one)))
    assert [row.identity for row in summary.devices] == ["vendor"]
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [("MEDIUM", "Modbus devices identified", "T0888")]
    cut = b"\x2b\x0e\x01\x01\x00\x00\x02" + b"\x00\x06vendor" + b"\x01\x0apro"
    assert analyze_modbus(save(tmp_path, talk((ask, cut)), name="cut.pcap"), show_status=False).devices[0].identity == "vendor"  # not "pro"


def test_a_client_that_also_works_with_the_device_may_ask_what_it_is(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk((b"\x11", b"\x11\x05PM850"), (words(READ, 0, 1), readout(1))))
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [("LOW", "Modbus devices identified", "")]


# -- polling, and what stands in the registers -------------------------------
def test_the_interval_is_that_of_the_requests(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk(*[(words(READ, 0, 2), readout(1, 2))] * 5))  # a packet a second: every two seconds
    (row,) = summary.reads
    assert (row.place, row.read_count, median_interval(row.intervals)) == ("holding registers 0-1", 5, 2.0)
    assert told(summary) == [] and "polling only, nothing was written" in render_modbus_summary(summary)


def test_text_in_registers_and_the_range_of_values(tmp_path: Path) -> None:
    text = [int.from_bytes(b"PUMP-07A"[at:at + 2], "big") for at in range(0, 8, 2)]
    summary = analyze(tmp_path, talk(
        (words(READ, 10, 4), readout(*text)), (words(READ, 90, 1), readout(40)), (words(READ, 90, 1), readout(55)), (write(90, 70), write(90, 70))))
    assert summary.devices[0].texts == {"holding registers: PUMP-07A": 1}
    low, high, seen, _when_low, _when_high = summary.register_ranges[(DEVICE, 1, "holding_register", 90)]
    assert (low, high, seen) == (40, 70, 3)
    ((row,), (change,)) = (summary.values, summary.value_writes)
    assert (row.place, row.last_value, row.change_count, dict(row.writers)) == ("unit 1 holding register 90", 70, 2, {CLIENT: 1})
    assert (change.old, change.new, change.min_value, change.max_value, change.seen_count) == (55, 70, 40, 55, 2)


# -- the stream --------------------------------------------------------------
def test_messages_split_and_joined_over_segments(tmp_path: Path) -> None:
    first, second = adu(1, words(READ, 0, 1)), adu(2, write(5, 9))
    summary = analyze(tmp_path, tcp(502, [
        ("c", first[:5]), ("c", first[5:] + second[:9]), ("c", second[9:]), ("d", adu(1, readout(1)) + adu(2, write(5, 9)))]))
    assert asked(summary) == {"Read Holding Registers": ("read", 1, 0, 0), "Write Single Register": ("write", 1, 0, 0)}
    assert summary.write_log[0].packet == 5  # where the write begins


def test_a_lost_segment_costs_only_its_own_messages(tmp_path: Path) -> None:
    packets = talk(*[(words(READ, n, 1), readout(n)) for n in range(6)])
    summary = analyze(tmp_path, packets[:5] + packets[6:])  # without the second request
    assert asked(summary)["Read Holding Registers"] == ("read", 5, 0, 0)
    assert summary.lone_count == 1


def test_repeated_segments_and_a_bare_ack_count_once(tmp_path: Path) -> None:
    packets = talk((write(5, 9), write(5, 9)))
    again = packets[3].copy()
    again.time = packets[3].time + 0.2
    summary = analyze(tmp_path, packets, [again])
    assert asked(summary) == {"Write Single Register": ("write", 1, 0, 0)}


def test_a_client_that_never_counts_its_transactions(tmp_path: Path) -> None:
    said = [part for n in range(4) for part in (("c", adu(0, write(n, n))), ("d", adu(0, write(n, n))))]
    assert asked(analyze(tmp_path, tcp(502, said))) == {"Write Single Register": ("write", 4, 0, 0)}


def test_duration_spans_the_times_whatever_the_order(tmp_path: Path) -> None:
    packets = talk((words(READ, 0, 1), readout(1)))
    summary = analyze_modbus(tmp_path / "view.pcap", show_status=False, packets=list(reversed(packets)))
    assert summary.duration == pytest.approx(1.0)


# -- the port ----------------------------------------------------------------
def test_something_else_on_the_port_and_damaged_messages(tmp_path: Path) -> None:
    web = tcp(502, [("c", b"GET / HTTP/1.1\r\nHost: plc\r\n\r\n"), ("d", b"HTTP/1.1 400 Bad Request\r\n\r\n")])
    assert told(analyze(tmp_path, web)) == [("MEDIUM", "Something other than Modbus on port 502", CLIENT, DEVICE)]
    noise = tcp(502, [("c", adu(1, words(READ, 0, 1))), ("d", adu(1, readout(1))), ("c", b"\xde\xad\xbe\xef" * 5)])
    broken = analyze_modbus(save(tmp_path, noise, name="noise.pcap"), show_status=False)
    assert told(broken) == [("LOW", "Malformed Modbus messages", CLIENT, DEVICE)]


def test_an_unusual_port_is_told_when_the_messages_prove_it(tmp_path: Path) -> None:
    from pcapper import port_overrides

    said = [part for n in range(12) for part in (("c", adu(n, words(READ, n, 1))), ("d", adu(n, readout(n))))]
    try:
        for name, origin, expected in (("proven.pcap", "auto: Modbus/TCP messages", [("MEDIUM", "Modbus on an unusual port", CLIENT, DEVICE)]),
                                       ("declared.pcap", "user", [])):  # what the user said is no surprise
            path = save(tmp_path, tcp(5020, said), name=name)
            port_overrides.register("tcp", 5020, "modbus", origin, path)
            summary = analyze_modbus(path, show_status=False)
            assert (summary.request_count, told(summary)) == (12, expected)
    finally:
        port_overrides.clear()


def test_a_device_reached_from_the_internet(tmp_path: Path) -> None:
    summary = analyze(tmp_path, talk((words(READ, 0, 1), readout(1)), client="93.184.216.34"))
    (row,) = summary.anomalies
    assert (row.severity, row.src, row.dst, row.attack, row.ts) == ("HIGH", "93.184.216.34", DEVICE, "T0883", T0 + 3)


# -- the reports that read this one ------------------------------------------
def test_merged_captures_add_up(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    parts = [analyze_modbus(save(tmp_path, talk((write(5, 9), write(5, 9)), at=T0 + 100 * n), name=f"{n}.pcap"), show_status=False) for n in range(2)]
    merged = merge_generic_rollup_summaries(parts)
    assert (merged.request_count, merged.modbus_packets, merged.first_seen) == (2, 4, parts[0].first_seen)
    text = render_modbus_summary(merged)
    assert "2 requests" in text and "register 5: 9" in text


def test_ot_commands_and_the_timeline_name_the_write_once(tmp_path: Path) -> None:
    from pcapper.ot_commands import analyze_ot_commands
    from pcapper.timeline import analyze_timeline

    path = save(tmp_path, talk((write(5, 11), write(5, 11)), (words(READ, 0, 1), readout(1))))
    commands = analyze_ot_commands(path, show_status=False)
    assert [(row.protocol, row.action, row.detail, row.outcome) for row in commands.actions] == [
        ("Modbus", "Registers written", "register 5: 11, unit 1", "accepted")]
    events = [event for event in analyze_timeline(path, CLIENT, show_status=False).events if "register 5: 11" in event.detail]
    assert len(events) == 1


def _only(side: str, packets: list) -> list:
    """What a capture has that sees one direction."""
    return [packet for packet in packets if (packet["IP"].src == DEVICE) == (side == "d")]


def test_an_answer_alone_tells_of_the_write(tmp_path: Path) -> None:
    summary = analyze_modbus(save(tmp_path, _only("d", talk((write(7, 50), write(7, 50))))), show_status=False)
    row, = summary.writes
    assert (row.write_count, row.accepted_count, dict(row.places), dict(row.values)) == (1, 1, {"holding register 7": 1}, {"50": 1})
    assert [finding.title for finding in summary.anomalies] == ["Registers written over Modbus"] and summary.request_count == 0


def test_a_refusal_alone_says_what_was_refused(tmp_path: Path) -> None:
    refused = talk((write(7, 50), bytes([0x80 | WRITE_REGISTER, 1])), (words(READ, 0, 2), bytes([0x80 | READ, 2])))
    summary = analyze_modbus(save(tmp_path, _only("d", refused)), show_status=False)
    assert {finding.title: finding.description for finding in summary.anomalies} == {
        "Registers written over Modbus refused": "request not captured, unit 1; refused (illegal function)",
        "Modbus requests refused": "1 request refused: illegal data address"}


def test_an_answer_to_nothing_is_told_with_what_it_says(tmp_path: Path) -> None:
    """The capture has the connection from its first packet on, and no request in it."""
    summary = analyze_modbus(save(tmp_path, tcp(502, [("d", adu(1, bytes([0x80 | WRITE_REGISTER, 1])))])), show_status=False)
    assert [(finding.severity, finding.title, finding.src, finding.description) for finding in summary.anomalies] == [
        ("LOW", "Modbus answers nobody asked for", DEVICE,
         "1 of 1, although no request is missing from the capture: Write Single Register refused (illegal function)")]


def test_the_first_segments_of_an_answer_in_the_wrong_order(tmp_path: Path) -> None:
    """Its connection's SYN says which byte is the first."""
    answer = adu(1, write(7, 50))
    packets = tcp(502, [("c", adu(1, write(7, 50))), ("d", answer[:5]), ("d", answer[5:])])
    packets[-1], packets[-2] = packets[-2], packets[-1]
    packets[-1].time, packets[-2].time = packets[-2].time, packets[-1].time
    row, = analyze_modbus(save(tmp_path, packets), show_status=False).writes
    assert (row.write_count, row.accepted_count) == (1, 1)


def test_a_device_that_answers_twice_did_it_once(tmp_path: Path) -> None:
    """Busy, busy, done: one request."""
    packets = tcp(502, [("c", adu(1, write(7, 50))), *[("d", adu(1, bytes([0x80 | WRITE_REGISTER, 6])))] * 3])
    summary = analyze_modbus(save(tmp_path, packets), show_status=False)
    row, = summary.writes
    assert (row.write_count, row.refused_count, summary.lone_count) == (1, 1, 2)


@pytest.mark.parametrize("request_, answer, text", [
    (write(0, 50), write(0, 51), "asked for register 0: 50, answered register 0: 51"),
    (write(0, 50), write(1, 50), "asked for register 0: 50, answered register 1: 50"),
    (words(WRITE_REGISTERS, 1, 2) + b"\4" + bytes(4), words(WRITE_REGISTERS, 1, 3), "asked for registers 1-2, answered registers 1-3"),
    (words(WRITE_COIL, 3, 0xFF00), words(WRITE_COIL, 3, 0), "asked for coil 3: on, answered coil 3: off"),
])
def test_an_answer_that_confirms_another_write(tmp_path: Path, request_: bytes, answer: bytes, text: str) -> None:
    analysis = analyze_modbus(save(tmp_path, talk((request_, answer))), show_status=False)
    row, = [one for one in analysis.anomalies if one.title == "Modbus answers confirm another write"]
    assert row.severity == "LOW" and text in row.description and not row.attack
    assert sum(one.accepted_count for one in analysis.writes) == 1  # the device took it, whatever it says of it


def test_an_answer_that_repeats_the_write_is_nothing_to_tell(tmp_path: Path) -> None:
    analysis = analyze_modbus(save(tmp_path, talk((write(0, 50), write(0, 50)), (words(WRITE_REGISTERS, 1, 2) + b"\4" + bytes(4), words(WRITE_REGISTERS, 1, 2)))),
                              show_status=False)
    assert [row.title for row in analysis.anomalies] == ["Registers written over Modbus"]


def test_a_refusal_without_its_reason(tmp_path: Path) -> None:
    analysis = analyze_modbus(save(tmp_path, talk((write(0, 50), bytes([0x86])))), show_status=False)
    row, = analysis.writes
    assert (row.refused_count, dict(row.refusals)) == (1, {"no reason given": 1})


def test_a_client_that_sends_a_refusal_wrote_nothing(tmp_path: Path) -> None:
    analysis = analyze_modbus(save(tmp_path, talk((bytes([0x86, 1]), None), (write(0, 50), write(0, 50)))), show_status=False)
    assert [(row.write_count, dict(row.places)) for row in analysis.writes] == [(1, {"holding register 0": 1})]
    assert [row.title for row in analysis.anomalies if row.severity == "LOW"] == ["Malformed Modbus messages"]


@pytest.mark.parametrize("size", [0, 1])
def test_a_length_that_leaves_no_room_for_a_function(tmp_path: Path, size: int) -> None:
    strange = struct.pack(">HHHB", 2, 0, size, 1)
    analysis = analyze_modbus(save(tmp_path, tcp(502, [("c", adu(1, words(READ, 0, 1))), ("d", adu(1, readout(0))), ("c", strange)])), show_status=False)
    assert [row.title for row in analysis.anomalies] == ["Malformed Modbus messages"]


def test_a_request_longer_than_the_protocol_allows(tmp_path: Path) -> None:
    fits, too_long = words(READ, 0, 1) + bytes(248), words(READ, 0, 1) + bytes(249)
    assert not analyze_modbus(save(tmp_path, talk((fits, readout(0)))), show_status=False).anomalies
    row, = analyze_modbus(save(tmp_path, talk((too_long, readout(0))), name="long.pcap"), show_status=False).anomalies
    assert (row.severity, row.title) == ("LOW", "Oversized Modbus requests") and "253 bytes" in row.description


def test_the_same_in_datagrams(tmp_path: Path) -> None:
    said = [("c", adu(1, words(READ, 0, 2))), ("d", adu(1, readout(5, 6))), ("c", adu(2, write(7, 90))), ("d", adu(2, write(7, 90)))]
    analysis = analyze_modbus(save(tmp_path, udp(502, said)), show_status=False)
    assert (analysis.modbus_packets, len(analysis.errors)) == (4, 0)
    assert done(analysis) == [("Registers written", "register 7: 90, unit 1", "accepted")]
    assert asked(analysis)["Read Holding Registers"][1:] == (1, 0, 0)


def test_datagrams_of_somebody_else(tmp_path: Path) -> None:
    analysis = analyze_modbus(save(tmp_path, udp(27015, [("c", b"\xff\xff\xff\xffTSource Engine Query\0")] * 3, sport=502)), show_status=False)
    assert not analysis.anomalies and not analysis.modbus_packets
