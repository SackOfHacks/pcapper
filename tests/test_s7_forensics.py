"""--s7: what was read, written, started, stopped and downloaded, and what the
controllers answered. Message layouts are those of Wireshark's dissectors and
of Thomas Wiens' S7CommPlusDriver."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, done, save, tcp, told
from pcapper import s7
from pcapper.reporting import render_s7_summary
from pcapper.s7 import analyze_s7

READ, WRITE, PI, STOP = 4, 5, 0x28, 0x29
BIT, BYTE, CHAR, WORD, INT, DWORD, DINT, REAL = range(1, 9)
I, Q, M, DB, C, T = 0x81, 0x82, 0x83, 0x84, 0x1C, 0x1D
OK, NOT_THERE, BAD_ADDRESS = b"\xff", b"\x0a", b"\x05"


# -- messages ----------------------------------------------------------------
def tpkt(unit: bytes) -> bytes:
    return struct.pack(">BBH", 3, 0, len(unit) + 4) + unit


def iso(message: bytes, last: bool = True) -> bytes:
    return tpkt(b"\x02\xf0" + (b"\x80" if last else b"\0") + message)


def job(number: int, params: bytes, data: bytes = b"") -> bytes:
    return iso(struct.pack(">BBHHHH", 0x32, 1, 0, number, len(params), len(data)) + params + data)


def reply(number: int, params: bytes, data: bytes = b"", error: int = 0) -> bytes:
    return iso(struct.pack(">BBHHHHH", 0x32, 3, 0, number, len(params), len(data), error) + params + data)


def service(number: int, group: int, code: int, data: bytes = b"\x0a\0\0\0", answers: bool = False, error: int = 0, more: int = 0) -> bytes:
    """A user data message; as an answer it carries an error code."""
    params = b"\0\1\x12" + (bytes([8, 0x12, 0x80 | group, code, 1, 0, more]) + struct.pack(">H", error) if answers else bytes([4, 0x11, 0x40 | group, code, 0]))
    return iso(struct.pack(">BBHHHH", 0x32, 7, 0, number, len(params), len(data)) + params + data)


def item(area: int, byte: int, size: int = BYTE, count: int = 1, block: int = 0, bit: int = 0) -> bytes:
    place = byte if area in (C, T) else byte * 8 + bit
    return b"\x12\x0a\x10" + bytes([size]) + struct.pack(">HHB", count, block, area) + place.to_bytes(3, "big")


def value(kind: int, data: bytes, code: bytes = b"\0") -> bytes:
    """An item's data; its length counts bits for the types 3 to 5."""
    return code + bytes([kind]) + struct.pack(">H", len(data) * 8 if kind in (4, 5) else len(data)) + data


def reads(number: int, *items: bytes) -> bytes:
    return job(number, bytes([READ, len(items)]) + b"".join(items))


def writes(number: int, *pairs: tuple[bytes, bytes]) -> bytes:
    values = [data + bytes(len(data) % 2) for _item, data in pairs[:-1]] + [pairs[-1][1]]
    return job(number, bytes([WRITE, len(pairs)]) + b"".join(one for one, _data in pairs), b"".join(values))


def program(number: int, name: bytes, block: bytes = b"") -> bytes:
    """A program invocation service."""
    return job(number, bytes([PI]) + bytes(6) + b"\xfd" + struct.pack(">H", len(block)) + block + bytes([len(name)]) + name)


def blocks(*names: bytes) -> bytes:
    return bytes([len(names), 0]) + b"".join(names)


def load(number: int, name: bytes, size: int = 200) -> bytes:
    return job(number, b"\x1a\0\1\0\0\0\0\0\x09_" + name + b"\x0d1" + b"%06d%06d" % (size, size - 60))


def analyze(folder: Path, *said: tuple[str, bytes], port: int = 102, name: str = "talk.pcap", **ends):
    return analyze_s7(save(folder, tcp(port, said, **ends), name=name), show_status=False)


# -- reading and writing -----------------------------------------------------
def test_each_value_of_a_write_has_its_own_answer(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", writes(1, (item(DB, 4, REAL, block=7), value(7, struct.pack(">f", 1234567.5))), (item(M, 3, BIT, bit=5), value(3, b"\1")),
                                               (item(DB, 900, INT, block=7), value(5, struct.pack(">h", -2))))),
                      ("d", reply(1, bytes([WRITE, 3]), OK + OK + BAD_ADDRESS)))
    assert done(summary) == [("Values written", "DB7.DBD4: 1234568, M3.5: on, DB7.DBW900: -2", "2 accepted, 1 refused (invalid address)")]
    assert told(summary) == [("MEDIUM", "Values written over S7", CLIENT, DEVICE)]
    assert asked(summary) == {"Write Var": ("write", 1, 1, 0)}
    assert summary.targets == {f"{DEVICE} DB7.DBD4": 1, f"{DEVICE} M3.5": 1, f"{DEVICE} DB7.DBW900": 1}


@pytest.mark.parametrize("one, data, shown", [
    (item(DB, 2, DINT, block=1), value(5, struct.pack(">i", 12_345_678)), "DB1.DBD2: 12345678"),
    (item(DB, 2, WORD, 3, 1), value(4, struct.pack(">3H", 1, 2, 3)), "DB1.DBW2 ×3: 1 2 3"),
    (item(DB, 2, CHAR, 5, 1), value(9, b"Start"), "DB1.DBB2 ×5: 'Start'"),
    (item(DB, 2, BYTE, 2, 1), value(4, b"\xde\xad"), "DB1.DBB2 ×2: 0xDEAD"),  # nothing says what the two bytes are
    (item(DB, 0, BYTE, 12, 1), value(4, bytes(range(12))), "DB1.DBB0 ×12: 00 01 02 03 04 05 06 07 …"),
    (item(T, 9, 29), value(9, b"\x00\x10"), "T9: 0x0010"), (item(C, 3, 28, 2), value(9, bytes(4)), "C3 ×2: 0x00000000"),
])
def test_values_are_shown_by_their_type(tmp_path: Path, one: bytes, data: bytes, shown: str) -> None:
    summary = analyze(tmp_path, ("c", writes(1, (one, data))), ("d", reply(1, bytes([WRITE, 1]), OK)))
    assert [detail for _what, detail, _outcome in done(summary)] == [shown]


def test_writing_the_inputs_and_outputs_themselves_is_graded_higher(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", writes(1, (item(Q, 0, BIT, bit=1), value(3, b"\1")))), ("d", reply(1, bytes([WRITE, 1]), OK)))
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [("HIGH", "Inputs or outputs written over S7", "T0835")]


def test_the_memory_table_says_who_uses_what(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", reads(1, item(DB, 10, WORD, 5, 3))), ("d", reply(1, bytes([READ, 1]), value(4, bytes(10), OK))),
                      ("c", writes(2, (item(DB, 2, BYTE, block=3), value(4, b"\1")))), ("d", reply(2, bytes([WRITE, 1]), OK)))
    assert [(row.area, row.min_byte, row.max_byte, row.read_count, row.written_count) for row in summary.memory] == [("DB3", 2, 19, 1, 1)]
    assert "2 to 19" in render_s7_summary(summary)


def test_addresses_and_functions_tried_in_vain(tmp_path: Path) -> None:
    said = [part for n in range(12) for part in (("c", reads(n, item(DB, 0, block=100 + n))), ("d", reply(n, bytes([READ, 1]), value(0, b"", NOT_THERE))))]
    summary = analyze(tmp_path, *said)
    assert told(summary) == [("MEDIUM", "S7 addresses tried in vain", CLIENT, DEVICE)]
    said = [part for n in range(9) for part in (("c", job(n, bytes([0x60 + n]))), ("d", reply(n, bytes([0x60 + n]), error=0x8104)))]
    assert told(analyze(tmp_path, *said, name="functions.pcap")) == [("MEDIUM", "S7 commands tried in vain", CLIENT, DEVICE)]


# -- the program -------------------------------------------------------------
def test_a_stop_and_the_start_that_ends_it_are_one_finding(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", job(1, bytes([STOP]) + bytes(5) + b"\x09P_PROGRAM")), ("d", reply(1, bytes([STOP]))),
                      ("c", program(2, b"P_PROGRAM", b"C ")), ("d", reply(2, bytes([PI]))))
    (row,) = summary.anomalies
    assert (row.severity, row.title, row.attack) == ("HIGH", "Controller stopped and started over S7", "T0858")
    assert row.description == "stopped for 2.0 s, then cold start; accepted"
    assert done(summary) == [("Controller stopped", "", "accepted"), ("Controller started", "cold start", "accepted")]


def test_a_refused_stop(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", job(1, bytes([STOP]) + bytes(5) + b"\x09P_PROGRAM")), ("d", reply(1, bytes([STOP]), error=0x8001)))
    (row,) = summary.anomalies
    assert (row.severity, row.title, row.attack) == ("MEDIUM", "Controller stopped over S7 refused", "")
    assert row.description == "refused (not possible in the block's state)"


def test_a_download_replaces_the_blocks_it_deletes_first(tmp_path: Path) -> None:
    said = [("c", program(1, b"_DELE", blocks(b"0A00007P", b"0C00002P"))), ("d", reply(1, bytes([PI]))),
            ("c", load(2, b"0A00007P")), ("d", reply(2, b"\x1a")),
            ("d", job(3, b"\x1b\0\0\0\0\0\0\0\x09_0A00007P")), ("c", reply(3, b"\x1b\0", b"\0\x04\0\xfbblock")),  # fetched by the controller
            ("d", job(4, b"\x1c\0\0\0\0\0\0\0\x09_0A00007P")), ("c", reply(4, b"\x1c")),
            ("c", program(5, b"_INSE", blocks(b"0A00007P"))), ("d", reply(5, bytes([PI])))]
    summary = analyze(tmp_path, *said)
    assert done(summary) == [("Block deleted", "DB7, FC2", "2 accepted"), ("Block downloaded", "DB7: 200 bytes", "accepted"),
                             ("Block activated", "DB7", "accepted")]
    assert [(row.title, row.severity, row.attack, row.told_by) for row in summary.anomalies] == [
        ("Program downloaded over S7", "HIGH", "T0843", "Files"), ("Program blocks deleted over S7", "HIGH", "T0809", "")]
    assert summary.anomalies[1].description.startswith("FC2;")  # DB7 came back
    assert asked(summary)["Download block"] == ("read", 1, 0, 0) and summary.client_ips == {CLIENT: 10}


def test_on_another_port_no_other_report_tells_of_the_download(tmp_path: Path) -> None:
    from pcapper import port_overrides

    path = save(tmp_path, tcp(10_102, [("c", load(2, b"0A00007P")), ("d", reply(2, b"\x1a"))]))
    port_overrides.register("tcp", 10_102, "s7", "user", path)
    try:
        assert [(row.title, row.told_by) for row in analyze_s7(path, show_status=False).anomalies] == [("Program downloaded over S7", "")]
    finally:
        port_overrides.clear()


def test_firmware_rom_reset_clock_and_leds(tmp_path: Path) -> None:
    clock = b"\xff\x09\0\x0a\0\x19\x14\x08\x20\x11\x59\x33\x12\x34"  # the century byte says 19 in every year
    summary = analyze(tmp_path, ("c", load(1, b"P_BESY_BG"[:8])), ("d", reply(1, b"\x1a")), ("c", program(2, b"_MODU", b"EP")), ("d", reply(2, bytes([PI]))),
                      ("c", service(3, 1, 12)), ("d", service(3, 1, 12, answers=True)), ("c", service(4, 7, 2, clock)), ("d", service(4, 7, 2, answers=True)),
                      ("c", service(5, 1, 22)), ("d", service(5, 1, 22, answers=True)))
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [
        ("HIGH", "Firmware written over S7", "T1693.001"), ("MEDIUM", "Memory copied to ROM over S7", "T0889"),
        ("HIGH", "Controller memory reset over S7", "T0809"), ("LOW", "Controller clock set over S7", "")]
    assert ("Clock set", "2014-08-20 11:59:33", "accepted") in done(summary) and ("LEDs flashed", "", "accepted") in done(summary)


def test_values_modified_and_forced_from_a_variable_table(tmp_path: Path) -> None:
    def table(*entries: tuple[bytes, bytes]) -> bytes:
        places, contents = b"".join(place for place, _data in entries), b"".join(value(9, data, b"\0") + bytes(len(data) % 2) for _place, data in entries)
        body = struct.pack(">HH", 20, 2 + len(places) + len(contents)) + bytes(20) + struct.pack(">H", len(entries)) + places + contents
        return b"\xff\x09" + struct.pack(">H", len(body)) + body

    word, bit = struct.pack(">BBHH", 2, 1, 0, 4), struct.pack(">BBHH", 16, 1, 0, 8)
    summary = analyze(tmp_path, ("c", service(1, 1, 8, table((word, b"\xde\xad"), (bit, b"\1")))), ("d", service(1, 1, 8, answers=True)),
                      ("c", service(2, 1, 9, table((struct.pack(">BBHH", 115, 2, 9, 40), bytes(8))))), ("d", service(2, 1, 9, answers=True)))
    assert done(summary) == [("Values written", "MW4: 0xDEAD, I8.1: on", "2 accepted"),
                             ("Values forced", "DB9.DBD40 ×2: 00 00 00 00 00 00 00 00", "accepted")]
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [
        ("MEDIUM", "Values written over S7", "T0836"), ("HIGH", "Values forced over S7", "T0831")]


def test_an_upload_and_the_services_of_an_nc(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", job(1, b"\x1d\0\0\0\0\0\0\0\x09_0800001A")), ("d", reply(1, b"\x1d\0\0\0\0\0\0\7")),
                      ("c", program(2, b"_N_F_DELE", b"\x0c_N_PART1_MPF")), ("d", reply(2, bytes([PI]))),
                      ("c", program(3, b"_N_TMGETT")), ("d", reply(3, bytes([PI]))), ("c", program(4, b"_N_UNSEEN")), ("d", reply(4, bytes([PI]))))
    assert [(row.severity, row.title, row.told_by) for row in summary.anomalies] == [
        ("MEDIUM", "Program uploaded over S7", "Files"), ("HIGH", "File deleted over S7", "")]
    kinds = {name: row[0] for name, row in asked(summary).items()}
    assert kinds == {"Start upload": "read", "PI-Service _N_F_DELE": "control", "PI-Service _N_TMGETT": "setup", "PI-Service _N_UNSEEN": "other"}


# -- logons ------------------------------------------------------------------
def scrambled(password: bytes) -> bytes:
    sent = bytearray()
    for index, byte in enumerate(password.ljust(8)):
        sent.append(byte ^ 0x55 ^ (sent[index - 2] if index > 1 else 0))
    return b"\xff\x09\0\x08" + bytes(sent)


def test_guessed_passwords(tmp_path: Path) -> None:
    said = [part for n in range(11) for part in (("c", service(n, 5, 1, scrambled(b"word%04d" % n))),
                                                 ("d", service(n, 5, 1, answers=True, error=0xD602 if n < 10 else 0)))]
    summary = analyze(tmp_path, *said)
    assert [(row.severity, row.title, row.attack) for row in summary.anomalies] == [("CRITICAL", "S7 password guessing, one accepted", "T1110.001")]
    refused = analyze(tmp_path, *said[:2], name="one.pcap")
    assert told(refused) == [("LOW", "S7 password refused", CLIENT, DEVICE)]
    assert "--creds" in render_s7_summary(refused) and "word0000" not in render_s7_summary(refused)
    assert s7.plc_password(service(1, 5, 1, scrambled(b"word0000"))) == "word0000"


# -- what a controller says of itself ----------------------------------------
def test_a_controller_that_stops_by_itself(tmp_path: Path) -> None:
    mode = lambda state: iso(struct.pack(">BBHHHH", 0x32, 7, 0, 0, 8, 0) + bytes([1, 0, 0x10, 0x10, 0, 0, state, 0]))  # noqa: E731
    summary = analyze(tmp_path, ("d", mode(2)), ("d", mode(0)))
    assert told(summary) == [("MEDIUM", "Controller went to STOP", CLIENT, DEVICE)]
    assert summary.anomalies[0].description.startswith("no command for it in the capture; before: RUN")
    said = [("d", mode(2)), ("c", job(1, bytes([STOP]) + bytes(5) + b"\x09P_PROGRAM")), ("d", reply(1, bytes([STOP]))), ("d", mode(0))]
    assert told(analyze(tmp_path, *said, name="told.pcap")) == [("HIGH", "Controller stopped over S7", CLIENT, DEVICE)]


def test_order_number_and_name_from_the_status_lists(tmp_path: Path) -> None:
    def listed(ident: int, index: int, *records: bytes) -> bytes:
        body = struct.pack(">4H", ident, index, len(records[0]), len(records)) + b"".join(records)
        return b"\xff\x09" + struct.pack(">H", len(body)) + body

    modules = [struct.pack(">H", index) + b"6ES7 315-2EH14-0AB0 " + bytes([0, 0xC0]) + version for index, version in ((1, b"\0\1\0\1"), (7, b"\x56\3\2\6"))]
    names = [struct.pack(">H", index) + text.ljust(32, b"\0") for index, text in ((1, b"Pump station"), (5, b"S C-X4U"), (7, b"CPU 315-2 PN/DP"))]
    first, second = listed(0x1C, 0, *names)[:40], listed(0x1C, 0, *names)[40:]
    summary = analyze(tmp_path, ("c", service(1, 4, 1, b"\xff\x09\0\4\0\x11\0\0")), ("d", service(1, 4, 1, listed(0x11, 0, *modules), True)),
                      ("c", service(2, 4, 1, b"\xff\x09\0\4\0\x1c\0\0")), ("d", service(2, 4, 1, first, True, more=1)),
                      ("c", iso(struct.pack(">BBHHHH", 0x32, 7, 0, 3, 12, 4) + b"\0\1\x12\x08\x12\x44\1\1\0\0\0\0" + b"\x0a\0\0\0")),
                      ("d", service(3, 4, 1, b"\xff\x09\0\0" + second, True)))
    (device,) = [row.detail for row in summary.artifacts if row.kind == "device"]
    assert device == "Pump station: CPU 315-2 PN/DP, 6ES7 315-2EH14-0AB0, firmware V3.2.6, S/N S C-X4U"


# -- connections -------------------------------------------------------------
def calls(called: bytes, answer: int | None = 0xD0) -> list[tuple[str, bytes]]:
    ends = b"\xc0\1\x0a\xc1\2\1\0\xc2" + bytes([len(called)]) + called
    units = [("c", 0xE0)] + ([("d", answer)] if answer else [])
    return [(side, tpkt(bytes([len(ends) + 6, kind]) + b"\0\0\0\1\0" + ends)) for side, kind in units]


def test_a_client_says_what_it_is_and_which_module_it_calls(tmp_path: Path) -> None:
    summary = analyze(tmp_path, *calls(b"\1\2"), *calls(b"SIMATIC-ROOT-ES"), *calls(b"\2\x23", None))
    assert {(row.role, row.module, row.attempt_count, row.unanswered_count) for row in summary.connections} == {
        ("programming device", "rack 0 slot 2", 1, 0), ("TIA Portal", "SIMATIC-ROOT-ES", 1, 0), ("operator panel", "rack 1 slot 3", 1, 1)}
    assert told(summary) == []


def test_racks_and_slots_tried_in_vain(tmp_path: Path) -> None:
    said = [part for slot in range(10) for part in calls(bytes([1, slot]), 0x80 if slot != 2 else 0xD0)]
    summary = analyze(tmp_path, *said)
    assert told(summary) == [("MEDIUM", "S7 racks and slots tried in vain", CLIENT, DEVICE)]
    assert summary.anomalies[0].description.startswith("9 different ones: rack 0 slot 0, rack 0 slot 1")


# -- S7comm-plus -------------------------------------------------------------
def vlq(number: int) -> bytes:
    out = [number & 0x7F]
    while number := number >> 7:
        out.append(number & 0x7F | 0x80)
    return bytes(out[::-1])


def plus(code: int, number: int, body: bytes, answers: bool = False, version: int = 2, parts: int = 1) -> bytes:
    if answers:
        message = b"\x32\0\0" + struct.pack(">HHHB", code, 0, number, 0) + body
    else:
        message = b"\x31\0\0" + struct.pack(">HHHIB", code, 0, number, 0x3A1, 0x34) + body
    step = -(-len(message) // parts)
    frames = []
    for at in range(0, len(message), step):
        last = at + step >= len(message)
        piece = message[at:at + step]
        frames.append(iso(bytes([0x72, version]) + struct.pack(">H", len(piece)) + piece + (bytes([0x72, version, 0, 0]) if last else b"")))
    return b"".join(frames)


CREATE, DELETE, SET, SET_MANY = 0x04CA, 0x04D4, 0x04F2, 0x0542
GOOD, REFUSED = vlq(0), b"\x80\x80\x80\x80\x80\x80\x81\xff\x9c"  # -100 in its low 16 bits


def variable(block: int, *steps: int) -> bytes:
    return vlq(0) + vlq(0x8A0E0000 + block) + vlq(len(steps) + 1) + vlq(2550) + b"".join(vlq(step) for step in steps)


def written(*pairs: tuple[bytes, bytes]) -> bytes:
    return bytes(4) + vlq(len(pairs)) + vlq(len(pairs)) + b"".join(place for place, _data in pairs) \
        + b"".join(vlq(index) + data for index, (_place, data) in enumerate(pairs, 1)) + b"\0"


@pytest.mark.parametrize("data, shown", [
    (b"\0\1\1", "on"), (b"\0\3\x12\x34", "4660"), (b"\0\7\xff\xfe", "-2"), (b"\0\4\x84\x00", "512"), (b"\0\x08\x7f", "-1"),
    (b"\0\x0e" + struct.pack(">f", 21.5), "21.5"), (b"\0\x0b\xde\xad", "0xDEAD"), (b"\0\x15\2OK", "'OK'"), (b"\x10\2\3\1\2\3", "1 2 3"),
    (b"\0\x14\0\3abc", "3 bytes"),
])
def test_plus_values_of_every_type(tmp_path: Path, data: bytes, shown: str) -> None:
    summary = analyze(tmp_path, ("c", plus(SET_MANY, 1, written((variable(3, 9), data)))), ("d", plus(SET_MANY, 1, GOOD + b"\0", True)))
    assert done(summary) == [("Values written", f"DB3 symbol 0x9: {shown}", "accepted")]


def test_plus_writes_refused_as_a_whole_and_one_by_one(tmp_path: Path) -> None:
    pair = (variable(3, 9), b"\0\3\0\1"), (variable(4, 1, 2), b"\0\1\0")
    summary = analyze(tmp_path, ("c", plus(SET_MANY, 1, written(*pair), parts=2)), ("d", plus(SET_MANY, 1, GOOD + b"\2" + REFUSED + b"\0", True)))
    assert done(summary) == [("Values written", "DB3 symbol 0x9: 1, DB4 symbol 0x1.0x2: off", "1 accepted, 1 refused (access denied)")]
    summary = analyze(tmp_path, ("c", plus(SET_MANY, 1, written(*pair))), ("d", plus(SET_MANY, 1, REFUSED, True)), name="all.pcap")
    assert told(summary) == [("LOW", "Values written over S7 refused", CLIENT, DEVICE)]


def test_plus_stop_download_and_what_belongs_to_the_session(tmp_path: Path) -> None:
    named = b"\xa3\x81\x69\0\x15\4Main"
    summary = analyze(tmp_path, ("c", plus(CREATE, 1, struct.pack(">I", 285) + bytes(20))), ("d", plus(CREATE, 1, GOOD + b"\1" + vlq(0x3A1), True)),
                      ("c", plus(SET, 2, struct.pack(">I", 0x3A1) + vlq(1) + vlq(300) + b"\0\1\1")), ("d", plus(SET, 2, GOOD, True)),
                      ("c", plus(SET, 3, struct.pack(">I", 52) + vlq(1) + vlq(2167) + b"\0\7\0\1")), ("d", plus(SET, 3, GOOD, True)),
                      ("c", plus(CREATE, 4, struct.pack(">I", 3) + bytes(8) + named, version=3)), ("d", plus(CREATE, 4, GOOD + b"\1\x90\x00", True)))
    assert told(summary) == [("HIGH", "Program downloaded over S7", CLIENT, DEVICE), ("HIGH", "Controller stopped over S7", CLIENT, DEVICE)]
    assert {what for what, _detail, _outcome in done(summary)} == {"Controller stopped", "Block downloaded"}
    assert {name: row[0] for name, row in asked(summary).items()} == {
        "CreateObject, own session": "setup", "SetVariable, own session": "setup", "SetVariable": "control", "CreateObject": "control"}


def test_what_tls_hides_is_said(tmp_path: Path) -> None:
    summary = analyze(tmp_path, ("c", plus(0x05B3, 1, bytes(4))), ("d", plus(0x05B3, 1, GOOD, True)), *(("c", iso(b"\x17\x03\x03\0\x20" + bytes(32))) for _n in range(3)))
    assert summary.errors == [f"3 S7 records between {CLIENT} and {DEVICE} not read: encrypted (TLS)."]


# -- the stream --------------------------------------------------------------
def test_messages_split_joined_and_in_several_units(tmp_path: Path) -> None:
    one, two = reads(1, item(DB, 0, block=1)), job(2, bytes([STOP]) + bytes(5) + b"\x09P_PROGRAM")
    body = one[7:]
    in_units = iso(body[:9], last=False) + iso(body[9:])
    summary = analyze(tmp_path, ("c", in_units[:5]), ("c", in_units[5:] + two[:12]), ("c", two[12:]),
                      ("d", reply(1, bytes([READ, 1]), value(4, b"\7", OK)) + reply(2, bytes([STOP]))))
    assert asked(summary) == {"Read Var": ("read", 1, 0, 0), "PLC Stop": ("control", 1, 0, 0)}


def test_other_protocols_of_port_102_are_not_s7(tmp_path: Path) -> None:
    mms = iso(b"\x01\x00\x01\x00\x61\x0e\x30\x0c\x02\x01\x03\xa0\x07\xa0\x05\x02\x01\x01\x83\x00")
    summary = analyze(tmp_path, *calls(b"\0\1"), ("c", mms), ("d", mms))
    assert (summary.protocol_packets, summary.anomalies) == (0, []) and "no S7 traffic in this capture" in render_s7_summary(summary)


@pytest.mark.parametrize("message", [
    struct.pack(">BBHHHH", 0x32, 1, 0, 1, 400, 0) + b"\4\1",  # parameters longer than the message
    struct.pack(">BBHHHH", 0x32, 1, 0, 1, 5, 0) + b"\4\1\x12\x0a\x10",  # an item cut short
    struct.pack(">BBHHHH", 0x32, 9, 0, 1, 0, 0), b"\x32", b"\x72", b"\x72\1\0\4\x31", b"\x72\1\0\2\x31\0\x72\1\0\0",
])
def test_damaged_messages_do_no_harm(tmp_path: Path, message: bytes) -> None:
    summary = analyze(tmp_path, ("c", iso(message)), ("c", reads(2, item(M, 0))), ("d", reply(2, bytes([READ, 1]), value(4, b"\7", OK))))
    assert asked(summary)["Read Var"][1] >= 1 and [row for row in summary.anomalies if row.severity != "LOW"] == []


# -- the report --------------------------------------------------------------
def test_the_report_and_merged_captures(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    parts = [analyze(tmp_path, *calls(b"\1\2"), ("c", writes(1, (item(DB, 4, INT, block=7), value(5, struct.pack(">h", 5 + n))))),
                     ("d", reply(1, bytes([WRITE, 1]), OK)), name=f"{n}.pcap", at=T0 + 100 * n, client=(CLIENT, OTHER)[n]) for n in range(2)]
    merged = merge_generic_rollup_summaries(parts)
    assert (merged.requests, len(merged.memory), merged.memory[0].written_count, len(merged.connections)) == (4, 1, 2, 2)
    text = render_s7_summary(merged)
    for words in ("DB7.DBW4: 5", "DB7.DBW4: 6", "2 clients -> 1 device", "programming device", "rack 0 slot 2", "Values written over S7"):
        assert words in text, words


def test_threats_tells_a_download_once(tmp_path: Path) -> None:
    from pcapper.threats import analyze_threats

    path = save(tmp_path, tcp(102, [("c", load(2, b"0A00007P")), ("d", reply(2, b"\x1a")),
                                    ("d", job(3, b"\x1b\0\0\0\0\0\0\0\x09_0A00007P")), ("c", reply(3, b"\x1b\0", b"\0\x64\0\xfb" + bytes(100))),
                                    ("d", job(4, b"\x1c\0\0\0\0\0\0\0\x09_0A00007P")), ("c", reply(4, b"\x1c"))]))
    assert [(row["source"], row["summary"]) for row in analyze_threats(path, show_status=False).detections] == [
        ("Files", "PLC program downloaded to a controller")]
