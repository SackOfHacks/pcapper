"""--rocplus: what is read, written and restarted at a flow computer, and what
it says to that."""

from __future__ import annotations

import random

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, asked, done, roc, save, tcp, told, udp

from pcapper import rocplus
from pcapper.ot_extra import BY_STEP
from pcapper.reporting._ot import render_ot_extra_summary
from pcapper.rocplus import analyze_rocplus, crc16_modbus

PORT = 4000
CONFIGURATION = b"\1\0\2\0\2\1\1" + bytes(11) + b"\6" + bytes(196)


def _say(opcode: int, data: bytes = b"") -> tuple[str, bytes]:
    return "d", roc(opcode, data, to=b"\1\0", by=b"\1\2")


def _ask(opcode: int, data: bytes = b"", **how: bytes) -> tuple[str, bytes]:
    return "c", roc(opcode, data, **how)


def _read(folder, *said: tuple[str, bytes], port: int = PORT, name: str = "talk.pcap"):
    return analyze_rocplus(save(folder, udp(port, said), name=name), show_status=False)


@pytest.mark.parametrize("opcode, data, action, detail, finding", [
    (166, b"\x66\3\1\x08\1", "I/O written", "discrete output 3 parameter 8: 01", "HIGH Outputs written over ROC Plus"),
    (166, b"\x3c\2\1\5\1", "Parameters written", "point 2 of type 60 parameter 5: 01", "MEDIUM Parameters written over ROC Plus"),
    (166, b"\x67\2\2\5\0\1", "Parameters written", "analog input 2 parameter 5 to 6", "MEDIUM Parameters written over ROC Plus"),
    (181, b"\2\x71\1\5\0\0\x20\x40\x71\1\6\0", "Parameters written", "orifice meter 1 parameter 5 and 1 more",
     "MEDIUM Parameters written over ROC Plus"),
    (181, b"\1\x67\2\2\0", "Scan switched off", "analog input 2 parameter 2", "HIGH Points taken out of scan over ROC Plus"),
    (181, b"\1\x5b\0\x1b\5", "Device restarted", "cold start", "HIGH Device restarted over ROC Plus"),
    (181, b"\1\x5b\0\x28\1", "Memory cleared", "history", "HIGH Memory cleared over ROC Plus"),
    (181, b"\1\x60\1\x18\0", "User program stopped", "user program 1", "HIGH User program stopped over ROC Plus"),
    (166, b"\x5c\1\1\4\x39\x30", "Security settings written", "logon 1 parameter 4", "HIGH Security settings written over ROC Plus"),
    (8, b"\0\x1e\x0a\x1c\x0c\xea\x07", "Clock set", "to 2026-12-28 10:30:00", "LOW Clock set over ROC Plus"),
    (11, b"\1\0\2\7\x08", "Parameters written", "opcode table 1 location 0: 07 08", "MEDIUM Parameters written over ROC Plus"),
    (203, b"\6" + b"/flash/data/".ljust(100, b"\0") + b"run.bin".ljust(25, b"\0"), "File deleted", "/flash/data/run.bin",
     "HIGH File deleted over ROC Plus"),
])
def test_what_is_changed(tmp_path, opcode, data, action, detail, finding) -> None:
    analysis = _read(tmp_path, _ask(opcode, data), _say(opcode))
    assert done(analysis) == [(action, detail, "accepted")]
    assert told(analysis) == [(*finding.split(" ", 1), CLIENT, DEVICE)]
    refused = _read(tmp_path, _ask(opcode, data), _say(255, b"\x14\6"), name="refused.pcap")
    assert done(refused) == [(action, detail, "refused (security error)")] and refused.anomalies[0].title.endswith(" refused")


def test_what_is_only_read(tmp_path) -> None:
    said = [_ask(6), _say(6, CONFIGURATION), _ask(180, b"\2\x67\1\x15\x67\2\x15"), _say(180, b"\2\x67\1\x15\0\0\0\0\x67\2\x15\0\0\0\0"),
            _ask(181, b"\1\x5b\0\x1a\0"), _say(181), _ask(107, b"\1"), _say(255, b"\1\4"), ("d", roc(224, to=b"\1\0", by=b"\1\2")),
            _ask(225, b"\7\0"), _say(225)]
    analysis = _read(tmp_path, *said)
    assert asked(analysis) == {
        "Read system configuration": ("read", 1, 0, 0), "Read parameters": ("read", 1, 0, 0), "Write parameters": ("write", 1, 0, 0),
        "Opcode 107": ("other", 1, 1, 0), "Acknowledge report by exception": ("setup", 1, 0, 0)}
    assert told(analysis) == [("MEDIUM", "Parameters written over ROC Plus", CLIENT, DEVICE)]  # a warm start of 0 is none
    assert [item.detail for item in analysis.artifacts] == ["ROC800, unit 1/2"] and analysis.commands["Report by exception"] == 1
    assert "ROC800, unit 1/2" in render_ot_extra_summary(BY_STEP["rocplus"], analysis)


def test_files(tmp_path) -> None:
    path = b"/flash/data".ljust(100, b"\0") + b"run.bin".ljust(25, b"\0")
    data = b"\5\0\0\0" + (4).to_bytes(4, "little") + bytes(4) + b"\4abcd"
    analysis = _read(tmp_path, _ask(203, b"\1\2" + path), _say(203, b"\1\5\0\0\0"), _ask(203, b"\3" + data), _say(203, b"\3\5\0\0\0\4\0\0\0"),
                     _ask(203, b"\4\5\0\0\0"),
                     _say(203, b"\4"), _ask(203, b"\2\6\0\0\0" + bytes(4)), _say(255, b"\x43\7"))
    assert done(analysis) == [("File written", "/flash/data/run.bin", "accepted")]
    assert told(analysis) == [("HIGH", "File written over ROC Plus", CLIENT, DEVICE), ("LOW", "File read over ROC Plus refused", CLIENT, DEVICE)]
    assert asked(analysis)["Read file"] == ("read", 1, 1, 0) and "no such file" in analysis.anomalies[1].description


def test_logons(tmp_path) -> None:
    analysis = _read(tmp_path, *[row for number in range(12) for row in (_ask(17, b"OP1" + number.to_bytes(2, "little") + b"\5"),
        _say(255, b"\x15\6"))],
                     _ask(17, b"OP1\x39\x30\5"), _say(17), _ask(17, b"OP1\x39\x30LOGOUT"), _say(17))
    assert told(analysis) == [("CRITICAL", "ROC Plus password guessing, one accepted", CLIENT, DEVICE)] and "12345" not in str(analysis.anomalies)
    assert asked(analysis) == {"Logon": ("setup", 13, 12, 0), "Logoff": ("setup", 1, 0, 0)}
    long = b"OPERATOR1".ljust(30, b"\0") + b"made-up".ljust(40, b"\0") + b"\5"
    assert [row[1:3] for row in rocplus.credentials(roc(17, long) + roc(17, b"OP1\x39\x30\5"))] == [("OPERATOR1", "made-up"), ("OP1", "12345")]
    assert rocplus.credentials(roc(17, long[:30] + bytes(range(200, 240)) + b"\5")) == [] == rocplus.credentials(roc(17, b"GETSESSIONKEY"))


def test_a_message_for_a_unit_behind_this_one(tmp_path) -> None:
    way = b"\1\0\1\2\2\2\0\0\0\0"
    order, answer = b"\1\x66\1\x15\1", b""
    analysis = _read(tmp_path, _ask(24, way + b"\xb5" + bytes((len(order),)) + order), _say(24, way + b"\xb5\0" + answer),
                     _ask(24, way + b"\xb4\4\1\x67\1\x15"),
                     _say(24, way + b"\xff\2\x03\7"))
    assert done(analysis) == [("I/O written", "discrete output 1 parameter 21 at unit 2/2: 01", "accepted")]
    assert asked(analysis) == {"Write parameters": ("write", 1, 0, 0), "Read parameters": ("read", 1, 1, 0)}


def test_a_message_for_the_radio_network(tmp_path) -> None:
    order = b"\1\x5b\0\x1a\1"
    analysis = _read(tmp_path, _ask(205, bytes((1, 4, 181, len(order))) + order), _say(205, bytes((1, 4, 0, 0, 0, 181, 0))))
    assert done(analysis) == [("Device restarted", "warm start at radio 1/4", "accepted")] and len(analysis.flows) == 1


def test_a_lost_answer_is_not_the_next_one_s(tmp_path) -> None:
    analysis = _read(tmp_path, _ask(181, b"\1\x67\1\5\1"), _ask(181, b"\1\x67\1\6\1"), _say(255, b"\x13\7"), _ask(8, b"\0\x1e\x0a\x1c\x0c\x07\xea"),
                     _say(8))
    assert done(analysis)[0][2] == "1 refused (read-only parameter), 1 unanswered" and done(analysis)[1] == ("Clock set", "", "accepted")


def test_all_units_of_a_group(tmp_path) -> None:
    analysis = _read(tmp_path, _ask(8, b"\0\x1e\x0a\x1c\x0c\xea\x07", to=b"\0\2"))
    assert done(analysis) == [("Clock set", "to 2026-12-28 10:30:00", "sent (no answer asked for)")]


def test_ports(tmp_path) -> None:
    """The CRC proves a frame on any port; what else is on port 4000 doesn't count."""
    assert crc16_modbus(b"123456789") == 0x4B37 and crc16_modbus(b"\1\2\3\4\6\0") == int.from_bytes(b"\x3a\x2f", "little")
    order = [_ask(181, b"\1\x5b\0\x1a\1"), _say(181)]
    moved = analyze_rocplus(save(tmp_path, tcp(12_345, order)), show_status=False)
    assert told(moved) == [("HIGH", "Device restarted over ROC Plus", CLIENT, DEVICE), ("MEDIUM", "ROC Plus on an unusual port", CLIENT, DEVICE)]
    strange = analyze_rocplus(save(tmp_path, tcp(PORT, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], client=OTHER),
                                   name="strange.pcap"), show_status=False)
    assert not strange.anomalies and not strange.protocol_packets


def test_the_quick_look_never_hides_a_logon() -> None:
    """``credentials`` skips the CRC when no frame can be a logon."""
    chance, found = random.Random(4000), 0
    logon = roc(17, b"OP1\x12\x34\1")
    pieces = [logon, logon[:-3], roc(6, bytes(10)), roc(181, b"\1\2\3"), b"\x11" * 9]
    for _ in range(3_000):
        payload = bytearray(b"".join(chance.choice(pieces) for _ in range(chance.randint(1, 4))))
        if chance.random() < 0.3:
            payload[0:0] = bytes(chance.getrandbits(8) for _ in range(chance.randint(1, 12)))
        if chance.random() < 0.3:
            payload[chance.randrange(len(payload))] ^= 1 << chance.randrange(8)
        there = [frame for frame in rocplus.parse_roc_frames(bytes(payload)) if frame.opcode == 17 and len(frame.data) == 6]
        assert len(rocplus.credentials(bytes(payload))) == len(there), bytes(payload).hex()
        found += bool(there)
    assert found > 300
