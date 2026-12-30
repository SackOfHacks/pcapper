"""--bsap: which signals of an RTU are read and written, what it says to that,
and what is loaded into it."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, asked, bsap, bsap_line, done, save, told, udp

from pcapper.bsap import analyze_bsap, credentials
from pcapper.control_loop import analyze_control_loop
from pcapper.reporting import render_bsap_summary

# Emerson's reference, 8.3: a signal read by name at node 0420H, over the line of node 1.
MANUAL = [
    ("c", "10 02 81 24 20 04 00 00 00 a0 55 cf 03 00 04 03 f3 81 0f 01 43 53 31 53 44 48 56 2e 43 4c 4f 53 45 44 2e 00 00 31 00 00 00 10 03 c0 cd"),
    ("d", "10 02 00 24 86 01 04 05 10 03 77 64"), ("c", "10 02 01 30 85 00 10 03 f4 70"), ("d", "10 02 00 30 87 01 00 04 10 03 96 47"),
    ("c", "10 02 01 31 85 00 10 03 4f 6c"), ("d",
                                             "10 02 80 31 00 00 20 04 40 03 55 cf a0 00 00 01 04 00 20 20 20 20 20 20 ea 2e 43 4f 4d 50 20 31 20 53 2e 20 44 53 43 48 20 56 4c 56 00"
          "43 4c 4f 53 45 44 20 20 20 20 20 20 71 b3 37 10 03 5e 8b"),
    ("c", "10 02 01 32 8b 31 10 03 e3 f6"),
]
ASK = b"\4\3\xd0\1\x0f"  # signals by name: type, value and address, the version of the load


def _read(folder, *said: tuple[str, bytes], port: int = 1234, name: str = "talk.pcap"):
    return analyze_bsap(save(folder, udp(port, said, sport=port), name=name), show_status=False)


def test_the_messages_of_the_manual(tmp_path) -> None:
    analysis = _read(tmp_path, *((side, bytes.fromhex(text)) for side, text in MANUAL), port=1235)
    assert analysis.commands == {"Read signals": 1, "Read signals (answer)": 1, "Poll": 2, "Acknowledge": 2, "Nothing to send": 1}
    assert asked(analysis) == {"Read signals": ("read", 1, 0, 0)} and [row.client for row in analysis.flows] == [CLIENT]
    assert [item.detail for item in analysis.artifacts] == ["load version 0x37B3, node 0x0420"]


def test_signals_read_and_written(tmp_path) -> None:
    def said(value: float) -> bytes:
        return b"\0\2\2" + struct.pack("<f", value) + b"\6\0\x24\x77\0\1\x11\0\x24\x77"

    names = b"\2@GV.Level\0@GV.Pump\0"
    analysis = _read(tmp_path, bsap(ASK + names), bsap(said(2.5), answer=True), bsap(ASK + names, number=2), bsap(said(3.5), number=2, answer=True),
                     ("c", bytes((14,)) + bytes(13)),
                     bsap(b"\x80\x24\x77\x0f\1\x11\0\x0a", number=3), bsap(b"\0", number=3, answer=True))
    assert done(analysis) == [("Signals written", "@GV.Pump: off", "accepted")]  # by its address, whose name the reads told
    assert told(analysis) == [("MEDIUM", "Signals written over BSAP", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0836"
    assert [(row.place, row.min_value, row.last_value, row.write_count) for row in analysis.values] == [("@GV.Pump", 0.0, 0.0, 1),
        ("@GV.Level", 2.5, 3.5, 0)]
    assert [item.detail for item in analysis.artifacts] == ["load version 0x7724"] and "@GV.Pump: off" in render_bsap_summary(analysis)
    assert [(row.protocol, row.place) for row in analyze_control_loop(analysis.path, show_status=False).writes] == [("BSAP", "@GV.Pump")]


@pytest.mark.parametrize("order, detail, finding", [
    (b"\x84\x0f\1@GV.Set.\0\x0b\0\0\x70\x42", "@GV.Set: 60", "MEDIUM Signals written over BSAP"),
    (b"\x84\x0f\2A.B.\0\x09C.D.\0\x0dopen\0", 'A.B: on, C.D: "open"', "MEDIUM Signals written over BSAP"),
    (b"\x84\x0f\1A.B.\0\x01", "A.B: alarm inhibited", "HIGH Alarms inhibited over BSAP"),
    (b"\x84\x0f\1A.B.\0\x0f\1", "A.B: write security 1", "HIGH Signal security changed over BSAP"),
    (b"\x8c\1\0\x0f\5\x09\x0a", "list 5 entry 1: on, list 5 entry 2: off", "MEDIUM Signals written over BSAP"),
    (b"\x94\1\3\1\1\1\1", "logical array 3", "MEDIUM Signals written over BSAP"), (b"\xc0\1\0\1\0\0\0\0\1", "", "HIGH Memory written over BSAP"),
])
def test_what_is_written(tmp_path, order, detail, finding) -> None:
    analysis = _read(tmp_path, bsap(order), bsap(b"\0", answer=True))
    assert [row[1] for row in done(analysis)] == [detail] and told(analysis) == [(*finding.split(" ", 1), CLIENT, DEVICE)]
    refused = _read(tmp_path, bsap(order), bsap(b"\xc0", answer=True), name="refused.pcap")
    assert "refused (no such function)" in done(refused)[0][2] and not refused.values


def test_refusals_of_single_signals(tmp_path) -> None:
    two = b"\x84\x0f\2A.B.\0\x09C.D.\0\x09"
    analysis = _read(tmp_path, bsap(two), bsap(b"\x80\2\0\6", answer=True), bsap(ASK + b"\2A.B.\0X.Y.\0", number=2),
                     bsap(b"\x80\2\0\0\1\1\0\x24\x77\x10", number=2, answer=True))
    assert done(analysis) == [("Signals written", "A.B: on, C.D: on", "1 accepted, 1 refused (manual inhibited)")]
    assert [row.place for row in analysis.values] == ["A.B"] and asked(analysis)["Read signals"] == ("read", 1, 0, 0)


def test_a_serial_line(tmp_path) -> None:
    read = bytes((1, 0x10, 0xA0, 0x10, 7, 3, 0)) + b"\4\1\x40\x0f\1@GV.Level.\0"
    write = bytes((1, 0x11, 0xA0, 0x11, 7, 3, 0)) + b"\x84\x0f\1@GV.Level.\0\x0b\0\0\x70\x42"
    analysis = _read(tmp_path, ("c", bsap_line(read)), ("d", bsap_line(bytes((0, 0x10, 3, 0x10, 7, 0xA0, 0, 0, 1)) + struct.pack("<f", 50.0))),
                     ("c", bsap_line(write)),
                     ("d", bsap_line(bytes((0, 0x11, 3, 0x11, 7, 0xA0, 0, 0)))), port=1235)
    assert done(analysis) == [("Signals written", "node 1 @GV.Level: 60", "accepted")] and [item.detail for item in analysis.artifacts] == ["node 1"]
    assert [(row.place, row.min_value, row.max_value) for row in analysis.values] == [("node 1 @GV.Level", 50.0, 60.0)]
    assert ("MEDIUM", "BSAP on an unusual port", CLIENT, DEVICE) in told(analysis)


def test_security_codes(tmp_path) -> None:
    said = [row for number in range(11) for row in (bsap(b"\x70\5\1CODE%d\0" % number, number=number),
                                                    bsap(b"\xfb\xff\0\0\x70\5\1\0", number=number, answer=True))]
    analysis = _read(tmp_path, *said)
    assert told(analysis) == [("HIGH", "BSAP password guessing", CLIENT, DEVICE)] and "CODE" not in str(analysis.anomalies)
    assert credentials(said[0][1]) == [("BSAP Security Code", None, "CODE0", "security code 'CODE0'")] and credentials(b"\x70\5\1x" * 9) == []


@pytest.mark.parametrize("task, data, action, title", [
    (0x70, b"\x10\1\0\0\0", "Program downloaded", "Program downloaded over BSAP"), (0x68, b"\1", "Firmware downloaded",
        "Firmware downloaded over BSAP"),
    (0xA1, b"\1\1", "Device restarted", "Device restarted over BSAP"), (0xA1, b"\x81\2", "Clock set", "Clock set over BSAP"),
])
def test_other_tasks(tmp_path, task, data, action, title) -> None:
    analysis = _read(tmp_path, bsap(data, task=task), bsap(b"\1", answer=True))
    assert [row[0] for row in done(analysis)] == [action] and [row[1] for row in told(analysis)] == [title]


def test_a_port_alone_proves_nothing(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", b"bsap"), ("d", b"GET / HTTP/1.1"), ("c", b"\x0e\0" + bytes(4) + b"other text"))
    assert not analysis.anomalies and analysis.protocol_packets == 0
