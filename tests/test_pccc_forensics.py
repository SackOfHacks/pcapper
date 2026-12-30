"""--pccc, --df1 and --csp: what was done to the older Allen-Bradley
controllers, whatever carried the command."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, T0, asked, df1, done, pccc_ask, pccc_say, save, tcp, told

from pcapper.csp import analyze_csp
from pcapper.df1 import analyze_df1
from pcapper.ot_commands import analyze_ot_commands
from pcapper.pccc import analyze_pccc
from pcapper.reporting import render_csp_summary, render_pccc_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.threats import analyze_threats

CIP, SERIAL = 44818, 2001
N7 = bytes((4, 7, 0x89, 0, 0)) + b"\x05\0\x0a\0"  # two numbers to N7:0


def test_over_cip(tmp_path) -> None:
    said = [pccc_ask(0xAA, N7), pccc_say(), pccc_ask(0x80, b"\1", number=2), pccc_say(number=2), pccc_ask(0xA2, bytes((2, 7, 0x89, 0, 0)), number=3),
            pccc_say(b"\1\0", number=3)]
    path = save(tmp_path, tcp(CIP, said))
    analysis = analyze_pccc(path, show_status=False)
    assert done(analysis) == [("Values written", "N7:0: 5 10", "accepted"), ("Controller stopped", "", "accepted")]
    assert told(analysis) == [("MEDIUM", "Values written over PCCC", CLIENT, DEVICE), ("HIGH", "Controller stopped over PCCC", CLIENT, DEVICE)]
    assert {finding.told_by for finding in analysis.anomalies} == {"CIP"} and analysis.protocol_packets == 6
    assert asked(analysis)["Logical read, three address fields"] == ("read", 1, 0, 0)
    assert "Values written over PCCC" in render_pccc_summary(analysis)
    assert not [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "PCCC"]  # --cip tells it


def test_what_the_controller_says_to_it(tmp_path) -> None:
    refused = analyze_pccc(save(tmp_path, tcp(CIP, [pccc_ask(0x80, b"\6"), pccc_say(status=0x10)])), show_status=False)
    assert done(refused) == [("Controller started", "", "refused (Illegal command or format)")]
    silent = analyze_pccc(save(tmp_path, tcp(CIP, [pccc_ask(0x57)]), name="silent.pcap"), show_status=False)
    assert done(silent) == [("Controller memory cleared", "", "no answer captured")]


@pytest.mark.parametrize("crc", [False, True])
def test_over_serial_frames(tmp_path, crc) -> None:
    ask, say = df1(0xAA, N7, crc=crc), df1(0, command=0x4F, to=0, by=1, crc=crc)
    path = save(tmp_path, tcp(SERIAL, [("c", ask), ("d", b"\x10\x06" + say), ("c", b"\x10\x06")]))
    analysis = analyze_df1(path, show_status=False)
    assert done(analysis) == [("Values written", "node 1 N7:0: 5 10", "accepted")]
    assert told(analysis) == [("MEDIUM", "Values written over DF1", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0836"
    also = analyze_pccc(path, show_status=False)
    assert told(also) == told(analysis) and also.anomalies[0].told_by == "DF1" and not analysis.anomalies[0].told_by
    assert done(also) == done(analysis) and [row.protocol for row in analyze_ot_commands(path, show_status=False).actions] == ["DF1"]


@pytest.mark.parametrize("function, data, action, detail, finding", [
    (0x80, b"\7", "Controller command sent", "node 1 set to test, continuous scan", "Controller command sent over DF1"),
    (0x50, b"", "Program downloaded", "node 1", "Program downloaded over DF1"), (0x0A, b"", "Controller restarted", "node 1",
        "Controller restarted over DF1"),
    (0xAA, bytes((2, 1, 0xA2, 0, 0)) + b"\1\0", "I/O forced", "node 1 input I1:0: 0x0001", "Inputs or outputs forced over DF1"),
    (0x67, b"\0\0", "Values written", "node 1 typed write", "Values written over DF1"),
])
def test_what_is_done(tmp_path, function, data, action, detail, finding) -> None:
    analysis = analyze_df1(save(tmp_path, tcp(SERIAL, [("c", df1(function, data)), ("d", df1(0, command=0x4F, to=0, by=1))])), show_status=False)
    assert done(analysis) == [(action, detail, "accepted")] and [row[1] for row in told(analysis)] == [finding] and analysis.anomalies[0].attack


def test_frames_with_doubled_marks_and_those_that_are_none(tmp_path) -> None:
    doubled = df1(0xAA, bytes((2, 7, 0x89, 0, 0)) + b"\x10\x03", number=0x1010)
    assert done(analyze_df1(save(tmp_path, tcp(SERIAL, [("c", doubled)])), show_status=False)) == [("Values written", "node 1 N7:0: 784",
        "no answer captured")]
    damaged = doubled[:-1] + bytes((doubled[-1] ^ 1,))
    others = [damaged, b"\x10\x02\x10\x03\0", b"\x10\x06", b"GET / HTTP/1.1\r\n\r\n", doubled[:-4]]
    nothing = analyze_df1(save(tmp_path, tcp(SERIAL, [("c", data) for data in others]), name="none.pcap"), show_status=False)
    assert not nothing.protocol_packets and not nothing.anomalies


def test_csp_is_not_read_and_says_so(tmp_path) -> None:
    talk = tcp(2222, [("c", b"\1\1\0\0" + bytes(24)), ("d", b"\2\1\0\0" + bytes(24))])
    analysis = analyze_csp(save(tmp_path, talk, tcp(2222, [("c", b"SSH-2.0-OpenSSH_9.6\r\n"), ("d", b"SSH-2.0-OpenSSH_9.6\r\n")], client=OTHER, at=T0
                                                    + 9)),
                           show_status=False)
    assert analysis.errors == [f"2 packets on TCP port 2222 between {CLIENT} and {DEVICE} not read: how CSP frames its commands is not public."]
    assert not analysis.protocol_packets and not analysis.anomalies and "not read" in render_csp_summary(analysis)


def test_merged(tmp_path) -> None:
    path = save(tmp_path, tcp(SERIAL, [("c", df1(0xAA, N7)), ("d", df1(0, command=0x4F, to=0, by=1))]))
    merged = merge_generic_rollup_summaries([analyze_df1(path, show_status=False)] * 2)
    assert [(row.name, row.request_count) for row in merged.operations] == [("Logical write, three address fields", 2)]
