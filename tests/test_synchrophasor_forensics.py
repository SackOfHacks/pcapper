"""--synchrophasor: the measuring devices of a grid (PMUs, C37.118), who
receives their data, and who turns it off."""

from __future__ import annotations

import binascii

import pytest
from ot_talk import T0, save, udp

from pcapper.reporting import render_synchrophasor_summary
from pcapper.synchrophasor import analyze_synchrophasor
from pcapper.threats import analyze_threats

PDC, PMU, OTHER = "10.0.0.5", "10.0.0.9", "10.0.0.99"
OFF, ON, CONFIGURATION = 1, 2, 5


def _frame(kind: int, body: bytes = b"", *, code: int = 7) -> bytes:
    """Kinds: 0 data, 1 header, 2 and 3 configuration, 4 command."""
    head = bytes((0xAA, kind << 4 | 1)) + (16 + len(body)).to_bytes(2, "big") + code.to_bytes(2, "big") + bytes(8) + body
    return head + binascii.crc_hqx(head, 0xFFFF).to_bytes(2, "big")


def _command(order: int, *, code: int = 7) -> bytes:
    return _frame(4, order.to_bytes(2, "big"), code=code)


def _read(folder, *steps, name: str = "pmu.pcap"):
    """Each (sender, receiver, frame) is a datagram, a second after the one
    before; the PMU listens on 4712."""
    packets = []
    for number, (src, dst, frame) in enumerate(steps):
        ends = {"client": dst, "device": src} if src == PMU else {"client": src, "device": dst}
        packets += udp(4712, [("d" if src == PMU else "c", frame)], at=T0 + number, **ends)
    path = save(folder, packets, name=name)
    return analyze_synchrophasor(path, show_status=False), path


def _told(analysis) -> list[tuple[str, str, str, str]]:
    return [(row.severity, row.title, row.src, row.dst) for row in analysis.anomalies]


def test_what_a_pdc_asks_for(tmp_path) -> None:
    analysis, _path = _read(tmp_path, (PDC, PMU, _command(OFF)), (PDC, PMU, _command(CONFIGURATION)), (PDC, PMU, _command(ON)), (PMU, PDC, _frame(0)))
    assert (list(analysis.client_ips), list(analysis.server_ips)) == ([PDC], [PMU])
    assert sorted((row.kind, row.request_count) for row in analysis.operations) == [("control", 1), ("control", 1), ("read", 1)]


def test_the_streams_own_pdc_turning_it_off_is_routine(tmp_path) -> None:
    # It does so before it asks for the configuration and when it closes down.
    analysis, _path = _read(tmp_path, (PDC, PMU, _command(OFF)), (PDC, PMU, _command(ON)), (PMU, PDC, _frame(0)), (PMU, PDC, _frame(0)),
                            (PDC, PMU, _command(OFF)))
    assert not analysis.anomalies


def test_another_host_turns_the_stream_off(tmp_path) -> None:
    analysis, path = _read(tmp_path, (PMU, PDC, _frame(0)), (OTHER, PMU, _command(OFF)), (PMU, PDC, _frame(0)))
    assert _told(analysis) == [("MEDIUM", "PMU data turned off by another host", OTHER, PMU)]
    assert "PMU 7, by a host that does not receive the stream; data came again after 1.0 s" in analysis.anomalies[0].description
    assert analysis.anomalies[0].attack == "T0815"
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections if row["source"] == "C37.118"] == [
        "PMU data turned off by another host"]
    assert "PMU data turned off by another host" in render_synchrophasor_summary(analysis)
    for_good, _path = _read(tmp_path, (PMU, PDC, _frame(0)), (OTHER, PMU, _command(OFF)), name="good.pcap")
    assert _told(for_good) == [("HIGH", "PMU data turned off by another host", OTHER, PMU)]


def test_streams_are_told_apart_by_their_number(tmp_path) -> None:
    analysis, _path = _read(tmp_path, (PMU, PDC, _frame(0, code=7)), (PMU, OTHER, _frame(0, code=8)), (OTHER, PMU, _command(OFF, code=7)),
                            (PMU, OTHER, _frame(0, code=8)))
    assert _told(analysis) == [("HIGH", "PMU data turned off by another host", OTHER, PMU)]


@pytest.mark.parametrize("order", [77, 0x123])
def test_commands_that_the_standard_does_not_have(tmp_path, order) -> None:
    analysis, _path = _read(tmp_path, (PDC, PMU, _command(order)))
    assert _told(analysis) == [("LOW", "PMU commands outside the standard", PDC, PMU)]


def test_cut_frames_and_wrong_checksums(tmp_path) -> None:
    analysis, _path = _read(tmp_path, (PDC, PMU, _command(OFF)[:-2]))
    assert not analysis.protocol_packets and not analysis.operations
    wrong = _frame(0)[:-1] + b"\x00"
    analysis, _path = _read(tmp_path, (PMU, PDC, wrong), (PMU, PDC, _frame(0)), name="wrong.pcap")
    assert analysis.errors == ["1 frame with a wrong checksum."]
