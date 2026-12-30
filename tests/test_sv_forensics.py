"""--sv: which merging unit publishes which stream of samples, and samples
that it didn't send."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT_MAC, OTHER_MAC, SV_GROUP, T0, ether, save, sv, told

from pcapper.reporting.sv import render_sv_summary
from pcapper.rollup import merge_generic_rollup_summaries
from pcapper.sv import analyze_sv, parse_sv
from pcapper.threats import analyze_threats


def _said(*frames: bytes, **how) -> list:
    return ether(0x88BA, [("*", frame) for frame in frames], **{"group": SV_GROUP, "every": 0.00025, **how})


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_sv(save(folder, *conversations, name=name), show_status=False)


def test_a_stream_of_samples(tmp_path) -> None:
    analysis = _read(tmp_path, _said(*[sv(count) for count in (3_998, 3_999, 0, 1, 4)], vlan=True))
    (row,) = analysis.streams
    assert (row.sv_id, row.publisher, row.group, row.app_id, row.frames, row.sample_count, row.missing_count, row.sync) == (
        "MU01", CLIENT_MAC, SV_GROUP, "0x4000", 5, 5, 2, ["global clock"])
    assert not analysis.anomalies and not analysis.errors
    text = render_sv_summary(analysis)
    for piece in ("1 publisher -> 1 group", "MU01", "4,000/s", "global clock"):
        assert piece in text


def test_several_samples_in_a_frame_and_a_length_that_leaves_out_its_head() -> None:
    one = sv(7)
    size = int.from_bytes(one[2:4], "big")
    assert parse_sv(one)[2][0].count == 7  # type: ignore[index]
    assert parse_sv(one[:2] + (size - 4).to_bytes(2, "big") + one[4:])[2][0].count == 7  # type: ignore[index]
    assert parse_sv(one[:2] + (size + 9).to_bytes(2, "big") + one[4:]) is None and parse_sv(b"\x40\0\0\x07" + bytes(20)) is None


def test_samples_that_the_merging_unit_did_not_send(tmp_path) -> None:
    said = [frame for count in range(20) for frame in ([sv(count), sv(count, 9_999, 0)] if count in (8, 9) else [sv(count)])]
    analysis = _read(tmp_path, _said(*said))
    assert told(analysis) == [("HIGH", "Sampled values forged", CLIENT_MAC, SV_GROUP)]
    assert "2 numbers used twice" in analysis.anomalies[0].description and analysis.anomalies[0].attack == "T1692.002"
    assert analysis.streams[0].sample_count == 20


def test_a_second_sender(tmp_path) -> None:
    analysis = _read(tmp_path, _said(*[sv(count) for count in range(9)]), _said(sv(5, 9_999), client=OTHER_MAC, at=T0 + 0.0011))
    assert told(analysis) == [("HIGH", "Second sender of a stream of sampled values", OTHER_MAC, SV_GROUP)]


@pytest.mark.parametrize("last, title", [(sv(9, revision=2), "Sampled values configuration changed"),
                                         (sv(9, sync=0), "Merging unit lost its time source")])
def test_what_changes_on_the_way(tmp_path, last, title) -> None:
    assert told(_read(tmp_path, _said(sv(7), sv(8), last))) == [("MEDIUM", title, "", CLIENT_MAC)]


def test_what_is_no_attack(tmp_path) -> None:
    copies = _said(*[sv(count) for count in range(9) for _ in range(2)], every=0.00001)
    assert not _read(tmp_path, copies).anomalies
    seconds = _said(*[sv(count % 4) for count in range(12)], every=0.25, )  # the count begins anew
    assert not _read(tmp_path, seconds, name="seconds.pcap").anomalies
    tested = _read(tmp_path, _said(sv(1), sv(2)), _said(sv(1, 5, simulated=True), client=OTHER_MAC), name="tested.pcap")
    assert told(tested) == [("MEDIUM", "Simulated sampled values", OTHER_MAC, SV_GROUP)]


def test_frames_cut_short_and_the_other_reports(tmp_path) -> None:
    path = save(tmp_path, _said(sv(1), sv(2)[:50], sv(3)), _said(sv(4), client=OTHER_MAC, at=T0 + 1))
    analysis = analyze_sv(path, show_status=False)
    assert analysis.sv_packets == 4 and "1 frame of sampled values not read" in analysis.errors[0]
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "Sampled Values"]
    assert [(row["severity"], row["src"]) for row in rows] == [("high", OTHER_MAC)]
    merged = merge_generic_rollup_summaries([analysis, _read(tmp_path, _said(sv(5), at=T0 + 9), name="more.pcap")])
    assert [(row.publisher, row.frames) for row in merged.streams] == [(CLIENT_MAC, 3), (OTHER_MAC, 1)]
