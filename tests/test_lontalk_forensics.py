"""--lontalk: which nodes keep which network variables up to date in others,
and who manages them."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, asked, done, lon, save, told, udp

from pcapper import lontalk as module
from pcapper.lontalk import analyze_lontalk, parse_cnip
from pcapper.ot_extra import BY_STEP
from pcapper.reporting._ot import render_ot_extra_summary

PORT = 1628


def _read(folder, *said: tuple[str, bytes], name: str = "talk.pcap"):
    return analyze_lontalk(save(folder, udp(PORT, said, sport=PORT), name=name), show_status=False)


def test_variables_kept_up_to_date_both_ways(tmp_path) -> None:
    said = [("c", lon(0, 0, 3, b"\x81\x0d\0\xca")), ("d", lon(0, 2, 3, b"", by=41, to=42)), ("d", lon(0, 0, 5, b"\x80\1\1", by=41, to=42)),
            ("c", lon(0, 2, 5, b"")), ("c", lon(3, 0, 0, b"\x81\x0d\0\xcb"))]
    analysis = _read(tmp_path, *said)
    assert [(row.source, row.destination, row.selector, row.update_count, list(row.said)) for row in analysis.variables] == [
        ("1/42", "1/41", "0x010d", 2, ["00ca", "00cb"]), ("1/41", "1/42", "0x0001", 1, ["01"])]
    assert asked(analysis) == {"Update variable": ("write", 3, 0, 0)} and not analysis.anomalies and not analysis.actions
    assert "0x010d" in render_ot_extra_summary(BY_STEP["lontalk"], analysis)


@pytest.mark.parametrize("data, action, detail, finding", [
    (b"\x6c\2", "Mode changed", "node 1/41 to mode 2", "Node mode changed over LonTalk"),
    (b"\x6e\0\0\4", "Node programmed", "node 1/41: write memory", "Node programmed over LonTalk"),
    (b"\x65\0", "Node key written", "node 1/41", "Node key written over LonTalk"),
])
def test_nodes_managed(tmp_path, data, action, detail, finding) -> None:
    good = bytes((data[0] & 0x1F | 0x20,))
    analysis = _read(tmp_path, ("c", lon(1, 0, 7, data)), ("d", lon(1, 2, 7, good, by=41, to=42)))
    assert done(analysis) == [(action, detail, "accepted")] and told(analysis) == [("HIGH", finding, CLIENT, DEVICE)] and analysis.anomalies[0].attack
    failed = _read(tmp_path, ("c", lon(1, 0, 7, data)), ("d", lon(1, 2, 7, bytes((data[0] & 0x1F,)), by=41, to=42)), name="failed.pcap")
    assert done(failed) == [(action, detail, "refused (failed)")]


def test_a_node_that_says_who_it_is(tmp_path) -> None:
    analysis = _read(tmp_path, ("c", lon(3, 0, 0, b"\x7f" + bytes(range(6)) + b"PUMP01\0\0")))
    assert [item.detail for item in analysis.artifacts] == ["node 1/42: neuron 000102030405, program PUMP01"]


def test_what_is_no_lontalk(tmp_path, monkeypatch) -> None:
    assert parse_cnip(lon(0, 0, 1, b"\x80\1")[:-1]) is None and parse_cnip(lon(0, 0, 1, b"")[:25]) is None
    other = _read(tmp_path, ("c", b"something else"), ("d", b"another thing"))
    assert not other.protocol_packets and not other.anomalies
    monkeypatch.setattr(module, "_MOST", 0)
    assert "PCAPPER_MAX_LON_VARIABLES" in _read(tmp_path, ("c", lon(3, 0, 0, b"\x80\1\1")), name="many.pcap").errors[0]
