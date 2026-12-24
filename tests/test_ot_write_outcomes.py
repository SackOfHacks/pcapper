"""OT writes graded by outcome, and the process values they changed shown
where they belong.

* --modbus: a write the device refused with an exception changed nothing
  (MEDIUM "Modbus Write refused"); an accepted one stays HIGH. The headline
  counts requests, not every PDU in both directions.
* --control-loop: one row per target -- how often it changed, the range,
  the last value and who wrote it -- in the default view.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pcapper.control_loop import build_control_loop_summary, merge_control_loop_summaries
from pcapper.reporting import render_control_loop_summary

MASTER, PLC = "192.168.10.50", "192.168.10.10"


_SEQ = {False: 1000, True: 5000}


def _frame(tid: int, pdu: bytes, *, reply: bool, ts: float):
    """One Modbus/TCP ADU, each direction's sequence numbers advancing (a
    repeated sequence number reads as a retransmission)."""
    scapy = pytest.importorskip("scapy.all")
    adu = tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu
    ends = (PLC, MASTER, 502, 40000) if reply else (MASTER, PLC, 40000, 502)
    pkt = (scapy.Ether() / scapy.IP(src=ends[0], dst=ends[1])
           / scapy.TCP(sport=ends[2], dport=ends[3], flags="PA", seq=_SEQ[reply]) / scapy.Raw(load=adu))
    _SEQ[reply] += len(adu)
    pkt.time = ts
    return pkt


def test_refused_write_is_medium_and_accepted_write_stays_high(tmp_path: Path) -> None:
    from pcapper.modbus import analyze_modbus

    packets = [
        _frame(1, b"\x06\x00\x07\x00\x63", reply=False, ts=1.0),  # Write Single Register 7 = 99
        _frame(1, b"\x86\x02", reply=True, ts=1.1),  # exception 2: Illegal Data Address
        _frame(2, b"\x10\x00\x05\x00\x01\x02\x00\x2a", reply=False, ts=2.0),  # Write Multiple Registers 5 = 42
        _frame(2, b"\x10\x00\x05\x00\x01", reply=True, ts=2.1),  # the echo: written
    ]
    summary = analyze_modbus(tmp_path / "w.pcap", show_status=False, packets=packets)
    by_title = {a.title: a for a in summary.anomalies}
    refused = by_title["Modbus Write refused"]
    assert refused.severity == "MEDIUM" and "1 refused (Illegal Data Address)" in refused.description
    accepted = by_title["Modbus Write Operation"]
    assert accepted.severity == "HIGH" and "1 accepted" in accepted.description
    records = {r["func"]: r for r in summary.write_targets}
    assert records["Write Single Register"]["refused"] == {"refused (Illegal Data Address)": 1}
    assert records["Write Multiple Registers"]["accepted"] == 1

    from pcapper.reporting import render_modbus_summary

    text = render_modbus_summary(summary)
    assert "0 reads / 2 writes / 1 exception" in text  # requests, not request + reply


def _changes(target: str, values: list[int], src: str = MASTER) -> list[dict[str, object]]:
    return [{"target": target, "old": old, "new": new, "src": src, "dst": PLC, "ts": 100.0 + i}
            for i, (old, new) in enumerate(zip(values, values[1:]))]


def test_control_loop_shows_each_target_with_range_last_value_and_writer() -> None:
    summary = build_control_loop_summary(Path("p.pcap"), {
        "Modbus": _changes("192.168.10.10 Unit 1 holding_register[40001]", [10, 80, 15, 90])
        + _changes("192.168.10.10 Unit 1 coil[3]", [0, 1], src="10.9.9.9"),
    })
    first, second = summary.target_stats
    assert (first["target"], first["changes"], first["min"], first["max"], first["last"]) == (
        "192.168.10.10 Unit 1 holding_register[40001]", 3, 10, 90, 90)
    assert second["sources"] == ["10.9.9.9"]
    text = render_control_loop_summary(summary)
    assert "holding_register[40001]" in text and "10..90" in text  # the register index is not cut

    merged = merge_control_loop_summaries([summary, summary])
    assert merged.total_targets == 2  # the same two targets in both captures
    assert merged.target_stats[0]["changes"] == 6
