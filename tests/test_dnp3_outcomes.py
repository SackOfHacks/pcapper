"""--dnp3 findings say what happened, once:

* a Write of g80 (clearing the restart bit) or g50 (setting the clock) is
  what a master does after any restart -- no finding, not a control
  command, left out of --ot-commands too; other Writes are MEDIUM;
* a Select only arms a point: no "Control Object Operation";
* Stop Application is HIGH on its own (T0881);
* restarts are reported per command, without a per-source restatement.
"""

from __future__ import annotations

from pathlib import Path

from pcapper.dnp3 import analyze_dnp3
from test_dnp3_forensics import _frame
from test_review_batches import T0, _tcp, _write

_CROB = b"\x0c\x01\x17\x01\x00" + b"\x03\x01" + b"\x64\x00\x00\x00" + b"\x00\x00\x00\x00" + b"\x00"


def _requests(tmp_path: Path, *apdus: bytes):
    """Master requests (transport FIR|FIN, then the application PDU) on one
    TCP connection, each its own segment."""
    pkts, seq = [], 1000
    for i, apdu in enumerate(apdus):
        frame = _frame(b"\xc0" + apdu)
        pkt = _tcp("192.0.2.10", "192.0.2.20", 40000, 20000, frame, seq=seq)
        pkt.time = T0 + i
        pkts.append(pkt)
        seq += len(frame)
    return analyze_dnp3(_write(tmp_path, "dnp3.pcap", pkts), show_status=False)


def test_restart_bit_clear_is_routine_and_other_writes_are_medium(tmp_path: Path) -> None:
    # Write g80v1 index 7 = 0 (clear IIN1.7), then a Write with no objects.
    result = _requests(tmp_path, b"\xc1\x02" + b"\x50\x01\x00\x07\x07\x00", b"\xc2\x02")
    assert result.routine_writes == 1
    assert [m.routine for m in result.messages] == [True, False]
    writes = [a for a in result.anomalies if a.title == "DNP3 Write"]
    assert len(writes) == 1 and writes[0].severity == "MEDIUM" and "no parsed objects" in writes[0].description
    assert len(result.control_commands) == 1  # the routine Write is not a control command

    from pcapper.ot_commands import control_command_counts

    assert control_command_counts("DNP3", result).get("Write") == 1


def test_select_arms_without_an_operation_finding(tmp_path: Path) -> None:
    result = _requests(tmp_path, b"\xc1\x03" + _CROB)
    titles = {a.title for a in result.anomalies}
    assert "DNP3 Control Object Operation" not in titles


def test_stop_application_and_restarts(tmp_path: Path) -> None:
    result = _requests(tmp_path, b"\xc1\x12", b"\xc2\x0d", b"\xc3\x0d")
    by_title: dict[str, list] = {}
    for anomaly in result.anomalies:
        by_title.setdefault(anomaly.title, []).append(anomaly)
    (stop,) = by_title["DNP3 Stop Application"]
    assert stop.severity == "HIGH" and stop.attack.startswith("T0881")
    # One per master, outstation and function: the two Cold Restarts are one.
    assert len(by_title["DNP3 Restart"]) == 1
    assert "DNP3 Restart Activity" not in by_title
