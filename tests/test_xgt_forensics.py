"""--xgt: which variables of a controller are read and written, what it says to
that, and its state."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, asked, done, save, tcp, told, xgt

from pcapper.ot_extra import BY_STEP
from pcapper.reporting._ot import render_ot_extra_summary
from pcapper.xgt import analyze_xgt

READ, WRITE, STATUS = 0x54, 0x58, 0xB0
BLOCK = 0x14


def _read(folder, *said: tuple[str, bytes], port: int = 2004, name: str = "talk.pcap"):
    return analyze_xgt(save(folder, tcp(port, said), name=name), show_status=False)


def test_variables_read_and_written(tmp_path) -> None:
    analysis = _read(
        tmp_path, xgt(READ, b"%DW10", b"%DW11"), xgt(READ + 1, b"\7\0", b"\x08\0"), xgt(WRITE, b"%DW10", b"\5\0", number=2), xgt(WRITE + 1, number=2),
        xgt(READ, b"%DW10", number=3), xgt(READ + 1, b"\5\0", number=3), xgt(STATUS, number=4), xgt(STATUS + 1, bytes(24), number=4))
    assert asked(analysis) == {"Read variables": ("read", 2, 0, 0), "Write variables": ("write", 1, 0, 0), "Read status": ("read", 1, 0, 0)}
    assert done(analysis) == [("Values written", "%DW10: 5", "accepted")] and told(analysis) == [("MEDIUM", "Values written over XGT FEnet", CLIENT,
        DEVICE)]
    assert [(row.place, row.min_value, row.max_value, row.last_value, row.seen_count, row.write_count)
            for row in analysis.values] == [("%DW10", 5.0, 7.0, 5.0, 3, 1)]
    assert [item.detail for item in analysis.artifacts] == ["XGK-CPUH, in RUN"]
    assert "XGK-CPUH, in RUN" in render_ot_extra_summary(BY_STEP["xgt"], analysis)


@pytest.mark.parametrize("pieces, kind, detail, finding", [
    ((b"%PW0", b"\1\0"), 2, "%PW0: 1", "HIGH Inputs or outputs written over XGT FEnet"), ((b"%QX0.0.1", b"\1"), 0, "%QX0.0.1: 1",
        "HIGH Inputs or outputs written over XGT FEnet"),
    ((b"%MB200", bytes(range(10))), BLOCK, "%MB200: 00 01 02 03 04 05 06 07…", "MEDIUM Values written over XGT FEnet"),
    ((b"%DW1", b"\1\0", b"%DW2", b"\2\0"), 2, "%DW1: 1, %DW2: 2", "MEDIUM Values written over XGT FEnet"),
    ((b"%DW1", b"%DW2", b"\1\0", b"\2\0"), 2, "%DW1: 1, %DW2: 2", "MEDIUM Values written over XGT FEnet"),
])
def test_what_is_written(tmp_path, pieces, kind, detail, finding) -> None:
    analysis = _read(tmp_path, xgt(WRITE, *pieces, kind=kind), xgt(WRITE + 1, kind=kind))
    assert done(analysis)[0][1] == detail and told(analysis) == [(*finding.split(" ", 1), CLIENT, DEVICE)]
    refused = _read(tmp_path, xgt(WRITE, *pieces, kind=kind), xgt(WRITE + 1, kind=kind, refused=0x110B), name="refused.pcap")
    assert "refused (writing not allowed)" in done(refused)[0][2] and not refused.values and asked(refused) == {"Write variables": ("write", 1, 1, 0)}


def test_addresses_tried_in_vain(tmp_path) -> None:
    analysis = _read(tmp_path, *[row for number in range(12) for row in (xgt(READ, b"%%DW%d" % number, number=number),
        xgt(READ + 1, number=number, refused=0x1105))])
    assert told(analysis) == [("MEDIUM", "XGT FEnet addresses tried in vain", CLIENT, DEVICE)]


def test_the_state_of_the_controller(tmp_path) -> None:
    said = [xgt(READ + 1, b"\1\0", number=number, state=state) for number, state in enumerate((1, 2, 4, 2))]
    analysis = _read(tmp_path, *said)
    assert told(analysis) == [("MEDIUM", "Controller went to STOP", CLIENT, DEVICE), ("LOW", "Device reports a fault over XGT FEnet", CLIENT, DEVICE)]
    assert [item.detail for item in analysis.artifacts] == ["XGK-CPUH, in STOP"]


@pytest.mark.parametrize("text, shown", [("flag{made-up}", "%MB200: flag{made-up}"), ("}pu-edam{galf", "%MB200: flag{made-up} (backwards)"),
                                         ("2345", "")])
def test_a_text_written_sign_by_sign(tmp_path, text, shown) -> None:
    said = [row for number, sign in enumerate(text.encode()) for row in (xgt(WRITE, b"%MB200", bytes((sign, 0, 0, 0)), kind=BLOCK, number=number),
        xgt(WRITE + 1, kind=BLOCK, number=number))]
    analysis = _read(tmp_path, *said)
    assert [item.detail for item in analysis.artifacts if item.kind == "text written"] == ([shown] if shown else [])


def test_ports(tmp_path) -> None:
    moved = _read(tmp_path, xgt(WRITE, b"%DW1", b"\1\0"), xgt(WRITE + 1), port=9_999)
    assert told(moved) == [("MEDIUM", "Values written over XGT FEnet", CLIENT, DEVICE), ("MEDIUM", "XGT FEnet on an unusual port", CLIENT, DEVICE)]
    strange = _read(tmp_path, ("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"), name="strange.pcap")
    assert not strange.anomalies and not strange.protocol_packets
