"""--fins: what Omron controllers were asked to do, and what they answered."""

from __future__ import annotations

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, asked, done, fins, save, tcp, told, udp

from pcapper import fins as module
from pcapper.fins import analyze_fins
from pcapper.reporting import render_fins_summary
from pcapper.threats import analyze_threats

_D100 = b"\x82\x00\x64\x00\x00\x02"  # two words of the data memory from D100 on


def _read(folder, *said, name: str = "talk.pcap", over=udp):
    return analyze_fins(save(folder, over(9600, said), name=name), show_status=False)


def test_values_written_and_read(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x0101, _D100), fins(0x0101, b"\x12\x34\x00\x01", end=0),
                     fins(0x0102, _D100 + b"\x00\x07\x00\x08", number=2), fins(0x0102, end=0, number=2))
    assert asked(analysis) == {module.FINS_COMMANDS[0x0101]: ("read", 1, 0, 0), module.FINS_COMMANDS[0x0102]: ("write", 1, 0, 0)}
    assert done(analysis) == [("Memory written", "D100, 2 items: 0x0007 0x0008", "accepted")]
    assert told(analysis) == [("MEDIUM", "Memory written over FINS", CLIENT, DEVICE)]
    assert [(row.place, row.old, row.new) for row in analysis.value_writes] == [("D100", 0x1234, 7), ("D101", 1, 8)]


def test_the_same_over_tcp(tmp_path) -> None:
    address = [("c", b"FINS" + (12).to_bytes(4, "big") + bytes(12)), ("d", b"FINS" + (16).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes(12))]
    analysis = _read(tmp_path, *address, fins(0x0102, _D100 + b"\x00\x07\x00\x08", tcp=True), fins(0x0102, end=0, tcp=True), over=tcp)
    assert done(analysis) == [("Memory written", "D100, 2 items: 0x0007 0x0008", "accepted")]
    assert asked(analysis) == {module.FINS_COMMANDS[0x0102]: ("write", 1, 0, 0)}  # exchanging the node addresses asks for nothing


def test_an_answer_under_the_controllers_own_node_number(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x0402, node=0), fins(0x0402, end=0, node=0x4B))
    assert done(analysis) == [("Controller stopped", "", "accepted")]


def test_a_command_that_asks_for_no_answer(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x0402, silent=True))
    assert done(analysis) == [("Controller stopped", "", "sent (no answer asked for)")]
    assert told(analysis) == [("HIGH", "Controller stopped over FINS", CLIENT, DEVICE)]


def test_what_the_controller_refuses(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x0402), fins(0x0402, end=0x2108))
    ((_what, _detail, outcome),) = done(analysis)
    assert outcome == f"refused ({module.FINS_ERRORS.get(0x2108, 'end code 0x2108')})"
    assert told(analysis) == [("MEDIUM", "Controller stopped over FINS refused", CLIENT, DEVICE)]
    assert not analysis.anomalies[0].attack


def test_the_relay_bits_of_an_end_code_are_no_refusal(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x0402), fins(0x0402, end=0x0080))  # a battery is low, say
    assert done(analysis) == [("Controller stopped", "", "accepted")]


@pytest.mark.parametrize("command, data, grade, title", [
    (0x0401, b"\xff\xff\x04", "HIGH", "Controller started over FINS"),
    (0x0403, b"", "HIGH", "Controller restarted over FINS"),
    (0x0307, b"\xff\xff\x00\x00\x00\x00\x00\x04" + bytes(4), "HIGH", "Program changed over FINS"),
    (0x0306, b"\xff\xff\x00\x00\x00\x00\x00\x04", "MEDIUM", "Program read over FINS"),
    (0x0702, bytes.fromhex("20122817203300"), "LOW", "Clock set over FINS"),
    (0x0C02, b"\xff\xff", "MEDIUM", "Access right taken over FINS"),
    (0x2103, b"", "MEDIUM", "Error log cleared over FINS"),
])
def test_what_an_accepted_command_is_worth(tmp_path, command, data, grade, title) -> None:
    analysis = _read(tmp_path, fins(command, data), fins(command, end=0))
    assert told(analysis) == [(grade, title, CLIENT, DEVICE)]


def test_reads_say_nothing(tmp_path) -> None:
    analysis = _read(tmp_path, *[part for n in range(1, 40) for part in (fins(0x0101, _D100, number=n), fins(0x0101, bytes(4), end=0, number=n))])
    assert not analysis.anomalies and not analysis.actions


def test_a_program_goes_to_the_card_or_comes_from_it(tmp_path) -> None:
    def transfer(direction: int) -> bytes:
        return direction.to_bytes(2, "big") + b"\xff\xff" + bytes(8)

    backup = _read(tmp_path, fins(0x220C, transfer(0)), fins(0x220C, end=0), name="backup.pcap")
    assert not backup.actions and not backup.anomalies
    restored = _read(tmp_path, fins(0x220C, transfer(1)), fins(0x220C, end=0), name="restored.pcap")
    assert told(restored) == [("HIGH", "Program changed over FINS", CLIENT, DEVICE)]


def test_a_command_nobody_knows_has_an_unknown_effect(tmp_path) -> None:
    analysis = _read(tmp_path, fins(0x7E01), fins(0x7E01, end=0x0401))
    assert asked(analysis) == {"Command 0x7E01": ("other", 1, 1, 0)}


def test_frames_that_are_none(tmp_path) -> None:
    assert not _read(tmp_path, ("c", b"\x80\x00"), ("d", b"no")).operations
    cut = fins(0x0102, _D100, tcp=True)[1][:-9]
    assert not _read(tmp_path, ("c", cut), over=tcp, name="cut.pcap").operations


def test_the_report_and_the_threats(tmp_path) -> None:
    talk = [fins(0x0402), fins(0x0402, end=0)]
    path = save(tmp_path, udp(9600, talk), udp(9600, [fins(0x0101, _D100), fins(0x0101, bytes(4), end=0)], client=OTHER, sport=41_000))
    text = render_fins_summary(analyze_fins(path, show_status=False))
    for piece in ("Controller stopped over FINS", "2 clients -> 1 device", "1 that changes something", "T0858"):
        assert piece in text
    rows = [row for row in analyze_threats(path, show_status=False).detections if row["source"] == "FINS"]
    assert [row["summary"] for row in rows] == ["Controller stopped over FINS"]
