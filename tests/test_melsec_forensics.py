"""--melsec: what Mitsubishi's controllers were asked to do over SLMP and
MELSOFT, and what they answered."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, asked, done, melsoft, save, slmp, tcp, told, udp
from scapy.all import IP, UDP

from pcapper import melsec as module
from pcapper.creds import analyze_creds
from pcapper.melsec import EVERYONE, analyze_melsec
from pcapper.ot_commands import analyze_ot_commands
from pcapper.reporting import render_melsec_summary
from pcapper.threats import analyze_threats

_D100 = b"\x64\0\0\xa8"  # the data register 100
_PATH = "$MELPRJ$\\MAIN.PRG"


def _read(folder, *said, name: str = "talk.pcap", port: int = 5007, over=tcp):
    return analyze_melsec(save(folder, over(port, said), name=name), show_status=False)


def _memory(area: int, first: int, count: int, data: bytes = b"") -> bytes:
    """A place in MELSOFT's own read or write, with what is written to it."""
    return bytes(12) + struct.pack("<HIIH", area, first, 0, count) + data


def _opened(name: str, writes: bool = True, size: int = 0) -> bytes:
    text = name.encode("utf-16-le") + b"\0\0"
    return bytes(6) + (b"\0\1" if writes else b"\0\0") + b"\4\0" + struct.pack("<IH", size, len(text)) + text


def test_values_written_and_read(tmp_path) -> None:
    analysis = _read(tmp_path, slmp(0x0401, _D100 + b"\2\0"), slmp(0, b"\x34\x12\1\0", end=0),
                     slmp(0x1401, _D100 + b"\2\0\7\0\x08\0"), slmp(0, end=0))
    assert asked(analysis) == {"Device Read": ("read", 1, 0, 0), "Device Write": ("write", 1, 0, 0)}
    assert done(analysis) == [("Values written", "D100, 2 items: 0x0007 0x0008", "accepted")]
    assert told(analysis) == [("MEDIUM", "Values written over MELSEC", CLIENT, DEVICE)]
    assert [(row.place, row.old, row.new) for row in analysis.value_writes] == [("D100", 0x1234, 7), ("D101", 1, 8)]


@pytest.mark.parametrize("sub, data, detail", [
    (1, b"\x64\0\0\x90\3\0\x10\x10", "M100, 3 items: on off on"),  # two points in a byte, the first one above
    (0, b"\x20\0\0\x9d\1\0\1\0", "Y20, 16 items: on off off off …"),  # a word is 16 points, and outputs count in hexadecimal
    (0, _D100 + b"\6\0" + bytes(12), "D100 to D105: all 0x0000"),
    (2, b"\x64\0\0\0\xa8\0\1\0\7\0", "D100: 0x0007"),  # as the iQ-R series writes a device
    (0x80, bytes(16), ""),
])
def test_how_a_place_is_told(tmp_path, sub, data, detail) -> None:
    analysis = _read(tmp_path, slmp(0x1401, data, sub=sub), slmp(0, end=0))
    assert done(analysis) == [("Values written", detail, "accepted")]


def test_scattered_devices_blocks_and_labels(tmp_path) -> None:
    scattered = b"\1\1" + _D100 + b"\7\0" + b"\x0a\0\0\xb4" + struct.pack("<I", 0x20001)  # a word, and two of them at once
    block = b"\1\0" + _D100 + b"\1\0\x05\0"
    label = struct.pack("<HHH", 1, 0, 5) + "Pump1".encode("utf-16-le") + b"\2\0\1\0"
    analysis = _read(tmp_path, slmp(0x1402, scattered), slmp(0, end=0), slmp(0x1402, b"\1\x05\0\0\x90\1", sub=1), slmp(0, end=0),
                     slmp(0x1406, block), slmp(0, end=0), slmp(0x141B, label), slmp(0, end=0))
    assert done(analysis) == [("Values written", "D100: 0x0007, WA, 2 items: 0x0001 0x0002, M5: on, D100: 0x0005 +1", "4 accepted")]


def test_the_same_as_text_and_with_numbers(tmp_path) -> None:
    analysis = _read(tmp_path, slmp(0x1401, b"D*000100000200070008", ascii_form=True, number=1), slmp(0x1002, b"0001", ascii_form=True, number=2),
                     slmp(0, end=0, ascii_form=True, number=2), slmp(0, end=0xC056, ascii_form=True, number=1))
    assert done(analysis) == [("Values written", "D100, 2 items: 0x0007 0x0008", "refused (address out of range)"),
                              ("Controller stopped", "", "accepted")]
    assert told(analysis) == [("LOW", "Values written over MELSEC refused", CLIENT, DEVICE),
                              ("HIGH", "Controller stopped over MELSEC", CLIENT, DEVICE)]


@pytest.mark.parametrize("command, data, grade, title, attack", [
    (0x1001, b"\1\0\0\0", "HIGH", "Controller started over MELSEC", "T0858"),
    (0x1003, b"\1\0", "HIGH", "Controller paused over MELSEC", "T0858"),
    (0x1005, b"\1\0", "HIGH", "Latched values cleared over MELSEC", "T0809"),
    (0x1613, bytes(4) + b"\1\0\1\0", "MEDIUM", "Buffer memory written over MELSEC", "T0836"),
    (0x1822, b"    \0\0\7\0OLD.QPG", "HIGH", "File deleted over MELSEC", "T0809"),
])
def test_what_an_accepted_command_is_worth(tmp_path, command, data, grade, title, attack) -> None:
    analysis = _read(tmp_path, slmp(command, data), slmp(0, end=0))
    assert told(analysis) == [(grade, title, CLIENT, DEVICE)] and analysis.anomalies[0].attack == attack


def test_a_controller_that_restarts_does_not_answer(tmp_path) -> None:
    analysis = _read(tmp_path, slmp(0x1006))
    assert done(analysis) == [("Controller restarted", "", "sent (no answer asked for)")]
    refused = _read(tmp_path, slmp(0x1006), slmp(0, end=0xC201), name="refused.pcap")
    assert told(refused) == [("MEDIUM", "Controller restarted over MELSEC refused", CLIENT, DEVICE)]


def test_a_program_goes_to_the_controller_as_one_act(tmp_path) -> None:
    def file(name: str, size: int, pointer: int, number: int) -> list:
        return [melsoft(0x1867, _opened(name, size=size), number=number), melsoft(0x1867, bytes(2) + pointer.to_bytes(2, "little"), number=number,
            end=0),
                melsoft(0x1869, struct.pack("<HHIH", 0, pointer, 0, size) + bytes(size), number=number + 1),
                melsoft(0x1869, bytes(4), number=number + 1, end=0), melsoft(0x186A, struct.pack("<HHH", 0, pointer, 0), number=number + 2),
                melsoft(0x186A, bytes(2), number=number + 2, end=0)]

    analysis = _read(tmp_path, *file("$MELPRJ$\\CPU.PRM", 100, 1, 1), *file(_PATH, 200, 2, 4), port=5562)
    assert done(analysis) == [("Program downloaded", "2 files, 300 bytes: CPU.PRM, MAIN.PRG", "accepted")]
    assert told(analysis) == [("HIGH", "Program downloaded over MELSEC", CLIENT, DEVICE)]
    settings = _read(tmp_path, *file("$MELPRJ$\\CPU.PRM", 100, 1, 1), port=5562, name="settings.pcap")
    assert told(settings) == [("HIGH", "Settings written over MELSEC", CLIENT, DEVICE)]


def test_a_program_read_out(tmp_path) -> None:
    said = [slmp(0x1827, b"    \0\0\0\0\x08\0MAIN.QPG"), slmp(0, b"\3\0", end=0), slmp(0x1828, b"\3\0" + bytes(4) + b"\x40\0"),
            slmp(0, b"\x40\0" + bytes(64), end=0)]
    analysis = _read(tmp_path, *said)
    assert not analysis.actions and told(analysis) == [("MEDIUM", "Program uploaded over MELSEC", CLIENT, DEVICE)]
    assert analysis.anomalies[0].description == "MAIN.QPG, 64 bytes; accepted"


def test_a_program_changed_while_the_controller_runs(tmp_path) -> None:
    begin = bytes(6) + "\0MAIN.PRG\0CPU.PRM\0".encode("utf-16-le")
    block = struct.pack("<HHIH", 0, 0x54, 0xD80, 4) + bytes(8)
    analysis = _read(tmp_path, melsoft(0x1730, begin), melsoft(0x1730, bytes(2), end=0), melsoft(0x0B16, block, number=2),
                     melsoft(0x0B16, bytes(2), number=2, end=0),
                     melsoft(0x1731, bytes(10), number=3), melsoft(0x1731, bytes(2), number=3, end=0), port=5562)
    assert done(analysis) == [("Program changed online", "MAIN.PRG: 8 bytes", "accepted")]
    assert told(analysis) == [("HIGH", "Program changed online over MELSEC", CLIENT, DEVICE)]


def test_memory_cleared_in_pieces_is_one_stretch(tmp_path) -> None:
    said = []
    for number in range(3):
        said += [melsoft(0x1410, _memory(0x20, 400 * number, 400, bytes(800)), number=number + 1),
                 melsoft(0x1410, bytes(2), number=number + 1, end=0)]
    analysis = _read(tmp_path, *said, port=5562)
    assert done(analysis) == [("Values written", "D0 to D1199: all 0x0000", "3 accepted")]
    assert not analysis.value_writes  # that isn't the process at work


def test_a_request_from_somebody_else_in_a_connection(tmp_path) -> None:
    poll = _memory(1, 96, 8)
    said = [part for number in (1, 2) for part in (melsoft(0x0410, poll, number=number), melsoft(0x0410, bytes(4), number=number, end=0))]
    said += [melsoft(0x1410, _memory(1, 100, 1, b"\1\0"), number=777), melsoft(0x1410, bytes(12), number=777, end=0)]
    path = save(tmp_path, tcp(5562, [*said, melsoft(0x0410, poll, number=3), melsoft(0x0410, bytes(4), number=3, end=0)]))
    analysis = analyze_melsec(path, show_status=False)
    assert done(analysis) == [("Values written", "M100: on", "accepted")]
    assert told(analysis) == [("HIGH", "Request injected over MELSEC", CLIENT, DEVICE)]
    assert analysis.anomalies[0].description == "Device Write (M100: on), numbered 777 between 2 and 3; accepted"
    # Numbers that begin anew, as after a new start of GX Works, are nobody else's.
    again = _read(tmp_path, *said, melsoft(0x0410, poll, number=778), melsoft(0x0410, bytes(4), number=778, end=0), port=5562, name="again.pcap")
    assert told(again) == [("MEDIUM", "Values written over MELSEC", CLIENT, DEVICE)]


def test_a_controller_on_the_stations_own_cable(tmp_path) -> None:
    """GX Works then speaks to everyone, from another port each time, and the
    controller answers everyone."""
    said = [("c", b"\x5a\0\0\xff"), ("d", b"\xda\0\0\xff" + bytes(24)), melsoft(0x0121, bytes(4)),
            melsoft(0x0121, bytes(2) + b"FX5U-32MT/ES".ljust(16, b"\0") + b"\0\x29\x4a", end=0), melsoft(0x1002, b"\0\0\1\0"),
            melsoft(0x1002, bytes(2), end=0), melsoft(0x1410, _memory(0x11, 8, 1, b"\1\0")), melsoft(0x1410, bytes(2), end=0)]
    packets = udp(5560, said)
    for index, packet in enumerate(packets):
        packet[IP].dst, packet[UDP].sport, packet[UDP].dport = EVERYONE, *((49_152 + index // 2, 5560) if index % 2 == 0
            else (5560, 49_152 + index // 2))
    path = save(tmp_path, packets)
    analysis = analyze_melsec(path, show_status=False)
    assert told(analysis) == [("MEDIUM", "Values written over MELSEC", CLIENT, DEVICE), ("HIGH", "Controller stopped over MELSEC", CLIENT, DEVICE)]
    assert done(analysis)[1] == ("Values written", "Y10: on", "accepted")  # the FX series counts outputs in octal
    assert {(flow.client, flow.server) for flow in analysis.flows} == {(CLIENT, EVERYONE), (CLIENT, DEVICE)}
    assert [(item.detail, item.src) for item in analysis.artifacts] == [("FX5U-32MT/ES", DEVICE)]


def test_passwords(tmp_path) -> None:
    def unlock(password: bytes) -> bytes:
        return len(password).to_bytes(2, "little") + password

    tries = [part for number in range(10) for part in (slmp(0x1630, unlock(b"made-up%d" % number)), slmp(0, end=0xC810))]
    path = save(tmp_path, tcp(5007, [*tries, slmp(0x1630, unlock(b"made-up-right")), slmp(0, end=0)]))
    analysis = analyze_melsec(path, show_status=False)
    assert told(analysis) == [("CRITICAL", "MELSEC password guessing, one accepted", CLIENT, DEVICE)]
    assert "made-up" not in repr(analysis)
    assert {(hit.kind, hit.secret) for hit in analyze_creds(path, show_status=False).hits} >= {("MELSEC Remote Password", "made-up-right")}
    file = slmp(0x1822, b"abcd\0\0\7\0OLD.QPG")[1]
    assert module.credentials(file) == [("MELSEC File Password", None, "abcd", "SLMP Delete File (0x1822)")]
    assert not module.credentials(slmp(0x1822, b"    \0\0\7\0OLD.QPG")[1]) and not module.credentials(b"\x50\0nothing")


def test_reads_say_nothing(tmp_path) -> None:
    said = [part for _ in range(30) for part in (slmp(0x0401, _D100 + b"\1\0"), slmp(0, bytes(2), end=0))]
    analysis = _read(tmp_path, *said)
    assert not analysis.anomalies and not analysis.actions


def test_unknown_commands_and_damaged_ones(tmp_path) -> None:
    analysis = _read(tmp_path, melsoft(0x7E01, b"\0\0"), melsoft(0x7E01, b"\0\0", end=0x4080), port=5562)
    assert asked(analysis) == {"Command 0x7E01": ("other", 1, 1, 0)} and not analysis.anomalies
    short = _read(tmp_path, slmp(0x1401, b"\x64\0"), slmp(0, end=0xC061), name="short.pcap")
    assert done(short) == [("Values written", "", "refused (wrong length)")]
    assert not _read(tmp_path, ("c", b"\x50\0\0"), ("d", b"no"), name="none.pcap").operations


def test_a_controller_that_speaks_first(tmp_path) -> None:
    ondemand = slmp(0x2101, b"\1\0\7\0")[1]
    analysis = _read(tmp_path, ("d", ondemand))
    assert not analysis.operations and dict(analysis.commands) == {"Ondemand (from the controller)": 1}


def test_the_report_and_the_other_reports(tmp_path) -> None:
    path = save(tmp_path, tcp(5007, [slmp(0x1002, b"\1\0"), slmp(0, end=0)]), tcp(5007, [slmp(0x0401, _D100 + b"\1\0"), slmp(0, bytes(2), end=0)],
        client=OTHER, sport=41_000))
    text = render_melsec_summary(analyze_melsec(path, show_status=False))
    for piece in ("Controller stopped over MELSEC", "2 clients -> 1 device", "1 that changes something", "T0858"):
        assert piece in text
    assert [row["summary"] for row in analyze_threats(path, show_status=False).detections
            if row["source"] == "MELSEC"] == ["Controller stopped over MELSEC"]
    assert [row.action for row in analyze_ot_commands(path, show_status=False).actions] == ["Controller stopped"]
