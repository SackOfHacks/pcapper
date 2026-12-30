"""--crimson: who asks a Red Lion device what it is, and who loads it."""

from __future__ import annotations

from ot_talk import CLIENT, DEVICE, OTHER, asked, done, save, tcp, told

from pcapper.crimson import analyze_crimson
from pcapper.reporting import render_crimson_summary

PORT = 789


def _frame(register: int, kind: int, data: bytes = b"") -> bytes:
    return b"".join(value.to_bytes(2, "big") for value in (4 + len(data), register, kind)) + data


def _read(folder, *conversations: list, name: str = "talk.pcap"):
    return analyze_crimson(save(folder, *conversations, name=name), show_status=False)


def test_the_questions_of_nmap_s_script(tmp_path) -> None:
    said = [("c", bytes.fromhex("0004012b1b00")), ("d", _frame(0x012B, 0x0300, b"Red Lion Controls\0")), ("c", bytes.fromhex("0004012a1a00")),
            ("d", _frame(0x012A, 0x0300, b"G306a\0"))]
    analysis = _read(tmp_path, tcp(PORT, said))
    assert asked(analysis) == {"Read maker": ("read", 1, 0, 0), "Read model": ("read", 1, 0, 0)}
    assert told(analysis) == [("MEDIUM", "Crimson V3 devices identified", CLIENT, DEVICE)] and analysis.anomalies[0].attack == "T0888"
    assert [item.detail for item in analysis.artifacts] == ["Red Lion Controls, G306a"] and "G306a" in render_crimson_summary(analysis)


def test_a_device_is_loaded(tmp_path) -> None:
    block = (0).to_bytes(4, "big") + (4).to_bytes(2, "big") + b"data"
    said = [("c", _frame(0x0101, 0x1300, bytes(8))), ("d", _frame(0x0101, 0x0100)), ("c", _frame(0x0102, 0x1200, block)), ("d", _frame(0, 0x0100)),
            ("c", _frame(0x0102, 0x1200, block))]
    analysis = _read(tmp_path, tcp(PORT, said))
    assert done(analysis) == [("Data sent", "register 0x0102", "1 answered, 1 unanswered")] and told(analysis) == [("MEDIUM",
        "Blocks of data sent over Crimson V3", CLIENT, DEVICE)]
    assert asked(analysis)["Message of type 0x1300"] == ("other", 1, 0, 0) and analysis.commands["Send block"] == 2


def test_something_else_on_the_port(tmp_path) -> None:
    analysis = _read(tmp_path, tcp(PORT, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], client=OTHER))
    assert told(analysis) == [("MEDIUM", "Something other than Crimson V3 on port 789", OTHER, DEVICE)] and not analysis.protocol_packets
