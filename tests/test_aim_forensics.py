"""--aim: messages, logons and files of AIM and ICQ (OSCAR)."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, save, tcp

from pcapper.aim import AimSummary, analyze_aim
from pcapper.reporting import render_aim_summary

PEER, PUBLIC = "10.0.0.6", "45.77.1.2"
COOKIE = b"4628778\0"
FILE = bytes.fromhex("094613434c7f11d18222444553540000")


def flap(data: bytes, channel: int = 2) -> bytes:
    return struct.pack(">BBHH", 0x2A, channel, 1, len(data)) + data


def snac(family: int, subtype: int, data: bytes = b"", flags: int = 0) -> bytes:
    return flap(struct.pack(">HHHI", family, subtype, flags, 7) + data)


def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack(">HH", kind, len(value)) + value


def _text(text: str, charset: int = 0) -> bytes:
    raw = text.encode({0: "utf-8", 2: "utf-16-be", 3: "latin-1"}[charset])
    return tlv(2, b"\5\1\0\1\1" + b"\1\1" + struct.pack(">HHH", len(raw) + 4, charset, 0) + raw)


def _letter(name: str, body: bytes, channel: int = 1, *, known: bytes | None = None) -> bytes:
    """``known``: what the server says of the sender, in front of his words."""
    head = COOKIE + struct.pack(">HB", channel, len(name)) + name.encode()
    return head + (b"" if known is None else struct.pack(">HH", 0, 1) + known) + body


def write(name: str, text: str, charset: int = 0) -> tuple[str, bytes]:
    return "c", snac(4, 6, _letter(name, _text(text, charset)))


def get(name: str, text: str) -> tuple[str, bytes]:
    return "d", snac(4, 7, _letter(name, _text(text), known=tlv(1, b"\0\x10")))


def meet(kind: int, about: bytes = b"", cookie: bytes = COOKIE) -> bytes:
    return tlv(5, struct.pack(">H", kind) + cookie + FILE + about)


def offered(name: str, size: int) -> bytes:
    return meet(0, tlv(0x2711, struct.pack(">HHI", 1, 1, size) + name.encode() + b"\0"))


def file_sent(name: str, content: bytes, size: int = 0) -> bytes:
    """The header of a direct transfer and the file behind it."""
    head = bytearray(256)
    head[:8] = b"OFT2" + struct.pack(">HH", 256, 0x0101)
    struct.pack_into(">II", head, 28, size or len(content), size or len(content))
    head[192 : 192 + len(name)] = name.encode()
    return bytes(head)


KEY, SIGNED = ("c", snac(0x17, 6, tlv(1, b"ann"))), ("c", snac(0x17, 2, tlv(1, b"ann") + tlv(0x25, bytes(16)) + tlv(3, b"AIM 5.9")))


def run(folder: Path, *talks: list, name: str = "talk.pcap") -> AimSummary:
    return analyze_aim(save(folder, *talks, name=name), show_status=False)


def test_messages_both_ways(tmp_path: Path) -> None:
    summary = run(tmp_path, tcp(443, [
        SIGNED, ("d", snac(0x17, 3, tlv(1, b"ann") + tlv(6, b"cookie"))), write("bob", "<HTML><BODY>2 &lt; 3,\nsee</BODY></HTML>"),
        ("c", flap(b"", 5)),
        get("bob", "fine"), write("bob", "gr\u00fc\u00dfe", 2), write("bob", "caf\u00e9", 3)]))
    assert [(row.outgoing, row.account, row.other, row.text) for row in summary.messages] == [
        (True, "ann", "bob", "2 < 3, see"), (False, "ann", "bob", "fine"), (True, "ann", "bob", "gr\u00fc\u00dfe"), (True, "ann", "bob", "caf\u00e9")]
    session, = summary.sessions
    assert (session.client, session.server, session.port, session.account, session.logon,
            session.program) == (CLIENT, DEVICE, 443, "ann", "accepted", "AIM 5.9")
    assert (session.sent_count, session.received_count, summary.messages[0].packet) == (3, 1, 6) and summary.detections == []


@pytest.mark.parametrize("code, logon", [(5, "refused (wrong password)"), (0x18, "refused (too often)"), (99, "refused (error 99)")])
def test_a_refused_logon(tmp_path: Path, code: int, logon: str) -> None:
    session, = run(tmp_path, tcp(5190, [KEY, SIGNED, ("d", snac(0x17, 3, tlv(1, b"ann") + tlv(8, struct.pack(">H", code))))])).sessions
    assert (session.account, session.logon) == ("ann", logon)


def test_the_account_that_the_server_names(tmp_path: Path) -> None:
    """After a logon by cookie on another server; SNACs with a version first."""
    session, = run(tmp_path, tcp(5190, [("c", flap(b"\0\0\0\1" + tlv(6, b"c" * 20), 1)),
                                        ("d", snac(1, 0x0F, b"\0\6" + tlv(1, b"\0\1") + b"\x03ann\0\0", 0x8000))])).sessions
    assert (session.account, session.logon) == ("ann", "accepted")


def test_frames_in_pieces_and_together(tmp_path: Path) -> None:
    both = write("bob", "one")[1] + write("bob", "two")[1]
    summary = run(tmp_path, tcp(5190, [("c", both[:20]), ("c", both[20:61]), ("c", both[61:])]))
    assert [row.text for row in summary.messages] == ["one", "two"]


def test_a_file_from_one_to_the_other(tmp_path: Path) -> None:
    content = b"PK\3\4" + b"made up" * 40
    server = tcp(443, [("c", snac(4, 6, _letter("bob", offered("plan.docx", len(content)), 2))),
                       ("d", snac(4, 7, _letter("bob", meet(2), 2, known=tlv(1, b"\0\1"))))])
    direct = tcp(5190, [("d", file_sent("plan.docx", content)), ("c", b"OFT2" + bytes(252)), ("d", content)], client=PEER, device=CLIENT, at=T0 + 50)
    summary = run(tmp_path, server, direct)
    row, = summary.files
    assert (row.src, row.dst, row.name, row.size, row.offered_to, row.outcome) == (CLIENT, PEER, "plan.docx", len(content), "bob", "sent")
    assert row.sha256 == hashlib.sha256(content).hexdigest()
    finding, = summary.detections
    assert (finding["severity"], finding["summary"], finding["src"], finding["dst"], finding.get("attack")) == (
        "warning", "File sent by instant messenger", CLIENT, PEER, None)
    assert finding["details"] == f"plan.docx ({len(content)} bytes) for bob"
    text = render_aim_summary(summary)
    assert "plan.docx" in text and row.sha256 in text and "--files -extract" in text
    outside = run(tmp_path, tcp(5190, [("d", file_sent("plan.docx", content)), ("d", content)], client=PUBLIC, device=CLIENT))
    assert [item.get("attack") for item in outside.detections] == ["T1048.003"]


def test_offers_that_nothing_came_of(tmp_path: Path) -> None:
    summary = run(tmp_path, tcp(5190, [
        ("c", snac(4, 6, _letter("bob", offered("a.txt", 5), 2))), ("d", snac(4, 7, _letter("bob", meet(1), 2, known=tlv(1, b"\0\1")))),
        ("d", snac(4, 7, _letter("eve", meet(0, tlv(0x2711, struct.pack(">HHI", 1, 1, 9) + b"b.exe\0"), b"other678"), 2, known=tlv(1, b"\0\1"))))]))
    assert [(row.src, row.dst, row.name, row.size, row.outcome) for row in summary.files] == [(CLIENT, "", "a.txt", 5, "declined"),
        ("", CLIENT, "b.exe", 9, "offered")]
    assert summary.detections == [] and "declined" in render_aim_summary(summary)


@pytest.mark.parametrize("port, data", [(5190, b"user=alice&pass=made-up&message=hello there"), (443, b"\x2a\2\0\1\0\x0a" + b"\xff" * 10),
                                        (443, b"\x2a\x2a\x2a*****"),
                                        (5190, b"\x2a\5\0\1\0\0"), (443, b"\x16\3\1\0\x05oscar")])
def test_what_is_no_aim(tmp_path: Path, port: int, data: bytes) -> None:
    summary = run(tmp_path, tcp(port, [("c", data)]))
    assert (summary.sessions, summary.messages, summary.files, summary.detections, summary.errors) == ([], [], [], [], [])
    assert "no AIM or ICQ traffic" in render_aim_summary(summary)


def test_several_captures_together(tmp_path: Path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    both = merge_generic_rollup_summaries([run(tmp_path, tcp(5190, [write("bob", text)]), name=f"{text}.pcap") for text in ("one", "two")])
    assert "2 messages" in render_aim_summary(both) and both.sessions[0].sent_count == 2
