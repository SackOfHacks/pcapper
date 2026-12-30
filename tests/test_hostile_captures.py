"""Captures made to hang a report, to fill the memory or to mislead: each is one
that did, before the audit of December 2026. ``test_hostile_input.py`` holds
those of 3.7.0."""

from __future__ import annotations

import gzip
import io
import os
import random
import re
import struct
import time
import zipfile
import zlib
from pathlib import Path
from typing import Callable
from urllib.parse import quote

import pytest
from test_hostile_input import _within

from pcapper import capture_parts, carving, creds, files, hidden_text, mail_files, mail_logins, sharedpass, web_attacks, wmi
from pcapper.command_lines import commands_in
from pcapper.file_types import script_type
from pcapper.pcap_cache import iter_packets, open_capture_reader
from pcapper.pcapmeta import analyze_pcapmeta
from pcapper.rawcap import iter_lite
from pcapper.utils import Inflated, clear_analysis_memo, lines_of, memoize_analysis, whole_number

CLIENT, SERVER = bytes((10, 0, 0, 5)), bytes((10, 0, 0, 9))
_MACS = {CLIENT: b"\2\0\0\0\0\5", SERVER: b"\2\0\0\0\0\x09"}


def _frame(src: bytes, dst: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes = b"") -> bytes:
    """A TCP segment on Ethernet: scapy takes too long for thousands of them."""
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(data), 1, 0, 64, 6, 0, src, dst)
    return _MACS[dst] + _MACS[src] + b"\x08\0" + head + struct.pack("!HHIIBBHHH", sport, dport, seq % 2**32, ack % 2**32, 0x50, flags, 8000, 0, 0) + data


def _capture(path: Path, frames: list[bytes]) -> Path:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262_144, 1)]
    out += [struct.pack("<IIII", 1_700_000_000 + n // 1000, n % 1000 * 1000, len(frame), len(frame)) + frame for n, frame in enumerate(frames)]
    path.write_bytes(b"".join(out))
    return path


def _answer(path: Path, data: bytes, port: int = 4444) -> Path:
    """What a server says on a connection, in segments of 1,400 bytes."""
    return _capture(path, [_frame(SERVER, CLIENT, port, 40_000, 1000 + at, 1, 0x18, data[at : at + 1400]) for at in range(0, len(data), 1400)])


class TestPatterns:
    """Texts that some of the patterns went through in every possible way:
    minutes for one packet, or without end."""

    @pytest.mark.parametrize("value", [
        "union" + "/*a*/" * 5_000, ".." + "\\" * 30_000, "' or" + " " * 30_000 + "!", "<" + "a" * 30_000, "<a" * 15_000, "%{" + " " * 30_000, "\n" * 30_000,
        "invokefunction" * 2_000, "wget" + " " * 30_000])
    def test_a_parameter_of_a_request(self, value: str) -> None:
        _within(5, lambda: web_attacks.attacks_in("GET", "/a", {"cookie": value}, [("cmd", value), (value, "x")]))
        _within(5, lambda: web_attacks.attacks_in("GET", f"/{value}?{value}", {}))

    @pytest.mark.parametrize("text", [
        b"\n" * 65_536, b"#! /" + b"a" * 65_000, b"\r\n: " * 16_000, b" " * 65_000, b"<" + b" " * 65_000, b"&" + b" " * 65_000])
    def test_a_script(self, text: bytes) -> None:
        _within(5, lambda: script_type(text))

    @pytest.mark.parametrize("line", ['powershell.exe"' + " " * 60_000 + "!", "cmd /a:a /c" + " " * 60_000 + "!", "cmd" + " /c" * 20_000, "powershell " * 6_000])
    def test_a_command_line(self, line: str) -> None:
        _within(10, lambda: commands_in(line))

    def test_names_and_headers(self) -> None:
        _within(5, lambda: creds._is_random_id("aaAaaAaaAaaA" * 2_000 + "!"))
        _within(5, lambda: mail_logins._words(" " * 100_000 + '"'))
        _within(5, lambda: wmi._object_named('Win32_Service.Name="' + '\\"a' * 20_000))
        _within(5, lambda: mail_files.decoded_words("=?utf-8?B?YQ==?= " * 60_000))

    @pytest.mark.parametrize(("value", "what"), [
        ("x' or" + " " * 300 + "1=1", "SQL injection"),  # blanks don't hide it
        ("x union/*a*/all/**/select 1", "SQL injection"),
        ("../etc/passwd", "Path traversal"),
        ("a/b/..\\..\\windows\\system32\\cmd", "Path traversal"),
        ('<img src="<" onerror=alert(1)>', "Cross-site scripting"),  # browsers take the "<" inside
        ("<b><i title=a\nonload=x>", "Cross-site scripting"),
        ("a;\n\n   id", "Command injection"),
    ])
    def test_the_attacks_are_still_seen(self, value: str, what: str) -> None:
        assert [attack.what for attack in web_attacks.attacks_in("GET", "/a", {}, [("q", value)])] == [what]

    def test_random_identifiers(self) -> None:
        """What a pattern said that took exponential time."""
        old = re.compile(r"(?=.{20})(?:(?=.*\d)(?=.*[A-Z])(?=.*[a-z])|(?:.*?[a-z][A-Z]){4})[\w@+/=-]+")
        rng = random.Random(12)
        for _ in range(5_000):
            token = "".join(rng.choice(rng.choice(("abAB12", "aB", "aB.", "aZ9_@"))) for _ in range(rng.randint(16, 30)))
            assert creds._is_random_id(token) == bool(old.fullmatch(token)), token

    def test_a_private_key_without_its_end_is_blacked_out(self) -> None:
        from pcapper.utils import redact_sensitive_text

        key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow"
        assert redact_sensitive_text(f"a {key} b") == "a [REDACTED_PRIVATE_KEY]"
        assert redact_sensitive_text(f"{key}\n-----END RSA PRIVATE KEY----- b") == "[REDACTED_PRIVATE_KEY] b"


class TestSections:
    """A pcapng of several sections, as two files joined by ``cat`` are. Times,
    lengths and names of the interfaces are those that tshark gives."""

    @staticmethod
    def _block(kind: int, body: bytes, claim: int = 0) -> bytes:
        body += b"\0" * (-len(body) % 4)
        return struct.pack("<II", kind, claim or len(body) + 12) + body + struct.pack("<I", claim or len(body) + 12)

    def _section(self) -> bytes:
        return self._block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))

    def _interface(self, link: int, digits: int, name: bytes) -> bytes:
        return self._block(1, struct.pack("<HHIHH", link, 0, 262_144, 2, len(name)) + name + b"\0" * (-len(name) % 4) + struct.pack("<HHB", 9, 1, digits))

    def _packet(self, data: bytes, when: int, digits: int, interface: int = 0) -> bytes:
        ts = when * 10**digits
        return self._block(6, struct.pack("<IIIII", interface, ts >> 32, ts & 0xFFFFFFFF, len(data), len(data)) + data)

    def _read(self, path: Path) -> list[tuple[float, str, int]]:
        raw = [(float(record.time), str(record.sniffed_on), len(record.original)) for record in iter_lite(path)]
        assert raw == [(float(packet.time), str(packet.sniffed_on), len(packet.original)) for packet in open_capture_reader(path)]
        return raw

    def test_each_section_counts_its_own_interfaces(self, tmp_path: Path) -> None:
        frame = _frame(CLIENT, SERVER, 1, 2, 1, 1, 0x10)
        (tmp_path / "two.pcapng").write_bytes(
            self._section() + self._interface(1, 6, b"eth0") + self._packet(frame, 1_700_000_000, 6)
            + self._section() + self._interface(101, 9, b"tun0") + self._interface(1, 6, b"eth1") + self._packet(frame[14:], 1_700_000_001, 9)
            + self._packet(frame, 1_700_000_002, 6, 1))
        assert self._read(tmp_path / "two.pcapng") == [(1_700_000_000, "eth0", 54), (1_700_000_001, "tun0", 40), (1_700_000_002, "eth1", 54)]
        assert [packet.__class__.__name__ for packet in open_capture_reader(tmp_path / "two.pcapng")] == ["Ether", "IP", "Ether"]

    @pytest.mark.parametrize("damage", [
        struct.pack("<IIIHHq", 0x0A0D0D0A, 400, 0x1A2B3C4D, 1, 0, -1) + b"\0" * 20,  # a section that is cut short
        struct.pack("<IIIHHq", 0x0A0D0D0A, 0xFFFFFFF0, 0x1A2B3C4D, 1, 0, -1) + b"\0" * 400,
        struct.pack("<II", 6, 0xFFFFFFF0) + b"\0" * 400,
    ])
    def test_damage_ends_the_capture_not_the_analysis(self, tmp_path: Path, damage: bytes) -> None:
        (tmp_path / "cut.pcapng").write_bytes(
            self._section() + self._interface(1, 6, b"eth0") + self._packet(_frame(CLIENT, SERVER, 1, 2, 1, 1, 0x10), 1_700_000_000, 6) + damage)
        assert self._read(tmp_path / "cut.pcapng") == [(1_700_000_000, "eth0", 54)]

    def test_a_compressed_block_does_not_fill_the_memory(self, tmp_path: Path) -> None:
        """It claims 4 GB, which 4 MB of gzip hold."""
        with gzip.open(tmp_path / "block.pcapng.gz", "wb", 1) as out:
            out.write(self._section() + self._interface(1, 6, b"eth0") + self._packet(_frame(CLIENT, SERVER, 1, 2, 1, 1, 0x10), 1_700_000_000, 6))
            out.write(struct.pack("<II", 6, 0xFFFFFFF0) + b"\0" * (100 << 20))
        assert _within(3, lambda: self._read(tmp_path / "block.pcapng.gz")) == [(1_700_000_000, "eth0", 54)]

    def test_a_new_interface_with_every_packet(self, tmp_path: Path) -> None:
        frame = _frame(CLIENT, SERVER, 1, 2, 1, 1, 0x10)
        (tmp_path / "many.pcapng").write_bytes(
            self._section() + b"".join(self._interface(1, 6, b"i%d" % n) + self._packet(frame, 1_700_000_000, 6, n) for n in range(8_000)))
        assert _within(5, lambda: [record.sniffed_on for record in iter_lite(tmp_path / "many.pcapng")])[-1] == "i7999"


class TestCarving:
    _PNG = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 8) + b"IDAT" + b"\0" * 4  # leads to the next one, and so on
    _PROGRAM = (b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0" + b"\x4c\1\1\0" + b"\0" * 12 + b"\0\0\2\1" + b"\0" * 16
                + struct.pack("<II", 1 << 20, 64) + b"\0" * 16)

    @pytest.mark.parametrize("unit", [_PNG, _PROGRAM, b"%PDF-", b"GIF89a" + b"\0" * 7 + b"!\xfe\x0d", b"\x7fELF\1\1" + b"\0" * 50, b"{\\rtf1", b"MZ", b"PK\3\4"])
    def test_nothing_but_beginnings_of_files(self, tmp_path: Path, unit: bytes) -> None:
        path = _answer(tmp_path / "run.pcap", unit * (600_000 // len(unit)))
        summary = _within(8, lambda: carving.analyze_carving(path, show_status=False))
        assert len(summary.hits) <= carving.DEFAULT_CARVE_LIMIT

    def test_a_search_that_was_given_up_is_told(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(carving, "_WORK", 100_000)
        monkeypatch.setattr(carving, "_WORK_BYTE", 1)
        summary = carving.analyze_carving(_answer(tmp_path / "run.pcap", self._PNG * 5_000), show_status=False)
        assert summary.errors == ["1 stream searched only in part: too many beginnings of files that lead through all of the rest."]

    def test_numbers_that_begin_anew_begin_another_stream(self, tmp_path: Path) -> None:
        """The first part came again with every later one."""
        first, second = _pdf(b"one"), _pdf(b"two")
        frames = [_frame(SERVER, CLIENT, 4444, 40_000, seq, 1, 0x18, data) for seq, data in ((1_000, first), (1 << 30, b"x" * 20 + second), (3 << 30, b"end"))]
        hits = carving.analyze_carving(_capture(tmp_path / "anew.pcap", frames), show_status=False).hits
        assert [(hit.packet, hit.offset, hit.length, hit.whole) for hit in hits] == [(1, 0, len(first), True), (2, 20, len(second), True)]

    def test_wide_gaps_in_many_connections(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Two segments of 60 bytes with 8 MB between them, which zeros fill."""
        monkeypatch.setattr(carving, "_MOST_ZEROS", 16 << 20)
        frames = [_frame(SERVER, CLIENT, 4444, 1024 + n, seq, 1, 0x18, b"x" * 60) for n in range(400) for seq in (1_000, 1_000 + (1 << 23))]
        path = _capture(tmp_path / "gaps.pcap", frames)
        assert _within(5, lambda: carving.analyze_carving(path, show_status=False)).stream_count == 400


def _pdf(text: bytes) -> bytes:
    return b"%PDF-1.4\n" + text + b"\n%%EOF\n"


def _bomb(size: int) -> bytes:
    pack = zlib.compressobj(9, zlib.DEFLATED, 31)
    return pack.compress(b"\0" * size) + pack.flush()


class TestBombs:
    @staticmethod
    def _responses(bodies: list[bytes], more: bytes = b"") -> bytes:
        return b"".join(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" + more + b"Content-Length: %d\r\n\r\n" % len(body) + body for body in bodies)

    def test_small_ones_in_series_share_their_room(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(files, "FILES_TOTAL_INFLATED_BYTES", 5 << 20)
        path = _answer(tmp_path / "bombs.pcap", self._responses([_bomb(2 << 20)] * 40, b"Content-Encoding: gzip\r\n"), port=80)
        summary = files.analyze_files(path, show_status=False, hash_name=".")
        sizes = [item.size_bytes for item in summary.artifacts]
        assert sizes[:2] == [2 << 20] * 2 and sizes[-1] == 1 << 16 and len(sizes) == 40 and sum(sizes) < 8 << 20
        assert not files.is_partial_artifact(summary.artifacts[0]) and files.is_partial_artifact(summary.artifacts[-1])
        assert [error for error in summary.errors if "PCAPPER_FILES_TOTAL_INFLATED_BYTES" in error and "38 bodies cut short" in error]

    def test_answers_whose_requests_the_capture_lacks(self, tmp_path: Path) -> None:
        """They were taken for what the client sent, and no file was listed."""
        path = _answer(tmp_path / "half.pcap", self._responses([b"\1\2\3\4" * 150_000, _pdf(b"x")]), port=80)
        found = files.analyze_files(path, show_status=False).artifacts
        assert [(item.src_ip, item.dst_ip, item.size_bytes, item.to_server) for item in found] == [
            ("10.0.0.9", "10.0.0.5", 600_000, False), ("10.0.0.9", "10.0.0.5", len(_pdf(b"x")), False)]

    def test_programs_cost_no_garbage_collection_each(self) -> None:
        """50 ms for every file, by pefile."""
        program = TestCarving._PROGRAM
        _within(4, lambda: [files._compute_imphash(program + b"%d" % n) for n in range(400)])

    def test_text_that_packs_text(self) -> None:
        import base64

        token = base64.b64encode(_bomb(16 << 20))
        _within(8, lambda: hidden_text.hidden_in(b" ".join([token] * 100)))

    def test_archives_of_zeros(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from pcapper import ctf

        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("a", b"\0" * (4 << 20))
        monkeypatch.setattr(ctf, "_MOST_READ", 10 << 20)
        path = _answer(tmp_path / "zips.pcap", self._responses([out.getvalue() + b"%d" % n for n in range(60)]), port=80)
        summary = _within(20, lambda: ctf.analyze_ctf(path, show_status=False))
        assert any("up to 10,485,760 bytes" in error for error in summary.errors)

    def test_request_lines_without_an_end(self) -> None:
        _within(4, lambda: files._parse_http_stream(b"GET / HTTP/1.1\r\n" * 60_000))
        _within(4, lambda: files._parse_http_stream(b"GET / HTTP/1.1\r\n" * 60_000 + b"\r\n"))


def test_parts_nested_without_end_hide_no_mail() -> None:
    """Python's parser gave up on it, and the report lacked its sender,
    its subject and its links."""
    nested = b"".join(b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (n, n) for n in range(3_000))
    mail = _within(10, lambda: mail_files.parsed(b"From: a@x.example\r\nSubject: bill\r\n" + nested + b"\r\nhttp://evil.example/\r\n"))
    assert (mail["from"], mail["subject"]) == ("a@x.example", "bill") and "http://evil.example/" in str(mail.get_payload())
    flat = mail_files.parsed(b"Subject: a\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\none\r\n--b\r\n\r\ntwo\r\n--b--\r\n")
    assert [part.get_payload() for part in flat.walk() if not part.is_multipart()] == ["one", "two"]


class TestSuggestedCommands:
    """They are made to be copied into a shell, and a file's name comes from the capture."""

    @pytest.mark.parametrize(("name", "part"), [
        ("report 2024 (final).pdf", "report 2024 (final).pdf"), ("Übersicht.docx", "Übersicht.docx"), ("$(reboot).exe", "(reboot).exe"), ("a`id`.sh", ".sh"),
        ("x\u201d; calc; \u201c.exe", "; calc;"), ("!!.sh.exe", ".sh.exe"), ("%COMSPEC%.exe", "COMSPEC"), ("-rf.exe", "rf.exe"), ("y" * 90 + ".exe", "y" * 60)])
    def test_only_a_harmless_part_of_a_name(self, name: str, part: str) -> None:
        from pcapper.reporting import _style as st

        assert st.extracting(name) == f'--files -extract "{part}"' and part.lower() in name.lower()

    @pytest.mark.parametrize("name", ["$(reboot).exe", "`reboot`.exe", "a\u201d;calc;\u201c.exe", "!!.exe"])
    def test_a_report_never_shows_more(self, tmp_path: Path, name: str) -> None:
        from pcapper.reporting import render_files_summary

        response = TestBombs._responses([b"MZ" + b"\0" * 90], b"Content-Disposition: attachment; filename*=utf-8\'\'" + quote(name).encode() + b"\r\n")
        text = render_files_summary(files.analyze_files(_answer(tmp_path / "name.pcap", response, port=80), show_status=False))
        assert name in text  # in the table
        command = next(line for line in text.splitlines() if "-extract" in line)
        assert not re.search("[$`!\u201c\u201d]", command) and command.count('"') == 2

    @pytest.mark.parametrize("flags", ['--files -extract "$(reboot)"', "--timeline -ip 10.0.0.1; reboot", '--files -extract "a" "', "--x `id`", '--files -extract "a\\"', "--a | b"])
    def test_no_report_can_print_another_one(self, flags: str) -> None:
        from pcapper.reporting import _style as st

        assert st.Report("Files", "x.pcap").chain((flags, "why"))._next == []


class TestManyHosts:
    def test_everybody_claims_every_address(self, tmp_path: Path) -> None:
        from pcapper.arp import analyze_arp

        rng = random.Random(3)
        frames = []
        for n in range(16_000):
            mac = b"\0\x21\x70" + (n % 4_000).to_bytes(3, "big")
            target = bytes((10, 0)) + rng.randrange(1 << 11).to_bytes(2, "big")
            frames.append(b"\xff" * 6 + mac + b"\x08\x06\0\1\x08\0\6\4\0" + bytes((1 + n // 4_000 % 2,)) + mac
                          + bytes((10, 0)) + rng.randrange(1 << 11).to_bytes(2, "big") + b"\0" * 6 + target)
        summary = _within(20, lambda: analyze_arp(_capture(tmp_path / "arp.pcap", frames), show_status=False))
        assert summary.total_packets == 16_000

    def test_every_hole_of_a_stream_is_counted(self, tmp_path: Path) -> None:
        """Only the last 64 were."""
        from pcapper.health import analyze_health

        frames = [_frame(CLIENT, SERVER, 40_000, 80, 999, 0, 2), _frame(SERVER, CLIENT, 80, 40_000, 4_999, 1_000, 0x12), _frame(CLIENT, SERVER, 40_000, 80, 1_000, 5_000, 0x10)]
        frames += [_frame(SERVER, CLIENT, 80, 40_000, 5_000 + 200 * n, 1_000, 0x18, b"x" * 100) for n in range(501)]
        frames.append(_frame(CLIENT, SERVER, 40_000, 80, 1_000, 5_000 + 200 * 500 + 100, 0x10))
        way = next(way for way in analyze_health(_capture(tmp_path / "holes.pcap", frames), show_status=False).ways if way.missing_count)
        assert (way.missing_count, way.missing_bytes) == (500, 50_000)

    def test_a_segment_fills_the_holes_it_covers(self) -> None:
        from pcapper.tcp_quality import TcpReader

        read = TcpReader(lambda what, ts: None)
        number = iter(range(1, 10_000))

        def says(seq: int, size: int, ts: float, client: bool = True, ack: int = 1) -> None:
            ends = ("10.0.0.5", "10.0.0.9", 40_000, 80) if client else ("10.0.0.9", "10.0.0.5", 80, 40_000)
            read.segment(next(number), ts, *ends, seq % 2**32, ack % 2**32, 0x18, 8_000, size, b"x" * size, 0, 64, b"\2\0\0\0\0\5")

        base = 2**32 - 450  # the numbers begin anew on the way
        for n in range(10):  # 100 bytes seen, 100 not
            says(base + 200 * n, 100, 1.0 + n / 100)
        side = next(iter(read.open.values()))[0].sides[0]
        assert [hole[1] - hole[0] for hole in side.holes] == [100] * 9
        says(base + 250, 700, 2.0)  # from the middle of the second hole's segment on: it covers three holes and a half
        assert [hole[1] - hole[0] for hole in side.holes] == [100, 50, 100, 100, 100, 100]
        assert [hole[0] - side.holes[0][0] for hole in side.holes] == sorted(hole[0] - side.holes[0][0] for hole in side.holes)
        says(1, 0, 3.0, client=False, ack=base + 1_950)
        says(1, 0, 3.0, client=False, ack=base + 1_900)
        assert all(hole[3] for hole in side.holes) and not side.doubtful


class TestCompressedCaptures:
    """One that was cut off or damaged had no packets, and nothing said why."""

    @staticmethod
    def _plain(tmp_path: Path) -> bytes:
        rng = random.Random(5)
        return _capture(tmp_path / "plain.pcap", [_frame(CLIENT, SERVER, 1000 + n, 80, 1, 1, 0x18, rng.randbytes(60)) for n in range(400)]).read_bytes()

    def _both(self, path: Path) -> int:
        count = len([record.original for record in iter_lite(path)])
        reader = open_capture_reader(path)
        try:
            assert len(list(reader)) == count
        finally:
            reader.close()
        return count

    def test_what_comes_before_the_end_is_read(self, tmp_path: Path) -> None:
        packed = gzip.compress(self._plain(tmp_path))
        (tmp_path / "cut.pcap.gz").write_bytes(packed[: len(packed) // 2])
        assert 190 < self._both(tmp_path / "cut.pcap.gz") < 210
        summary = analyze_pcapmeta(tmp_path / "cut.pcap.gz", show_status=False)
        assert summary.damage == f"the file is compressed and cut short: it can be read up to packet {summary.packet_count:,}"

    def test_what_comes_before_the_damage_is_read(self, tmp_path: Path) -> None:
        harmed = bytearray(gzip.compress(self._plain(tmp_path)))
        harmed[len(harmed) // 2 : len(harmed) // 2 + 40] = b"\xff" * 40
        (tmp_path / "harmed.pcap.gz").write_bytes(harmed)
        assert self._both(tmp_path / "harmed.pcap.gz") > 190
        told = analyze_pcapmeta(tmp_path / "harmed.pcap.gz", show_status=False).damage
        assert told.startswith(("the file is compressed and damaged: it can be read up to packet ", "the file is compressed and has a wrong checksum: "))

    def test_a_wrong_checksum_is_told(self, tmp_path: Path) -> None:
        packed = bytearray(gzip.compress(self._plain(tmp_path)))
        packed[-6] ^= 1
        (tmp_path / "sum.pcap.gz").write_bytes(packed)
        assert self._both(tmp_path / "sum.pcap.gz") == 400
        assert analyze_pcapmeta(tmp_path / "sum.pcap.gz", show_status=False).damage == (
            "the file is compressed and has a wrong checksum: some of its bytes are not those that were packed")

    def test_several_members_and_padding(self, tmp_path: Path) -> None:
        plain = self._plain(tmp_path)
        (tmp_path / "two.pcap.gz").write_bytes(gzip.compress(plain[:9_000]) + gzip.compress(plain[9_000:]) + b"\0" * 512)
        assert self._both(tmp_path / "two.pcap.gz") == 400
        assert not analyze_pcapmeta(tmp_path / "two.pcap.gz", show_status=False).damage

    def test_every_byte_that_can_be_had(self) -> None:
        """At each place where the file is cut or changed: what a decompressor
        gets out of it that is fed byte by byte."""
        rng = random.Random(9)
        plain = b"".join(rng.choice((b"abc" * rng.randint(1, 40), rng.randbytes(rng.randint(1, 60)), bytes(rng.randint(1, 500)))) for _ in range(60))
        packed = gzip.compress(plain)
        for at in range(12, len(packed), 23):
            changed = bytearray(packed)
            changed[at] ^= rng.randrange(1, 256)
            for data in (packed[:at], bytes(changed)):
                unpack, want = zlib.decompressobj(31), b""
                try:
                    for n in range(len(data)):
                        want += unpack.decompress(data[n : n + 1])
                except zlib.error:
                    pass
                got = io.BufferedReader(Inflated(io.BytesIO(data), piece=rng.choice((1, 100, 65_536))), 64).read()
                assert got == want, at

    def test_reading_back_and_forth(self) -> None:
        plain = random.Random(1).randbytes(20_000)
        read = Inflated(io.BytesIO(gzip.compress(plain)))
        for at in (15_000, 100, 19_990, 0):
            assert read.seek(at) == at and read.read(5) == plain[at : at + 5] and read.tell() == at + 5


class TestNestedHeaders:
    """scapy keeps a copy of all that follows for each layer: 2 MB of frames
    that hold nothing but tags or tunnels took 1.4 GB."""

    _PACKET = _frame(CLIENT, SERVER, 40_000, 80, 1, 1, 0x18, b"x" * 40)[14:]
    _ETHERNET = b"\2\0\0\0\0\x09\2\0\0\0\0\5"
    _TUNNEL = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 65_535, 1, 0, 64, 4, 0, CLIENT, SERVER)
    _GRE = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 65_535, 1, 0, 64, 47, 0, CLIENT, SERVER) + b"\0\0\x08\0"

    @pytest.mark.parametrize(("kind", "unit", "last"), [
        (b"\x81\0", b"\0\1\x81\0", b"\0\1\x08\0"), (b"\x88\x47", b"\0\1\0\x40", b"\0\1\1\x40"), (b"\x08\0", _TUNNEL, b""), (b"\x08\0", _GRE, b""),
        (b"\x86\xdd", b"\x60\0\0\0\xff\xff\x29\x40" + b"\x20\1" * 16, b"\x60\0\0\0\xff\xff\4\x40" + b"\x20\1" * 16)])
    def test_such_a_frame_is_told_not_dissected(self, tmp_path: Path, kind: bytes, unit: bytes, last: bytes) -> None:
        from pcapper.lite import MOST_NESTED, TOO_DEEP, UNSUPPORTED

        def frame(times: int) -> bytes:
            return self._ETHERNET + kind + unit * times + last + self._PACKET

        path = _capture(tmp_path / "deep.pcap", [frame(10_000 // len(unit)), frame(1)])
        deep, real = iter_lite(path)
        assert deep.headers() is TOO_DEEP and real.headers() is not TOO_DEEP
        assert UNSUPPORTED in real.headers() or real.headers()[2][1:3] == (40_000, 80)
        assert analyze_pcapmeta(path, show_status=False).damage == f"1 frame not read: headers inside headers, more than {MOST_NESTED} deep"

    def test_scapy_stops_as_well(self) -> None:
        from scapy.all import Ether

        packet = Ether(self._ETHERNET + b"\x08\0" + self._TUNNEL * 500 + self._PACKET)
        assert len(packet.layers()) == 32 + 1 and packet.lastlayer().__class__.__name__ == "Raw"
        assert Ether(self._ETHERNET + b"\x08\0" + self._TUNNEL * 5 + self._PACKET).haslayer("TCP")


class TestOneHost:
    """-ip kept every packet of the host dissected by scapy: 6 KB each."""

    def test_the_packets_stay_light_and_keep_their_numbers(self, tmp_path: Path) -> None:
        from pcapper.lite import LitePacket
        from pcapper.pcap_cache import frame_number, load_filtered_packets

        other = _frame(CLIENT, SERVER, 9, 80, 1, 1, 0x10).replace(CLIENT, bytes((10, 0, 0, 77)))
        path = _capture(tmp_path / "x.pcap", [other, _frame(CLIENT, SERVER, 9, 80, 1, 1, 0x10), other, _frame(SERVER, CLIENT, 80, 9, 1, 1, 0x18, b"x")])
        packets, meta = load_filtered_packets(path, address="10.0.0.5", show_status=False)
        assert [type(packet) for packet in packets] == [LitePacket, LitePacket] and all(packet._pkt is None for packet in packets)
        assert [frame_number(packet, 1) for packet in packets] == [2, 4]
        dissected = list(iter_packets(path, packets=packets, meta=meta, show_status=False))  # for an analysis that wants scapy's
        assert [packet.__class__.__name__ for packet in dissected] == ["Ether", "Ether"] and [frame_number(packet, 1) for packet in dissected] == [2, 4]
        light = list(iter_packets(path, packets=packets, meta=meta, show_status=False, lite=True))
        assert light == packets

    def test_a_capture_in_memory_is_light_too(self, tmp_path: Path) -> None:
        from pcapper import pcap_cache
        from pcapper.lite import LitePacket

        path = _capture(tmp_path / "x.pcap", [_frame(CLIENT, SERVER, 9, 80, 1, 1, 0x10)] * 3)
        packets, meta = pcap_cache.load_packets_if_allowed(path, show_status=False)
        assert [type(packet) for packet in packets] == [LitePacket] * 3 and (meta.file_type, meta.linktype) == ("pcap", 1)
        assert [packet.__class__.__name__ for packet in iter_packets(path, show_status=False)] == ["Ether"] * 3


class TestSharedPass:
    """Many analyses over one read of the capture."""

    @staticmethod
    def _many(tmp_path: Path, count: int) -> Path:
        return _capture(tmp_path / "many.pcap", [_frame(CLIENT, SERVER, 1000 + n % 50_000, 80, 1, 1, 0x10) for n in range(count)])

    @staticmethod
    def _run(path: Path, *analyses: Callable[[Path], object]) -> "sharedpass.SharedPass":
        calls = []
        for number, analysis in enumerate(analyses):
            def named(path: Path, analysis: Callable[[Path], object] = analysis) -> object:
                return analysis(path)

            named.__qualname__ = f"analysis{number}"
            calls.append((memoize_analysis(named), (), {}))
        try:
            return _within(30, lambda: sharedpass.prefetch(path, calls, show_status=False))
        finally:
            clear_analysis_memo()

    def test_they_take_turns(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """All at once, they queued up at each packet that scapy has to dissect:
        16 seconds for 3,000 of them."""
        monkeypatch.setattr(sharedpass, "_TAKE_TURNS", True)
        path, inside, overlaps, counts = self._many(tmp_path, 1_500), [], [], []

        def analysis(path: Path) -> None:
            count = 0
            for _packet in iter_packets(path, lite=True, show_status=False):
                inside.append(1)
                time.sleep(0)  # let the others run
                overlaps.append(len(inside) > 1)
                inside.pop()
                count += 1
            counts.append(count)

        session = self._run(path, *[analysis] * 12)
        assert session.records == 1_500 and counts == [1_500] * 12 and not any(overlaps)

    def test_one_that_dies_holds_up_nobody(self, tmp_path: Path) -> None:
        path, kept, counts = self._many(tmp_path, 40_000), [], []

        def dies(path: Path) -> None:
            kept.append(iter_packets(path, lite=True, show_status=False))
            next(kept[0])
            raise ValueError("in the middle of a batch")

        def counting(path: Path) -> None:
            counts.append(sum(1 for _packet in iter_packets(path, lite=True, show_status=False)))

        session = self._run(path, dies, counting)
        assert session.records == counts[0] == 40_000 and str(session.consumers[0].error) == "in the middle of a batch"

    def test_what_one_asks_of_several_is_read_once(self, tmp_path: Path) -> None:
        """--creds read a capture up to eight times: once for each protocol."""
        path, told = self._many(tmp_path, 3_000), {}

        def asked(name: str) -> Callable[[], None]:
            @memoize_analysis
            def analysis(path: Path) -> int:
                if name == "dies":
                    raise ValueError("no such protocol")
                return sum(1 for _packet in iter_packets(path, lite=True, show_status=False))

            analysis.__wrapped__.__qualname__ = analysis.__qualname__ = name

            def call() -> None:
                told[name] = analysis(path)

            return call

        def asks(path: Path) -> int:
            count = sum(1 for _packet in iter_packets(path, lite=True, show_status=False))
            sharedpass.side_by_side(path, [(name, asked(name)) for name in ("one", "two", "dies", "three")])
            return count + len(told)

        session = self._run(path, asks, lambda path: 0)
        assert told == {"one": 3_000, "two": 3_000, "three": 3_000}
        assert (session.rounds, session.records) == (2, 6_000)
        told.clear()
        with pytest.raises(ValueError):  # without a shared read each speaks for itself
            asks(path)

    def test_asking_in_the_middle_of_a_read(self, tmp_path: Path) -> None:
        path, told = self._many(tmp_path, 40_000), []

        def asks(path: Path) -> int:
            count = 0
            for _packet in iter_packets(path, lite=True, show_status=False):
                count += 1
                if count == 700:
                    sharedpass.side_by_side(path, [(str(n), lambda: told.append(sum(1 for _ in iter_packets(path, lite=True, show_status=False)))) for n in range(2)])
            return told.append(count)

        self._run(path, asks, lambda path: told.append(sum(1 for _packet in iter_packets(path, lite=True, show_status=False))))
        assert told == [40_000] * 4

    def test_the_totals_of_a_read(self, tmp_path: Path) -> None:
        """Added up once for each batch, they are those of the packets."""
        from pcapper.pcap_cache import PassStats

        frames = [_frame(CLIENT, SERVER, 1000 + n, 80, 1, 1, 0x10, b"x" * (n % 7)) for n in range(1_300)]
        path, found = _capture(tmp_path / "x.pcap", frames), []

        def analysis(path: Path) -> None:
            stats, places = PassStats(), []
            for packet in iter_packets(path, lite=True, show_status=False, stats=stats, prefilter=lambda record: len(record.original) % 7 == 0):
                places.append(stats.position(-1))
            found.append((stats.active, stats.packets, stats.bytes, stats.earliest.time, stats.latest.time, places))

        self._run(path, analysis, analysis)
        analysis(path)
        assert found[0] == found[1] == found[2] and found[0][:3] == (True, 1_300, sum(map(len, frames)))
        assert found[0][5] == [n + 1 for n, frame in enumerate(frames) if len(frame) % 7 == 0]

    def test_large_packets_do_not_pile_up(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """32 batches may wait for the slowest analysis: with 512 packets of 64 KB
        each, 1 GB."""
        path = _capture(tmp_path / "x.pcap", [_frame(CLIENT, SERVER, 9, 80, 1, 1, 0x10, b"x" * 65_000)] * 100 + [_frame(CLIENT, SERVER, 9, 80, 1, 1, 0x10)] * 600)
        sizes, push = [], sharedpass.SharedPass._push
        monkeypatch.setattr(sharedpass.SharedPass, "_push", lambda self, subs, batch: sizes.append((len(batch), sum(len(r.original) for r in batch))) or push(self, subs, batch))
        counting = [lambda path: sum(1 for _packet in iter_packets(path, lite=True, show_status=False))] * 2
        assert self._run(path, *counting).records == 700
        assert max(size for _count, size in sizes) < 2**21 + 2**16 and [count for count, _size in sizes] == [33, 33, 33, 512, 89]

    def test_one_may_wait_for_another_with_packets_in_its_hands(self, tmp_path: Path) -> None:
        path, seen = self._many(tmp_path, 2_000), []

        @memoize_analysis
        def inner(path: Path) -> int:
            time.sleep(0.05)
            return sum(1 for _packet in iter_packets(path, lite=True, show_status=False))

        @memoize_analysis
        def outer(path: Path) -> int:
            count = 0
            for _packet in iter_packets(path, lite=True, show_status=False):
                if not count:
                    seen.append(inner(path))
                count += 1
            return count

        try:
            _within(30, lambda: sharedpass.prefetch(path, [(outer, (), {}), (inner, (), {})], show_status=False) or True)
            assert outer(path) == 2_000 and seen == [2_000]
        finally:
            clear_analysis_memo()


class TestPaths:
    def test_a_name_that_leads_to_another_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        for folder in ("a", "b"):
            (tmp_path / folder).mkdir()
            (tmp_path / folder / "x.pcap").write_bytes(b"")
            monkeypatch.chdir(tmp_path / folder)
            assert capture_parts.real_path("x.pcap") == (tmp_path / folder / "x.pcap").resolve()
        assert capture_parts.real_path(tmp_path / "none" / ".." / "gone.pcap") == (tmp_path / "gone.pcap").resolve()

    def test_a_file_is_looked_up_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Windows opens it each time: 15,000 times in a run of all reports."""
        (tmp_path / "x.pcap").write_bytes(b"")
        asked = []
        real = os.path.realpath
        monkeypatch.setattr(os.path, "realpath", lambda path, **more: asked.append(path) or real(path, **more))
        assert len({capture_parts.real_path(tmp_path / "x.pcap") for _ in range(50)}) == 1 and len(asked) <= 1

    def test_parts_with_impossible_numbers(self, tmp_path: Path) -> None:
        paths = [tmp_path / f"x.pcap.part{number}.pcap" for number in ("000", "002", "9" * 30)]
        try:
            _heads, (group,) = _within(5, lambda: capture_parts.group_split_captures(paths))
        finally:
            capture_parts.clear_capture_parts()
        assert group.missing[:3] == (1, 3, 4) and len(group.missing) <= 10_000


@pytest.mark.parametrize("ts", [2**64 / 1e6, 2.0**62, -(2.0**40)])
def test_a_packet_from_another_era(ts: float) -> None:
    """One, and four reports broke off at the day a certificate was used."""
    from pcapper import certificates

    assert certificates._day(ts).startswith("in the year ") and certificates._day(0) == "1970-01-01"


def test_the_last_block_of_a_file_over_dnp3() -> None:
    from pcapper.ot_file_transfers import _Dnp3File, _dnp3_finish

    ends = ("10.0.0.5", 40_000), ("10.0.0.9", 20_000)
    told = _within(2, lambda: _dnp3_finish(_Dnp3File("made-up.xml", 1, *ends, None, 1, blocks={0: b"x", 2: b"y"}, last_block=2**31 - 1)))
    assert "2,147,483,646 of 2,147,483,648 blocks not captured" in str(told)


def test_blocks_inside_blocks_of_profinet() -> None:
    from pcapper.profinet_wire import interface_facts

    def nested(depth: int) -> bytes:
        name = b"plc"
        block = struct.pack(">HHBB", 0x0240, 2 + 1 + len(name) + 6 + 2, 1, 0) + bytes((len(name),)) + name + b"\0\0\2\0\0\0\0\7"
        for _ in range(depth):
            block = struct.pack(">HHBB", 0x0400, 2 + 10 + len(block), 1, 0) + b"\0" * 10 + block
        return block

    assert interface_facts(nested(1))[0] == "plc"
    assert interface_facts(nested(4_000)) == ("", "")



class TestNumbers:
    """Texts that are no numbers and numbers without an end. One of them was
    enough for a report to break off, or for the files of a connection not to
    be found."""

    ODD = ("²", "٣²", "9" * 5_000, "", "-5", "1_0", "+7")

    def test_what_is_a_number(self) -> None:
        assert [whole_number(text) for text in self.ODD] == [None] * len(self.ODD)
        assert (whole_number("0042"), whole_number(b"7"), whole_number(b"\xb2"), whole_number("1000", 3)) == (42, 7, None, None)

    @pytest.mark.parametrize("odd", ODD)
    def test_in_texts(self, odd: str) -> None:
        from pcapper import dns_wire, ftp, ftp_control, http2_wire, ldap, nfs_wire, process_values, snmp_names, tftp_transfers, voip
        from pcapper.ldap_ber import Edit

        assert http2_wire and tftp_transfers._number({"blksize": odd}, "blksize") is None
        assert ftp.listed_entries(f"-rw-r--r-- 1 a b {odd} Jan 1 10:00 one\n01-01-20 10:10AM {odd or ','} two\nsize={odd}; three\n")[-1] == "three"
        assert ftp_control.port_argument(f"10,0,0,1,{odd},5") is None and ftp_control.eprt_argument(f"|1|10.0.0.1|{odd}|") is None
        assert dns_wire.host_of_pointer(f"1.{odd}.0.10.in-addr.arpa") == "" and nfs_wire._port_behind(f"10.0.0.1.{odd}.1") == 0
        assert snmp_names.vendor_of(f"1.3.6.1.4.1.{odd}.1") in ("", "Cisco") and ldap._shown(Edit("replace", "userAccountControl", (odd.encode(),)))
        (media,) = voip.parse_sdp(f"v=0\nm=audio {odd or 'x'} RTP/AVP 0 {odd}\na=rtpmap:{odd} PCMU/8000", "call", "10.0.0.5")
        assert media.port == 0 and media.payload_types == (0,)
        act = wmi.WmiAct("", "", "", "Win32_Process.Create")
        wmi._set_result(act, {"ReturnValue": odd, "ProcessId": odd})
        assert "started" not in act.outcome and wmi._registry({"hDefKey": odd}).startswith("HKLM")
        rows = [process_values.ProcessValue("a", f"{odd} {number}", 0, 1, 1) for number in (10, 9)]
        assert [row.place[-2:] for row in sorted(rows, key=process_values.in_order)] == [" 9", "10"]

    def test_in_messages(self) -> None:
        from pcapper import bacnet_wire, ldap_ber, snmp_wire

        long = b"\x7f" * 3_000
        assert bacnet_wire.value_text(bacnet_wire.Node(2, False, long)).startswith("0x7F7F") and bacnet_wire.number([bacnet_wire.Node(2, True, long)], 2) is None
        assert bacnet_wire.value_text(bacnet_wire.Node(3, False, b"\xff\xfe")) == "-2"
        assert _within(1, lambda: snmp_wire.oid_text(b"\x2b" + b"\xff" * 60_000 + b"\1")) == "" and snmp_wire.oid_text(b"\x2b\x06\1") == "1.3.6.1"
        assert snmp_wire.oid_text(b"\x69\x83\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f").startswith("2.25.")
        with pytest.raises(ValueError):
            ldap_ber._int(long)

    def test_one_message_does_not_hide_the_others(self, tmp_path: Path) -> None:
        from pcapper.snmp import analyze_snmp

        def ber(tag: int, *parts: bytes) -> bytes:
            body = b"".join(parts)
            return bytes((tag, 0x84)) + struct.pack("!I", len(body)) + body

        def ask(number: bytes) -> bytes:
            bind = ber(0x30, ber(6, b"\x2b\x06\1\2\1\1\5\0"), b"\5\0")
            data = ber(0x30, ber(2, b"\1"), ber(4, b"made-up"), ber(0xA0, ber(2, number), ber(2, b"\0"), ber(2, b"\0"), ber(0x30, bind)))
            head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(data), 1, 0, 64, 17, 0, CLIENT, SERVER)
            return _MACS[SERVER] + _MACS[CLIENT] + b"\x08\0" + head + struct.pack("!HHHH", 40_000, 161, 8 + len(data), 0) + data

        clear_analysis_memo()
        summary = analyze_snmp(_capture(tmp_path / "x.pcap", [ask(b"\5"), ask(b"\x7f" * 2_000), ask(b"\6")]), show_status=False)
        assert summary.errors == [] and summary.message_count == 2


def _talk(port: int, asked: bytes, said: bytes) -> list[bytes]:
    """A connection with one message in each direction."""
    return [_frame(CLIENT, SERVER, 40_000, port, 0, 0, 2), _frame(SERVER, CLIENT, port, 40_000, 0, 1, 0x12), _frame(CLIENT, SERVER, 40_000, port, 1, 1, 0x10),
            _frame(CLIENT, SERVER, 40_000, port, 1, 1, 0x18, asked), _frame(SERVER, CLIENT, port, 40_000, 1, 1 + len(asked), 0x18, said)]


class TestLines:
    """Read as Latin-1, byte 0x85 ends a line for splitlines() and 0xA0 is
    white space for a pattern, as part of many a letter in UTF-8."""

    LOGIN = b"Authorization: Basic bm9ib2R5Om1hZGUtdXAtMQ=="  # nobody:made-up-1

    @staticmethod
    def _logins(path: Path, request: bytes) -> list[tuple[object, object]]:
        clear_analysis_memo()
        summary = creds.analyze_creds(_capture(path, _talk(80, request, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")), show_status=False)
        return [(hit.username, hit.secret) for hit in summary.hits]

    def test_lines(self) -> None:
        assert [lines_of(text) for text in ("", "a", "a\n", "a\r\n\r\nb", "a\x85b\x0b\r\x1cc\u2028")] == [[], ["a"], ["a"], ["a", "", "b"], ["a\x85b\x0b\r\x1cc\u2028"]]

    @pytest.mark.parametrize("sign", [b"\x85", b"\x0b", b"\x0c", b"\x1c", b"\x1d", b"\x1e", b"\r"])
    def test_a_header_that_nobody_sent(self, tmp_path: Path, sign: bytes) -> None:
        request = b"GET /a HTTP/1.1\r\nHost: example.com\r\nX-Note: hello" + sign + self.LOGIN + b"\r\n\r\n"
        assert self._logins(tmp_path / "x.pcap", request) == []
        assert self._logins(tmp_path / "y.pcap", request.replace(sign + self.LOGIN, b"\r\n" + self.LOGIN)) == [("nobody", "made-up-1")]

    @pytest.mark.parametrize("path", [b"/voil\xc3\xa0", b"/a\x85", b"/a\x1cb"])
    def test_a_path_that_is_not_encoded(self, tmp_path: Path, path: bytes) -> None:
        body = b'{"username": "nobody", "password": "made-up-1"}'
        request = b"POST " + path + b" HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        assert self._logins(tmp_path / "x.pcap", request) == [("nobody", "made-up-1")]


class TestExports:
    def test_what_is_no_text_and_what_is_no_number(self, tmp_path: Path) -> None:
        """One such name, and there was no CSV and no database at all."""
        import csv
        import sqlite3

        from pcapper import exporting

        body = b'{"username": "no\\udc80body", "password": "made-up-1"}'
        request = b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body
        path = _capture(tmp_path / "x.pcap", _talk(80, request, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
        clear_analysis_memo()
        bundle = exporting.ExportBundle(path=path, summaries={"creds": creds.analyze_creds(path, show_status=False)})
        exporting.export_csv(bundle, tmp_path / "x.csv")
        exporting.export_sqlite(bundle, tmp_path / "x.sqlite")
        with open(tmp_path / "x.csv", encoding="utf-8", newline="") as handle:
            assert any("no\\udc80body" in " ".join(row.values()) for row in csv.DictReader(handle))
        database = sqlite3.connect(tmp_path / "x.sqlite")
        try:
            assert any("no\\udc80body" in str(value) for row in database.execute("SELECT * FROM detections") for value in row)
        finally:
            database.close()
        assert [exporting._plain(value) for value in (2**64, -(2**63), 7, True, None, 0.5)] == [str(2**64), -(2**63), 7, True, None, 0.5]

    @pytest.mark.parametrize("sign", "=+-@\t\r\n＝＋－＠")
    def test_formulas(self, sign: str) -> None:
        from pcapper.exporting import _csv_safe

        assert _csv_safe(f" {sign}1") == f"' {sign}1" and _csv_safe(f"a{sign}1") == f"a{sign}1"
