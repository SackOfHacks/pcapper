"""--carve: files cut out of the TCP streams by how they begin. Each ends where
its own structure says, and one that isn't whole is never shown as if it were.

``tests/data/carve_wrap.pcap`` and ``carve_gap.pcap`` reproduce two silent
failures: a stream whose sequence numbers start over in the middle of a PDF, and
one with a segment that the capture lacks."""

from __future__ import annotations

import gzip
import hashlib
import io
import struct
import zipfile
from pathlib import Path

import pytest
from make_fixtures import PDF_BODY
from ot_talk import CLIENT, DEVICE, save, tcp

from pcapper import carving
from pcapper.carving import CarveSummary, analyze_carving, file_end, merge_carve_summaries, signatures_in
from pcapper.reporting import render_carve_summary


def _carve(path: Path, **kwargs: object) -> CarveSummary:
    return analyze_carving(path, show_status=False, **kwargs)


def _program(section: bytes = b"\xcc" * 200, signature: bytes = b"") -> bytes:
    """MZ stub, "PE\\0\\0", one section, and perhaps a signature behind it."""
    head = bytearray(b"MZ" + bytes(0x7E))
    head[0x3C:0x40] = struct.pack("<I", 0x80)
    options = bytearray(0xE0)
    options[:2] = struct.pack("<H", 0x10B)
    begin = 0x80 + 24 + len(options) + 40
    if signature:
        options[128:136] = struct.pack("<II", begin + len(section), len(signature))
    table = bytearray(40)
    table[16:24] = struct.pack("<II", len(section), begin)
    return bytes(head) + b"PE\0\0\x4c\x01\x01\0" + bytes(12) + struct.pack("<HH", len(options),
                                                                           0) + bytes(options) + bytes(table) + section + signature


def _png(*chunks: tuple[bytes, bytes]) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + b"".join(struct.pack(">I", len(data)) + kind + data + b"\x11\x22\x33\x44" for kind, data in chunks)


def _zip(text: bytes = b"hello " * 20) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a.txt", text)
        archive.writestr("b.txt", text)
    return out.getvalue()


JPG = b"\xff\xd8\xff\xe1\x00\x0cEXIF\xff\xd8\xff\xd9.." + b"\xff\xda\x00\x04ab" + b"scan \xff\x00 data" + b"\xff\xd9"
GIF = b"GIF89a" + b"\x01\0\x01\0\x80\0\0" + b"\x01" * 6 + b"\x21\xf9\x04\x01\0\0\0\0" + b"\x2c" + bytes(8) + b"\0" + b"\x02\x05ab\0;c\0" + b";"
WHOLE = {
    "PDF": b"%PDF-1.4\nstuff\nmore\n%%EOF", "PNG": _png((b"IHDR", bytes(13)), (b"IDAT", b"..IEND.."), (b"IEND", b"")), "JPG": JPG, "GIF": GIF,
    "ZIP": _zip(), "GZIP": gzip.compress(b"some text " * 50), "EXE/DLL": _program(), "RTF": b"{\\rtf1 a {\\b bold} \\{ text}",
    "CAB": b"MSCF\0\0\0\0\x28\0\0\0" + bytes(28),
    "7Z": b"7z\xbc\xaf\x27\x1c\0\x04" + bytes(4) + struct.pack("<QQ", 8, 4) + bytes(4) + b"12345678head",
    "ELF": b"\x7fELF\x02\x01\x01" + bytes(33) + struct.pack("<Q", 64) + bytes(10) + struct.pack("<HHH", 16, 2, 1) + bytes(32),
}


@pytest.mark.parametrize("label", sorted(WHOLE))
def test_each_format_says_where_it_ends(label: str) -> None:
    data = b"before " + WHOLE[label] + b"GET /next HTTP/1.1"
    (at, name), *_inside = signatures_in(data)
    assert (at, name) == (7, label)
    assert file_end(data, at, label) == (7 + len(WHOLE[label]), "")
    assert file_end(data[: 7 + len(WHOLE[label]) - 1], at, label) == (None, "cut short")


def test_a_pdf_with_two_end_marks() -> None:
    changed = b"%PDF-1.4\nstuff\n%%EOF\nchanged later\n%%EOF\r\n"
    assert file_end(changed + b"junk", 0, "PDF") == (len(changed), "")
    linear = b"%PDF-1.5\n1 0 obj\n<</Linearized 1/L 90/H [1 2]>>\nendobj\n%%EOF\n"
    assert file_end(linear, 0, "PDF") == (None, "cut short")  # its first part alone
    assert file_end(linear.ljust(84) + b"%%EOF\n", 0, "PDF") == (90, "")


def test_a_signed_program_ends_behind_its_signature() -> None:
    assert file_end(_program(signature=b"signed by nobody") + b"junk", 0, "EXE/DLL") == (len(_program()) + 16, "")


def test_a_second_file_is_no_part_of_the_first() -> None:
    for label in ("PDF", "ZIP"):
        assert file_end(WHOLE[label] * 2, 0, label) == (len(WHOLE[label]), "")


def test_two_letters_are_no_program() -> None:
    assert file_end(b"MZ" + bytes(100), 0, "EXE/DLL") == (None, "no file")
    assert file_end(b"MZ and other words" * 9, 0, "EXE/DLL")[1] == "no file"
    assert file_end(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600), 0, "OLE2/Office") == (None, "end unknown")


class TestCommittedCaptures:
    def test_a_stream_whose_numbers_start_over(self, pcap) -> None:
        (hit,) = _carve(pcap("carve_wrap.pcap")).hits
        assert (hit.file_type, hit.length, hit.whole, hit.problem) == ("PDF", len(PDF_BODY), True, "")
        assert hit.sha256 == hashlib.sha256(PDF_BODY).hexdigest()

    def test_a_segment_that_is_missing(self, pcap) -> None:
        (hit,) = _carve(pcap("carve_gap.pcap")).hits
        assert (hit.whole, hit.problem, hit.missing_bytes) == (False, "16 bytes missing", 16)
        assert hit.length == len(PDF_BODY)  # filled with zeros, so every place in it is true
        assert hit.sha256 != hashlib.sha256(PDF_BODY).hexdigest()
        text = render_carve_summary(_carve(pcap("carve_gap.pcap")))
        assert "1 file cut out, none whole" in text and "no, 16 bytes missing" in text and "only that of the bytes that were cut out" in text

    def test_files_are_written_and_named_by_where_they_were(self, pcap, tmp_path: Path) -> None:
        folder = tmp_path / "carved"
        summary = _carve(pcap("carve_wrap.pcap"), output_dir=folder)
        (hit,) = summary.hits
        written = Path(hit.saved_as)
        assert written.parent == folder and written.read_bytes() == PDF_BODY
        assert written.name == f"packet-{hit.packet}_{hit.src}_{hit.src_port}-{hit.dst}_{hit.dst_port}_{hit.offset}_pdf.bin"
        assert "Written, readable by you only" in render_carve_summary(summary)


def test_a_file_across_segments_with_its_place(tmp_path: Path) -> None:
    image = _program()
    (hit,) = _carve(save(tmp_path, tcp(4444, [("c", b"send"), ("d", b"\0\0\x02\x58" + image[:100]), ("d", image[100:] + b"done")]))).hits
    assert (hit.src, hit.src_port, hit.dst, hit.packet, hit.offset, hit.whole) == (DEVICE, 4444, CLIENT, 5, 4, True)
    assert hit.sha256 == hashlib.sha256(image).hexdigest() and "10.0.0.9:4444 -> 10.0.0.5" in render_carve_summary(_carve(tmp_path / "talk.pcap"))


def test_ports_used_again_are_another_stream(tmp_path: Path) -> None:
    first = tcp(4444, [("d", WHOLE["PNG"][:40])])
    second = tcp(4444, [("d", WHOLE["PNG"])], first=70_000, at=1_600_000_100.0)
    hits = _carve(save(tmp_path, first, second)).hits
    assert [(hit.whole, hit.problem) for hit in hits] == [(False, "cut short"), (True, "")]


def test_what_stands_inside_a_file_belongs_to_it(tmp_path: Path) -> None:
    packed = _zip(WHOLE["PNG"] + _program())  # stored, not compressed
    hits = _carve(save(tmp_path, tcp(4444, [("d", packed)]))).hits
    assert [hit.file_type for hit in hits] == ["ZIP/Office", "EXE/DLL", "EXE/DLL"]  # but for programs


def test_http_says_how_long_a_file_is(tmp_path: Path) -> None:
    longer = _program() + b"what an installer packs behind its program"
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(longer)
    word = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600)
    talk = tcp(80, [("d", head + longer), ("d", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(word) + word),
                    ("d", b"HTTP/1.1 404 X\r\n\r\n")])
    assert [(hit.length, hit.whole) for hit in _carve(save(tmp_path, talk)).hits] == [(len(longer), True), (608, True)]


def test_a_range_is_no_whole_file(tmp_path: Path) -> None:
    """The first 1,396 bytes of an update were a whole program with a hash of their own."""
    image = _program()
    ranges = [(0, 199), (200, len(image) - 1), (0, len(image) - 1)]
    said = [("d", b"HTTP/1.1 206 Partial Content\r\nContent-Length: %d\r\nContent-Range: bytes %d-%d/%d\r\n\r\n" % (b - a + 1, a, b, len(image)) + image[a:b + 1])
            for a, b in ranges]
    assert [(hit.length, hit.problem) for hit in _carve(save(tmp_path, tcp(80, said))).hits] == [
        (200, f"bytes 0 to 199 of {len(image):,}"), (len(image), "")]


def test_a_protocol_in_between_makes_no_whole_file(tmp_path: Path) -> None:
    pdf = WHOLE["PDF"]
    head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % 20
    chunked = head + pdf[:20] + b"\r\n%x\r\n" % (len(pdf) - 20) + pdf[20:] + b"\r\n0\r\n\r\n"
    smb = pdf[:20] + b"\0\0\0\x50\xfeSMB\x40\0" + bytes(70) + pdf[20:]
    path = save(tmp_path, tcp(80, [("d", chunked)]), tcp(445, [("d", smb)], sport=40_001))
    assert [hit.problem for hit in _carve(path).hits] == ["HTTP's chunk lengths in it", "SMB messages in it"]
    one_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n" % len(pdf) + pdf + b"\r\n0\r\n\r\n"
    assert _carve(save(tmp_path, tcp(80, [("d", one_chunk)]), name="one.pcap")).hits[0].whole


def test_compression_of_http_itself_is_no_file(tmp_path: Path) -> None:
    body = gzip.compress(b"<html>page</html>")
    head = b"HTTP/1.1 200 OK\r\nContent-%s\r\n\r\n"
    path = save(tmp_path, tcp(80, [("d", head % b"Encoding: gzip" + body)]), tcp(80, [("d", head % b"Type: application/gzip" + body)], sport=40_001))
    assert [(hit.file_type, hit.dst_port) for hit in _carve(path).hits] == [("GZIP", 40_001)]


def test_limits_are_told(tmp_path: Path, monkeypatch) -> None:
    path = save(tmp_path, tcp(4444, [("d", WHOLE["PNG"] + b"--" + WHOLE["GIF"] + b"--" + WHOLE["PDF"])]))
    assert _carve(path, carve_limit=1).errors == ["More than 1 file: 2 later ones were not cut out (--carve-limit)."]
    (hit,) = _carve(path, stream_max_bytes=len(WHOLE["PNG"]) - 4).hits
    assert hit.problem == "cut short" and "--carve-stream-bytes" in _carve(path, stream_max_bytes=len(WHOLE["PNG"]) - 4).errors[0]
    assert _carve(path, carve_max_bytes=30).hits[0].problem == "longer than 30 bytes"
    monkeypatch.setattr(carving, "MAX_HELD", 40)
    assert "PCAPPER_CARVE_TOTAL_MAX_BYTES" in _carve(path, carve_limit=99).errors[0]


def test_a_program_over_no_protocol_for_files_is_a_finding(tmp_path: Path) -> None:
    image = _program()
    module = tcp(2555, [("d", b"$\x04\xff\0" + image), ("d", b"$\x04\xff\0" + _program(b"\x90" * 300))], device="93.184.216.34")
    # That a web server has the same program makes it no less strange there.
    page = tcp(80, [("d", b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(image) + image)], sport=40_001, device="93.184.216.35")
    inside = tcp(2555, [("c", b"take this" + _program(b"\x91" * 200))], sport=40_002)
    summary = _carve(save(tmp_path, module, page, inside))
    assert [(row["severity"], row["summary"], row["src"], row["dst"], row["attack"]) for row in summary.detections] == [
        ("high", "Program sent over an unknown protocol", "93.184.216.34", CLIENT, "T1105"),
        ("warning", "Program sent over an unknown protocol", CLIENT, DEVICE, "T1570")]
    assert summary.detections[0]["details"] == (
        f"2 whole programs ({len(image)} B, {len(image) + 100} B) in a connection from port 2555, "
        "which carries no protocol for files: --carve cuts them out")
    assert hashlib.sha256(image).hexdigest() in str(summary.detections[0]["evidence"]) and "a program came over" in render_carve_summary(summary)


def test_captures_together(tmp_path: Path) -> None:
    one = _carve(save(tmp_path, tcp(4444, [("d", WHOLE["PDF"])]), name="a.pcap"))
    both = merge_carve_summaries([one, one])
    assert (len(both.hits), both.stream_count, both.hits[0].packet) == (2, 2, 0) and one.hits[0].packet == 4
    assert "2 files cut out, all whole" in render_carve_summary(both)


def test_a_capture_without_files(tmp_path: Path) -> None:
    text = render_carve_summary(_carve(save(tmp_path, tcp(4444, [("d", b"nothing of the kind")]), name="none.pcap"), output_dir=tmp_path / "carved"))
    assert "no files known by how they begin in 1 TCP stream in this capture" in text and not (tmp_path / "carved").exists()
