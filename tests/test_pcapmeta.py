"""--pcapmeta: which file it is, what it holds, how it was made, and what keeps
it from proving more: a file that ends too early, packets dropped, cut short or
filtered away, clocks that jump."""

from __future__ import annotations

import gzip
import hashlib
import struct
from pathlib import Path

import pytest

from pcapper.pcapmeta import analyze_pcapmeta
from pcapper.reporting import render_pcapmeta_summary, set_verbose_output
from pcapper.reporting.pcapmeta import linktype_text

T0 = 1_600_000_000
FRAME = bytes.fromhex("020000000009 020000000005 88b5".replace(" ", "")) + bytes(86)  # 100 bytes, of no protocol


def _pcap(folder: Path, *packets: tuple, tail: bytes = b"", order: str = "<", magic: int = 0xA1B2C3D4, link: int = 1,
          name: str = "file.pcap") -> Path:
    """Each packet is (seconds, fraction, frame[, length on the wire])."""
    out = [struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 65535, link)]
    for seconds, fraction, frame, *wire in packets:
        out.append(struct.pack(order + "IIII", seconds, fraction, len(frame), wire[0] if wire else len(frame)) + frame)
    path = folder / name
    path.write_bytes(b"".join(out) + tail)
    return path


def _options(*pairs: tuple[int, bytes]) -> bytes:
    if not pairs:
        return b""
    return b"".join(struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4) for code, value in pairs) + bytes(4)


def _block(kind: int, body: bytes) -> bytes:
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


def _section(*options: tuple[int, bytes]) -> bytes:
    return _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + _options(*options))


def _interface(*options: tuple[int, bytes], link: int = 1, snaplen: int = 65535) -> bytes:
    return _block(1, struct.pack("<HHI", link, 0, snaplen) + _options(*options))


def _packet(ticks: int, frame: bytes = FRAME, *options: tuple[int, bytes], interface: int = 0) -> bytes:
    return _block(6, struct.pack("<IIIII", interface, ticks >> 32, ticks & 0xFFFFFFFF, len(frame),
                                 len(frame)) + frame + bytes(-len(frame) % 4) + _options(*options))


def _counted(received: int, dropped: int, interface: int = 0) -> bytes:
    return _block(5, struct.pack("<III", interface, 0, 0) + _options((4, struct.pack("<Q", received)), (5, struct.pack("<Q", dropped))))


def _pcapng(folder: Path, *blocks: bytes, name: str = "file.pcapng") -> Path:
    path = folder / name
    path.write_bytes(b"".join(blocks))
    return path


def _meta(path: Path):
    return analyze_pcapmeta(path, show_status=False)


def _told(summary) -> list[tuple[str, str]]:
    return [(item["severity"], item["summary"]) for item in summary.detections]


# ---- the facts ----


def test_a_whole_file(tmp_path) -> None:
    path = _pcap(tmp_path, (T0, 0, FRAME), (T0 + 10, 500_000, FRAME))
    summary = _meta(path)
    assert (summary.file_type, summary.packet_count, summary.wire_bytes, summary.captured_bytes, summary.linktype,
            summary.snaplen) == ("pcap", 2, 200, 200, 1, 65535)
    assert (summary.first_seen, summary.last_seen, summary.longest_silence, summary.silence_packet) == (T0, T0 + 10.5, 10.5, 2)
    assert (summary.sha256, summary.sha1) == (hashlib.sha256(path.read_bytes()).hexdigest(), hashlib.sha1(path.read_bytes()).hexdigest())
    assert summary.detections == [] and summary.errors == []
    text = render_pcapmeta_summary(summary)
    assert summary.sha256 in text and "complete" in text and "all of it" in text and "Ethernet (1)" in text


@pytest.mark.parametrize("order, magic, precision", [
    ("<", 0xA1B2C3D4, "microseconds"), (">", 0xA1B2C3D4, "microseconds"), ("<", 0xA1B23C4D, "nanoseconds"), (">", 0xA1B23C4D, "nanoseconds")])
def test_byte_order_and_precision(tmp_path, order: str, magic: int, precision: str) -> None:
    summary = _meta(_pcap(tmp_path, (T0, 250_000_000 if precision == "nanoseconds" else 250_000, FRAME), order=order, magic=magic))
    assert (summary.precision, summary.packet_count, summary.first_seen) == (precision, 1, T0 + 0.25)


def test_what_a_pcapng_says_about_its_making(tmp_path) -> None:
    summary = _meta(_pcapng(
        tmp_path, _section((2, b"Some Xeon"), (3, b"Linux 6.1"), (4, b"Dumpcap 4.2"), (1, b"taken at the switch")),
        _interface((2, b"eth0"), (3, b"uplink"), (12, b"Linux 6.1"), (9, b"\x06")), _interface((2, b"eth1"), (9, b"\x09")),
        _packet(T0 * 10**6), _packet(T0 * 10**6 + 1, FRAME, (1, b"look here")), _packet(T0 * 10**9 + 5000, interface=1), _counted(3, 0)))
    assert (summary.hardware, summary.system, summary.application, summary.comment, summary.commented_packets) == (
        "Some Xeon", "Linux 6.1", "Dumpcap 4.2", "taken at the switch", 1)
    assert [(row["if_name"], row.get("packets")) for row in summary.interfaces] == [("eth0", 2), ("eth1", 1)]
    assert (summary.precision, summary.dropcount, summary.detections) == ("microseconds, nanoseconds", 0, [])
    text = render_pcapmeta_summary(summary)
    assert all(word in text for word in ("Dumpcap 4.2", "taken at the switch", "eth1", "uplink"))


def test_a_compressed_file(tmp_path) -> None:
    path = tmp_path / "file.pcap.gz"
    path.write_bytes(gzip.compress(_pcap(tmp_path, (T0, 0, FRAME)).read_bytes()))
    summary = _meta(path)
    assert (summary.packet_count, summary.detections) == (1, [])
    assert "(gzip)" in render_pcapmeta_summary(summary)


@pytest.mark.parametrize("number, name", [(1, "Ethernet (1)"), (113, "Linux cooked (SLL) (113)"), (239, "NFLOG (239)"), (253, "Netlink (253)"),
                                          (None, "-"), (9999, "LINKTYPE_9999")])
def test_link_types_by_name(number, name: str) -> None:
    assert linktype_text(number) == name


# ---- what limits the evidence ----


def test_a_file_that_ends_in_the_middle_of_a_packet(tmp_path) -> None:
    whole = _pcap(tmp_path, (T0, 0, FRAME), (T0 + 1, 0, FRAME))
    whole.write_bytes(whole.read_bytes()[:-40])
    summary = _meta(whole)
    item, = summary.detections
    assert (item["severity"], item["summary"], item["details"]) == ("warning", "File incomplete",
                                                                    "the file ends in the middle of packet 2, with 60 of its 100 bytes")
    assert summary.truncated == 0  # that is not how the packets were taken


def test_bytes_behind_the_last_packet(tmp_path) -> None:
    item, = _meta(_pcap(tmp_path, (T0, 0, FRAME), tail=b"\1\2\3")).detections
    assert item["details"] == "the file ends with 3 bytes that make no packet"


def test_a_damaged_record_is_no_packet(tmp_path) -> None:
    summary = _meta(_pcap(tmp_path, (T0, 0, FRAME), (T0 + 1, 0, FRAME), tail=struct.pack("<IIII", 7, 7, 900_000, 900_000) + bytes(200)))
    item, = summary.detections
    assert "damaged from packet 3 on: that one claims 900,000 bytes" in item["details"]
    assert (summary.packet_count, summary.first_seen, summary.last_seen) == (2, T0, T0 + 1)


@pytest.mark.parametrize("cut, severity", [(5, "warning"), (0.5, "low")])
def test_packets_cut_short(tmp_path, cut: float, severity: str) -> None:
    packets = [(T0 + n, 0, FRAME, 1500) if n < cut * 2 else (T0 + n, 0, FRAME) for n in range(200)]
    summary = _meta(_pcap(tmp_path, *packets))
    assert _told(summary) == [(severity, "Packets cut short")]
    assert (summary.truncated, summary.wire_bytes - summary.captured_bytes) == (max(1, int(cut * 2)), 1400 * max(1, int(cut * 2)))
    assert "are missing" in render_pcapmeta_summary(summary)


def test_packets_dropped_while_capturing(tmp_path) -> None:
    item, = _meta(_pcapng(tmp_path, _section(), _interface((2, b"eth0")), _packet(T0 * 10**6), _counted(1500, 300))).detections
    assert (item["severity"], item["summary"]) == ("warning", "Packets dropped while capturing")
    assert item["details"].startswith("300 packets of 1,500 that came in")


@pytest.mark.parametrize("step, severity", [(5, "warning"), (0, "info")])
def test_packets_out_of_order(tmp_path, step: int, severity: str) -> None:
    summary = _meta(_pcap(tmp_path, (T0, 900, FRAME), (T0 - step, 800, FRAME), (T0 + 1, 0, FRAME)))
    assert _told(summary) == [(severity, "Packets out of order")]
    assert summary.out_of_order == 1 and summary.first_seen == pytest.approx(T0 - step + 0.0008)


def test_impossible_times(tmp_path) -> None:
    assert ("warning", "Impossible times") in _told(_meta(_pcap(tmp_path, (1000, 0, FRAME), (1001, 0, FRAME))))


def test_a_capture_filter_and_session_keys(tmp_path) -> None:
    keys = b"CLIENT_RANDOM made-up made-up\n"
    summary = _meta(_pcapng(tmp_path, _section(), _interface((2, b"eth0"), (11, b"\0port 443")),
                            _block(10, struct.pack("<II", 0x544C534B, len(keys)) + keys + bytes(-len(keys) % 4)),
                            _packet(T0 * 10**6)))
    assert _told(summary) == [("info", "Captured through a filter"), ("low", "Session keys in the file")]
    assert summary.capture_filters == ["port 443"]
    set_verbose_output(True)
    try:
        text = render_pcapmeta_summary(summary)
    finally:
        set_verbose_output(False)
    assert "port 443" in text and "made-up" not in text


def test_session_keys_in_a_comment_are_not_shown(tmp_path) -> None:
    summary = _meta(_pcapng(tmp_path, _section((1, b"CLIENT_RANDOM made-up made-up")), _interface(), _packet(T0 * 10**6)))
    assert _told(summary) == [("low", "Session keys in the file")]
    assert "made-up" not in render_pcapmeta_summary(summary) and "holds session keys" in render_pcapmeta_summary(summary)


@pytest.mark.parametrize("size, details", [(24, ""), (15, "the file ends in the middle of its header, after 15 bytes"),
                                           (30, "behind its header the file holds 6 bytes that make no packet")])
def test_a_file_without_packets(tmp_path, size: int, details: str) -> None:
    path = _pcap(tmp_path, tail=bytes(6))
    path.write_bytes(path.read_bytes()[:size])
    summary = _meta(path)
    assert (summary.packet_count, [item["details"] for item in summary.detections]) == (0, [details] if details else [])
    assert "0 packets" in render_pcapmeta_summary(summary)


@pytest.mark.parametrize("head, told", [(b"these are notes, not packets", "is not a pcap/pcapng capture"),
                                        (b"GMBU" + bytes(200), "is a Microsoft Network Monitor capture, which pcapper does not read")])
def test_a_file_that_is_no_capture(tmp_path, head: bytes, told: str) -> None:
    path = tmp_path / "notes.pcap"
    path.write_bytes(head)
    summary = _meta(path)
    assert summary.detections == [] and [told in error for error in summary.errors] == [True]
    text = render_pcapmeta_summary(summary)
    assert "no packets in this capture" in text and "complete" not in text
