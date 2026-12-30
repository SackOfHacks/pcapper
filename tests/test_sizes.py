"""--sizes: how the sizes of packets on the wire spread, by protocol, by
direction, and which come most often."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, T0, ether, save
from scapy.all import IP, TCP, UDP, Ether, Raw

from pcapper.reporting import render_sizes_summary
from pcapper.sizes import GROUP, IN, INSIDE, NO_IP, OUT, all_sizes, analyze_sizes, size_range

OUTSIDE = "1.1.1.1"


def _frame(src: str, dst: str, layer, size: int = 0, at: float = 0.0):
    """A frame of ``size`` bytes."""
    packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / layer
    packet = packet / Raw(load=b"x" * (size - len(packet))) if size > len(packet) else packet
    packet.time = T0 + at
    return packet


def _asked(size: int, answer: int, count: int = 1, at: float = 0.0, server: str = DEVICE) -> list:
    return [frame for n in range(count) for frame in (
        _frame(CLIENT, server, TCP(sport=40_000, dport=443, flags="PA"), size, at + n),
        _frame(server, CLIENT, TCP(sport=443, dport=40_000, flags="PA"), answer, at + n + 0.5))]


def _sizes(folder: Path, *talks: list, name: str = "talk.pcap"):
    return analyze_sizes(save(folder, *talks, name=name), show_status=False)


def test_the_ranges_are_wiresharks() -> None:
    assert [size_range(size) for size in (0, 19, 20, 60, 79, 80, 319, 320, 1279, 1280, 1514, 2559, 2560, 5120, 70_000)] == [
        "0-19", "0-19", "20-39", "40-79", "40-79", "80-159", "160-319", "320-639", "640-1279", "1280-2559", "1280-2559", "1280-2559", "2560-5119",
        "5120+", "5120+"]


def test_protocols_by_direction(tmp_path) -> None:
    summary = _sizes(tmp_path, _asked(100, 1400, 5))
    assert [(row.protocol, row.direction, row.packets, row.bytes, dict(row.sizes)) for row in summary.protocols] == [
        ("HTTPS", "to the client", 5, 7000, {1400: 5}), ("HTTPS", "to the server", 5, 500, {100: 5})]
    assert (summary.total_packets, summary.total_bytes, summary.first_seen, summary.last_seen) == (10, 7500, T0, T0 + 4.5)
    text = render_sizes_summary(summary)
    assert "half of the packets have up to 100 bytes, 95% up to 1,400, the largest 1,400" in text
    assert "1,400 (100.0%)" in text  # the commonest answer


def test_inside_and_to_the_internet(tmp_path) -> None:
    group = [_frame(CLIENT, "224.0.0.251", UDP(sport=5353, dport=5353), 90, 30)]
    frames = ether(0x88B8, [("*", b"\0\1\0\x0a\0\0\0\0")], at=T0 + 40)
    summary = _sizes(tmp_path, _asked(100, 200), _asked(300, 400, at=10, server=OUTSIDE), group, frames)
    assert {row.direction: (row.packets, row.bytes) for row in summary.directions} == {INSIDE: (2, 300), OUT: (1, 300), IN: (1, 400), GROUP: (1, 90),
                                                                                       NO_IP: (1, 60)}
    assert sum(all_sizes(summary.directions).values()) == summary.total_packets


def test_a_service_is_told_by_its_syn(tmp_path) -> None:
    """Port 40000 answers here, though the client's port has a name."""
    talk = [_frame(CLIENT, DEVICE, TCP(sport=443, dport=40_000, flags="S")), _frame(DEVICE, CLIENT, TCP(sport=40_000, dport=443, flags="SA"), at=0.1)]
    talk += [_frame(DEVICE, CLIENT, TCP(sport=40_000, dport=443, flags="PA"), 700, 1 + n) for n in range(10)]
    assert [(row.protocol, row.direction, row.packets) for row in _sizes(tmp_path, talk).protocols][0] == ("TCP/40000", "to the client", 11)


def test_the_many_ports_of_a_scan_share_a_row(tmp_path) -> None:
    scan = [_frame(CLIENT, DEVICE, TCP(sport=40_000, dport=10_000 + n, flags="S"), at=n) for n in range(50)]
    rows = [row for row in _sizes(tmp_path, scan).protocols if row.protocol == "other TCP"]
    assert sum(row.packets for row in rows) >= 40


def test_segments_that_a_network_card_joined(tmp_path) -> None:
    syn = [_frame(CLIENT, DEVICE, TCP(sport=40_000, dport=443, flags="S", options=[("MSS", 1460)])),
           _frame(DEVICE, CLIENT, TCP(sport=443, dport=40_000, flags="SA", options=[("MSS", 1400)]), at=0.1)]
    summary = _sizes(tmp_path, syn, _asked(100, 5000, 3, at=1))
    assert (summary.joined_packets, summary.max_segment) == (3, 1460)
    text = render_sizes_summary(summary)
    assert "3 packets with more data than one segment may carry here (1,460 bytes)" in text and "segmentation offload" in text
    unexplained = _sizes(tmp_path, _asked(100, 5000), name="no-syn.pcap")
    assert unexplained.joined_packets == 0 and "jumbo frames, or segments that a network card joined" in render_sizes_summary(unexplained)


def test_the_size_on_the_wire_counts_not_the_captured_part(tmp_path) -> None:
    path = tmp_path / "cut.pcap"
    frame = bytes(_frame(CLIENT, DEVICE, TCP(sport=40_000, dport=443, flags="PA"), 1000))
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1) + struct.pack("<IIII", int(T0), 0, 96, len(frame)) + frame[:96])
    summary = analyze_sizes(path, show_status=False)
    assert (summary.total_bytes, dict(all_sizes(summary.directions))) == (1000, {1000: 1})


def test_radio_frames_by_their_kind(tmp_path) -> None:
    beacon, ack = b"\x80\0\0\0" + b"\xff" * 6 + bytes(26), b"\xd4\0\0\0" + bytes(6)
    path = tmp_path / "radio.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105) + b"".join(
        struct.pack("<IIII", int(T0) + n, 0, len(frame), len(frame)) + frame for n, frame in enumerate((beacon, beacon, ack))))
    names = {row.protocol: row.packets for row in analyze_sizes(path, show_status=False).protocols}
    assert sum(names.values()) == 3 and all(name.startswith("Wi-Fi ") for name in names) and max(names.values()) == 2


def test_captures_add_up(tmp_path, capsys, monkeypatch) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    one, two = _sizes(tmp_path, _asked(100, 1400, 2), name="one.pcap"), _sizes(tmp_path, _asked(100, 1400, 3, at=100), name="two.pcap")
    merged = merge_generic_rollup_summaries([one, two])
    assert {(row.protocol, row.direction): (row.packets, dict(row.sizes)) for row in merged.protocols} == {
        ("HTTPS", "to the client"): (5, {1400: 5}), ("HTTPS", "to the server"): (5, {100: 5})}
    assert (merged.total_packets, merged.total_bytes, merged.first_seen, merged.last_seen) == (10, 7500, T0, T0 + 102.5)


@pytest.mark.parametrize("size", [60, 1514])
def test_one_size_only(tmp_path, size: int) -> None:
    text = render_sizes_summary(_sizes(tmp_path, [_frame(CLIENT, DEVICE, UDP(sport=40_000, dport=53), size)]))
    assert f"the largest {size:,}" in text and "100.0%" in text


def test_an_empty_capture(tmp_path) -> None:
    path = tmp_path / "empty.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    assert "no packets in this capture" in render_sizes_summary(analyze_sizes(path, show_status=False))
