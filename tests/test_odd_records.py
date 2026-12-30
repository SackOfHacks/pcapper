"""Records that a capture file may hold and scapy's reader takes otherwise:
packets of more than 65,535 bytes, negative fractions of a second, lengths that
can't be true. Both readers (rawcap for lite records, pcap_cache for scapy's
packets) must say the same."""

from __future__ import annotations

import hashlib
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest
from scapy.all import IP, TCP, Ether, Raw

from pcapper.analyzer import analyze_pcap
from pcapper.files import analyze_files
from pcapper.overview import analyze_overview
from pcapper.pcap_cache import open_capture_reader
from pcapper.rawcap import LiteStream, _walk_part
from pcapper.reporting import render_overview_summary, render_summary

T0 = 1_700_000_000
ENDS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}
SMALL = bytes(Ether(**ENDS) / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=40_000, dport=80, flags="A"))


def _pcap(path: Path, *records: tuple[int, int, bytes], tail: bytes = b"") -> Path:
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262_144, 1)]
    out += [struct.pack("<IIII", sec, frac & 0xFFFFFFFF, len(data), len(data)) + data for sec, frac, data in records]
    path.write_bytes(b"".join(out) + tail)
    return path


def _pcapng(path: Path, *packets: bytes) -> Path:
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 262_144))
    for number, data in enumerate(packets):
        ts = (T0 + number) * 1_000_000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), len(data)) + data)
    path.write_bytes(out)
    return path


def _both(path: Path) -> tuple[list[tuple[float, int]], list[tuple[float, int]]]:
    lite = [(float(record.time), len(record.original)) for record in LiteStream(path)]
    return lite, [(float(packet.time), len(packet.original)) for packet in open_capture_reader(path)]


@pytest.mark.parametrize("write", [lambda path, data: _pcap(path, (T0, 0, data)), _pcapng])
def test_a_packet_of_the_loopback_interface_is_whole(write, tmp_path: Path) -> None:
    data = bytes(Ether(**ENDS) / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=80, dport=40_000, flags="PA") / Raw(bytes(65_495)))
    assert len(data) == 65_549
    lite, scapys = _both(write(tmp_path / "lo.pcap", data))
    assert lite == scapys == [(T0, 65_549)]


def test_a_file_that_came_over_the_loopback_interface(tmp_path: Path) -> None:
    """Every full segment lacked its last 14 bytes, and so the file's hash was wrong."""
    content = bytes(n * 7 % 251 for n in range(300_000))
    answer = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 300000\r\n\r\n" + content
    asked = b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\n\r\n"
    records, seq = [], {80: 1000, 40_000: 500}

    def said(sport: int, dport: int, data: bytes, flags: str = "PA") -> None:
        ip = IP(src="10.0.0.9" if sport == 80 else "10.0.0.5", dst="10.0.0.5" if sport == 80 else "10.0.0.9")
        frame = Ether(**ENDS) / ip / TCP(sport=sport, dport=dport, flags=flags, seq=seq[sport], ack=seq[dport]) / Raw(data)
        records.append((T0 + len(records), 0, bytes(frame)))
        seq[sport] += len(data)

    said(40_000, 80, asked)
    for at in range(0, len(answer), 65_495):
        said(80, 40_000, answer[at:at + 65_495])
    found, = [item for item in analyze_files(_pcap(tmp_path / "lo.pcap", *records), show_status=False).artifacts if item.filename == "big.bin"]
    assert (found.size_bytes, found.sha256) == (300_000, hashlib.sha256(content).hexdigest())


def test_fractions_of_a_second_outside_one(tmp_path: Path) -> None:
    """Tools that shift times write -26 microseconds as 4,294,967,270, which
    put the packet 71 minutes later; some write a whole second as 1,000,000."""
    path = _pcap(tmp_path / "odd.pcap", (T0, 999_488, SMALL), (T0, 1_000_000, SMALL), (T0 + 2, -26, SMALL), (T0 + 2, 5, SMALL))
    lite, scapys = _both(path)
    assert lite == scapys and [round(ts - T0, 6) for ts, _size in lite] == [0.999488, 1.0, 1.999974, 2.000005]
    assert analyze_pcap(path, show_status=False).duration_seconds == pytest.approx(1.000517)


def test_a_record_that_cannot_be_one_ends_the_capture(tmp_path: Path) -> None:
    """Its time and its bytes are chance: a capture of 2014 lasted 13,963 days."""
    path = _pcap(tmp_path / "damaged.pcap", (T0, 0, SMALL), (T0 + 1, 0, SMALL), tail=struct.pack("<IIII", 7, 7, 4_521_992, 822_302_210) + bytes(500))
    lite, scapys = _both(path)
    assert lite == scapys == [(T0, 54), (T0 + 1, 54)] and _walk_part(str(path)).packets == 2  # type: ignore[union-attr]
    said = "the file is damaged from packet 3 on: that one claims 4,521,992 bytes"
    summary = analyze_pcap(path, show_status=False)
    assert summary.duration_seconds == 1 and said in summary.errors[0].lower() and said in " ".join(render_summary(summary).split()).lower()
    assert said in " ".join(render_overview_summary(analyze_overview(path, show_status=False)).split()).lower()


def test_a_whole_capture_is_not_damaged(tmp_path: Path) -> None:
    path = _pcap(tmp_path / "whole.pcap", (T0, 0, SMALL))
    assert analyze_pcap(path, show_status=False).errors == analyze_overview(path, show_status=False).errors == []


@pytest.mark.parametrize("arguments, told", [(["--overview", "--pcapmeta"], 2), (["--threats", "--arp"], 1), ([], 1), (["--overview", "-ip", "10.0.0.5"], 0)])
def test_a_run_tells_the_damage(arguments: list[str], told: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                capsys: pytest.CaptureFixture[str]) -> None:
    """Also one that holds the packets in memory; not one that looks at some of them."""
    import pcapper
    from pcapper import cli

    path = _pcap(tmp_path / "damaged.pcap", (T0, 0, SMALL), (T0 + 1, 0, SMALL), tail=struct.pack("<IIII", 7, 7, 4_521_992, 822_302_210) + bytes(500))
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)
    monkeypatch.setattr("sys.argv", ["pcapper", str(path), *arguments, "--no-status"])
    assert cli.main() == 0
    assert capsys.readouterr().out.lower().count("the file is damaged from packet 3 on") == told


def _without_times(path: Path) -> Path:
    """The packets of a fixture in Simple Packet Blocks, which have no time."""
    def block(kind: int, body: bytes) -> bytes:
        body += bytes(-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 262_144))
    for record in LiteStream(Path(__file__).parent / "data" / "mixed.pcap"):
        out += block(3, struct.pack("<I", len(record.original)) + record.original)
    path.write_bytes(out)
    return path


def test_packets_without_a_time_get_none(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """They had the time of the run: evidence dated today, and other times in
    every run. No report may need one."""
    import pcapper
    from pcapper import cli

    path = _without_times(tmp_path / "simple.pcapng")
    assert {record.time for record in LiteStream(path)} == {packet.time for packet in open_capture_reader(path)} == {None}
    out_of_place = {"decode", "packet", "ip_lookup", "mac_lookup", "search", "suricata", "carve", "ioc", "hostdetails", "timeline"}
    flags = list({step: flag for flag, step in cli._builtin_flag_map().items() if step not in out_of_place}.values())
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)
    for extra in ([], ["-v"], ["-summarize", str(path)]):
        monkeypatch.setattr("sys.argv", ["pcapper", str(path), *flags, "--base", "--no-status", *extra])
        code = cli.main()
        said = capsys.readouterr()
        assert code == 0 and "failed on" not in said.err, said.err[-2000:]
        assert datetime.now(timezone.utc).strftime("%Y-%m") not in said.out and "HTTP" in said.out
    for ask in (["--timeline", "-ip", "192.168.10.50"], ["--hostdetails", "-ip", "192.168.10.50"], ["--packet", "3"], ["--search", "GET"]):
        monkeypatch.setattr("sys.argv", ["pcapper", str(path), *ask, "--no-status"])
        assert cli.main() == 0, ask
        assert datetime.now(timezone.utc).strftime("%Y-%m") not in capsys.readouterr().out


def test_an_empty_frame_stays_empty(tmp_path: Path) -> None:
    """scapy built 14 bytes for it, with a warning on the screen."""
    from pcapper.lite import frame_bytes

    path = _pcap(tmp_path / "empty.pcap", (T0, 0, b""), (T0 + 1, 0, SMALL))
    assert [frame_bytes(packet) for packet in open_capture_reader(path)] == [frame_bytes(record) for record in LiteStream(path)] == [(b"", 1), (SMALL, 1)]
    assert frame_bytes(Ether(**ENDS) / Raw(b"x")) == (bytes(Ether(**ENDS) / Raw(b"x")), 1)
