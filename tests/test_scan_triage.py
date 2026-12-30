"""--scan: who looks for hosts and services, and what is none."""

from __future__ import annotations

import pytest
from ot_talk import T0
from test_review_batches import _tcp, _udp, _write

from pcapper import scan
from pcapper.reporting import render_scan_summary
from pcapper.scan import analyze_scan

SCANNER, SERVER, OUTSIDE = "10.0.0.5", "10.0.0.9", "93.184.216.34"


def _tried(source: str, target: str, port: int, answer: str = "", flags: str = "S", sport: int = 40_000) -> list:
    """One attempt; ``answer`` "SA" for an open port, "RA" for a closed one."""
    packets = [_tcp(source, target, sport, port, flags=flags, seq=100)]
    if answer:
        packets.append(_tcp(target, source, port, sport, flags=answer, seq=500))
    return packets


def _read(folder, *attempts, every: float = 0.01, name: str = "scan.pcap") -> scan.ScanSummary:
    packets = []
    for number, attempt in enumerate(attempts):
        for step, packet in enumerate(attempt):
            packet.time = T0 + number * every + step * 0.0001
            packets.append(packet)
    return analyze_scan(_write(folder, name, packets), show_status=False)


def _told(summary: scan.ScanSummary) -> list[tuple[str, str, str]]:
    return [(row["severity"], row["summary"], row["src"]) for row in summary.detections]


def test_the_ports_of_one_host(tmp_path) -> None:
    summary = _read(tmp_path, *[_tried(SCANNER, SERVER, port, "SA" if port == 22 else "RA", sport=40_000 + port) for port in range(10, 50)])
    (found,) = summary.scans
    assert (found.kind, found.method, found.ports, found.opened, found.refused, found.silent) == ("Port scan", "TCP SYN", 40, 1, 39, 0)
    assert _told(summary) == [("warning", "Port scan", SCANNER)] and summary.detections[0]["attack"] == "T1046"
    assert "40 ports: 1 open (22), 39 refused" in summary.detections[0]["details"]


def test_one_port_on_many_hosts(tmp_path) -> None:
    summary = _read(tmp_path, *[_tried(SCANNER, f"10.0.1.{n}", 445) for n in range(1, 40)])
    assert [(found.kind, found.hosts, found.silent) for found in summary.scans] == [("Host sweep", 39, 39)]
    assert summary.detections[0]["attack"] == "T1018"


def test_a_search_for_controllers_is_graver(tmp_path) -> None:
    summary = _read(tmp_path, *[_tried(SCANNER, f"10.0.1.{n}", 502, "SA" if n == 7 else "") for n in range(1, 30)])
    assert _told(summary) == [("high", "Scan for OT services", SCANNER)] and summary.detections[0]["attack"] == "T0846"
    broad = _read(tmp_path, *[_tried(SCANNER, SERVER, port, sport=30_000 + port) for port in range(1, 1000)], name="broad.pcap")
    assert _told(broad) == [("warning", "Port scan", SCANNER)]  # a thousand ports hold some of OT protocols too


def test_scans_from_the_internet_count_by_what_they_found(tmp_path) -> None:
    ports = range(20, 60)
    silent = _read(tmp_path, *[_tried(OUTSIDE, SERVER, port) for port in ports])
    assert _told(silent) == [("low", "Port scan from the internet", OUTSIDE)]
    found = _read(tmp_path, *[_tried(OUTSIDE, SERVER, port, "SA" if port == 22 else "RA") for port in ports], name="found.pcap")
    assert _told(found) == [("warning", "Port scan from the internet", OUTSIDE)]


def test_a_host_that_tries_the_internet_at_random(tmp_path) -> None:
    summary = _read(tmp_path, *[_tried(SCANNER, f"93.{n}.{n * 3 % 250}.7", 25) for n in range(1, 40)])
    assert _told(summary) == [("high", "Many public addresses tried in vain", SCANNER)]
    assert summary.detections[0]["attack"] == "T1046" and "a spam bot" in summary.detections[0]["details"]


def test_peers_that_were_known_before(tmp_path) -> None:
    """Half of them are there on a port of the program's own: other peers named them. A bot that tries
    web servers finds some, too."""
    def tried(port: int, there: int, name: str):
        return _read(tmp_path, *[_tried(SCANNER, f"93.{n}.{n * 3 % 250}.7", port, "SA" if n % 10 < there else "") for n in range(1, 41)], name=name)

    assert _told(tried(7075, 5, "peers.pcap")) == [("low", "Peer-to-peer program looks for peers", SCANNER)]
    assert _told(tried(33816, 1, "bot.pcap")) == _told(tried(80, 5, "web.pcap")) == [("high", "Many public addresses tried in vain", SCANNER)]
    assert _told(tried(6653, 0, "router.pcap")) == [("low", "Many public addresses tried in vain", SCANNER)]


def test_a_master_that_polls_its_controllers_scans_nobody(tmp_path) -> None:
    talks = []
    for n in range(1, 30):
        device = f"10.0.1.{n}"
        talks.append([_tcp(SCANNER, device, 40_000 + n, 502, flags="S", seq=100), _tcp(device, SCANNER, 502, 40_000 + n, flags="SA", seq=500),
                      _tcp(SCANNER, device, 40_000 + n, 502, bytes.fromhex("000100000006010300000001"), seq=101),
                      _tcp(device, SCANNER, 502, 40_000 + n, bytes.fromhex("00010000000501030200ff"), seq=501)])
    assert not _read(tmp_path, *talks).scans


def test_a_host_without_a_way_to_the_web_scans_nobody(tmp_path) -> None:
    assert not _read(tmp_path, *[_tried(SCANNER, f"93.184.{n}.34", 443) for n in range(1, 40)]).scans


@pytest.mark.parametrize("flags, name", [("", "TCP NULL"), ("F", "TCP FIN"), ("FPU", "TCP Xmas")])
def test_flags_that_no_connection_has(tmp_path, flags, name) -> None:
    summary = _read(tmp_path, *[_tried(SCANNER, SERVER, port, "RA", flags) for port in range(20, 30)])
    assert [(found.method, found.ports) for found in summary.scans] == [(name, 10)]


def test_the_packets_by_which_nmap_tells_systems_apart(tmp_path) -> None:
    summary = _read(tmp_path, _tried(SCANNER, SERVER, 22, flags=""), _tried(SCANNER, SERVER, 22, flags="SFPU"), _tried(SCANNER, SERVER, 22, flags="A"))
    assert _told(summary) == [("warning", "Operating system probed", SCANNER)]


def test_dns_server_replies_are_not_a_udp_scan(tmp_path) -> None:
    talks = [[_udp("10.0.0.5", "10.0.0.1", port, 53, b"q"), _udp("10.0.0.1", "10.0.0.5", 53, port, b"a")] for port in range(50000, 50040)]
    assert not _read(tmp_path, *talks, every=1.0).scans


def test_a_udp_port_sweep(tmp_path) -> None:
    summary = _read(tmp_path, *[[_udp(SCANNER, SERVER, 40000, port, b"")] for port in range(1, 120)])
    assert [(found.source, found.method, found.kind) for found in summary.scans] == [(SCANNER, "UDP", "Port scan")]


def test_attempts_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(scan, "_MAX_TRIES", 5)
    summary = _read(tmp_path, *[_tried(SCANNER, SERVER, port) for port in range(10, 50)])
    assert any("PCAPPER_SCAN_MAX_TRIES" in error for error in summary.errors)


def test_the_report(tmp_path) -> None:
    text = render_scan_summary(_read(tmp_path, *[_tried(SCANNER, SERVER, port, "SA" if port == 22 else "RA") for port in range(10, 50)]))
    for piece in ("Port scan", SCANNER, SERVER, "22 SSH"):
        assert piece in text
