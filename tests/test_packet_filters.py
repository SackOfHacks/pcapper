"""-ip, --bpf and a window of time limit every report, which says so in its
title; the steps for which -ip is a question see the whole capture."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from scapy.all import ARP, BOOTP, DHCP, GRE, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, wrpcap  # type: ignore
from scapy.layers.inet import IPerror, UDPerror

import pcapper
from pcapper import cli
from pcapper.pcap_cache import HostFilter, _in_process_bpf_available, frame_number, load_filtered_packets

HOST, PEER, OTHER = "10.0.0.5", "10.0.0.9", "10.0.0.77"
MACS = {"src": "02:00:00:00:00:01", "dst": "02:00:00:00:00:02"}


def _web(src: str, dst: str, sport: int = 40_000) -> object:
    return Ether(**MACS) / IP(src=src, dst=dst) / TCP(sport=sport, dport=80, flags="PA", seq=1) / f"GET /{sport} HTTP/1.1\r\nHost: a.example\r\n\r\n".encode()


ABOUT = {
    "from it": (_web(HOST, PEER), True),
    "to it": (_web(PEER, HOST), True),
    "another's": (_web(OTHER, PEER), False),
    "with a VLAN tag": (Ether(**MACS) / Dot1Q(vlan=7) / IP(src=HOST, dst=PEER) / UDP(dport=9), True),
    "inside a tunnel": (Ether(**MACS) / IP(src="192.0.2.1", dst="192.0.2.2") / GRE() / IP(src=PEER, dst=HOST) / UDP(dport=9), True),
    "asked for by ARP": (Ether(**MACS) / ARP(psrc=PEER, pdst=HOST), True),
    "ARP about another": (Ether(**MACS) / ARP(psrc=PEER, pdst=OTHER), False),
    "leased by DHCP": (Ether(**MACS) / IP(src=PEER, dst="255.255.255.255") / UDP(sport=67, dport=68) / BOOTP(op=2, yiaddr=HOST) / DHCP(options=["end"]), True),
    "wanted by DHCP": (Ether(**MACS) / IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) / BOOTP()
                       / DHCP(options=[("requested_addr", HOST), "end"]), True),
    "quoted by an error": (Ether(**MACS) / IP(src=PEER, dst=OTHER) / ICMP(type=3) / IPerror(src=OTHER, dst=HOST) / UDPerror(dport=9), False),
    "its address as data": (Ether(**MACS) / IP(src=OTHER, dst=PEER) / UDP(dport=9) / bytes((10, 0, 0, 5)), False),
}


@pytest.mark.parametrize("name", ABOUT)
def test_which_packets_are_a_hosts(tmp_path: Path, name: str) -> None:
    packet, wanted = ABOUT[name]
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [packet])
    assert len(load_filtered_packets(path, address=HOST, show_status=False)[0]) == wanted


def test_ipv6_addresses_in_any_spelling(tmp_path: Path) -> None:
    path = tmp_path / "six.pcap"
    wrpcap(str(path), [Ether(**MACS) / IPv6(src="2001:db8::5", dst="2001:db8::9") / UDP(dport=9), Ether(**MACS) / IPv6(src="2001:db8::6", dst="2001:db8::9") / UDP(dport=9)])
    assert len(load_filtered_packets(path, address="2001:0DB8:0:0::0005", show_status=False)[0]) == 1
    with pytest.raises(ValueError):
        HostFilter("no address")


def _capture(tmp_path: Path) -> Path:
    path = tmp_path / "mixed.pcap"
    packets = [_web(OTHER, PEER, 41_000), _web(HOST, PEER, 42_000), _web(OTHER, PEER, 43_000), _web(HOST, PEER, 44_000)]
    for number, packet in enumerate(packets):
        packet.time = 1_600_000_000 + number
    wrpcap(str(path), packets)
    return path


def test_filtered_packets_keep_their_numbers(tmp_path: Path) -> None:
    path = _capture(tmp_path)
    numbers = lambda **how: [frame_number(pkt, 0) for pkt in load_filtered_packets(path, show_status=False, **how)[0]]  # noqa: E731
    assert numbers(address=HOST) == [2, 4] and numbers(time_start=1_600_000_002) == [3, 4] and numbers(address=HOST, time_end=1_600_000_002) == [2]
    if _in_process_bpf_available():
        assert numbers(bpf="tcp src port 43000") == [3] and numbers(bpf="tcp src portrange 42000-43000", address=HOST) == [2]


def _run(monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture, *args: str) -> tuple[str, str]:
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)  # pytest's own -q looks like pcapper's
    monkeypatch.setattr(sys, "argv", ["pcapper", *args, "--no-status", "--no-color"])
    assert cli.main() == 0
    sys.stdout.flush()
    sys.stderr.flush()  # pytest's stream is a buffered one
    out = capfd.readouterr()
    return out.out, out.err


@pytest.mark.parametrize("flag, title", [("--webrequests", "WEB REQUESTS"), ("--tcp", "TCP"), ("--modbus", "MODBUS"), ("--arp", "ARP"), ("--threats", "THREATS")])
def test_every_report_is_limited_and_says_so(tmp_path: Path, monkeypatch, capfd, flag: str, title: str) -> None:
    out, _err = _run(monkeypatch, capfd, str(_capture(tmp_path)), flag, "-ip", HOST)
    assert f"{title} · mixed.pcap · only {HOST}\n" in out and OTHER not in out
    out, _err = _run(monkeypatch, capfd, str(_capture(tmp_path)), flag, "--time-start", "1600000002")
    assert f"{title} · mixed.pcap · from 2020-09-13T12:26:42Z\n" in out


def test_steps_that_ask_about_a_host_see_the_whole_capture(tmp_path: Path, monkeypatch, capfd) -> None:
    out, _err = _run(monkeypatch, capfd, str(_capture(tmp_path)), "--tcp", "--packet", "3", "-ip", HOST)
    assert f"TCP · mixed.pcap · only {HOST}\n" in out and "PACKET 3 · mixed.pcap\n" in out and OTHER in out.split("PACKET 3", 1)[1]
    out, err = _run(monkeypatch, capfd, str(_capture(tmp_path)), "--pcapmeta", "--tcp", "-ip", HOST)
    assert "4 packets" in out and "--pcapmeta reads the whole file" in err


def test_an_export_says_what_it_is_limited_to(tmp_path: Path, monkeypatch, capfd) -> None:
    target = tmp_path / "out.json"
    _run(monkeypatch, capfd, str(_capture(tmp_path)), "--tcp", "-ip", HOST, "--json", str(target))
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["limited_to"] == f"only {HOST}" and data["summaries"]["tcp"]["tcp_packets"] == 2
