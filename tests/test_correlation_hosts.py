"""Host data in --correlate / baselines: real hosts only."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

from ot_talk import T0, save, tcp, udp
from scapy.all import IP, Ether

from pcapper.correlation import CorrelationSummary, appearance, correlate
from pcapper.hosts import _normalize_mac
from pcapper.reporting import render_correlation_summary


LAPTOP, SERVER, OUTSIDE = "02:00:00:00:00:21", "02:00:00:00:00:22", "93.184.216.34"


def _capture(folder: Path, name: str, client: str, *others: list, mac: str = LAPTOP, day: int = 0) -> Path:
    """The client asks a server of the network and one outside."""
    talks = [*tcp(80, [("c", b"GET / HTTP/1.1\r\nHost: files.example\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\nServer: made-up/1\r\n\r\n")],
                  client=client, device="10.0.0.2", at=T0 + day * 86_400),
             *tcp(443, [("c", b"hello"), ("d", b"hello")], client=client, device=OUTSIDE, sport=40_001, at=T0 + day * 86_400 + 60)]
    router = "02:00:00:00:00:99"
    for packet in talks:
        own = {client: mac, "10.0.0.2": SERVER}
        packet[Ether].src, packet[Ether].dst = own.get(packet[IP].src, router), own.get(packet[IP].dst, router)
    folder.mkdir(exist_ok=True)
    return save(folder, talks, *others, name=name)


def _correlated(*paths: Path, least: int = 2) -> CorrelationSummary:
    return correlate([appearance(path) for path in paths], least)


def test_what_captures_have_in_common(tmp_path: Path) -> None:
    lost = udp(4444, [("c", b"anybody?")], client="10.0.0.7", device="93.184.216.99")
    paths = [_capture(tmp_path, "a.pcap", "10.0.0.21", lost), _capture(tmp_path, "b.pcap", "10.0.0.31", lost, day=1),
             _capture(tmp_path, "c.pcap", "10.0.0.31", day=2)]
    summary = _correlated(*paths)
    rows = {row.ip: row for row in summary.addresses}
    assert (rows[OUTSIDE].captures, rows[OUTSIDE].peers, rows[OUTSIDE].outside) == (["a.pcap", "b.pcap", "c.pcap"], ["10.0.0.21", "10.0.0.31"], True)
    assert rows["93.184.216.99"].silent and rows["93.184.216.99"].captures == ["a.pcap", "b.pcap"]
    assert rows["10.0.0.2"].machine == "the same (MAC)" and rows["10.0.0.31"].captures == ["b.pcap", "c.pcap"]
    assert "10.0.0.21" not in rows  # in one capture only
    service = next(row for row in summary.services if row.ip == "10.0.0.2")
    assert (service.port, service.service, service.software, service.clients) == (80, "HTTP", ["made-up/1"], ["10.0.0.21", "10.0.0.31"])
    assert [(row.mac, row.addresses) for row in summary.machines] == [(LAPTOP, {"a.pcap": ["10.0.0.21"], "b.pcap": ["10.0.0.31"],
                                                                                "c.pcap": ["10.0.0.31"]})]
    assert {row.ip for row in _correlated(*paths, least=3).addresses} == {OUTSIDE, "10.0.0.2"}
    text = render_correlation_summary(summary)
    assert "2 outside addresses and 3 hosts in at least 2 of 3 captures, 1 machine under another address" in text
    assert re.search(r"93\.184\.216\.34 +1-3 +10\.0\.0\.21, 10\.0\.0\.31", text) and re.search(r"93\.184\.216\.99 +1, 2 +10\.0\.0\.7 +no answer",
                                                                                               text)
    assert re.search(r"02:00:00:00:00:21 +10\.0\.0\.21 +1\n +10\.0\.0\.31 +2, 3", text) and "--hostdetails -ip 93.184.216.34" in text


def test_the_same_address_is_not_always_the_same_machine(tmp_path: Path) -> None:
    paths = [_capture(tmp_path / name, "site.pcap", "10.0.0.21", mac=mac) for name, mac in (("one", LAPTOP), ("two", "02:00:00:00:00:66"))]
    summary = _correlated(*paths)
    assert [capture.name for capture in summary.captures] == ["one/site.pcap", "two/site.pcap"]
    assert {row.ip: row.machine for row in summary.addresses if not row.outside} == {"10.0.0.2": "the same (MAC)", "10.0.0.21": "another one (MAC)"}
    text = render_correlation_summary(summary)
    assert "1 outside address and 1 host" in text and "-v adds  addresses with another machine behind them" in text


def test_nothing_in_common(tmp_path: Path) -> None:
    paths = [save(tmp_path, udp(9, [("c", b"x")], client=f"10.0.{n}.5", device=f"10.0.{n}.9"), name=f"{n}.pcap") for n in (1, 2)]
    assert "no host or outside address is in at least 2 of 2 captures" in render_correlation_summary(_correlated(*paths))


def test_group_macs_are_not_host_macs() -> None:
    assert _normalize_mac("FF:FF:FF:FF:FF:FF") is None  # an ARP request's destination
    assert _normalize_mac("01:00:5e:00:00:fb") is None  # IPv4 multicast
    assert _normalize_mac("33:33:00:00:00:16") is None  # IPv6 multicast
    assert _normalize_mac("00:0C:29:B8:CD:E1") == "00:0c:29:b8:cd:e1"


def test_gateway_mac_is_not_an_internet_hosts_mac() -> None:
    """Frames to off-link addresses carry the gateway's MAC: it is not
    8.8.8.8's, and two gateways made every public IP a "MAC collision"."""
    from pcapper.hosts import _build_macs

    gw, host, dmz = "00:0c:29:e5:48:cc", "00:0c:29:b8:cd:e1", "00:50:56:01:02:03"
    ips = SimpleNamespace(ip_mac_counts={
        "8.8.8.8": {gw: 10}, "72.21.91.29": {gw: 4}, "192.168.1.1": {gw: 6},
        "192.168.1.10": {host: 20}, "93.184.216.34": {dmz: 3, gw: 1},
    })
    arp = SimpleNamespace(conversations=[SimpleNamespace(src_ip="93.184.216.34", src_mac=dmz, dst_ip="", dst_mac="")])
    macs = _build_macs(ips, arp, None)
    assert not macs.get("8.8.8.8") and not macs.get("72.21.91.29")
    assert list(macs["192.168.1.1"]) == [gw]  # the router's own LAN address keeps it
    assert list(macs["192.168.1.10"]) == [host]
    assert list(macs["93.184.216.34"]) == [dmz]  # an on-link public host, bound by ARP

    from pcapper.hostdetails import _extract_mac_values

    assert _extract_mac_values("8.8.8.8", arp, None, ips) == []  # --hostdetails -ip 8.8.8.8
    assert _extract_mac_values("192.168.1.1", arp, None, ips) == [gw]
    assert _extract_mac_values("93.184.216.34", arp, None, ips) == [dmz]
