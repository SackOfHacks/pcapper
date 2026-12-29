"""--teamviewer: hosts that run it, by its commands on any port, its polling
inside HTTP, the names it looks up; and what only looks like it."""

from __future__ import annotations

import base64

import pytest
from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw, rdpcap, wrpcap

from pcapper.reporting import render_teamviewer_summary
from pcapper.teamviewer import analyze_teamviewer

T0 = 1_700_000_000.0
HOST, SERVER, NAMES = "10.0.0.5", "93.184.216.34", "10.0.0.1"


def _shifted(text: str) -> bytes:
    """Text as the program sends it: one bit to the right."""
    bits = int.from_bytes(text.encode(), "big") >> 1
    return bits.to_bytes(len(text), "big")


def _command(code: int, text: str) -> bytes:
    body = _shifted(text)
    return b"\x17\x24" + bytes([code]) + len(body).to_bytes(2, "little") + body


REGISTER = _command(0x12, "F=Reg&ID=123456789&OS=Win10&V=15.2.2756")
BLOCKED = bytes.fromhex("1130130009000000010000000000000003000000180000001820212627a1a5a2a2")  # as captured


def _tcp(src: str, dst: str, data: bytes = b"", sport: int = 50000, dport: int = 5938, flags: str = "PA", seq: int = 1):
    pkt = Ether() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=1)
    return pkt / Raw(load=data) if data else pkt


def _analyze(tmp_path, packets):
    for n, pkt in enumerate(packets):
        pkt.time = T0 + n
    path = tmp_path / "tv.pcap"
    wrpcap(str(path), packets)
    return analyze_teamviewer(path, show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst")) for item in summary.detections]


@pytest.mark.parametrize("port", [5938, 443, 7070])
def test_its_own_protocol_on_any_port(tmp_path, port) -> None:
    summary = _analyze(tmp_path, [_tcp(HOST, SERVER, REGISTER, dport=port), _tcp(SERVER, HOST, BLOCKED, sport=port, dport=50000)])
    host, = summary.hosts
    assert (host.address, dict(host.versions), dict(host.systems), host.ids, dict(host.replies)) == (
        HOST, {"15.2.2756": 1}, {"Win10": 1}, {"123456789"}, {"BLOCKED": 1})
    row, = summary.sessions
    assert (row.client, row.server, row.server_port, row.way, row.sent_bytes, row.received_bytes) == (
        HOST, SERVER, port, "own protocol", len(REGISTER), len(BLOCKED))
    assert _titles(summary) == [("warning", "TeamViewer runs on a host", HOST, SERVER)]
    assert summary.detections[0]["attack"] == "T1219.002"
    assert summary.detections[0]["details"].startswith("version 15.2.2756; ID 123456789; its server answers BLOCKED")


def test_polling_inside_http(tmp_path) -> None:
    head = " HTTP/1.1\r\nUser-Agent: Mozilla/4.0 (compatible; MSIE 6.0; DynGate)\r\nHost: master16.teamviewer.com\r\n\r\n"
    coded = base64.b64encode(REGISTER).decode()
    packets = []
    for n in range(3):
        packets += [_tcp(HOST, SERVER, f"GET /din.aspx?s=0&id=0&client=DynGate&p=1{head}".encode(), 50000 + n, 80),
                    _tcp(SERVER, HOST, b"HTTP/1.1 200 OK\r\nContent-Length: 33\r\n\r\n" + BLOCKED, 80, 50000 + n),
                    _tcp(HOST, SERVER, f"GET /dout.aspx?s=9&p=1&client=DynGate&data={coded}{head}".encode(), 50000 + n, 80, seq=500)]
    summary = _analyze(tmp_path, packets)
    row, = summary.sessions
    assert (row.way, row.name, row.session_count, row.packets) == ("HTTP", "master16.teamviewer.com", 3, 9)
    assert dict(summary.hosts[0].versions) == {"15.2.2756": 3}
    text = render_teamviewer_summary(summary)
    assert "1 host with TeamViewer" in text and "master16.teamviewer.com" in text


def test_lookups_alone_show_that_it_runs(tmp_path) -> None:
    ask = Ether() / IP(src=HOST, dst=NAMES) / UDP(sport=51000, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname="ping3.dyngate.com"))
    none = Ether() / IP(src=NAMES, dst=HOST) / UDP(sport=53, dport=51000) / DNS(id=7, qr=1, rcode=3, qd=DNSQR(qname="ping3.dyngate.com"))
    summary = _analyze(tmp_path, [ask, none])
    host, = summary.hosts
    assert (host.address, dict(host.lookups), host.unanswered_lookup_count) == (HOST, {"ping3.dyngate.com": 1}, 1)
    assert _titles(summary) == [("warning", "TeamViewer runs on a host", HOST, None)]
    assert "in vain" in summary.detections[0]["details"]


def test_a_session_from_host_to_host(tmp_path) -> None:
    summary = _analyze(tmp_path, [_tcp(HOST, "10.0.0.9", REGISTER), _tcp("10.0.0.9", HOST, BLOCKED, 5938, 50000)])
    assert ("warning", "TeamViewer session inside the network", HOST, "10.0.0.9") in _titles(summary)


def test_what_only_looks_like_it(tmp_path) -> None:
    modbus = bytes.fromhex("172400000006ff04012c0064")  # transaction number 0x1724
    visitor = Ether() / IP(src=HOST, dst=NAMES) / UDP(sport=51000, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname="www.teamviewer.com"))
    summary = _analyze(tmp_path, [
        _tcp(HOST, "10.0.0.9", modbus, dport=502), _tcp("10.0.0.9", HOST, modbus, 502, 50000), visitor,
        _tcp(HOST, SERVER, flags="S"), _tcp(SERVER, HOST, flags="RA", sport=5938, dport=50000),  # a scanner's try
        _tcp(HOST, SERVER, b"\x17\x24random bytes of a download", 80, 50001), _tcp("10.0.0.7", SERVER, b"probe"),  # nobody answers
        _tcp(HOST, SERVER, b"\x16\x03\x01\0\x10" + b"\0" * 16, 5938, 443), _tcp(SERVER, HOST, b"\x15\x03\x01\0\2\2\x28", 443, 5938),  # a client's port
    ])
    assert not summary.hosts and not summary.detections
    assert "no TeamViewer traffic" in render_teamviewer_summary(summary)


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _analyze(tmp_path, [_tcp(HOST, SERVER, REGISTER), _tcp(SERVER, HOST, BLOCKED, 5938, 50000)])
    path = tmp_path / "tv.pcap"
    assert analyze_teamviewer(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk
