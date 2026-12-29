"""The scan, TCP and UDP analyses read lite records from disk: a plain TCP/UDP
record is accounted from its bytes and never dissected. Their results must
equal the ones computed over scapy packets (in memory), and every value read
from the bytes must be the one scapy gives, record for record."""

from __future__ import annotations

import shutil
import struct
from pathlib import Path

import pytest

pytest.importorskip("scapy")

from scapy.all import (  # noqa: E402
    ARP,
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    CookedLinux,
    Dot1Q,
    Ether,
    IPv6,
    Raw,
    wrpcap,
)
from test_lite_it_paths import _frames as _it_frames  # noqa: E402

from pcapper import lite, pcap_cache, utils  # noqa: E402
from pcapper.lite import UNSUPPORTED, LitePacket  # noqa: E402
from pcapper.scan import analyze_scan  # noqa: E402
from pcapper.tcp import analyze_tcp  # noqa: E402
from pcapper.udp import analyze_udp  # noqa: E402

DATA = Path(__file__).parent / "data"

A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"
A6, B6 = "fe80::1", "fe80::2"


def _tcp_header(sport: int, dport: int, doff: int, flags: int, options: bytes = b"") -> bytes:
    return (
        struct.pack("!HHIIBBHHH", sport, dport, 1, 0, (doff << 4) | (flags >> 8), flags & 0xFF, 1024, 0, 0)
        + options
    )


def _transport_frames() -> list:
    eth = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
    back = Ether(src="66:77:88:99:aa:bb", dst="00:11:22:33:44:55")
    frames = []
    # A vertical SYN scan, answered: SYN/ACK (zero window), RST/ACK (small
    # window), the scanner's bare RST.
    for port in range(20, 45):
        frames.append(eth / IP(src=A, dst=B) / TCP(sport=50000, dport=port, flags="S", options=[("MSS", 1460)]))
    frames.append(back / IP(src=B, dst=A, ttl=128) / TCP(sport=22, dport=50000, flags="SA", window=0))
    frames.append(back / IP(src=B, dst=A) / TCP(sport=23, dport=50000, flags="RA", window=512))
    frames.append(eth / IP(src=A, dst=B) / TCP(sport=50000, dport=22, flags="R"))
    # A completed handshake, a banner, a login attempt and its failure, a
    # retransmission, host and tool names in a payload.
    frames += [
        eth / IP(src=A, dst=B) / TCP(sport=50001, dport=21, flags="S", seq=1),
        back / IP(src=B, dst=A) / TCP(sport=21, dport=50001, flags="SA", seq=100, ack=2),
        eth / IP(src=A, dst=B) / TCP(sport=50001, dport=21, flags="A", seq=2, ack=101),
        back / IP(src=B, dst=A) / TCP(sport=21, dport=50001, flags="PA", seq=101) / Raw(b"220 ProFTPD ready\r\n"),
        eth / IP(src=A, dst=B) / TCP(sport=50001, dport=21, flags="PA", seq=2) / Raw(b"USER admin\r\n"),
        eth / IP(src=A, dst=B) / TCP(sport=50001, dport=21, flags="PA", seq=2) / Raw(b"USER admin\r\n"),
        back / IP(src=B, dst=A) / TCP(sport=21, dport=50001, flags="PA", seq=120) / Raw(b"530 Login incorrect\r\n"),
        eth / IP(src=A, dst=B) / TCP(sport=50001, dport=21, flags="PA", seq=14)
        / Raw(b"PASS hunter2 nmap\r\nHost: scanner.example.com\r\n"),
    ]
    # Stealth probes: FIN, NULL, XMAS, Maimon, ACK, six ports each.
    for i, flags in enumerate(("F", "", "FPU", "FA", "A")):
        for port in range(100 + 10 * i, 106 + 10 * i):
            frames.append(eth / IP(src=C, dst=B) / TCP(sport=40000 + i, dport=port, flags=flags))
    frames += [
        # LAND, TTL 0, IP total length 0 / short of the segment / past the record.
        eth / IP(src=B, dst=B) / TCP(sport=7000, dport=7000, flags="S"),
        eth / IP(src=A, dst=B, ttl=0) / TCP(sport=50002, dport=8080, flags="S"),
        eth / IP(src=A, dst=B, len=0) / TCP(sport=50003, dport=80, flags="PA") / Raw(b"GET / HTTP/1.0\r\n\r\n"),
        eth / IP(src=A, dst=B, len=44) / TCP(sport=50004, dport=80, flags="PA") / Raw(b"GET /x HTTP/1.0\r\n\r\n"),
        eth / IP(src=A, dst=B, len=1500) / TCP(sport=50005, dport=80, flags="PA") / Raw(b"GET /y HTTP/1.0\r\n\r\n"),
        # Ports scapy dissects further: empty SYNs (Kerberos: the lite parser
        # answers; SMB: it does not), NetBIOS/SMB and DNS data.
        eth / IP(src=A, dst=B) / TCP(sport=50012, dport=88, flags="S"),
        eth / IP(src=A, dst=B) / TCP(sport=50006, dport=445, flags="S"),
        eth / IP(src=A, dst=B) / TCP(sport=50007, dport=1723, flags="S"),
        eth / IP(src=A, dst=B) / TCP(sport=50006, dport=445, flags="PA") / Raw(b"\x00\x00\x00\x2f\xffSMBr" + b"\x00" * 39),
        eth / IP(src=A, dst=B) / TCP(sport=50007, dport=53, flags="PA")
        / Raw(b"\x00\x1d" + bytes(DNS(rd=1, qd=DNSQR(qname="example.com")))),
        # A TCP-AO option with a 1-byte value (scapy keeps the segment as
        # Raw), a timestamp holding the byte 0x1d, a data offset past the end.
        eth / IP(src=A, dst=B, proto=6) / Raw(_tcp_header(50008, 22, 6, 0x02, bytes([29, 3, 1, 0]))),
        eth / IP(src=A, dst=B) / TCP(sport=50009, dport=22, flags="S", options=[("Timestamp", (0x1D1D1D1D, 0))]),
        eth / IP(src=A, dst=B, proto=6) / Raw(_tcp_header(50010, 22, 15, 0x02)),
        # VLAN-tagged SYN.
        eth / Dot1Q(vlan=7) / IP(src=A, dst=C) / TCP(sport=50011, dport=3389, flags="S"),
    ]
    # IPv6: a SYN scan, VLAN-tagged SYN, data whose payload length stops short
    # (the rest pads), a banner back.
    for port in range(1, 22):
        frames.append(eth / IPv6(src=A6, dst=B6) / TCP(sport=50100, dport=port, flags="S"))
    frames += [
        eth / Dot1Q(vlan=7) / IPv6(src=A6, dst=B6) / TCP(sport=50101, dport=443, flags="S"),
        eth / IPv6(src=A6, dst=B6, plen=24) / TCP(sport=50102, dport=25, flags="PA") / Raw(b"EHLO mail.example.org\r\n"),
        eth / IPv6(src=B6, dst=A6) / TCP(sport=25, dport=50102, flags="PA") / Raw(b"220 mail.example.org ESMTP\r\n"),
        eth / IPv6(src=A6, dst=B6) / TCP(sport=50103, dport=445, flags="S"),
    ]
    # UDP: probes, a service's reply, broadcast, length fields short of and
    # past the datagram, an auth attempt, DNS, IPv6.
    for port in (7, 9, 13, 17, 19, 1000, 2000, 3000):
        frames.append(eth / IP(src=C, dst=B) / UDP(sport=40100, dport=port))
    frames += [
        back / IP(src=B, dst=C) / UDP(sport=7, dport=40100) / Raw(b"echo"),
        eth / IP(src=C, dst="10.0.0.255") / UDP(sport=40101, dport=9999) / Raw(b"hello"),
        eth / IP(src=C, dst=B) / UDP(sport=40102, dport=9999, len=4) / Raw(b"abcd"),
        eth / IP(src=C, dst=B) / UDP(sport=40103, dport=9999, len=200) / Raw(b"abcd"),
        eth / IP(src=C, dst=B) / UDP(sport=40104, dport=110) / Raw(b"user=bob password=x\r\n"),
        eth / IP(src=C, dst=B) / UDP(sport=40105, dport=53) / DNS(rd=1, qd=DNSQR(qname="a.example.com")),
        eth / IPv6(src=A6, dst=B6) / UDP(sport=40106, dport=5000) / Raw(b"v6 payload"),
        # ICMP echo and an unreachable quoting a probe, ARP request and reply.
        eth / IP(src=C, dst=B) / ICMP(type=8),
        back / IP(src=B, dst=C) / ICMP(type=3, code=3) / IP(src=C, dst=B) / UDP(sport=40100, dport=9),
        eth / ARP(op=1, psrc=A, pdst=B),
        back / ARP(op=2, psrc=B, pdst=A),
    ]
    out = []
    for frame in frames:
        data = bytes(frame)
        if len(data) < 60:
            data += bytes(range(1, 61 - len(data)))  # padding that is not zero
        out.append(Ether(data))
    return out


def _stamped(frames: list, start: float = 1_700_000_000.0) -> list:
    for i, frame in enumerate(frames):
        frame.time = start + i * 0.25
    return frames


def _cooked_frames() -> list:
    """Linux cooked capture: no Ethernet layer; one record with bytes behind
    the IP total length."""
    sll = CookedLinux(pkttype=0, lladdrtype=1, lladdrlen=6, src=b"\x00\x11\x22\x33\x44\x55\x00\x00")
    frames = [sll / IP(src=A, dst=B) / TCP(sport=50200, dport=port, flags="S") for port in range(1, 30)]
    frames += [
        sll / IPv6(src=A6, dst=B6) / TCP(sport=50201, dport=22, flags="S"),
        sll / IP(src=C, dst=B) / UDP(sport=40200, dport=7) / Raw(b"ping"),
        CookedLinux(bytes(sll / IP(src=A, dst=B) / TCP(sport=50202, dport=80, flags="PA") / Raw(b"GET /"))
                    + b"\x01\x02\x03"),
    ]
    return frames


@pytest.fixture()
def capture(tmp_path: Path) -> Path:
    path = tmp_path / "edge.pcap"
    wrpcap(str(path), _stamped(_it_frames() + _transport_frames()))
    return path


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PCAPPER_CACHE_ENABLED", "0")
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()
    yield
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()


def _captures(tmp_path: Path, capture: Path) -> list[Path]:
    cooked = tmp_path / "cooked.pcap"
    wrpcap(str(cooked), _stamped(_cooked_frames()))
    paths = [capture, cooked]
    for name in (
        "mixed.pcap", "mixed.pcapng", "http.pcap", "dns.pcap", "tls.pcap", "truncated.pcap",
        "voip_attack.pcap", "voip.pcap", "modbus.pcap",
    ):
        target = tmp_path / name
        shutil.copy(DATA / name, target)
        paths.append(target)
    return paths


@pytest.mark.parametrize(
    "analyze", [analyze_scan, analyze_tcp, analyze_udp], ids=["scan", "tcp", "udp"]
)
def test_from_disk_equals_scapy_packets(tmp_path: Path, capture: Path, analyze) -> None:  # type: ignore[no-untyped-def]
    for path in _captures(tmp_path, capture):
        utils.clear_analysis_memo()
        from_disk = analyze(path, show_status=False)
        packets, meta = pcap_cache.load_packets(path, show_status=False)
        assert packets and not isinstance(packets[0], LitePacket)
        utils.clear_analysis_memo()
        in_memory = analyze(path, show_status=False, packets=packets, meta=meta)
        assert repr(from_disk) == repr(in_memory), path.name  # same path: the whole summary


@pytest.mark.parametrize("analyze", [analyze_scan, analyze_tcp, analyze_udp], ids=["scan", "tcp", "udp"])
def test_plain_records_are_not_dissected(capture: Path, monkeypatch: pytest.MonkeyPatch, analyze) -> None:  # type: ignore[no-untyped-def]
    """From disk only the few records whose bytes a light record can't read
    (tunnels, options, cut headers) go to scapy."""
    records = list(pcap_cache.iter_packets(capture, show_status=False, lite=True))
    analyze(capture, show_status=False)  # what it asks of others is remembered now
    built: list[int] = []
    real_build = lite._build_scapy
    monkeypatch.setattr(lite, "_build_scapy", lambda record: built.append(1) or real_build(record))
    analyze.__wrapped__(capture, show_status=False)
    unreadable = sum(record.lite_ports() is UNSUPPORTED for record in records)
    assert len(built) <= unreadable + len(records) // 10
