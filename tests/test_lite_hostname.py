"""The hostname analysis reads lite records from disk and dissects only the
packets an extractor could find a name in: its result must equal the one
computed over scapy packets (in memory), record for record, with every filter
it takes."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

pytest.importorskip("scapy")

from scapy.all import (  # noqa: E402
    ARP,
    BOOTP,
    DHCP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    LLC,
    SNAP,
    STP,
    TCP,
    UDP,
    CookedLinux,
    Dot1Q,
    Dot3,
    Ether,
    IPOption_RR,
    IPv6,
    Raw,
    wrpcap,
)

from pcapper import hostname, pcap_cache, utils  # noqa: E402
from pcapper.hostname import analyze_hostname  # noqa: E402
from pcapper.lite import LitePacket  # noqa: E402
from pcapper.ot_ports import OT_PORT_PROTOCOLS  # noqa: E402

DATA = Path(__file__).parent / "data"

A, B = "10.0.0.1", "10.0.0.2"
MAC_A, MAC_B, MAC_A2 = "00:11:22:33:44:55", "66:77:88:99:aa:bb", "00:11:22:33:44:66"


def _client_hello(name: bytes) -> bytes:
    """A TLS ClientHello carrying ``name`` in its SNI extension."""
    entry = b"\x00" + len(name).to_bytes(2, "big") + name
    names = len(entry).to_bytes(2, "big") + entry
    ext = b"\x00\x00" + len(names).to_bytes(2, "big") + names
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    body += len(ext).to_bytes(2, "big") + ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _pad(frame, fill: bytes = b"") -> bytes:  # type: ignore[no-untyped-def]
    """The frame's bytes padded to 60 (``fill`` NUL bytes, or a non-zero run),
    or with ``fill`` appended as is when it is longer."""
    data = bytes(frame)
    if fill and fill.strip(b"\x00"):
        return data + fill
    if len(data) < 60:
        data += (b"\x00" * 60 if fill else bytes(range(1, 61)))[: 60 - len(data)]
    return data


def _frames() -> list:
    eth = Ether(src=MAC_A, dst=MAC_B)
    back = Ether(src=MAC_B, dst=MAC_A)
    nul = b"\x00"
    frames: list[bytes] = [
        # Empty segments: unpadded, NUL padding, non-zero padding, IPv6, VLAN.
        bytes(eth / IP(src=A, dst=B) / TCP(sport=40000, dport=80, flags="S")),
        _pad(back / IP(src=B, dst=A) / TCP(sport=80, dport=40000, flags="SA"), nul),
        _pad(eth / IP(src=A, dst=B) / TCP(sport=40000, dport=81, flags="S")),
        bytes(eth / IPv6(src="fe80::1", dst="fe80::2") / TCP(sport=40001, dport=22, flags="S")),
        _pad(eth / Dot1Q(vlan=7) / IP(src=A, dst=B) / TCP(sport=40002, dport=445, flags="R"), nul),
        _pad(eth / IP(src=A, dst=B) / UDP(sport=40003, dport=9999), nul),
        # The same IP from a second MAC; unspecified and multicast addresses.
        _pad(Ether(src=MAC_A2, dst=MAC_B) / IP(src=A, dst=B) / TCP(sport=40004, dport=81, flags="S"), nul),
        _pad(eth / IP(src="0.0.0.0", dst="224.0.0.251") / UDP(sport=40005, dport=40006), nul),
        # NUL-only payloads on ports with an extractor of their own.
        *[
            bytes(eth / IP(src=A, dst=B) / TCP(sport=40010, dport=port) / Raw(nul * size))
            for port, size in (
                (25, 8), (21, 48), (22, 12), (161, 64), (389, 9), (88, 20), (5060, 30),
                (3389, 46), (4840, 64), (34962, 12), (502, 16), (1900, 50), (80, 70),
                (8443, 100), (20000, 32), (2404, 3),
            )
        ],
        *[
            _pad(eth / IP(src=A, dst=B) / UDP(sport=40011, dport=port) / Raw(nul * size), nul)
            for port, size in ((1900, 60), (5060, 8), (4840, 1), (34964, 40), (47808, 13))
        ],
        # A name in the padding behind an empty segment: the payload read is
        # everything behind the TCP header, so it is found.
        _pad(eth / IP(src=A, dst=B) / TCP(sport=40020, dport=25, flags="A"), b"EHLO pad.example.com\r\n"),
        # An IP packet to CDP's multicast MAC (CDP reads the frame itself).
        _pad(Ether(src=MAC_A, dst="01:00:0c:cc:cc:cc") / IP(src=A, dst=B) / TCP(sport=40021, dport=82), nul),
        # Names the extractors find.
        bytes(eth / IP(src=A, dst=B) / TCP(sport=40030, dport=80) / Raw(b"GET / HTTP/1.1\r\nHost: web.example.com\r\n\r\n")),
        bytes(eth / IP(src=A, dst=B) / TCP(sport=40031, dport=8443) / Raw(_client_hello(b"sni.example.com"))),
        bytes(back / IP(src=B, dst=A) / TCP(sport=22, dport=40001) / Raw(b"SSH-2.0-OpenSSH_8.9 build.host.example\r\n")),
        bytes(eth / IP(src=A, dst=B) / TCP(sport=40032, dport=25) / Raw(b"EHLO mail.client.example\r\n")),
        bytes(
            back / IP(src=B, dst=A) / UDP(sport=53, dport=40033)
            / DNS(qr=1, qd=DNSQR(qname="dns.example.com"), an=DNSRR(rrname="dns.example.com", rdata="10.0.0.5"))
        ),
        bytes(
            Ether(src=MAC_A, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex("001122334455"))
            / DHCP(options=[("message-type", "request"), ("hostname", b"dhcp-host1"), "end"])
        ),
        bytes(Ether(src=MAC_A, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=MAC_A, psrc=A, pdst=B)),
        _pad(back / ARP(op=2, hwsrc=MAC_B, psrc=B, hwdst=MAC_A, pdst=A), nul),
        bytes(eth / IP(src=A, dst=B) / ICMP() / Raw(b"GET / HTTP/1.1\r\nHost: icmp.example.com\r\n\r\n")),
        # What only scapy answers: IP options, an ICMP error, 802.3/LLC.
        _pad(eth / IP(src=A, dst=B, options=[IPOption_RR()]) / TCP(sport=40040, dport=80, flags="S"), nul),
        bytes(back / IP(src=B, dst=A) / ICMP(type=3, code=3) / IP(src=A, dst=B) / UDP(sport=40041, dport=9)),
        _pad(Dot3(src=MAC_A, dst="01:80:c2:00:00:00") / LLC() / STP(), nul),
        _pad(eth / Dot1Q(vlan=9, type=0x32) / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0x0C, code=0x10B) / STP(), nul),
        # UDP with a short length field: the bytes past it are padding.
        _pad(eth / IP(src=A, dst=B) / UDP(sport=40042, dport=5000, len=8) / Raw(b"host=udp.example"), nul),
        _pad(eth / IP(src=A, dst=B) / UDP(sport=40043, dport=5000, len=10) / Raw(nul * 9), nul),
    ]
    return [Ether(data) for data in frames]


def _cooked_frames() -> list:
    """Linux cooked capture: no Ethernet layer, so no MAC to learn."""
    sll = CookedLinux(pkttype=0, lladdrtype=1, lladdrlen=6, src=bytes.fromhex("001122334455") + b"\x00\x00")
    frames = [
        sll / IP(src=A, dst=B) / TCP(sport=40050, dport=80, flags="S"),
        sll / IP(src=A, dst=B) / TCP(sport=40050, dport=80) / Raw(b"GET / HTTP/1.1\r\nHost: sll.example.com\r\n\r\n"),
        sll / IP(src=A, dst=B) / UDP(sport=40051, dport=9999) / Raw(b"\x00" * 4),
    ]
    return [CookedLinux(bytes(frame)) for frame in frames]


@pytest.fixture()
def captures(tmp_path: Path) -> list[Path]:
    edge = tmp_path / "edge.pcap"
    wrpcap(str(edge), _frames())
    cooked = tmp_path / "cooked.pcap"
    wrpcap(str(cooked), _cooked_frames(), linktype=113)
    paths = [edge, cooked]
    for name in ("mixed.pcap", "mixed.pcapng", "http.pcap", "dns.pcap", "tls.pcap", "truncated.pcap", "voip_attack.pcap"):
        target = tmp_path / name
        shutil.copy(DATA / name, target)
        paths.append(target)
    return paths


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PCAPPER_CACHE_ENABLED", "0")
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()
    yield
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()


_CALLS = {
    "all": (None, {}),
    "target": (A, {}),
    "target-v6": ("fe80::2", {}),
    "port": (None, {"port_filter": 81}),
    "target-port-query": (B, {"port_filter": 25, "hostname_query": "example"}),
    "search": (A, {"search_query": "example"}),
}


@pytest.mark.parametrize("call", sorted(_CALLS))
def test_from_disk_equals_scapy_packets(captures: list[Path], call: str) -> None:
    target_ip, kwargs = _CALLS[call]
    for path in captures:
        utils.clear_analysis_memo()
        from_disk = analyze_hostname(path, target_ip, show_status=False, **kwargs)
        packets, meta = pcap_cache.load_packets(path, show_status=False)
        assert packets and not isinstance(packets[0], LitePacket)
        utils.clear_analysis_memo()
        in_memory = analyze_hostname(path, target_ip, show_status=False, packets=packets, meta=meta, **kwargs)
        assert repr(from_disk) == repr(in_memory), path.name  # the whole summary
        assert not from_disk.errors, path.name


def _nul_capture(path: Path, ports: list[int], sizes: list[int]) -> Path:
    """TCP and UDP to and from ``ports`` carrying NUL-only loads of ``sizes``
    bytes, and empty segments with NUL padding of those sizes."""
    eth = Ether(src=MAC_A, dst=MAC_B)
    frames = []
    for port in ports:
        for sport, dport in ((port, 40000), (40000, port), (port, port)):
            for size in sizes:
                for transport in (TCP(sport=sport, dport=dport, flags="PA"), UDP(sport=sport, dport=dport)):
                    frames.append(eth / IP(src=A, dst=B) / transport / Raw(b"\x00" * size))
                    frames.append(Ether(bytes(eth / IP(src=A, dst=B) / transport) + b"\x00" * size))
    wrpcap(str(path), [Ether(bytes(frame)) for frame in frames])
    return path


def _gated_ports() -> list[int]:
    ports = {80, 443, 8443, 1194, 137, 5000, 40000}
    for name in dir(hostname):
        value = getattr(hostname, name)
        if name.endswith("_PORTS") and isinstance(value, (set, frozenset)):
            ports |= set(value)
    ports |= {4840, 34962, 34963, 34964, 502} | set(OT_PORT_PROTOCOLS)
    return sorted(ports)


def test_nul_payloads_hold_no_hostname(tmp_path: Path) -> None:
    """NUL bytes on any port that names are read from, at the lengths where
    the readers branch, name nobody."""
    path = _nul_capture(tmp_path / "nul.pcap", _gated_ports(), [1, 3, 8, 12, 46, 64])
    packets, meta = pcap_cache.load_packets(path, show_status=False)
    utils.clear_analysis_memo()
    from_disk = analyze_hostname.__wrapped__(path, "", show_status=False)
    utils.clear_analysis_memo()
    in_memory = analyze_hostname.__wrapped__(path, "", show_status=False, packets=packets, meta=meta)
    assert repr(from_disk) == repr(in_memory)
    assert not from_disk.findings and not from_disk.errors
