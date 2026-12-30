"""Regression tests for the second day of the 2026-09 production-readiness
review: the per-protocol analyzers outside the core set. Each test names the
failure it pins; the failures were wrong reports, not errors.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from pcapper import utils

DATA = Path(__file__).parent / "data"
T0 = 1609459200.0


def _write(tmp_path: Path, name: str, packets: list) -> Path:
    from scapy.all import wrpcap  # type: ignore

    for index, pkt in enumerate(packets):
        if getattr(pkt, "time", None) in (None, 0):
            pkt.time = T0 + index * 0.01
    target = tmp_path / name
    wrpcap(str(target), packets)
    return target


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes):
    from scapy.layers.inet import IP, UDP  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore

    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=payload)


def _tcp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"", *, seq: int = 1000, flags: str = "PA", pad: int = 0):
    """A TCP segment; ``pad`` appends Ethernet padding the way a NIC does on
    short frames, which scapy then dissects as ``Padding`` under TCP."""
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore

    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, seq=seq, flags=flags)
    if payload:
        pkt = pkt / Raw(load=payload)
    if pad:
        pkt = Ether(bytes(pkt) + b"\x00" * pad)
    return pkt


# --- FTP ---------------------------------------------------------------------------------


class TestFtp:
    def test_smtp_on_port_25_is_not_ftp(self, tmp_path) -> None:
        """Any 'NNN text' line or USER/PASS/QUIT on any port was parsed as FTP,
        so every SMTP and POP3 session appeared in the FTP report."""
        from pcapper.ftp import analyze_ftp

        client, server = "192.168.10.50", "192.168.10.25"
        pcap = _write(tmp_path, "smtp.pcap", [
            _tcp(server, client, 25, 51000, b"220 mail.example ESMTP Postfix\r\n"),
            _tcp(client, server, 51000, 25, b"EHLO ws01\r\n"),
            _tcp(server, client, 25, 51000, b"250 OK\r\n"),
            _tcp(client, server, 51000, 25, b"QUIT\r\n"),
            _tcp(server, client, 25, 51000, b"221 Bye\r\n"),
        ])
        summary = analyze_ftp(pcap, show_status=False)
        assert summary.ftp_packets == 0
        assert not summary.servers and not summary.logons

    def test_ftp_on_a_non_standard_port_is_confirmed_and_replayed(self, tmp_path) -> None:
        from pcapper.ftp import analyze_ftp

        client, server = "192.168.10.50", "192.168.10.30"
        said = [
            (server, b"220 Welcome\r\n", 0), (client, b"USER bob\r\n", 18), (server, b"331 Password required for bob\r\n", 0),
            (client, b"PASS hunter2\r\n", 14), (server, b"230 Logged in\r\n", 0),
        ]
        packets, at = [], {client: 1_000, server: 9_000}
        for src, data, pad in said:
            ends = (client, server, 51000, 3000) if src == client else (server, client, 3000, 51000)
            packets.append(_tcp(*ends, data, seq=at[src], pad=pad))
            at[src] += len(data)
        summary = analyze_ftp(_write(tmp_path, "ftp3000.pcap", packets), show_status=False)
        assert summary.ftp_packets == 5
        assert [(row.account, row.logon, row.server_port) for row in summary.logons] == [("bob", "accepted", 3000)]
        assert summary.servers[0].greeting == "Welcome"
        assert summary.command_counts == {"USER": 1, "PASS": 1}


# --- threats ----------------------------------------------------------------------------


# --- hostname ---------------------------------------------------------------------------


def _nbns_encode(name: str, suffix: int) -> str:
    raw = name.encode("ascii").ljust(15, b" ") + bytes([suffix])
    return "".join(chr((b >> 4) + 0x41) + chr((b & 0xF) + 0x41) for b in raw)


def _nbns_registration(name: str, suffix: int, *, group: bool) -> bytes:
    encoded = _nbns_encode(name, suffix).encode("ascii")
    header = b"\x12\x34" + b"\x29\x10" + b"\x00\x01\x00\x00\x00\x00\x00\x01"
    question = b"\x20" + encoded + b"\x00" + b"\x00\x20\x00\x01"
    nb_flags = b"\x80\x00" if group else b"\x00\x00"
    rr = b"\xc0\x0c" + b"\x00\x20\x00\x01" + b"\x00\x04\x93\xe0" + b"\x00\x06" + nb_flags + bytes([192, 168, 10, 50])
    return header + question + rr


class TestHostnameNbns:
    def test_group_and_domain_role_names_are_not_hostnames(self, tmp_path) -> None:
        """A workstation registering the CORP<1C>/<1E> group names got
        'corp' recorded as its hostname."""
        from pcapper.hostname import analyze_hostname

        pcap = _write(tmp_path, "nbns.pcap", [
            _udp("192.168.10.50", "192.168.10.255", 137, 137, _nbns_registration("CORP", 0x1E, group=True)),
            _udp("192.168.10.50", "192.168.10.255", 137, 137, _nbns_registration("CORP", 0x1C, group=True)),
            _udp("192.168.10.50", "192.168.10.255", 137, 137, _nbns_registration("WS01", 0x00, group=False)),
        ])
        assert {(row.hostname, row.mapped_ip) for row in analyze_hostname(pcap, "", show_status=False).findings} == {("ws01", "192.168.10.50")}


class TestHostnameSsdp:
    def test_location_names_the_sender_not_the_multicast_group(self, tmp_path) -> None:
        from pcapper.hostname import analyze_hostname

        notify = (
            b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            b"LOCATION: http://nas-01.local:8080/desc.xml\r\nNT: upnp:rootdevice\r\n\r\n"
        )
        pcap = _write(tmp_path, "ssdp.pcap", [_udp("192.168.10.20", "239.255.255.250", 49152, 1900, notify)])
        summary = analyze_hostname(pcap, None, show_status=False)
        assert [(f.hostname, f.mapped_ip, f.method) for f in summary.findings] == [("nas-01.local", "192.168.10.20", "UPnP description")]

    def test_ip_literal_is_not_a_hostname(self, tmp_path) -> None:
        from pcapper.hostname import analyze_hostname

        notify = b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.10.20:8080/desc.xml\r\nNT: upnp:rootdevice\r\n\r\n"
        pcap = _write(tmp_path, "ssdp_ip.pcap", [_udp("192.168.10.20", "239.255.255.250", 49152, 1900, notify)])
        summary = analyze_hostname(pcap, None, show_status=False)
        assert not [f for f in summary.findings if f.hostname == "192.168.10.20"]



class TestHostnameDnsRecords:
    def test_every_record_of_a_response_is_read(self, tmp_path) -> None:
        """scapy >= 2.6 keeps a DNS section's records in a list. Walked as the
        old payload chain, only the first record of each section was seen: the
        A record behind a CNAME never mapped its name to the address (and
        every DNS packet raised a DeprecationWarning)."""
        import warnings

        from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore
        from scapy.layers.inet import IP, UDP  # type: ignore
        from scapy.layers.l2 import Ether  # type: ignore

        from pcapper.hostname import analyze_hostname

        response = (
            Ether() / IP(src="192.168.10.10", dst="192.168.10.50") / UDP(sport=53, dport=53000)
            / DNS(id=7, qr=1, qd=DNSQR(qname="www.example.com"), an=[
                DNSRR(rrname="www.example.com", type="CNAME", rdata="edge.example.net"),
                DNSRR(rrname="edge.example.net", type="A", rdata="93.184.216.34"),
            ])
        )
        pcap = _write(tmp_path, "cname.pcap", [response])
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            summary = analyze_hostname(pcap, None, show_status=False)
        mapped = {(f.hostname, f.mapped_ip) for f in summary.findings}
        assert ("edge.example.net", "93.184.216.34") in mapped


# --- malware ----------------------------------------------------------------------------


class TestMalwareRollup:
    def test_several_captures_are_one_list(self) -> None:
        """The same program and finding in two captures is one row."""
        from pcapper.malware import MalwareSummary, Program, merge_malware_summaries

        row = {"severity": "high", "summary": "Download command", "src": "192.0.2.1", "dst": "10.0.0.5", "details": "x"}
        one = MalwareSummary(DATA / "dns.pcap", 5, [Program("a.exe", "EXE/DLL", "192.0.2.1", "10.0.0.5", "HTTP", sha256="aa")], [row], first_seen=5.0, last_seen=9.0)
        two = dataclasses.replace(one, total_packets=7, first_seen=1.0)
        merged = merge_malware_summaries([one, two])
        assert (merged.total_packets, len(merged.programs), len(merged.detections), merged.first_seen, merged.last_seen) == (12, 1, 1, 1.0, 9.0)


# --- memoization of the migrated analyzers ----------------------------------------------


@pytest.mark.parametrize(
    "module, func",
    [
        ("pcapper.quic", "analyze_quic"),
        ("pcapper.encrypted_dns", "analyze_encrypted_dns"),
        ("pcapper.http2", "analyze_http2"),
        ("pcapper.sizes", "analyze_sizes"),
        ("pcapper.kerberos", "analyze_kerberos"),
        ("pcapper.ftp", "analyze_ftp"),
        ("pcapper.health", "analyze_health"),
        ("pcapper.malware", "analyze_malware"),
        ("pcapper.domain", "analyze_domain"),
    ],
)
def test_migrated_analyzers_are_memoized_and_accept_a_packet_view(module: str, func: str) -> None:
    import importlib

    from scapy.all import rdpcap  # type: ignore

    from pcapper.pcap_cache import load_capture_meta

    fn = getattr(importlib.import_module(module), func)
    path = DATA / "mixed.pcap"
    utils.clear_analysis_memo()
    first = fn(path, show_status=False)
    assert fn(path, show_status=False) is first
    packets = list(rdpcap(str(path)))
    meta = load_capture_meta(path)
    view = fn(path, show_status=False, packets=packets, meta=meta)
    assert view.total_packets == first.total_packets == len(packets)
