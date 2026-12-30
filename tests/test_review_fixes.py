"""Regression tests for the defects fixed in the 2026-09 production-readiness
review. Each test names the failure it pins; most would have passed silently
before the fix by producing a wrong report rather than an error.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from pcapper import utils

REPO = Path(__file__).parent.parent


# --- utils -------------------------------------------------------------------


class TestDetectFileType:
    def test_pcap_magic_both_byte_orders_and_nanosecond(self, tmp_path) -> None:
        for magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            p = tmp_path / "x.pcap"
            p.write_bytes(magic + b"\x00" * 20)
            assert utils.detect_file_type(p) == "pcap", magic.hex()

    def test_pcapng_magic(self, tmp_path) -> None:
        p = tmp_path / "x.pcapng"
        p.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
        assert utils.detect_file_type(p) == "pcapng"

    def test_non_capture_is_unknown_not_pcap(self, tmp_path) -> None:
        """Used to return "pcap" for anything, so a renamed zip or a
        gzip-compressed capture was read as an empty capture: zero packets,
        no error."""
        p = tmp_path / "x.pcap"
        p.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 20)  # gzip
        assert utils.detect_file_type(p) == "unknown"
        p.write_bytes(b"")
        assert utils.detect_file_type(p) == "unknown"

    def test_missing_file_is_unknown(self, tmp_path) -> None:
        assert utils.detect_file_type(tmp_path / "absent.pcap") == "unknown"


class TestPcapSummary:
    def test_classic_pcap_header_uses_capture_byte_order(self, pcap) -> None:
        from pcapper.analyzer import analyze_pcap

        summary = analyze_pcap(pcap("dns.pcap"), show_status=False)
        assert summary.interface_stats[0].linktype == "1"
        assert summary.interface_stats[0].snaplen == 65535

    def test_protocol_presence_counts_each_packet_once_per_protocol(self, pcap) -> None:
        from pcapper.analyzer import analyze_pcap

        summary = analyze_pcap(pcap("dns.pcap"), show_status=False)
        assert summary.packet_count == 6
        assert summary.protocol_counts["DNS"] == 6


class TestOpenPrivate:
    def test_writes_text_and_bytes(self, tmp_path) -> None:
        p = tmp_path / "a.txt"
        with utils.open_private(p, "w") as h:
            h.write("secret")
        assert p.read_text(encoding="utf-8") == "secret"
        b = tmp_path / "b.bin"
        utils.safe_write_bytes(b, b"\x00\xff")
        assert b.read_bytes() == b"\x00\xff"

    def test_append_mode_appends(self, tmp_path) -> None:
        p = tmp_path / "log.txt"
        with utils.open_private(p, "a") as h:
            h.write("one\n")
        with utils.open_private(p, "a") as h:
            h.write("two\n")
        assert p.read_text(encoding="utf-8") == "one\ntwo\n"

    def test_created_owner_only(self, tmp_path, posix_only) -> None:
        """The file must be 0600 from creation, not chmod'd after a
        world-readable write."""
        p = tmp_path / "c.txt"
        with utils.open_private(p, "w") as h:
            assert (os.fstat(h.fileno()).st_mode & 0o777) == 0o600
            h.write("x")

    def test_rejects_read_modes(self, tmp_path) -> None:
        with pytest.raises(ValueError):
            utils.open_private(tmp_path / "d", "r")

    def test_refuses_symlink_targets(self, tmp_path, posix_only) -> None:
        target = tmp_path / "target.txt"
        target.write_text("keep", encoding="utf-8")
        link = tmp_path / "link.txt"
        os.symlink(target, link)
        with pytest.raises(OSError):
            with utils.open_private(link, "w") as h:
                h.write("overwrite")
        assert target.read_text(encoding="utf-8") == "keep"


class TestEnvInt:
    def test_default_and_malformed(self, monkeypatch) -> None:
        monkeypatch.delenv("PCAPPER_X", raising=False)
        assert utils.env_int("PCAPPER_X", 7) == 7
        monkeypatch.setenv("PCAPPER_X", "abc")
        assert utils.env_int("PCAPPER_X", 7) == 7
        monkeypatch.setenv("PCAPPER_X", " 42 ")
        assert utils.env_int("PCAPPER_X", 7) == 42

    def test_minimum_is_enforced(self, monkeypatch) -> None:
        monkeypatch.setenv("PCAPPER_X", "-5")
        assert utils.env_int("PCAPPER_X", 7, minimum=1) == 1


class TestPacketLengths:
    def test_wirelen_beats_caplen_when_present(self) -> None:
        class Pkt:
            original = b"\x00" * 60
            wirelen = 1514

        assert utils.packet_length(Pkt()) == 60
        assert utils.packet_wirelen(Pkt()) == 1514

    def test_wirelen_falls_back_to_caplen(self) -> None:
        class Pkt:
            original = b"\x00" * 60

        assert utils.packet_wirelen(Pkt()) == 60


# --- memoization -------------------------------------------------------------


class TestMemoization:
    def test_outer_ot_analyzer_result_is_shared_on_hit(self, pcap, monkeypatch) -> None:
        """Copying on hit is off by default; the ratchet test guarantees no
        caller mutates a shared result."""
        monkeypatch.delenv("PCAPPER_ANALYSIS_MEMO_COPY", raising=False)
        from pcapper.bacnet import analyze_bacnet
        from pcapper.utils import clear_analysis_memo

        clear_analysis_memo()
        first = analyze_bacnet(pcap("modbus.pcap"), show_status=False)
        second = analyze_bacnet(pcap("modbus.pcap"), show_status=False)
        assert first is second

    def test_inner_builder_is_never_shared(self, pcap) -> None:
        """analyze_port_protocol is post-processed in place by every OT
        analyzer, so it must hand out a fresh object every call."""
        from pcapper.industrial_helpers import analyze_port_protocol

        a = analyze_port_protocol(pcap("modbus.pcap"), "X", tcp_ports={502}, show_status=False)
        b = analyze_port_protocol(pcap("modbus.pcap"), "X", tcp_ports={502}, show_status=False)
        assert a is not b
        assert a.anomalies is not b.anomalies

    def test_copy_can_be_restored(self, pcap, monkeypatch) -> None:
        monkeypatch.setenv("PCAPPER_ANALYSIS_MEMO_COPY", "1")
        from pcapper.icmp import analyze_icmp
        from pcapper.utils import clear_analysis_memo

        clear_analysis_memo()
        first = analyze_icmp(pcap("dns.pcap"), show_status=False)
        second = analyze_icmp(pcap("dns.pcap"), show_status=False)
        assert first is not second and first == second


# --- whose addresses -------------------------------------------------------------


# --- dns: VirusTotal egress hygiene ------------------------------------------------


class TestDnsVirusTotalHygiene:
    def test_internal_and_reverse_names_are_never_candidates(self) -> None:
        from pcapper.dns import vt_lookup_candidate

        for name in (
            "fileserver.corp", "printer.local", "nas.lan", "dc01.internal",
            "50.10.168.192.in-addr.arpa", "b.a.9.8.ip6.arpa", "host.home.arpa",
            "_ipp._tcp.local", "localhost", "single-label", "192.168.10.50",
            "bad..name", "-leading.example.com", "",
        ):
            assert not vt_lookup_candidate(name), name

    def test_public_names_are_candidates(self) -> None:
        from pcapper.dns import vt_lookup_candidate

        for name in ("updates.example.net", "Example.COM.", "a.b.c.example.org"):
            assert vt_lookup_candidate(name), name

    def test_only_public_names_are_sent(self) -> None:
        from pcapper.dns import _vt_lookup_domains

        sent: list[str] = []

        def fake_lookup(domain: str, _key: str):
            sent.append(domain)
            return {"domain": domain, "malicious": 0, "suspicious": 0, "harmless": 1,
                    "undetected": 0, "timeout": 0, "reputation": 0,
                    "last_analysis_date": None, "report_url": "", "score": 0,
                    "rating": "clean"}, None

        results, errors = _vt_lookup_domains(
            ["evil.example.net", "dc01.corp", "10.168.192.in-addr.arpa", "printer.local"],
            "k", lookup=fake_lookup,
        )
        assert sent == ["evil.example.net"]
        assert set(results) == {"evil.example.net"}
        assert any("3 internal/non-public names withheld" in e for e in errors)

    def test_time_budget_stops_the_pass(self, monkeypatch) -> None:
        from pcapper import dns as dns_mod

        clock = [0.0]
        monkeypatch.setattr(dns_mod.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(dns_mod.time, "sleep", lambda _s: None)
        dns_mod._VT_CACHE.clear()

        def slow_lookup(domain: str, _key: str):
            clock[0] += 50.0
            return {"domain": domain, "malicious": 0, "suspicious": 0, "harmless": 1,
                    "undetected": 0, "timeout": 0, "reputation": 0,
                    "last_analysis_date": None, "report_url": "", "score": 0,
                    "rating": "clean"}, None

        names = [f"h{i}.example.net" for i in range(10)]
        results, errors = dns_mod._vt_lookup_domains(names, "k", lookup=slow_lookup, budget_seconds=120)
        assert 2 <= len(results) < 10
        assert any("time budget of 120s spent" in e for e in errors)

    def test_domain_is_percent_encoded_in_the_request(self, monkeypatch) -> None:
        from pcapper import dns as dns_mod

        seen: list[str] = []

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, _size=-1):
                return b'{"data": {"attributes": {"last_analysis_stats": {}}}}'

        def fake_urlopen(req, timeout):
            seen.append(req.full_url)
            return _Resp()

        monkeypatch.setattr(dns_mod.urllib.request, "urlopen", fake_urlopen)
        dns_mod._vt_lookup_domain("evil.example/../../users?x=1#f", "k")
        assert seen and "/api/v3/domains/evil.example%2F..%2F..%2Fusers%3Fx%3D1%23f" in seen[0]

    def test_network_off_blocks_lookups_before_urlopen(self, monkeypatch) -> None:
        from pcapper import dns as dns_mod

        called = False

        def fake_urlopen(*_args, **_kwargs):
            nonlocal called
            called = True
            raise AssertionError("urlopen should not be reached")

        monkeypatch.setenv("PCAPPER_NETWORK", "off")
        monkeypatch.setattr(dns_mod.urllib.request, "urlopen", fake_urlopen)
        results, errors = dns_mod._vt_lookup_domains(["example.net"], "k")
        assert results == {}
        assert errors == ["VT lookup skipped: network egress is disabled."]
        assert not called


class TestHttpVirusTotalHygiene:
    @staticmethod
    def _clean(target: str) -> dict:
        return {"target": target, "malicious": 0, "suspicious": 0, "harmless": 1,
                "undetected": 0, "timeout": 0, "reputation": 0, "score": 0, "rating": "clean"}

    def test_only_public_hosts_and_urls_are_sent(self) -> None:
        from pcapper import http as http_mod

        sent: list[tuple[str, str]] = []

        def fake_domain(domain: str, _key: str):
            sent.append(("domain", domain))
            return self._clean(domain), None

        def fake_url(url: str, _key: str):
            sent.append(("url", url))
            return self._clean(url), None

        http_mod._VT_CACHE.clear()
        targets = [
            ("domain", "cdn.example.net"),
            ("domain", "fileserver.corp"),
            ("domain", "10.0.0.5"),
            ("url", "http://cdn.example.net/a.exe"),
            ("url", "http://192.168.1.10/login"),
            ("url", "http://plc-01/system.html"),
            ("url", "http://printer.local/"),
        ]
        results, errors = http_mod._vt_lookup_targets(
            targets, "k", lookup_domain=fake_domain, lookup_url=fake_url
        )
        assert sent == [("domain", "cdn.example.net"), ("url", "http://cdn.example.net/a.exe")]
        assert len(results) == 2
        assert any("5 internal/non-public targets withheld" in e for e in errors)

    def test_time_budget_stops_the_pass(self, monkeypatch) -> None:
        from pcapper import http as http_mod

        clock = [0.0]
        monkeypatch.setattr(http_mod.time, "monotonic", lambda: clock[0])
        monkeypatch.setattr(http_mod.time, "sleep", lambda _s: None)
        http_mod._VT_CACHE.clear()

        def slow_domain(domain: str, _key: str):
            clock[0] += 50.0
            return self._clean(domain), None

        targets = [("domain", f"h{i}.example.net") for i in range(10)]
        results, errors = http_mod._vt_lookup_targets(
            targets, "k", lookup_domain=slow_domain, budget_seconds=120
        )
        assert 2 <= len(results) < 10
        assert any("time budget of 120s spent" in e for e in errors)

    def test_domain_is_percent_encoded_in_the_request(self, monkeypatch) -> None:
        from pcapper import http as http_mod

        seen: list[str] = []

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, _size=-1):
                return b'{"data": {"attributes": {"last_analysis_stats": {}}}}'

        def fake_urlopen(req, timeout):
            seen.append(req.full_url)
            return _Resp()

        monkeypatch.setattr(http_mod.urllib.request, "urlopen", fake_urlopen)
        http_mod._vt_lookup_domain("evil.example/../../users?x=1#f", "k")
        assert seen and "/api/v3/domains/evil.example%2F..%2F..%2Fusers%3Fx%3D1%23f" in seen[0]


class TestHttpStartLineGate:
    """What is read as the start of an HTTP message, and what is not."""

    def test_requests_and_responses_pass(self) -> None:
        from pcapper.webrequests import _MESSAGE_RE

        for line in ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", "PROPFIND /webdav/ HTTP/1.1\r\n", "HTTP/1.1 200 OK\r\n", "HTTP/1.0 404 Not Found\r\n"):
            assert _MESSAGE_RE.match(line), line

    def test_non_http_payloads_are_rejected(self) -> None:
        from pcapper.webrequests import _MESSAGE_RE

        for payload in ("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", "\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0a", "GETTING started", "HTTP/1.1", ""):
            assert not _MESSAGE_RE.match(payload), payload

    def test_webdav_methods_are_parsed(self) -> None:
        from pcapper.webrequests import HTTP_METHODS

        assert {"PROPFIND", "MKCOL", "MOVE"} <= set(HTTP_METHODS)


# --- TLS / certificates ---------------------------------------------------------


TLS_PCAP = Path(__file__).parent / "data" / "tls.pcap"


class TestTlsFixture:
    def test_handshakes_and_hygiene_findings(self) -> None:
        from pcapper.tls import analyze_tls

        summary = analyze_tls(TLS_PCAP, show_status=False)
        assert summary.client_hellos == 4 and summary.server_hellos == 4
        assert summary.sni_counts == {"cdn-update.xyz": 2, "shop.example.net": 1}
        assert summary.nameless_count == 1
        assert summary.versions["TLS 1.0"] == 2
        assert set(summary.alpn_counts) == {"h2", "http/1.1"}
        # Window spans TLS packets (all 12 here), not the whole capture.
        assert summary.last_seen - summary.first_seen == pytest.approx(0.55)


class TestCertificates:
    def test_certificate_is_attributed_to_the_server_and_its_sni(self) -> None:
        from pcapper.certificates import analyze_certificates

        (cert,) = analyze_certificates(TLS_PCAP, show_status=False).artifacts
        assert cert.src_ip == "192.168.10.10"  # the service that presented it
        assert cert.sni == "shop.example.net"  # attributed from the client hello

    def test_tls_packets_counts_records_on_any_port(self) -> None:
        from pcapper.certificates import analyze_certificates

        summary = analyze_certificates(TLS_PCAP, show_status=False)
        assert summary.total_packets == 12 and summary.tls_packets == 12

    def test_memoized_across_tls_and_certificates_steps(self) -> None:
        from pcapper.certificates import analyze_certificates
        from pcapper.tls import analyze_tls

        utils.clear_analysis_memo()
        direct = analyze_certificates(TLS_PCAP, show_status=False)
        analyze_tls(TLS_PCAP, show_status=False)  # runs analyze_certificates internally
        assert analyze_certificates(TLS_PCAP, show_status=False) is direct


# --- DHCP -----------------------------------------------------------------------


MIXED_PCAP = Path(__file__).parent / "data" / "mixed.pcap"


def _dhcp6_option(code: int, value: bytes) -> bytes:
    return code.to_bytes(2, "big") + len(value).to_bytes(2, "big") + value


class TestDhcp:
    def test_messages_of_the_mixed_fixture(self) -> None:
        from pcapper.dhcp import analyze_dhcp

        summary = analyze_dhcp(MIXED_PCAP, show_status=False)
        assert summary.dhcp_packets == 2
        assert summary.message_types == {"DISCOVER": 1, "OFFER": 1}
        assert summary.detections == []

    def test_dhcpv6_wire_format_names_decode(self) -> None:
        from pcapper.dhcp import _decode_dns_names, _parse_dhcp6_options

        assert _decode_dns_names(b"\x04corp\x07example\x03net\x00\x03lab\x05local\x00") == [
            "corp.example.net",
            "lab.local",
        ]
        payload = (
            b"\x01\x00\x00\x2a"  # SOLICIT, xid 42
            + _dhcp6_option(39, b"\x00" + b"\x04ws01\x04corp\x00")  # Client FQDN
            + _dhcp6_option(15, b"\x00\x05admin")  # User Class
            + _dhcp6_option(24, b"\x04corp\x07example\x03net\x00")  # Domain Search
        )
        msg_type, options, xid = _parse_dhcp6_options(payload)
        assert (msg_type, xid) == ("SOLICITv6", 42)
        assert options["hostname"] == "ws01.corp"
        assert options["domain_name"] == ["corp.example.net"]
        assert "admin" in options["user_class"]


# --- NTP / VLAN / SNMP ----------------------------------------------------------


class TestNtp:
    def test_roles_and_window_from_mixed_fixture(self) -> None:
        from pcapper.ntp import analyze_ntp

        summary = analyze_ntp(MIXED_PCAP, show_status=False)
        assert summary.ntp_packets == 2
        assert summary.mode_counts == {"client": 1, "server": 1}
        assert summary.client_counts == {"192.168.10.50": 2}
        assert summary.server_counts == {"192.168.10.10": 2}
        assert summary.duration_seconds == pytest.approx(0.05)  # NTP window, not the capture
        assert analyze_ntp(MIXED_PCAP, show_status=False) is summary  # memoized


class TestVlan:
    def test_single_tag_stats(self) -> None:
        from pcapper.vlan import analyze_vlans

        summary = analyze_vlans(MIXED_PCAP, show_status=False)
        assert summary.total_tagged_packets == 6
        assert [s.vlan_id for s in summary.vlan_stats] == [10]
        assert summary.double_tagged_packets == 0

    def test_double_tagged_frames_are_flagged(self, tmp_path) -> None:
        from scapy.all import wrpcap  # type: ignore
        from scapy.layers.inet import IP, UDP  # type: ignore
        from scapy.layers.l2 import Dot1Q, Ether  # type: ignore

        from pcapper.vlan import analyze_vlans

        frame = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / Dot1Q(vlan=1)
            / Dot1Q(vlan=20)
            / IP(src="192.168.10.50", dst="192.168.20.10")
            / UDP(sport=40000, dport=53)
        )
        frame.time = 1609459200.0
        target = tmp_path / "qinq.pcap"
        wrpcap(str(target), [frame])
        summary = analyze_vlans(target, show_status=False)
        assert summary.double_tagged_packets == 1
        hit = summary.detections[0]
        assert hit["severity"] == "high" and "tagged VLAN 1 and VLAN 20" in hit["details"]


# --- UDP ------------------------------------------------------------------------


class TestUdpRoles:
    def test_dns_reply_keeps_the_server_role_and_service_port(self, tmp_path) -> None:
        from scapy.all import wrpcap  # type: ignore
        from scapy.layers.dns import DNS, DNSQR, DNSRR  # type: ignore
        from scapy.layers.inet import IP, UDP  # type: ignore
        from scapy.layers.l2 import Ether  # type: ignore

        from pcapper.udp import analyze_udp

        client, server = "192.168.10.50", "192.168.10.10"
        query = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=client, dst=server)
            / UDP(sport=50100, dport=53)
            / DNS(id=1, rd=1, qd=DNSQR(qname="www.example.net"))
        )
        reply = (
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / IP(src=server, dst=client)
            / UDP(sport=53, dport=50100)
            / DNS(id=1, qr=1, qd=DNSQR(qname="www.example.net"),
                  an=DNSRR(rrname="www.example.net", rdata="93.184.216.34"))
        )
        query.time, reply.time = 1609459200.0, 1609459200.02
        target = tmp_path / "dns_pair.pcap"
        wrpcap(str(target), [query, reply])
        summary = analyze_udp(target, show_status=False)
        assert summary.udp_packets == 2
        assert summary.client_counts == {client: 2}
        assert summary.server_counts == {server: 2}
        assert summary.port_counts == {53: 2}  # the ephemeral port is not a "top port"
        assert summary.duration_seconds == pytest.approx(0.02)


# --- TCP ------------------------------------------------------------------------


HTTP_PCAP = Path(__file__).parent / "data" / "http.pcap"


class TestTcpRoles:
    def test_handshake_assigns_roles_and_syn_ack_is_not_a_syn(self) -> None:
        from pcapper.tcp import analyze_tcp

        summary = analyze_tcp(HTTP_PCAP, show_status=False)
        client, server = "192.168.10.50", "93.184.216.34"
        assert summary.tcp_packets == 5  # SYN, SYN-ACK, ACK, request, response
        assert summary.client_counts == {client: 5}
        assert summary.server_counts == {server: 5}
        assert summary.port_counts == {80: 5}
        assert summary.syn_counts == {client: 1}  # the SYN-ACK is not a SYN from the server
        by_dir = {(c.src_ip, c.dst_ip): c for c in summary.conversations}
        assert by_dir[(server, client)].syn == 0 and by_dir[(server, client)].syn_ack == 1
        assert not any("SYN without SYN-ACK" in str(d["summary"]) for d in summary.detections)


# --- TCP segment length / beacon ---------------------------------------------------


class TestTcpSegmentLength:
    def test_padding_is_not_data(self) -> None:
        from scapy.layers.inet import IP, TCP  # type: ignore
        from scapy.layers.l2 import Ether  # type: ignore

        syn = Ether(bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=445, flags="S")) + b"\x00" * 6)
        assert len(syn[TCP].payload) == 6  # scapy hangs the padding under TCP
        assert utils.tcp_segment_length(syn[TCP], syn[IP]) == 0

    def test_data_segment_length(self) -> None:
        from scapy.layers.inet import IP, TCP  # type: ignore
        from scapy.layers.l2 import Ether  # type: ignore
        from scapy.packet import Raw  # type: ignore

        seg = Ether(bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80) / Raw(load=b"GET / HTTP/1.1\r\n\r\n")))
        assert utils.tcp_segment_length(seg[TCP], seg[IP]) == 18
        assert utils.tcp_segment_length(seg[TCP], None) is None


class TestBeacon:
    def test_runs_on_fixture_and_memoizes(self) -> None:
        from pcapper.beacon import analyze_beacons

        from scapy.all import rdpcap  # type: ignore

        utils.clear_analysis_memo()
        summary = analyze_beacons(MIXED_PCAP, show_status=False)
        assert summary.total_packets == len(rdpcap(str(MIXED_PCAP)))
        assert summary.errors == []
        assert analyze_beacons(MIXED_PCAP, show_status=False) is summary


# --- IPs ------------------------------------------------------------------------


class TestIps:
    def test_mixed_fixture_counts_and_memo(self) -> None:
        from pcapper.ips import analyze_ips

        utils.clear_analysis_memo()
        summary = analyze_ips(MIXED_PCAP, show_status=False)
        assert summary.errors == []
        assert summary.protocol_counts["ARP"] == 3
        assert summary.protocol_counts["ICMP"] == 7 and summary.protocol_counts["ICMPv6"] == 2
        assert summary.protocol_counts["UDP"] == 5 and summary.protocol_counts["TCP"] > 0
        assert summary.ipv6_count == 2
        assert analyze_ips(MIXED_PCAP, show_status=False) is summary

    def test_host_address_helpers(self) -> None:
        from pcapper.ips import _is_internal_host_address, _is_unicast_host_address

        assert _is_unicast_host_address("10.0.0.5")
        assert not _is_unicast_host_address("10.0.0.255")
        assert not _is_unicast_host_address("224.0.0.251")
        assert not _is_unicast_host_address("169.254.1.1")
        assert _is_internal_host_address("192.168.1.20")
        assert not _is_internal_host_address("93.184.216.34")
        assert not _is_internal_host_address("not-an-ip")

    def test_intel_urls_are_percent_encoded(self, monkeypatch) -> None:
        from pcapper import ips as ips_mod

        seen: list[str] = []
        monkeypatch.setattr(ips_mod, "_fetch_json", lambda url, headers, timeout=5.0: seen.append(url) or None)
        ips_mod._virustotal_lookup("1.2.3.4/../users", "k")
        ips_mod._otx_lookup("1.2.3.4?x=1", "k")
        assert "/ip_addresses/1.2.3.4%2F..%2Fusers" in seen[0]
        assert "/IPv4/1.2.3.4%3Fx%3D1/general" in seen[1]


# --- ARP ------------------------------------------------------------------------


class TestArpFrameTrailer:
    """Bytes after the ARP body are Padding to scapy, never Raw; the trailer
    extraction used to look for Raw and therefore never found anything."""

    @staticmethod
    def _arp_pcap(tmp_path: Path, trailer: bytes) -> Path:
        from scapy.all import wrpcap  # type: ignore
        from scapy.layers.l2 import ARP, Ether  # type: ignore

        frame = bytes(
            Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
            / ARP(op=2, hwsrc="02:00:00:00:00:02", psrc="192.168.10.10",
                  hwdst="02:00:00:00:00:01", pdst="192.168.10.50")
        )
        pkt = Ether(frame + trailer)
        pkt.time = 1609459200.0
        target = tmp_path / "arp_trailer.pcap"
        wrpcap(str(target), [pkt])
        return target

    def test_zero_padding_yields_nothing(self, tmp_path) -> None:
        from pcapper.arp import analyze_arp

        summary = analyze_arp(self._arp_pcap(tmp_path, b"\x00" * 18), show_status=False)
        assert summary.arp_packets == 1
        assert not summary.plaintext_observed and not summary.files_discovered

    def test_printable_trailer_is_reported(self, tmp_path) -> None:
        from pcapper.arp import analyze_arp

        summary = analyze_arp(
            self._arp_pcap(tmp_path, b"\x00\x00" + b"C:\\loot\\secret-doc.pdf" + b"\x00" * 4),
            show_status=False,
        )
        assert any("secret-doc.pdf" in token for token in summary.plaintext_observed)
        assert summary.files_discovered == ["secret-doc.pdf"]


# --- rendering ---------------------------------------------------------------------


# --- CLI --------------------------------------------------------------------------


@pytest.mark.slow
class TestCliRejectsNonCapture:
    def test_pcap_extension_without_magic_exits_2(self, tmp_path) -> None:
        bogus = tmp_path / "evidence.pcap"
        bogus.write_bytes(b"\x1f\x8b\x08\x00" + b"\x00" * 64)
        proc = subprocess.run(
            [sys.executable, "-m", "pcapper", str(bogus), "--dns", "--quiet"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=dict(os.environ, NO_COLOR="1", PYTHONIOENCODING="utf-8"),
            cwd=REPO, timeout=300,
        )
        assert proc.returncode == 2, proc.stdout[-500:]
        assert "evidence.pcap is a damaged gzip file" in proc.stderr

    def test_decrypt_without_keylog_exits_2(self, pcap) -> None:
        proc = subprocess.run(
            [sys.executable, "-m", "pcapper", str(pcap("dns.pcap")), "--decrypt", "--quiet"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            env=dict(os.environ, NO_COLOR="1", PYTHONIOENCODING="utf-8"),
            cwd=REPO, timeout=300,
        )
        assert proc.returncode == 2, proc.stdout[-500:]
        assert "--decrypt needs keys" in proc.stderr
        assert "PCAPPER REPORT" not in proc.stdout
