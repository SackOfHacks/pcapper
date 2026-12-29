"""Regression tests for the remaining analyzers reviewed on the second day of
the 2026-09 production-readiness review (Windows/AD, remote access, OT and
the small IT views). Each test names the failure it pins.
"""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest

from pcapper import utils
from test_review_batches import T0, _tcp, _udp, _write

DATA = Path(__file__).parent / "data"


def _dns_query(src: str, dst: str):
    from scapy.layers.dns import DNS, DNSQR  # type: ignore
    from scapy.layers.inet import IP, UDP  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore

    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src=src, dst=dst) / UDP(sport=40000, dport=53) / DNS(id=1, rd=1, qd=DNSQR(qname="www.example.net"))


def _at(pkt, ts: float):
    pkt.time = ts
    return pkt


# --- remote administration ports on the wrong side ---------------------------------


@pytest.mark.parametrize(
    "module, func, port, count_field",
    [
        ("pcapper.rdp", "analyze_rdp", 3389, "rdp_packets"),
        ("pcapper.telnet", "analyze_telnet", 23, "telnet_packets"),
        ("pcapper.vnc", "analyze_vnc", 5900, "vnc_packets"),
    ],
)
def test_ephemeral_source_port_equal_to_a_service_port_is_not_that_service(tmp_path, module, func, port, count_field) -> None:
    """A flow from ephemeral port N to 443 was reported as service N with
    the roles inverted."""
    fn = getattr(importlib.import_module(module), func)
    pcap = _write(tmp_path, f"eph_{port}.pcap", [_tcp("192.168.10.50", "93.184.216.34", port, 443, b"\x16\x03\x01\x00\x10" + b"\x00" * 16)])
    summary = fn(pcap, show_status=False)
    assert getattr(summary, count_field) == 0
    assert not summary.server_counts


# --- telnet / remote-access padding --------------------------------------------------


class TestPaddingIsNotPayload:
    def test_telnet_keystroke_segment_has_no_pad_bytes(self, tmp_path) -> None:
        """Character-mode telnet sends one keystroke per segment, always in a
        padded minimum frame; the transcript carried five NULs per key."""
        from pcapper.telnet import analyze_telnet

        pcap = _write(tmp_path, "key.pcap", [
            _tcp("192.168.10.10", "192.168.10.50", 23, 51000, b"login: "), _tcp("192.168.10.50", "192.168.10.10", 51000, 23, b"b", pad=5),
        ])
        assert analyze_telnet(pcap, show_status=False).client_bytes == 1


# --- VPN -----------------------------------------------------------------------------


class TestVpn:
    def _ovpn_tcp(self, opcode: int, fill: bytes = b"\x00" * 12) -> bytes:
        body = bytes([(opcode << 3) & 0xF8]) + fill
        return len(body).to_bytes(2, "big") + body

    def _ovpn_control_tcp(
        self,
        opcode: int,
        packet_id: int,
        data: bytes = b"",
        *,
        session_id: bytes = b"\x11\x22\x33\x44\x55\x66\x77\x88",
        ack_ids: tuple[int, ...] = (),
        remote_session_id: bytes = b"\x88\x77\x66\x55\x44\x33\x22\x11",
    ) -> bytes:
        body = bytearray([(opcode << 3) & 0xF8])
        body.extend(session_id)
        body.append(len(ack_ids))
        for ack_id in ack_ids:
            body.extend(int(ack_id).to_bytes(4, "big"))
        if ack_ids:
            body.extend(remote_session_id)
        if opcode != 5:
            body.extend(int(packet_id).to_bytes(4, "big"))
            body.extend(data)
        return len(body).to_bytes(2, "big") + bytes(body)

    def test_large_http_response_is_not_openvpn(self) -> None:
        # "HT" reads as length 18516 and "T" as opcode 10 (HARD_RESET_CLIENT_V3),
        # so any HTTP response stream over ~18.5 KB used to classify as OpenVPN
        # and its file (e.g. a downloaded .exe) never reached HTTP extraction.
        from pcapper.files import _detect_app_protocol_from_stream
        from pcapper.openvpn import is_openvpn_tcp_control

        stream = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 30000\r\n"
            b"Content-Type: application/x-msdos-program\r\n\r\nMZ" + b"\x00" * 30000
        )
        assert not is_openvpn_tcp_control(stream)
        assert _detect_app_protocol_from_stream(stream, 80, 49261) == "HTTP"
        # Real control frames are still recognised.
        assert is_openvpn_tcp_control(self._ovpn_tcp(7))

    def test_window_spans_vpn_traffic_only(self, tmp_path) -> None:
        from pcapper.vpn import analyze_vpn

        pcap = _write(tmp_path, "vpn.pcap", [
            _at(_dns_query("192.168.10.50", "192.168.10.10"), T0),
            _at(_udp("192.168.10.50", "93.184.216.34", 50000, 1194, self._ovpn_control_tcp(7, 0)[2:]), T0 + 100),
            _at(_udp("93.184.216.34", "192.168.10.50", 1194, 50000, self._ovpn_control_tcp(8, 0, ack_ids=(0,), session_id=b"\x88\x77\x66\x55\x44\x33\x22\x11", remote_session_id=b"\x11\x22\x33\x44\x55\x66\x77\x88")[2:]), T0 + 101),
        ])
        summary = analyze_vpn(pcap, show_status=False)
        assert summary.vpn_packets == 2 and summary.service_counts == {"OpenVPN": 2}
        assert summary.first_seen == pytest.approx(T0 + 100)

    def test_binary_download_segment_is_not_openvpn(self, tmp_path) -> None:
        # A mid-stream segment of an HTTP download that happens to parse as a
        # length-prefixed control frame (00 0d 38 ...) must not relabel the
        # HTTP server as OpenVPN: only a direction's first payload, opening
        # with a HARD_RESET, identifies an OpenVPN session.
        from pcapper.services import analyze_services

        client, server = "192.168.10.50", "89.38.98.150"
        pcap = _write(tmp_path, "http_download.pcap", [
            _at(_tcp(client, server, 49410, 80, flags="S", seq=100), T0),
            _at(_tcp(server, client, 80, 49410, flags="SA", seq=500), T0 + 0.01),
            _at(_tcp(client, server, 49410, 80, flags="A", seq=101), T0 + 0.02),
            _at(_tcp(client, server, 49410, 80, b"GET /x.exe HTTP/1.1\r\nHost: a\r\n\r\n", seq=101), T0 + 0.03),
            _at(_tcp(server, client, 80, 49410, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ", seq=501), T0 + 0.04),
            _at(_tcp(server, client, 80, 49410, self._ovpn_tcp(7), seq=600), T0 + 0.05),
        ])
        services = analyze_services(pcap, show_status=False)
        assert [a.service_name for a in services.assets if a.port == 80] == ["HTTP"]

    def test_openvpn_over_tcp_443_is_not_reported_as_https(self, tmp_path) -> None:
        from pcapper.analyzer import analyze_pcap
        from pcapper.beacon import analyze_beacons
        from pcapper.services import analyze_services
        from pcapper.vpn import analyze_vpn

        client, server = "192.168.10.50", "54.209.141.127"
        pcap = _write(tmp_path, "openvpn_443.pcap", [
            _at(_tcp(client, server, 54636, 443, flags="S", seq=100), T0),
            _at(_tcp(server, client, 443, 54636, flags="SA", seq=500), T0 + 0.01),
            _at(_tcp(client, server, 54636, 443, flags="A", seq=101), T0 + 0.02),
            _at(_tcp(client, server, 54636, 443, self._ovpn_control_tcp(7, 0), seq=101), T0 + 0.03),
            _at(_tcp(server, client, 443, 54636, self._ovpn_control_tcp(8, 0, ack_ids=(0,), session_id=b"\x88\x77\x66\x55\x44\x33\x22\x11", remote_session_id=b"\x11\x22\x33\x44\x55\x66\x77\x88"), seq=501), T0 + 0.04),
            _at(_tcp(client, server, 54636, 443, self._ovpn_control_tcp(5, 0, ack_ids=(0,)), seq=117), T0 + 0.05),
            _at(_tcp(server, client, 443, 54636, self._ovpn_control_tcp(4, 1, b"hello", session_id=b"\x88\x77\x66\x55\x44\x33\x22\x11"), seq=529), T0 + 0.06),
        ])

        (asset,) = analyze_services(pcap, show_status=False).assets
        assert (asset.ip, asset.port, asset.service_name) == (server, 443, "OpenVPN")

        vpn = analyze_vpn(pcap, show_status=False)
        assert vpn.service_counts == {"OpenVPN": 4}
        assert [(tunnel.client, tunnel.server) for tunnel in vpn.tunnels] == [(client, server)]

        base = analyze_pcap(pcap, show_status=False)
        assert base.protocol_counts["OpenVPN"] == 7  # the handshake is part of the connection
        assert "HTTPS" not in base.protocol_counts

        assert not analyze_beacons(pcap, show_status=False).beacons

    def test_openvpn_control_channel_certs_surface_in_certificates_and_files(self, tmp_path) -> None:
        from make_fixtures import _certificate_record, _fixture_certificate

        from pcapper.certificates import analyze_certificates
        from pcapper.files import analyze_files

        client, server = "192.168.10.50", "54.209.141.127"
        pcap = _write(tmp_path, "openvpn_cert_443.pcap", [
            _at(_tcp(client, server, 54636, 443, self._ovpn_control_tcp(7, 0), seq=100), T0),
            _at(
                _tcp(
                    server,
                    client,
                    443,
                    54636,
                    self._ovpn_control_tcp(8, 0, ack_ids=(0,), session_id=b"\x88\x77\x66\x55\x44\x33\x22\x11", remote_session_id=b"\x11\x22\x33\x44\x55\x66\x77\x88"),
                    seq=500,
                ),
                T0 + 0.01,
            ),
            _at(
                _tcp(
                    server,
                    client,
                    443,
                    54636,
                    self._ovpn_control_tcp(
                        4, 1, _certificate_record(_fixture_certificate()), session_id=b"\x88\x77\x66\x55\x44\x33\x22\x11",
                    ),
                    seq=528,
                ),
                T0 + 0.02,
            ),
        ])

        certs = analyze_certificates(pcap, show_status=False)
        (cert,) = certs.artifacts
        assert cert.src_ip == server
        assert cert.dst_ip == client
        assert cert.transport == "OpenVPN"
        assert "shop.example.net" in cert.subject

        files = analyze_files(pcap, show_status=False)
        ovpn_certs = [
            artifact
            for artifact in files.artifacts
            if artifact.protocol == "OpenVPN" and artifact.file_type == "X509"
        ]
        assert len(ovpn_certs) == 1
        assert ovpn_certs[0].src_ip == server
        assert ovpn_certs[0].dst_ip == client
        assert "VPN server certificate" in (ovpn_certs[0].note or "")
        assert any(
            item.get("summary") == "OpenVPN control-channel certificate observed"
            for item in files.detections
        )


# --- SSDP / NetBIOS / GOOSE windows ---------------------------------------------------


class TestProtocolWindows:
    def test_ssdp_window(self, tmp_path) -> None:
        from pcapper.ssdp import analyze_ssdp

        notify = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nUSN: uuid:1\r\n\r\n"
        pcap = _write(tmp_path, "ssdp_w.pcap", [
            _at(_dns_query("192.168.10.50", "192.168.10.10"), T0),
            _at(_udp("192.168.10.20", "239.255.255.250", 49152, 1900, notify), T0 + 50),
        ])
        summary = analyze_ssdp(pcap, show_status=False)
        assert summary.ssdp_packets == 1 and summary.first_seen == pytest.approx(T0 + 50)

    def test_goose_window(self, tmp_path) -> None:
        from scapy.layers.l2 import Ether  # type: ignore
        from scapy.packet import Raw  # type: ignore

        from pcapper.goose import analyze_goose

        goose = Ether(src="02:00:00:00:00:10", dst="01:0c:cd:01:00:01", type=0x88B8) / Raw(load=b"\x00\x01\x00\x30" + b"\x00" * 44)
        pcap = _write(tmp_path, "goose_w.pcap", [_at(_dns_query("192.168.10.50", "192.168.10.10"), T0), _at(goose, T0 + 10)])
        summary = analyze_goose(pcap, show_status=False)
        assert summary.goose_packets == 1 and summary.first_seen == pytest.approx(T0 + 10)


# --- IEC 60870-5-101/103 --------------------------------------------------------------


def _ft12(control: int) -> bytes:
    user = bytes([control, 0x01, 0x2D, 0x01, 0x06, 0x00, 0x01, 0x00, 0x05])  # C A TYPE VSQ COT CA IOA
    return b"\x68\x09\x09\x68" + user + bytes([sum(user) & 0xFF]) + b"\x16"


class TestIecRoles:
    def test_outstation_reply_does_not_become_a_master(self, tmp_path) -> None:
        """The sender of every frame was the "client"; the PRM bit says which
        end is the primary station."""
        from pcapper.iec101_103 import analyze_iec101_103

        master, outstation = "192.168.10.50", "192.168.10.60"
        pcap = _write(tmp_path, "iec.pcap", [
            _tcp(master, outstation, 51000, 2404, _ft12(0x73)),      # PRM=1
            _tcp(outstation, master, 2404, 51000, _ft12(0x08)),      # PRM=0
        ])
        summary = analyze_iec101_103(pcap, show_status=False)
        assert summary.protocol_packets == 2
        assert (list(summary.client_ips), list(summary.server_ips)) == ([master], [outstation])


# --- Modbus / AIM ephemeral ports -----------------------------------------------------


class TestEphemeralOtPorts:
    def test_modbus_port_on_the_source_side_only(self, tmp_path) -> None:
        from pcapper.modbus import analyze_modbus

        pcap = _write(tmp_path, "mb.pcap", [
            _tcp("192.168.10.50", "93.184.216.34", 502, 80, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            _tcp("192.168.10.50", "192.168.10.20", 50000, 502, b"\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x0a"),
        ])
        summary = analyze_modbus(pcap, show_status=False)
        assert summary.modbus_packets == 1

    def test_aim_port_on_the_source_side_only(self, tmp_path) -> None:
        from pcapper.aim import analyze_aim

        pcap = _write(tmp_path, "aim.pcap", [_tcp("192.168.10.50", "93.184.216.34", 5190, 443, b"\x16\x03\x01")])
        assert analyze_aim(pcap, show_status=False).sessions == []


# --- DNS question helper --------------------------------------------------------------


# --- memoization and the packet view across every migrated analyzer --------------------


@pytest.mark.parametrize(
    "module, func, args",
    [
        ("pcapper.ldap", "analyze_ldap", ()),
        ("pcapper.ntlm", "analyze_ntlm", ()),
        ("pcapper.rpc", "analyze_rpc", ()),
        ("pcapper.winrm", "analyze_winrm", ()),
        ("pcapper.wmic", "analyze_wmic", ()),
        ("pcapper.powershell", "analyze_powershell", ()),
        ("pcapper.rdp", "analyze_rdp", ()),
        ("pcapper.telnet", "analyze_telnet", ()),
        ("pcapper.vnc", "analyze_vnc", ()),
        ("pcapper.teamviewer", "analyze_teamviewer", ()),
        ("pcapper.vpn", "analyze_vpn", ()),
        ("pcapper.remote_access", "analyze_remote_access", ()),
        ("pcapper.nfs", "analyze_nfs", ()),
        ("pcapper.syslog", "analyze_syslog", ()),
        ("pcapper.ssdp", "analyze_ssdp", ()),
        ("pcapper.netbios", "analyze_netbios", ()),
        ("pcapper.services", "analyze_services", ()),
        ("pcapper.protocols", "analyze_protocols", ()),
        ("pcapper.goose", "analyze_goose", ()),
        ("pcapper.sv", "analyze_sv", ()),
        ("pcapper.lldp_dcp", "analyze_lldp_dcp", ()),
        ("pcapper.ptp", "analyze_ptp", ()),
        ("pcapper.opc_classic", "analyze_opc_classic", ()),
        ("pcapper.iec101_103", "analyze_iec101_103", ()),
        ("pcapper.safety", "analyze_safety", ()),
        ("pcapper.synchrophasor", "analyze_synchrophasor", ()),
        ("pcapper.strings", "analyze_strings", ()),
        ("pcapper.search", "analyze_search", ("example",)),
        ("pcapper.qos", "analyze_qos", ()),
        ("pcapper.aim", "analyze_aim", ()),
        ("pcapper.ctf", "analyze_ctf", ()),
        ("pcapper.voip", "analyze_voip", ()),
        ("pcapper.obfuscation", "analyze_obfuscation", ()),
        ("pcapper.routing", "analyze_routing", ()),
        ("pcapper.wlan", "analyze_wlan", ()),
        ("pcapper.modbus", "analyze_modbus", ()),
        ("pcapper.dnp3", "analyze_dnp3", ()),
        ("pcapper.enip", "analyze_enip", ()),
        ("pcapper.cip", "analyze_cip", ()),
        ("pcapper.timeline", "analyze_timeline", ("192.168.10.50",)),
    ],
)
def test_migrated_analyzer_memoizes_and_honours_the_packet_view(module, func, args) -> None:
    from scapy.all import rdpcap  # type: ignore

    from pcapper.pcap_cache import load_capture_meta

    fn = getattr(importlib.import_module(module), func)
    path = DATA / "mixed.pcap"
    utils.clear_analysis_memo()
    first = fn(path, *args, show_status=False)
    assert fn(path, *args, show_status=False) is first
    packets = list(rdpcap(str(path)))
    view = fn(path, *args, show_status=False, packets=packets, meta=load_capture_meta(path))
    assert view == first


# --- routing -------------------------------------------------------------------------


class TestRouting:
    def test_window_spans_routing_traffic_only(self, tmp_path) -> None:
        from scapy.layers.inet import IP  # type: ignore
        from scapy.layers.l2 import Ether  # type: ignore
        from scapy.packet import Raw  # type: ignore

        from pcapper.routing import analyze_routing

        hello = b"\x02\x01\x00\x2c" + bytes([10, 0, 0, 1]) + b"\x00" * 4 + b"\x00" * 2 + b"\x00\x00" + b"\x00" * 8 + b"\x00" * 20
        ospf = Ether(src="02:00:00:00:00:01", dst="01:00:5e:00:00:05") / IP(src="10.0.0.1", dst="224.0.0.5", proto=89) / Raw(load=hello)
        pcap = _write(tmp_path, "ospf.pcap", [_at(_dns_query("192.168.10.50", "192.168.10.10"), T0), _at(ospf, T0 + 10)])
        summary = analyze_routing(pcap, show_status=False)
        assert summary.message_count == 1
        assert summary.first_seen == pytest.approx(T0 + 10)

    def test_bgp_port_on_the_source_side_only(self, tmp_path) -> None:
        from pcapper.routing import analyze_routing

        marker = b"\xff" * 16 + b"\x00\x13\x04"  # BGP KEEPALIVE
        pcap = _write(tmp_path, "bgp.pcap", [
            _tcp("10.0.0.1", "93.184.216.34", 179, 443, b"\x16\x03\x01"),
            _tcp("10.0.0.1", "10.0.0.2", 50000, 179, marker),
        ])
        summary = analyze_routing(pcap, show_status=False)
        assert summary.message_count == 1
        assert summary.protocols == {"BGP": 1}


# --- HTTP file recovery / byte formatting ------------------------------------------


class TestHttpRecoveryTruncation:
    def test_body_shorter_than_content_length_is_labelled(self, tmp_path) -> None:
        """A response whose stream ended before its declared Content-Length was
        recorded as a complete artifact with an authoritative hash and no note."""
        from pcapper.files import _parse_http_stream

        pdf = b"%PDF-1.4\n" + b"x" * 500 + b"\n%%EOF\n"
        full = b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: %d\r\n\r\n" % len(pdf) + pdf
        cut = b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: 5000\r\n\r\n" + pdf
        ok = _parse_http_stream(full)[0]
        assert ok["truncated"] is False and ok["body"] == pdf
        short = _parse_http_stream(cut)[0]
        assert short["truncated"] is True and short["declared_length"] == 5000 and short["body"] == pdf

    def test_note_names_the_shortfall(self) -> None:
        from pcapper.files import _http_body_note

        assert _http_body_note({"truncated": False}, b"abc") == "HTTP Response Body"
        assert _http_body_note({"truncated": True, "declared_length": 5000}, b"x" * 1552) == (
            "HTTP Response Body (TRUNCATED: 1,552 of 5,000 bytes)"
        )


class TestByteFormatting:
    def test_small_sizes_are_no_longer_zero_megabytes(self) -> None:
        """Every artifact, conversation and capture under ~5 KB printed as 0.00 MB."""
        assert utils.format_bytes_as_mb(0) == "0 B"
        assert utils.format_bytes_as_mb(900) == "900 B"
        assert utils.format_bytes_as_mb(1552) == "1.52 KB"
        assert utils.format_bytes_as_mb(5 * 1024 * 1024) == "5.00 MB"
        assert utils.format_bytes_as_mb(3 * 1024 ** 3) == "3.00 GB"
        assert utils.format_bytes_as_mb(None) == "0 B"  # type: ignore[arg-type]
