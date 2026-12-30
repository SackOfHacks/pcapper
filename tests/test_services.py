"""--services: only what answered is a service, it is named by what it speaks,
and a finding needs an answer to the internet, a database that let somebody in,
or software whose version alone proves that it is old or flawed."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp, udp

from pcapper.reporting import render_services_summary, set_verbose_output
from pcapper.services import analyze_services, merge_services_summaries, spoken

GUEST, GUEST2, OUTSIDE = "8.8.4.4", "9.9.9.9", "1.1.1.1"
SSH_HELLO = b"SSH-2.0-OpenSSH_8.9p1\r\n"
_VIEW_2010 = 1_280_000_000.0


def _services(folder: Path, *talks: list, name: str = "talk.pcap", **how):
    return analyze_services(save(folder, *talks, name=name), show_status=False, **how)


def _found(summary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"]) for item in summary.detections if "src" in item]


def _web(server: str, **how) -> list:
    return tcp(80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", f"HTTP/1.1 200 OK\r\nServer: {server}\r\n\r\nhello".encode())], **how)


# ---- what is a service ----


def test_only_what_answers_is_a_service(tmp_path) -> None:
    unanswered = tcp(23, [], sport=40_001)[:1]
    asked = udp(161, [("c", b"0\x03\x02\x01\x00")])
    summary = _services(tmp_path, tcp(22, [("d", SSH_HELLO), ("c", SSH_HELLO)]), unanswered, asked)
    asset, = summary.assets
    assert (asset.ip, asset.port, asset.protocol, asset.service_name, asset.software) == (DEVICE, 22, "TCP", "SSH", "OpenSSH_8.9p1")
    assert (asset.packets, asset.connections, asset.clients, asset.discovery_method) == (5, 1, {CLIENT}, "handshake")
    assert (asset.first_seen, asset.last_seen) == (T0, T0 + 4)
    assert summary.detections == []
    assert "services that answered" in render_services_summary(_services(tmp_path, unanswered, name="none.pcap"))


def test_a_connection_that_was_open_before_shows_its_server(tmp_path) -> None:
    """Its first packet is the server's, from a port nobody knows; a later
    connection shows who listens."""
    before = tcp(5555, [("d", b"more"), ("c", b"yes")], opened=False, sport=6666)
    later = tcp(5555, [("c", b"hello"), ("d", b"welcome")], at=T0 + 60, sport=40_100)
    asset, = _services(tmp_path, before, later).assets
    assert (asset.ip, asset.port, asset.connections, asset.packets) == (DEVICE, 5555, 2, 7)
    assert asset.service_name == "TCP/5555"


def test_the_requests_a_service_left_unanswered_count_too(tmp_path) -> None:
    question = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01"
    answer = question[:2] + b"\x81\x80" + question[4:]
    asset, = _services(tmp_path, udp(53, [("c", question), ("d", answer)]), udp(53, [("c", question)], sport=40_002, at=T0 + 9)).assets
    assert (asset.packets, asset.connections, asset.discovery_method) == (3, 1, "answer")


def test_many_talks_are_summed_up_and_none_is_lost(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PCAPPER_MAX_SERVICE_TALKS", "1000")
    talks = [udp(161, [("c", b"ask"), ("d", b"say")], sport=50_000 + n, at=T0 + n) for n in range(1200)]
    asset, = _services(tmp_path, *talks).assets
    assert (asset.connections, asset.packets, asset.first_seen, asset.last_seen) == (1200, 2400, T0, T0 + 1200)


def test_one_host_only(tmp_path) -> None:
    talks = [tcp(22, [("d", SSH_HELLO)]), tcp(22, [("d", SSH_HELLO)], client=OTHER, device="10.0.0.7")]
    assert [asset.ip for asset in _services(tmp_path, *talks).assets] == ["10.0.0.7", DEVICE]
    assert [asset.ip for asset in _services(tmp_path, *talks, filter_ip=OTHER).assets] == ["10.0.0.7"]


# ---- what it speaks ----

_MYSQL = b"\x4a\0\0\0\x0a8.0.36\0" + bytes(60)
_MARIA = b"\x4a\0\0\0\x0a5.5.5-10.11.6-MariaDB\0" + bytes(60)
_SQL_SERVER = b"\x04\x01\0\x19\0\0\x01\0" + b"\0\0\x06\0\x06\xff" + b"\x0f\0\x07\xd0\0\0" + bytes(5)
_POSTGRES = b"R\0\0\0\x08\0\0\0\0S\0\0\0\x19server_version\x0016.2\0"


@pytest.mark.parametrize("data, port, told", [
    (SSH_HELLO, 8022, ("SSH", "OpenSSH_8.9p1")),
    (b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nX-Powered-By: PHP/8.2.1\r\n\r\nServer: in the page", 9000, ("HTTP", "nginx/1.24.0, PHP/8.2.1")),
    (b"220 mail.example ESMTP Postfix\r\n", 2525, ("SMTP", "mail.example ESMTP Postfix")),
    (b"220 (vsFTPd 3.0.5)\r\n", 990, ("FTP", "(vsFTPd 3.0.5)")),
    (b"220 ready\r\n", 7000, ("", "ready")),
    (b"+OK Dovecot ready.\r\n", 110, ("POP3", "Dovecot ready.")),
    (b"* OK [CAPABILITY IMAP4rev1 IDLE] Dovecot ready.\r\n", 143, ("IMAP", "Dovecot ready.")),
    (_MYSQL, 3307, ("MySQL", "8.0.36")),
    (_MARIA, 3306, ("MariaDB", "10.11.6-MariaDB")),
    (_SQL_SERVER, 1433, ("MSSQL", "SQL Server 15.0.2000")),
    (_POSTGRES, 5432, ("PostgreSQL", "PostgreSQL 16.2")),
    (b"$30\r\n# Server\r\nredis_version:7.2.4\r\n\r\n", 6379, ("Redis", "Redis 7.2.4")),
    (b"VERSION 1.6.21\r\n", 11211, ("Memcached", "Memcached 1.6.21")),
    (b"RFB 003.008\n", 5901, ("VNC", "RFB 003.008")),
    (b"\xff\xfd\x18\xff\xfd\x20", 2323, ("Telnet", "")),
    (b"\0\0\0\x40\xfeSMB" + bytes(60), 445, ("SMB", "")),
    (b"\x16\x03\x03\0\x50" + bytes(80), 8443, ("TLS", "")),
    (b"Keep out!\r\nSSH-2.0-OpenSSH_8.9p1\r\n", 22, ("SSH", "OpenSSH_8.9p1")),
    (b"http/1.1 200 ok\r\nserver: tiny\r\n\r\n", 80, ("HTTP", "tiny")),
    (b"<HTML><HEAD></HEAD></HTML>", 80, ("HTTP", "")),
    (b"*\x01\x2c\x71\0\x04\0\0\0\x01", 443, ("AIM", "")),
    (b"\0\x01\x02\x03", 4444, ("", "")),
    (b"", 80, ("", "")),
])
def test_what_a_server_says_about_itself(data: bytes, port: int, told: tuple[str, str]) -> None:
    assert spoken(data, port) == told


@pytest.mark.parametrize("port, said, name", [
    (443, b"\x16\x03\x03\0\x50" + bytes(80), "HTTPS"),  # what the port adds to TLS
    (4444, b"\x16\x03\x03\0\x50" + bytes(80), "TLS"),
    (443, SSH_HELLO, "SSH"),  # what is spoken wins over the port
    (8080, b"HTTP/1.1 200 OK\r\n\r\n", "HTTP"),
    (5432, b"E\0\0\0\x20SFATAL\0", "PostgreSQL"),  # nothing known: the port's name
    (80, b"\x43\xd5\xb7\x87\x01", "not HTTP"),  # ... unless its servers never begin so
    (5900, b"\x17\x03\x01\0\x20" + bytes(32), "TLS"),
    (3390, b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\x0f\x08\0\x02\0\0\0", "RDP"),
    (50051, b"\0\0\x06\x04\0\0\0\0\0\0\x03\0\0\0\x64", "HTTP"),  # HTTP/2
])
def test_the_name_of_a_service(tmp_path, port: int, said: bytes, name: str) -> None:
    asset, = _services(tmp_path, tcp(port, [("c", b"hello"), ("d", said)])).assets
    assert asset.service_name == name


def test_a_beginning_that_is_not_in_the_capture_disproves_nothing(tmp_path) -> None:
    talk = tcp(80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n"), ("d", b"later in the page")])
    asset, = _services(tmp_path, [packet for number, packet in enumerate(talk) if number != 4]).assets
    assert asset.service_name == "HTTP"
    cut = tcp(80, [("d", b"later in the page")], opened=False)
    assert _services(tmp_path, cut, name="cut.pcap").assets[0].service_name == "HTTP"


def test_a_proxy_is_one_that_relayed_a_request(tmp_path) -> None:
    relayed = tcp(3129, [("c", b"CONNECT www.example:443 HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 200 Connection established\r\n\r\n")])
    plain = tcp(3129, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 400 Bad Request\r\n\r\n")], sport=40_001, at=T0 + 60)
    asset, = _services(tmp_path, relayed, plain).assets
    assert asset.service_name == "HTTP proxy"
    refused = tcp(8080, [("c", b"CONNECT www.example:443 HTTP/1.1\r\n\r\n"), ("d", b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")])
    assert _services(tmp_path, refused, name="refused.pcap").assets[0].service_name == "HTTP"


# ---- open to the internet ----


def test_administration_open_to_the_internet(tmp_path) -> None:
    """Only the public clients count, and the time is theirs."""
    inside = [tcp(22, [("d", SSH_HELLO)], sport=41_000 + n, at=T0 + n) for n in range(5)]
    guests = [tcp(22, [("d", SSH_HELLO)], client=ip, sport=42_000 + n, at=T0 + 100 + 10 * n) for n, ip in enumerate((GUEST, GUEST, GUEST2))]
    summary = _services(tmp_path, *inside, *guests)
    item, = summary.detections
    assert (item["severity"], item["summary"], item["dst"], item["ts"], item.get("from")) == ("warning", "SSH answers the internet", DEVICE,
                                                                                              T0 + 100, None)
    assert item["details"] == f"port 22 took 3 connections from 2 public addresses: {GUEST}, {GUEST2}"
    assert item["top_sources"] == [(GUEST, 2), (GUEST2, 1)]
    assert "Open to the internet" in render_services_summary(summary)


def test_reports_that_tell_it_themselves_are_named(tmp_path) -> None:
    snmp = udp(161, [("c", b"0\x03\x02\x01\x00"), ("d", b"0\x03\x02\x01\x00")], client=GUEST)
    item, = _services(tmp_path, snmp).detections
    assert (item["summary"], item["from"], item["details"]) == ("SNMP answers the internet", "SNMP",
                                                                f"UDP port 161 answered 1 public address: {GUEST}")


def test_a_web_server_on_the_internet_is_no_finding(tmp_path) -> None:
    summary = _services(tmp_path, _web("nginx/1.24.0", client=GUEST), tcp(22, [("d", SSH_HELLO)], client=GUEST, device=OUTSIDE),
                        tcp(22, [("d", SSH_HELLO)], device=OUTSIDE, sport=40_009, at=T0 + 50))
    assert summary.detections == []
    text = render_services_summary(summary)
    assert "Open to the internet" in text and "Used on the internet" in text


# ---- databases ----


def test_a_database_that_lets_anybody_in(tmp_path) -> None:
    talk = [("c", b"*1\r\n$4\r\nINFO\r\n"), ("d", b"$30\r\n# Server\r\nredis_version:7.2.4\r\n\r\n")]
    assert _found(_services(tmp_path, tcp(6379, talk))) == [("warning", "Database without a password", CLIENT, DEVICE)]
    summary = _services(tmp_path, tcp(6379, talk, client=GUEST), name="open.pcap")
    assert _found(summary) == [("high", "Redis answers the internet", GUEST, DEVICE)]
    assert "answered a command of a client that had shown none" in summary.detections[0]["details"]


def test_a_database_that_asks_for_a_password_is_closed(tmp_path) -> None:
    refused = tcp(6379, [("c", b"*1\r\n$4\r\nINFO\r\n"), ("d", b"-NOAUTH Authentication required.\r\n")])
    logged_on = tcp(6379, [("c", b"*2\r\n$4\r\nAUTH\r\n$7\r\nmade-up\r\n*1\r\n$4\r\nINFO\r\n"), ("d", b"+OK\r\n$30\r\nredis_version:7.2.4\r\n\r\n")],
                    sport=40_003, at=T0 + 9)
    summary = _services(tmp_path, refused, logged_on)
    assert summary.detections == []
    assert summary.assets[0].service_name == "Redis"


# ---- software ----


@pytest.mark.parametrize("server, at, title", [
    ("Apache/2.2.15", T0, "Outdated server software"),
    ("Apache/2.2.15", _VIEW_2010, ""),  # still mended when it was captured
    ("Apache/2.2.15 (CentOS)", T0, ""),  # its distributor mends it under the old number
    ("Apache/2.4.41", T0, ""),
    ("Apache/2.4.49", T0, "Vulnerable server software"),
    ("Microsoft-IIS/7.5", T0, "Outdated server software"),
    ("Microsoft-IIS/10.0", T0, ""),
])
def test_old_and_flawed_software(tmp_path, server: str, at: float, title: str) -> None:
    found = _services(tmp_path, _web(server, at=at)).detections
    assert [item["summary"] for item in found] == ([title] if title else [])


def test_the_software_of_others_is_their_business(tmp_path) -> None:
    assert _services(tmp_path, _web("Apache/2.2.15", device=OUTSIDE)).detections == []


def test_an_old_database_with_the_day_of_its_last_correction(tmp_path) -> None:
    item, = _services(tmp_path, tcp(3306, [("d", b"\x4a\0\0\0\x0a5.1.67-log\0" + bytes(60))])).detections
    assert (item["severity"], item["details"]) == ("low", "MySQL 5.1 on port 3306 got its last correction on 2013-12-31 (it says 5.1.67-log)")


# ---- several captures, and the report ----


def test_captures_add_up(tmp_path) -> None:
    one = _services(tmp_path, tcp(22, [("d", SSH_HELLO)]), name="one.pcap")
    two = _services(tmp_path, tcp(22, [("d", b"SSH-2.0-OpenSSH_9.6\r\n")], client=GUEST, at=T0 + 500), name="two.pcap")
    merged = merge_services_summaries([one, two])
    asset, = merged.assets
    assert (asset.packets, asset.connections, asset.clients, asset.guests) == (8, 2, {CLIENT, GUEST}, {GUEST: 1})
    assert (asset.first_seen, asset.last_seen, asset.guests_since) == (T0, T0 + 503, T0 + 500)
    assert sorted(asset.banners) == ["OpenSSH_8.9p1", "OpenSSH_9.6"]
    assert [item["summary"] for item in merged.detections] == ["SSH answers the internet"]
    assert one.assets[0].clients == {CLIENT}  # the parts stay as they were


def test_unnamed_ports_of_a_host_share_a_row(tmp_path) -> None:
    talks = [tcp(50_000 + n, [("c", b"\1"), ("d", struct.pack(">I", n))], sport=30_000 + n, at=T0 + 10 * n) for n in range(8)]
    summary = _services(tmp_path, *talks)
    assert "50000 +7" in render_services_summary(summary)
    set_verbose_output(True)
    try:
        text = render_services_summary(summary)
    finally:
        set_verbose_output(False)
    assert "50007" in text and "handshake" in text


# ---- what is made up of calls of RPC ----


def test_wmi_on_the_port_that_the_endpoint_mapper_gave(tmp_path) -> None:
    """No port says so: a process answers all its callers on the same one. The
    calls tell, to --services as to --protocols."""
    import rpc_talk as rpc

    from pcapper.protocols import analyze_protocols
    from pcapper.reporting import render_protocols_summary
    from pcapper.reporting.protocols import shown_by

    wmi = rpc.Rpc(rpc.IWBEM, account="ann").call(6, bytes(60)).tcp(port=51_382)
    other = rpc.Rpc("12345778-1234-abcd-ef00-0123456789ab").call(0, bytes(20)).tcp(port=49_700, sport=40_500)
    path = save(tmp_path, wmi, other)
    named = {asset.port: asset.service_name for asset in analyze_services(path, show_status=False).assets}
    assert named == {51_382: "WMI", 49_700: "RPC"}
    summary = analyze_protocols(path, show_status=False)
    assert {(talk.protocol, talk.server_ports == {51_382}) for talk in summary.conversations} == {("WMI", True), ("RPC", False)}
    text = render_protocols_summary(summary)
    assert shown_by("WMI") == "--wmi" and "--wmi" in text and "--rpc" in text


def test_every_report_that_a_protocol_points_to_exists() -> None:
    from pcapper.cli import _builtin_flag_map
    from pcapper.reporting.protocols import _SHOWN_BY

    assert not {flag for flag in _SHOWN_BY.values() if flag not in _builtin_flag_map()}


def test_the_next_steps_begin_with_the_most_frequent_protocol(tmp_path) -> None:
    from pcapper.protocols import analyze_protocols
    from pcapper.reporting import render_protocols_summary

    talks = [udp(port, [("c", b"x" * 9)] * many, sport=40_000 + port, at=T0 + port) for port, many in ((161, 9), (53, 5), (123, 3), (162, 1))]
    text = render_protocols_summary(analyze_protocols(save(tmp_path, *talks, tcp(8000, [], sport=39_000)), show_status=False))
    steps = [line.split()[2] for line in text.partition("Next ")[2].splitlines() if "traffic holds" in line]
    assert steps == ["--snmp", "--dns", "--ntp"]  # traps are shown by --snmp, too, and a handshake alone holds nothing
