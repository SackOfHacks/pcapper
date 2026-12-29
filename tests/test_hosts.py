"""The host inventory (kept by --baseline, compared by --correlate): one row for
each address that sent something, with its names, MAC addresses, system and what
shows that, role and services."""

from __future__ import annotations

from pathlib import Path

import pytest
from auth_talk import as_rep, as_req, bind, bound
from ot_talk import CLIENT, CLIENT_MAC, DEVICE, DEVICE_MAC, OTHER, T0, save, tcp, udp
from scapy.all import ARP, IP, TCP, UDP, Ether, Raw

from pcapper.hosts import UNKNOWN, _fingerprint_os_hint, _normalize_mac, analyze_hosts, merge_hosts_summaries

OUTSIDE, ROUTER_MAC = "93.184.216.34", "02:00:00:00:00:fe"
WINDOWS = [("MSS", 1460), ("NOP", None), ("WScale", 8), ("NOP", None), ("NOP", None), ("SAckOK", b"")]
LINUX = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]


def _hosts(folder: Path, *talks: list, name: str = "talk.pcap"):
    return analyze_hosts(save(folder, *talks, name=name), show_status=False)


def _row(summary, ip: str):
    row, = [host for host in summary.hosts if host.ip == ip]
    return row


def _syn(src: str, dst: str, *, ttl: int, options: list, window: int = 64_240, at: float = 0.0, mac: str = CLIENT_MAC, to: str = DEVICE_MAC) -> list:
    packet = Ether(src=mac, dst=to) / IP(src=src, dst=dst, ttl=ttl) / TCP(sport=40_000, dport=445, flags="S", window=window, options=options)
    packet.time = T0 + at
    return [packet]


# ---- who is a host ----


def test_only_those_that_sent_something(tmp_path) -> None:
    asked_in_vain = udp(161, [("c", b"0\x03\x02\x01\x00")], device="10.0.0.99")
    summary = _hosts(tmp_path, tcp(22, [("d", b"SSH-2.0-OpenSSH_8.9p1\r\n")]), asked_in_vain)
    assert ({host.ip for host in summary.hosts}, summary.silent_count) == ({CLIENT, DEVICE}, 1)
    server = _row(summary, DEVICE)
    assert [(port.port, port.protocol, port.service, port.software) for port in server.open_ports] == [(22, "TCP", "SSH", "OpenSSH_8.9p1")]
    assert (server.packets_sent, server.packets_recv, server.first_seen) == (2, 2, T0)


def test_the_mac_address_of_a_router_is_not_that_of_the_internet(tmp_path) -> None:
    outside = [f for n in range(3) for f in _syn(CLIENT, f"93.184.216.{34 + n}", ttl=64, options=LINUX, at=n, to=ROUTER_MAC)]
    back = Ether(src=ROUTER_MAC, dst=CLIENT_MAC) / IP(src=OUTSIDE, dst=CLIENT) / TCP(sport=445, dport=40_000, flags="SA")
    back.time = T0 + 5
    arp = Ether(src=ROUTER_MAC, dst=CLIENT_MAC) / ARP(op=2, hwsrc=ROUTER_MAC, psrc="10.0.0.1", hwdst=CLIENT_MAC, pdst=CLIENT)
    arp.time = T0 + 6
    summary = _hosts(tmp_path, outside, [back, arp])
    assert _row(summary, CLIENT).mac_addresses == [CLIENT_MAC]
    assert _row(summary, "10.0.0.1").mac_addresses == [ROUTER_MAC]  # it told so itself
    assert _row(summary, OUTSIDE).mac_addresses == []


@pytest.mark.parametrize("text, mac", [("02:00:00:00:00:05", "02:00:00:00:00:05"), ("FF:FF:FF:FF:FF:FF", None), ("01:00:5e:00:00:fb", None),
                                       ("00:00:00:00:00:00", None)])
def test_group_addresses_are_nobodys(text: str, mac) -> None:
    assert _normalize_mac(text) == mac


# ---- which system, and why ----


@pytest.mark.parametrize("ttl, scale, stamps, system", [
    (128, 8, False, "Windows"), (64, 7, True, "Linux/Unix"), (64, 6, True, "macOS"), (255, None, False, "Network/Appliance"),
    (32, None, False, "Embedded/IoT"), (None, None, False, None)])
def test_the_system_that_a_handshake_looks_like(ttl, scale, stamps: bool, system) -> None:
    assert _fingerprint_os_hint(ttl, 64_240, 1460, scale, True, stamps)[0] == system


def test_the_system_by_how_a_host_opens_connections(tmp_path) -> None:
    summary = _hosts(tmp_path, _syn(CLIENT, DEVICE, ttl=128, options=WINDOWS), _syn(OTHER, DEVICE, ttl=64, options=LINUX, at=1),
                     _syn(OUTSIDE, DEVICE, ttl=52, options=LINUX, at=2))
    assert _row(summary, CLIENT).operating_system == "Windows"
    assert _row(summary, CLIENT).os_evidence == ["Windows: opens connections like it (TTL 128, window 64,240, segments of 1,460, scale 8)"]
    assert _row(summary, OTHER).operating_system == "Linux/Unix"
    assert _row(summary, OUTSIDE).operating_system == UNKNOWN  # other devices lie between


@pytest.mark.parametrize("server, system", [("Microsoft-IIS/8.5", "Windows Server 2012 R2"), ("Microsoft-IIS/10.0", "Windows"),
                                            ("Apache/2.4.52 (Ubuntu)", "Ubuntu"), ("nginx", UNKNOWN)])
def test_the_system_that_a_servers_software_names(tmp_path, server: str, system: str) -> None:
    page = f"HTTP/1.1 200 OK\r\nServer: {server}\r\n\r\nhello".encode()
    row = _row(_hosts(tmp_path, tcp(80, [("c", b"GET / HTTP/1.1\r\n\r\n"), ("d", page)])), DEVICE)
    assert row.operating_system == system
    assert any(f"port 80 says {server}" in text for text in row.os_evidence) == (system != UNKNOWN)


# ---- its part ----


def test_a_domain_controller_answers_kerberos_and_ldap(tmp_path) -> None:
    logon = udp(88, [("c", as_req("bob", sealed_with=18)), ("d", as_rep("bob"))])
    directory = tcp(389, [("c", bind(1, "", "")), ("d", bound(1))], sport=40_010, at=T0 + 10)
    assert _row(_hosts(tmp_path, logon, directory), DEVICE).role == "domain controller"
    assert _row(_hosts(tmp_path, directory, name="ldap.pcap"), DEVICE).role != "domain controller"


# ---- several captures, and the report ----


def test_captures_add_up(tmp_path) -> None:
    ssh, web = [("d", b"SSH-2.0-OpenSSH_8.9p1\r\n")], [("c", b"GET / HTTP/1.1\r\n\r\n"),
                                                       ("d", b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.52 (Ubuntu)\r\n\r\n")]
    merged = merge_hosts_summaries([_hosts(tmp_path, tcp(22, ssh), name="one.pcap"), _hosts(tmp_path, tcp(80, web, at=T0 + 500), name="two.pcap")])
    server = _row(merged, DEVICE)
    assert [port.port for port in server.open_ports] == [22, 80]
    assert (server.operating_system, server.mac_addresses, server.packets_sent) == ("Ubuntu", [DEVICE_MAC], 4)
    assert (server.first_seen, server.last_seen) == (T0, T0 + 504)


def test_a_capture_without_ip(tmp_path) -> None:
    frame = Ether(src=CLIENT_MAC, dst="01:80:c2:00:00:0e", type=0x88B5) / Raw(load=bytes(46))
    frame.time = T0
    assert _hosts(tmp_path, [frame]).hosts == []


def test_group_and_broadcast_addresses_are_no_hosts(tmp_path) -> None:
    shout = [Ether(src=CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff") / IP(src=CLIENT, dst=dst) / UDP(sport=5000, dport=5000) / Raw(load=b"hi")
             for dst in ("255.255.255.255", "224.0.0.251")]
    for number, packet in enumerate(shout):
        packet.time = T0 + number
    summary = _hosts(tmp_path, shout)
    assert ([host.ip for host in summary.hosts], summary.silent_count) == ([CLIENT], 0)
