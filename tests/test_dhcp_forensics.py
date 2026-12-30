"""DHCP: who got which address and settings from whom, read from the bytes, and
the ways the protocol is turned against a network."""

from __future__ import annotations

import ipaddress
import socket
import struct
from pathlib import Path
from typing import Optional

import pytest
from scapy.all import wrpcap
from scapy.layers.inet import ICMP, IP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from pcapper.dhcp import _parse_dhcp6_options, analyze_dhcp, merge_dhcp_summaries
from pcapper.reporting import render_dhcp_summary
from pcapper.threats import analyze_threats
from pcapper.utils import format_duration

T0 = 1_700_000_000.0
EVERYONE = "ff:ff:ff:ff:ff:ff"
CLIENT, OTHER = "00:21:70:c0:56:f0", "3c:a6:f6:00:bb:13"
SERVER_MAC, ROGUE_MAC = "00:1b:0d:00:00:01", "00:25:b3:bf:91:ee"
SERVER, ROGUE = "10.0.0.1", "10.0.0.66"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = range(1, 9)
WINDOWS_10 = bytes((1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252))


def _ip(text: str) -> bytes:
    return socket.inet_aton(text)


def _message(kind: int, client: str = CLIENT, *, src_mac: str = "", src: str = "", dst: str = "255.255.255.255", xid: int = 0x1234, ts: float = 0.0,
             leased: str = "0.0.0.0", own: str = "0.0.0.0", relay: str = "0.0.0.0", boot: bytes = b"", more: bytes = b"", **options: bytes) -> Ether:
    """One DHCP message; ``o12=b"name"`` sets option 12. Without ``kind`` it
    is plain BOOTP."""
    answers = kind in (OFFER, ACK, NAK)
    data = struct.pack("!BBBBIHH", 2 if answers else 1, 1, 6, 0, xid, 0, 0) + _ip(own) + _ip(leased) + _ip("0.0.0.0") + _ip(relay)
    data += bytes.fromhex(client.replace(":", "")).ljust(16, b"\0") + bytes(64) + boot.ljust(128, b"\0")
    if kind:
        body = bytes((53, 1, kind)) + b"".join(bytes((int(name[1:]), len(value))) + value for name, value in options.items())
        data += b"\x63\x82\x53\x63" + body + more + b"\xff"
    ports = (67, 68) if answers else (68, 67)
    frame = (Ether(src=src_mac or (SERVER_MAC if answers else client), dst=EVERYONE)
             / IP(src=src or (SERVER if answers else own), dst=dst) / UDP(sport=ports[0], dport=ports[1]) / Raw(data))
    frame.time = T0 + ts
    return frame


def _lease(client: str = CLIENT, address: str = "10.0.0.20", ts: float = 0.0, xid: int = 0x1234, seconds: int = 3600, name: bytes = b"WS-01") -> list:
    settings = {"o54": _ip(SERVER), "o3": _ip(SERVER), "o6": _ip("10.0.0.2") + _ip("10.0.0.3"), "o15": b"corp.example\0", "o51": struct.pack("!I", seconds)}
    return [
        _message(DISCOVER, client, ts=ts, xid=xid, o12=name, o60=b"MSFT 5.0", o55=WINDOWS_10),
        _message(OFFER, client, ts=ts + 0.01, xid=xid, leased=address, **settings),
        _message(REQUEST, client, ts=ts + 0.02, xid=xid, o50=_ip(address), o54=_ip(SERVER), o12=name, o60=b"MSFT 5.0", o55=WINDOWS_10),
        _message(ACK, client, ts=ts + 0.03, xid=xid, leased=address, **settings),
    ]


def _dhcp(tmp_path: Path, frames: list, name: str = "dhcp.pcap"):
    path = tmp_path / name
    wrpcap(str(path), sorted(frames, key=lambda frame: float(frame.time)))
    return analyze_dhcp(path, show_status=False)


def _found(summary, title: str) -> Optional[dict]:
    return next((item for item in summary.detections if item["summary"] == title), None)


# --- who got what ------------------------------------------------------------------


def test_a_lease_is_one_client_with_its_name_address_and_system(tmp_path) -> None:
    summary = _dhcp(tmp_path, _lease())
    assert summary.message_types == {"DISCOVER": 1, "OFFER": 1, "REQUEST": 1, "ACK": 1} and summary.detections == []
    [client] = summary.clients
    assert (client.client_mac, client.client_ip, client.hostname, client.result, client.server) == (CLIENT, "10.0.0.20", "ws-01", "leased", SERVER)
    assert client.system == "Windows 10 or newer" and client.lease_seconds == 3600 and client.messages == 4
    [lease] = summary.host_leases
    assert lease.lease_start == pytest.approx(T0 + 0.03, abs=1e-3) and lease.lease_end == pytest.approx(T0 + 3600.03, abs=1e-3)
    [server] = summary.servers
    assert server.macs == [SERVER_MAC] and dict(server.settings["dns"]) == {"10.0.0.2, 10.0.0.3": 2} and dict(server.settings["domain"]) == {"corp.example": 2}
    text = render_dhcp_summary(summary)
    assert "4 DHCP messages" in text and "1h" in text and "10.0.0.2, 10.0.0.3" in text and "Windows 10 or newer" in text
    assert all(len(line) <= 120 for line in text.splitlines())


def test_an_offer_is_no_lease(tmp_path) -> None:
    summary = _dhcp(tmp_path, _lease()[:2])
    assert summary.host_leases == [] and summary.clients[0].result == "offered" and summary.clients[0].client_ip == ""
    assert "10.0.0.20?" in render_dhcp_summary(summary), "the address that it was only offered"


def test_a_client_nobody_answers_is_told(tmp_path) -> None:
    summary = _dhcp(tmp_path, [_message(DISCOVER, ts=n * 60, xid=n + 1) for n in range(5)])
    assert summary.clients[0].result == "unanswered" and "1 client (1 without an answer)" in render_dhcp_summary(summary)


def test_plain_bootp_is_read_too(tmp_path) -> None:
    """Rockwell devices ask for their address over BOOTP, without any option:
    those requests were not in the report at all."""
    plc = "00:00:bc:12:34:56"
    summary = _dhcp(tmp_path, [_message(0, plc, ts=0), _message(0, plc, ts=9)])
    assert summary.message_types == {"BOOTP request": 2} and summary.clients[0].client_mac == plc


@pytest.mark.parametrize("asked,system", [
    ((1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43, 252), "Windows Vista to 8.1"), ((1, 15, 3, 6, 44, 46, 47, 31, 33, 249, 43), "Windows XP"),
    ((1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42, 121, 249, 252, 42), "Linux (Debian family)"),
    ((1, 121, 3, 6, 15, 119, 252, 95, 44, 46), "macOS"), ((1, 3, 6), ""),
])
def test_the_options_a_client_asks_for_tell_its_system(tmp_path, asked: tuple[int, ...], system: str) -> None:
    assert _dhcp(tmp_path, [_message(DISCOVER, o55=bytes(asked))]).clients[0].system == system


def test_options_in_pieces_and_in_the_header_fields_are_read(tmp_path) -> None:
    """RFC 3396: an option may come in pieces; RFC 2132: options may go on in
    the boot file field."""
    in_boot = bytes((12, 5)) + b"plc-7" + b"\xff"
    frame = _message(DISCOVER, boot=in_boot, more=bytes((60, 3)) + b"MSF" + bytes((60, 5)) + b"T 5.0", o52=b"\x01")
    [client] = _dhcp(tmp_path, [frame]).clients
    assert (client.hostname, client.vendor_class) == ("plc-7", "MSFT 5.0")


def test_a_relayed_message_counts_for_its_client(tmp_path) -> None:
    frames = [_message(DISCOVER, client, src_mac=SERVER_MAC, src="10.9.0.1", dst=SERVER, relay="10.9.0.1", xid=n, ts=n)
              for n, client in enumerate((f"00:21:70:00:00:{k:02x}" for k in range(30)), 1)]
    summary = _dhcp(tmp_path, frames)
    assert summary.relays == {"10.9.0.1": 30} and len(summary.clients) == 30
    assert summary.detections == [], "a relay speaks for many clients, that is its task"


def test_a_dhcp_message_quoted_in_an_icmp_error_is_none(tmp_path) -> None:
    quoted = bytes(_message(DISCOVER)[IP])
    error = Ether(src=SERVER_MAC, dst=CLIENT) / IP(src=SERVER, dst="10.0.0.20") / ICMP(type=3, code=3) / Raw(quoted)
    error.time = T0
    assert _dhcp(tmp_path, [error]).dhcp_packets == 0


# --- a second server ------------------------------------------------------------------


def _rogue(**settings: bytes) -> list:
    return [_message(OFFER, src_mac=ROGUE_MAC, src=ROGUE, leased="10.0.0.200", ts=0.005, o54=_ip(ROGUE), **settings)]


def test_a_server_that_names_itself_as_router_is_the_finding(tmp_path) -> None:
    item = _found(_dhcp(tmp_path, _lease() + _rogue(o3=_ip(ROGUE), o6=_ip(ROGUE))), "Two DHCP servers hand out different settings")
    assert item and item["severity"] == "high" and item["attack"] == "T1557.003"
    assert {server for server, _n in item["top_sources"]} == {SERVER, ROGUE} and item["top_destinations"] == [(CLIENT, 1)]
    assert "another router, DNS server" in item["details"]
    assert any(line.startswith(f"{ROGUE} ({ROGUE_MAC}): router {ROGUE}, DNS server {ROGUE}") for line in item["evidence"])


def test_a_forged_server_identifier_does_not_hide_the_second_server(tmp_path) -> None:
    forged = _message(ACK, src_mac=ROGUE_MAC, leased="10.0.0.200", ts=0.025, o54=_ip(SERVER), o3=_ip(ROGUE), o6=_ip(ROGUE))
    item = _found(_dhcp(tmp_path, _lease() + [forged]), "Two DHCP servers hand out different settings")
    assert item and any(ROGUE_MAC in line for line in item["evidence"])


def test_a_proxy_script_that_only_one_server_hands_out(tmp_path) -> None:
    """Responder answers an INFORM with nothing but a proxy script."""
    inform = _message(INFORM, own="10.0.0.20", ts=5, xid=7)
    good = _message(ACK, ts=5.02, xid=7, o54=_ip(SERVER), o3=_ip(SERVER), o6=_ip(SERVER))
    bad = _message(ACK, src_mac=ROGUE_MAC, src=ROGUE, ts=5.01, xid=7, o54=_ip(ROGUE), o252=f"http://{ROGUE}/wpad.dat".encode())
    summary = _dhcp(tmp_path, [inform, good, bad])
    item = _found(summary, "Two DHCP servers hand out different settings")
    assert item and item["severity"] == "high" and "proxy script" in item["details"]
    assert _found(summary, "Proxy script handed out by DHCP")["severity"] == "info"


def test_other_second_servers(tmp_path) -> None:
    third = _dhcp(tmp_path, _lease() + _rogue(o3=_ip(SERVER), o6=_ip("127.0.0.1")), "third.pcap")
    assert [item["severity"] for item in third.detections] == ["medium"]
    same = _dhcp(tmp_path, _lease() + _rogue(o3=_ip(SERVER), o6=_ip("10.0.0.2") + _ip("10.0.0.3")), "pair.pcap")
    assert [(item["severity"], item["summary"]) for item in same.detections] == [("info", "Two DHCP servers answer the same clients")]
    boot = _dhcp(tmp_path, _lease() + _rogue(o60=b"PXEClient", o67=b"pxelinux.0"), "pxe.pcap")
    assert not [item for item in boot.detections if item["severity"] != "info"], "a boot server next to the address server"
    relayed = _message(OFFER, ts=0.02, leased="10.0.0.20", src_mac="00:1b:0d:00:00:99", relay="10.0.0.254", o54=_ip(SERVER), o3=_ip(SERVER),
                       o6=_ip("10.0.0.2") + _ip("10.0.0.3"))
    assert _dhcp(tmp_path, _lease() + [relayed], "relay.pcap").detections == [], "one answer on two sides of a relay"


# --- leases used up --------------------------------------------------------------------


def test_one_card_that_asks_for_many_clients_starves_the_server(tmp_path) -> None:
    frames = [_message(DISCOVER, f"de:ad:12:34:56:{n:02x}", src_mac=ROGUE_MAC, xid=n + 1, ts=n / 10) for n in range(25)]
    item = _found(_dhcp(tmp_path, frames), "DHCP starvation")
    assert item and item["severity"] == "high" and item["src"] == ROGUE_MAC and item["attack"] == "T1499.002"
    assert "in the name of 25 client MACs within 2.4 s" in item["details"]


def test_many_unknown_cards_at_once(tmp_path) -> None:
    frames = [_message(DISCOVER, f"de:ad:12:34:56:{n:02x}", xid=n + 1, ts=n / 2) for n in range(60)]
    assert [(item["severity"], item["summary"]) for item in _dhcp(tmp_path, frames).detections] == [("medium", "Many new DHCP clients at once")]
    office = [_message(DISCOVER, f"00:21:70:34:56:{n:02x}", xid=n + 1, ts=n / 2) for n in range(60)]
    assert _dhcp(tmp_path, office, "office.pcap").detections == [], "sixty Dell machines that start in the morning"


def test_a_flood_and_a_client_that_keeps_asking(tmp_path) -> None:
    flood = [_message(INFORM, src=f"10.0.{n // 250}.{n % 250 + 1}", xid=n + 1, ts=n / 50) for n in range(250)]
    item = _found(_dhcp(tmp_path, flood, "flood.pcap"), "DHCP flood")
    assert item and item["severity"] == "high" and "under 250 different source addresses (forged)" in item["details"]
    patient = [_message(DISCOVER, xid=n + 1, ts=n * 60) for n in range(250)]
    assert _dhcp(tmp_path, patient, "patient.pcap").detections == [], 'five hours without a server were "DHCP starvation"'


# --- hostile answers ---------------------------------------------------------------------


def test_routes_that_pull_traffic_out_of_a_vpn(tmp_path) -> None:
    half = bytes((1, 0)) + _ip(ROGUE) + bytes((1, 128)) + _ip(ROGUE)
    item = _found(_dhcp(tmp_path, [_message(ACK, leased="10.0.0.20", o54=_ip(ROGUE), o121=half)]), "DHCP routes pull traffic out of a VPN")
    assert item and item["severity"] == "high" and f"0.0.0.0/1 via {ROGUE}, 128.0.0.0/1 via {ROGUE}" in item["details"] and item["dst"] == CLIENT
    split = bytes((8, 10)) + _ip(SERVER) + bytes((12, 172, 16)) + _ip(SERVER) + bytes((0,)) + _ip(SERVER)
    quiet = _dhcp(tmp_path, [_message(ACK, leased="10.0.0.20", o54=_ip(SERVER), o121=split)], "split.pcap")
    assert quiet.detections == [] and "10.0.0.0/8 via 10.0.0.1, 172.16.0.0/12 via 10.0.0.1, 0.0.0.0/0" in render_dhcp_summary(quiet)


@pytest.mark.parametrize("option,value", [("o114", b"() { ignored;}; /bin/id"), ("o252", b"x'&touch /tmp/x #"), ("o15", b"$(reboot)")])
def test_a_command_in_an_option(tmp_path, option: str, value: bytes) -> None:
    item = _found(_dhcp(tmp_path, [_message(ACK, leased="10.0.0.20", o54=_ip(ROGUE), **{option: value})]), "Command in a DHCP option")
    assert item and item["severity"] == "high" and (item["src"], item["dst"]) == (ROGUE, CLIENT) and value.decode() in item["details"]


def _v6_option(code: int, value: bytes) -> bytes:
    return struct.pack("!HH", code, len(value)) + value


def _v6(kind: int, *options: bytes, src: str, dst: str, src_mac: str = CLIENT, ts: float = 0.0) -> Ether:
    ports = (547, 546) if kind in (2, 7) else (546, 547)
    frame = Ether(src=src_mac, dst="33:33:00:01:00:02") / IPv6(src=src, dst=dst) / UDP(sport=ports[0], dport=ports[1]) / Raw(bytes((kind, 0, 0, 42)) + b"".join(options))
    frame.time = T0 + ts
    return frame


def test_a_server_that_leases_link_local_addresses_is_mitm6(tmp_path) -> None:
    duid = b"\0\1\0\1" + bytes(4) + bytes.fromhex(CLIENT.replace(":", ""))
    leased = ipaddress.IPv6Address("fe80::10:0:0:20").packed
    evil = ipaddress.IPv6Address("fe80::66").packed
    address = _v6_option(3, bytes(12) + _v6_option(5, leased + struct.pack("!II", 300, 300)))
    frames = [_v6(1, _v6_option(1, duid), src="fe80::20", dst="ff02::1:2"),
              _v6(7, _v6_option(1, duid), address, _v6_option(23, evil), src="fe80::66", dst="fe80::20", src_mac=ROGUE_MAC, ts=0.1)]
    summary = _dhcp(tmp_path, frames)
    item = _found(summary, "DHCPv6 server leases link-local addresses")
    assert item and item["severity"] == "high" and item["src"] == "fe80::66" and "names itself as DNS server" in item["details"]
    # The client's identifier holds its MAC: the IPv4 and IPv6 side are one client.
    assert [client.client_mac for client in summary.clients] == [CLIENT] and summary.clients[0].lease_seconds == 300


@pytest.mark.parametrize("count,severity", [(3, "medium"), (12, "high")])
def test_values_that_change_carry_data(tmp_path, count: int, severity: str) -> None:
    frames = [_message(DISCOVER, xid=n + 1, ts=n, o12=f"q{n}Zx9Lk2Vb7Np4Rt6Yw8Ms3Hd5Jf1Gc0".encode()) for n in range(count)]
    item = _found(_dhcp(tmp_path, frames), "Data hidden in DHCP options")
    assert item and item["severity"] == severity and f"{count} different values of Host name" in item["details"]
    same = [_message(DISCOVER, xid=n + 1, ts=n, o12=b"q0Zx9Lk2Vb7Np4Rt6Yw8Ms3Hd5Jf1Gc0") for n in range(count)]
    assert _dhcp(tmp_path, same, "same.pcap").detections == []


# --- troubles -----------------------------------------------------------------------------


def test_refusals(tmp_path) -> None:
    one = _dhcp(tmp_path, [_message(NAK, ts=0, o54=_ip(SERVER))] + _lease(ts=1), "one.pcap")
    assert one.detections == [] and one.clients[0].result == "leased", "a client that comes from another network"
    many = _dhcp(tmp_path, [_message(NAK, ts=n, xid=n + 1, o54=_ip(SERVER), o56=b"requested address is incorrect") for n in range(5)], "many.pcap")
    item = _found(many, "DHCP server refuses leases")
    assert item and item["severity"] == "low" and '5 refusals to 1 client ("requested address is incorrect")' in item["details"]
    assert many.clients[0].result == "refused"


def test_an_address_in_use_and_one_leased_twice(tmp_path) -> None:
    declined = _dhcp(tmp_path, _lease() + [_message(DECLINE, ts=1, o50=_ip("10.0.0.20"), o54=_ip(SERVER))], "declined.pcap")
    assert "the client declines 10.0.0.20 from 10.0.0.1" in _found(declined, "Leased address already in use")["details"]
    twice = _dhcp(tmp_path, _lease() + _lease(OTHER, ts=60, xid=9), "twice.pcap")
    item = _found(twice, "Address leased to two clients")
    assert item and item["severity"] == "low" and "10.0.0.20 went to" in item["details"]
    given_back = _dhcp(tmp_path, _lease() + [_message(RELEASE, own="10.0.0.20", ts=30, o54=_ip(SERVER))] + _lease(OTHER, ts=60, xid=9), "back.pcap")
    assert given_back.detections == []


def test_a_message_that_the_capture_cut_short_is_told(tmp_path) -> None:
    from scapy.utils import PcapWriter

    path = tmp_path / "cut.pcap"
    whole = _lease()[0]
    with PcapWriter(str(path), linktype=1) as writer:
        writer.write_header(whole)
        writer.write_packet(bytes(whole)[:300], sec=int(T0), usec=0, caplen=300, wirelen=len(whole))
    summary = analyze_dhcp(path, show_status=False)
    assert summary.dhcp_packets == 1 and "1 DHCP message cut short by the capture" in summary.errors[0]


# --- several captures, other reports ----------------------------------------------------------


def test_several_captures_are_judged_one_by_one(tmp_path) -> None:
    one, two = _dhcp(tmp_path, _lease(), "one.pcap"), _dhcp(tmp_path, _lease(OTHER, ts=60, xid=9), "two.pcap")
    merged = merge_dhcp_summaries([one, two])
    assert merged.dhcp_packets == 8 and merged.detections == [] and len(merged.clients) == 2 and len(merged.host_leases) == 2
    [server] = merged.servers
    assert server.messages == 4 and set(server.clients) == {CLIENT, OTHER}
    assert "all captures (2)" in render_dhcp_summary(merged)


def test_a_rogue_server_is_one_finding_of_the_threat_report(tmp_path) -> None:
    path = tmp_path / "threats.pcap"
    wrpcap(str(path), sorted(_lease() + _rogue(o3=_ip(ROGUE), o6=_ip(ROGUE)), key=lambda frame: float(frame.time)))
    told = [item for item in analyze_threats(path, show_status=False).detections if item["source"] == "DHCP"]
    assert [(item["severity"], item["summary"]) for item in told] == [("high", "Two DHCP servers hand out different settings")]


def test_whole_settings_read_as_such() -> None:
    assert [format_duration(seconds) for seconds in (600, 3600, 5400, 691200, 61, 128.1)] == ["10m", "1h", "1h 30m", "8d", "1m 01s", "2m 08s"]


# --- DHCPv6 options -------------------------------------------------------------------------------


def test_dhcpv6_reply_parses_nested_address_and_client_fqdn() -> None:
    address = ipaddress.IPv6Address("2001:db8::1234").packed
    ia_na = b"\x00" * 12 + _v6_option(5, address + (3600).to_bytes(4, "big") * 2)
    fqdn = b"\x04\x00\x00\x03plc\x07example\x03com\x00"
    msg_type, options, xid = _parse_dhcp6_options(b"\x07\x01\x02\x03" + _v6_option(3, ia_na) + _v6_option(39, fqdn))
    assert msg_type == "REPLYv6" and xid == 0x010203
    assert options["requested_addr"] == "2001:db8::1234" and options["lease_time"] == 3600
    assert options["hostname"] == "plc.example.com"
