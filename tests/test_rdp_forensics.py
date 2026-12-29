"""--rdp: who connected as whom under which protection, what a client says about
itself, how the logons went by the number of messages, and what is wrong."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, save, tcp, udp
from scapy.all import rdpcap

from pcapper import rdp
from pcapper.rdp import analyze_rdp
from pcapper.reporting import render_rdp_summary

PUBLIC = "93.184.216.34"
OWN, TLS, NLA = 0, 1, 2


def _tpkt(tpdu: bytes) -> bytes:
    return b"\x03\0" + struct.pack(">H", 4 + len(tpdu)) + tpdu


def _request(user: str = "ann", protocols: int | None = 3, flags: int = 0, cookie: bytes = b"") -> tuple[str, bytes]:
    body = (cookie or (f"Cookie: mstshash={user}\r\n".encode() if user else b"")) + (
        struct.pack("<BBHI", 1, flags, 8, protocols) if protocols is not None else b"")
    return "c", _tpkt(bytes((6 + len(body), 0xE0, 0, 0, 0, 0, 0)) + body)


def _confirm(protocol: int = NLA, failure: int = 0) -> tuple[str, bytes]:
    return "d", _tpkt(bytes((14, 0xD0, 0, 0, 0x12, 0x34, 0)) + struct.pack("<BBHI", 3 if failure else 2, 0, 8, failure or protocol))


def _record(kind: int, size: int) -> bytes:
    return struct.pack(">BHH", kind, 0x0303, size) + bytes(size)


def _tls(*sizes: int, newer: bool = False) -> list[tuple[str, bytes]]:
    """A TLS handshake, then encrypted records: positive ones of the client."""
    said = [("c", _record(22, 200)), ("d", _record(22, 900))]
    said += [("d", _record(20, 1) + _record(23, 60)), ("c", _record(20, 1) + _record(23, 50))] if newer else [
        ("c", _record(22, 70) + _record(20, 1) + _record(22, 40)), ("d", _record(20, 1) + _record(22, 40))]
    return said + [("c" if size > 0 else "d", _record(23, abs(size))) for size in sizes]


REFUSED = (60, -250, 600, -50)
ACCEPTED = (60, -250, 600, -80, 100, -20, 480, -200, 30, 30, -9_000)


def _connection(*sizes: int, user: str = "ann", newer: bool = False, sport: int = 40_000, at: float = 1_600_000_000.0, client: str = CLIENT,
                device: str = DEVICE, port: int = 3389) -> list:
    said = [_request(user), _confirm()] + _tls(*sizes, newer=newer)
    packets = tcp(port, said, sport=sport, at=at, client=client, device=device)
    end = packets[-1].copy()
    del end["TCP"].payload
    end["TCP"].flags = "FA"
    end.time = at + len(packets)
    return packets + [end]


def _core(name: str = "ANN-PC", build: int = 7601, layout: int = 0x0419, channels: tuple[str, ...] = ("rdpdr", "cliprdr")) -> tuple[str, bytes]:
    core = struct.pack("<IHHHHII", 0x00080004, 1920, 1080, 0xCA01, 0xAA03, layout, build) + name.encode("utf-16-le").ljust(32, b"\0")
    core = struct.pack("<HH", 0xC001, 4 + 212) + core.ljust(212, b"\0")
    security = struct.pack("<HHII", 0xC002, 12, 3, 0)
    network = struct.pack("<HHI", 0xC003, 8 + 12 * len(channels), len(channels)) + b"".join(
        channel.encode().ljust(8, b"\0") + bytes(4) for channel in channels)
    blocks = core + security + network
    body = b"\x7f\x65\x82\x01\x90" + bytes(20) + b"\0\x05\0\x14\x7c\0\x01" + bytes(12) + b"Duca" + struct.pack(">H", 0x8000 | len(blocks)) + blocks
    return "c", _tpkt(b"\x02\xf0\x80" + body)


def _server_data(method: int = 2) -> tuple[str, bytes]:
    blocks = struct.pack("<HHII", 0x0C01, 12, 0x00080004, 0) + struct.pack("<HHII", 0x0C02, 12, method, 2 if method else 0)
    return "d", _tpkt(b"\x02\xf0\x80\x7f\x66\x82\x01\x45" + bytes(20) + b"McDn" + struct.pack(">H", 0x8000 | len(blocks)) + blocks)


def _read(tmp_path, *talks: list, name: str = "talk.pcap"):
    return analyze_rdp(save(tmp_path, *talks, name=name), show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst"), item.get("attack")) for item in summary.detections]


@pytest.mark.parametrize(("sizes", "newer", "logon"), [
    (ACCEPTED, False, "accepted"), (REFUSED, False, "refused"), ((), False, "none"), (ACCEPTED, True, "accepted"), (REFUSED, True, "refused"), ((), True, "none"),
])
def test_how_a_logon_with_nla_went(tmp_path, sizes, newer, logon) -> None:
    summary = _read(tmp_path, _connection(*sizes, newer=newer))
    row, = summary.logons
    assert (row.account, row.security, row.logon, row.session_count) == ("ann", "NLA", logon, 1)
    assert (dict(summary.client_counts), dict(summary.server_counts), summary.detections) == ({CLIENT: 1}, {DEVICE: 1}, [])
    text = render_rdp_summary(summary)
    assert "ann" in text and ("read from the number of messages" in text) == (logon != "none")
    assert max(map(len, text.splitlines())) <= 120


def test_what_a_client_says_about_itself(tmp_path) -> None:
    summary = _read(tmp_path, tcp(3389, [_request(protocols=None), _confirm(OWN), _core(), _server_data()]))
    client, = summary.clients
    assert (client.name, client.build, client.system, client.keyboard, client.screen, client.channels) == (
        "ANN-PC", 7601, "Windows 7 SP1", "ru_RU", "1920x1080", ("rdpdr", "cliprdr"))
    assert summary.logons[0].security == "RDP's own, RC4 128 bits" and summary.logons[0].logon == "not readable"
    assert _titles(summary) == [("warning", "RDP without TLS", CLIENT, DEVICE, None)]
    text = render_rdp_summary(summary)
    assert "ANN-PC" in text and "Windows 7 SP1 (build 7601)" in text and "RC4 128 bits" in text
    bare = _read(tmp_path, tcp(3389, [_request(protocols=None), _confirm(OWN), _core(), _server_data(0)]), name="bare.pcap")
    assert "nothing is encrypted" in bare.detections[0]["details"]


@pytest.mark.parametrize(("device", "technique"), [(DEVICE, "T1210"), (PUBLIC, "T1190")])
def test_the_channel_of_bluekeep(tmp_path, device, technique) -> None:
    said = [_request(protocols=None), _confirm(OWN), _core(channels=("cliprdr", "MS_T120", "rdpsnd")), _server_data()]
    summary = _read(tmp_path, tcp(3389, said, device=device))
    assert _titles(summary)[0] == ("high", "BlueKeep channel asked for over RDP", CLIENT, device, technique)
    assert "CVE-2019-0708" in summary.detections[0]["details"] and summary.detections[0]["packet"] == 6


def test_guessing_and_spraying(tmp_path) -> None:
    vain = [_connection(*REFUSED, user="admin", sport=40_000 + n, at=1_600_000_000.0 + 30 * n) for n in range(10)]
    guessed = _read(tmp_path, *vain)
    assert _titles(guessed) == [("high", "RDP password guessing", CLIENT, DEVICE, "T1110.001")]
    assert "10 logons as admin: 10 refused, read from the number of messages with NLA" in guessed.detections[0]["details"]
    won = _connection(*ACCEPTED, user="admin", sport=41_000, at=1_600_000_400.0)
    assert _titles(_read(tmp_path, *vain, won, name="won.pcap")) == [("critical", "RDP password guessing, one accepted", CLIENT, DEVICE, "T1110.001")]
    names = [_connection(*REFUSED, user=f"user{n}", sport=40_000 + n, at=1_600_000_000.0 + 30 * n) for n in range(5)]
    assert _titles(_read(tmp_path, *names, name="names.pcap")) == [("high", "RDP password spraying", CLIENT, DEVICE, "T1110.003")]


def test_a_mistyped_password_is_only_listed(tmp_path) -> None:
    summary = _read(tmp_path, _connection(*REFUSED), _connection(*ACCEPTED, sport=40_001, at=1_600_000_060.0))
    assert not summary.detections and {row.logon for row in summary.logons} == {"accepted", "refused"}


def test_from_the_internet(tmp_path) -> None:
    session = _read(tmp_path, _connection(*ACCEPTED, client=PUBLIC))
    assert _titles(session) == [("high", "RDP session from the internet", PUBLIC, DEVICE, "T1133")]
    screen = [_request(protocols=TLS), _confirm(TLS)] + _tls(*[-9_000] * 4)
    shown = _read(tmp_path, tcp(3389, screen, client=PUBLIC), name="shown.pcap")
    assert _titles(shown) == [("warning", "RDP session from the internet", PUBLIC, DEVICE, None)]
    assert "doesn't show whether anyone logged on" in shown.detections[0]["details"]
    answered = _read(tmp_path, _connection(client=PUBLIC), _connection(client="93.184.216.35", sport=40_001), name="answered.pcap")
    found, = answered.detections
    assert (found["severity"], found["summary"], found["dst"], len(found["top_sources"])) == ("warning", "RDP answers the internet", DEVICE, 2)
    assert "2 connections from 2 public addresses" in found["details"] and "attack" not in found
    # A knock that no RDP server answers proves nothing.
    assert not _read(tmp_path, tcp(502, [_request(), ("d", b"\x03\0\0\0\x03\xe0\x80\x01")], client=PUBLIC), name="knock.pcap").detections


def test_what_a_server_refuses_and_does_without(tmp_path) -> None:
    refused = _read(tmp_path, tcp(3389, [_request(protocols=TLS), _confirm(failure=5)]))
    assert refused.servers[0].refusals == {"NLA required": 1} and refused.logons[0].security == "refused: NLA required"
    without = _read(tmp_path, tcp(3389, [_request(protocols=3), _confirm(TLS)] + _tls(80, -90)), name="without.pcap")
    assert _titles(without) == [("low", "RDP without NLA", CLIENT, DEVICE, None)]
    admin = _read(tmp_path, tcp(3389, [_request(flags=1), _confirm()]), name="admin.pcap")
    assert _titles(admin) == [("low", "RDP in Restricted Admin mode", CLIENT, DEVICE, None)]
    assert "doesn't say that it allows it" in admin.detections[0]["details"]


def test_a_client_that_comes_back_and_back(tmp_path) -> None:
    """Without NLA nobody sees how a logon went; that there were many is a fact."""
    said = [_request("Administr"), _confirm(TLS)] + _tls(400, -900, 300, -400)
    talks = []
    for n in range(20):
        packets = tcp(3389, said, sport=40_000 + n, at=1_600_000_000.0 + 20 * n)
        end = packets[-1].copy()
        del end["TCP"].payload
        end["TCP"].flags = "FA"
        talks.append(packets + [end])
    summary = _read(tmp_path, *talks)
    assert ("warning", "Many short RDP connections", CLIENT, DEVICE, "T1110") in _titles(summary)
    details = next(item["details"] for item in summary.detections if item["summary"].startswith("Many"))
    assert "20 connections to" in details and "as Administr" in details
    assert not any(item["summary"].startswith("Many") for item in _read(tmp_path, *talks[:19], name="fewer.pcap").detections)


def test_the_host_behind_a_load_balancer(tmp_path) -> None:
    summary = _read(tmp_path, tcp(3389, [_request(cookie=b"Cookie: msts=3640205228.15629.0000\r\n"), _confirm()]))
    assert summary.connections[0].routed_to == "172.31.249.216:3389"


@pytest.mark.parametrize(("device", "port", "expected"), [
    (PUBLIC, 443, [("warning", "T1571")]), (PUBLIC, 40_389, [("low", None)]), (DEVICE, 40_389, []),
])
def test_rdp_on_another_port(tmp_path, device, port, expected) -> None:
    summary = _read(tmp_path, _connection(*ACCEPTED, device=device, port=port))
    assert summary.session_count == 1 and [(item["severity"], item.get("attack")) for item in summary.detections] == expected


def test_a_connection_to_a_plc_is_no_rdp(tmp_path) -> None:
    s7 = _tpkt(b"\x11\xe0\0\0\0\x01\0\xc0\x01\x0a\xc1\x02\x01\0\xc2\x02\x01\x02")
    assert _read(tmp_path, tcp(102, [("c", s7), ("d", s7.replace(b"\xe0", b"\xd0"))])).session_count == 0


def test_what_else_goes_over_port_3389(tmp_path) -> None:
    summary = _read(tmp_path, tcp(3389, [("c", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], device=PUBLIC))
    assert _titles(summary) == [("warning", "Something other than RDP on port 3389", CLIENT, PUBLIC, "T1571")]
    secure = _read(tmp_path, tcp(3389, [("c", _record(22, 200)), ("d", _record(22, 900))], device=PUBLIC), name="tls.pcap")
    assert secure.detections[0]["from"] == "TLS"  # which judges it


def test_rdp_over_udp(tmp_path) -> None:
    syn = b"\xff" * 4 + b"\0\x40\0\x01" + bytes(1224)
    datagrams = udp(3389, [("c", syn), ("d", bytes(1232)), ("c", bytes(100))], at=1_600_000_030.0)
    summary = _read(tmp_path, _connection(*ACCEPTED), datagrams)
    assert (summary.datagram_count, summary.logons[0].datagram_bytes, len(summary.logons)) == (3, 2564, 1)
    alone = _read(tmp_path, datagrams, name="alone.pcap")
    assert alone.logons[0].security == "over UDP alone" and "no TCP connection" in render_rdp_summary(alone)
    assert not _read(tmp_path, udp(3389, [("c", b"hello")]), name="noise.pcap").logons


def test_connections_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(rdp, "_MAX_SESSIONS", 1)
    summary = _read(tmp_path, *(_connection(sport=40_000 + n) for n in range(3)), udp(3389, [("c", b"\xff" * 8 + bytes(1224))] * 2))
    assert summary.session_count == 1 and "PCAPPER_MAX_RDP_SESSIONS" in summary.errors[0]


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _read(tmp_path, _connection(*ACCEPTED))
    path = tmp_path / "talk.pcap"
    assert analyze_rdp(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk


def test_several_captures_as_one(tmp_path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    merged = merge_generic_rollup_summaries([
        _read(tmp_path, _connection(*ACCEPTED, device=device, at=1_600_000_000.0 + 50 * n), name=f"{n}.pcap") for n, device in enumerate((DEVICE, DEVICE, OTHER))])
    assert sorted((row.server, row.session_count) for row in merged.logons) == [(OTHER, 1), (DEVICE, 2)] and len(merged.connections) == 3
    assert "all captures (3)" in render_rdp_summary(merged)
