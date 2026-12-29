"""--ssh: what the handshake says in clear text, how the logons went by the size
of the answers, and what is odd about a server: another key, a call from inside,
a port or a carrier that hides it."""

from __future__ import annotations

import hashlib
import struct

import pytest
from ot_talk import CLIENT, DEVICE, OTHER, save, tcp
from scapy.all import rdpcap

from pcapper import ssh
from pcapper.reporting import render_ssh_summary
from pcapper.ssh import _Sizes, analyze_ssh, fingerprint

PUBLIC = "93.184.216.34"
MODERN = {"kex": "curve25519-sha256,kex-strict-{}-v00@openssh.com", "host_key": "ssh-ed25519", "cipher": "aes128-ctr", "mac": "hmac-sha2-256",
          "compression": "none"}


def _text(value: bytes | str) -> bytes:
    data = value.encode() if isinstance(value, str) else value
    return struct.pack(">I", len(data)) + data


def _packet(payload: bytes) -> bytes:
    padding = 8 - (5 + len(payload)) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack(">IB", 1 + len(payload) + padding, padding) + payload + bytes(padding)


def _lists(side: str, **other: str) -> bytes:
    names = {**MODERN, **other}
    both = [names["kex"].format(side), names["host_key"]] + [names[kind] for kind in ("cipher", "cipher", "mac", "mac", "compression", "compression")]
    return _packet(b"\x14" + bytes(16) + b"".join(map(_text, both)) + bytes(13))


def _key(number: int = 1) -> bytes:
    return _text("ssh-ed25519") + _text(bytes([number]) * 32)


def _handshake(key: bytes = b"", client: str = "SSH-2.0-Test_1", server: str = "SSH-2.0-OpenSSH_9.6 Debian", **lists: str) -> list[tuple[str, bytes]]:
    return [("d", server.encode() + b"\r\n"), ("c", client.encode() + b"\r\n"), ("c", _lists("c", **lists)), ("d", _lists("s", **lists)),
            ("c", _packet(b"\x1e" + _text(bytes(32)))), ("d", _packet(b"\x1f" + _text(key or _key()) + _text(bytes(32)) + _text(b"x"))),
            ("d", _packet(b"\x15")), ("c", _packet(b"\x15"))]


def _sealed(cipher: str = "aes128-ctr", mac: str = "hmac-sha2-256", *sizes: int) -> list[tuple[str, bytes]]:
    """Encrypted messages: a positive size is a payload of the client, a
    negative one of the server."""
    on_wire = _Sizes(cipher, mac)
    said = []
    for size in sizes:
        whole = on_wire.of(abs(size))
        head = struct.pack(">I", whole - 4 - on_wire.tag) if on_wire.clear else b"\xaa" * 4
        said.append(("c" if size > 0 else "d", head + b"\xaa" * (whole - 4)))
    return said


NO, YES = -24, -1  # "publickey,password"; accepted
ASKED = (17, -17, 35, NO)  # the service, then who may log on and how
PASSWORD, KEY = 60, 330


def _connection(*sizes: int, sport: int = 40_000, at: float = 1_600_000_000.0, client: str = CLIENT, device: str = DEVICE, port: int = 22,
                key: bytes = b"", cipher: str = "aes128-ctr", mac: str = "hmac-sha2-256", **how: str) -> list:
    said = _handshake(key, cipher=cipher, mac=mac, **how) + _sealed(cipher, mac, *sizes)
    return tcp(port, said, sport=sport, at=at, client=client, device=device)


def _read(tmp_path, *connections: list, name: str = "talk.pcap"):
    return analyze_ssh(save(tmp_path, *connections, name=name), show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst")) for item in summary.detections]


def test_what_the_handshake_says(tmp_path) -> None:
    summary = _read(tmp_path, _connection(*ASKED, PASSWORD, YES, 40, -500))
    server, = summary.servers
    assert (server.software, server.protocol, dict(server.kex), dict(server.ciphers), dict(server.macs)) == (
        "OpenSSH_9.6 Debian", "2.0", {"curve25519-sha256": 1}, {"aes128-ctr": 1}, {"hmac-sha2-256": 1})
    key, = summary.host_keys
    assert (key.kind, key.fingerprint, key.server) == ("ssh-ed25519", fingerprint(_key()), DEVICE)
    program, = summary.clients
    assert program.software == "Test_1"
    offered = "curve25519-sha256,kex-strict-c-v00@openssh.com;aes128-ctr;hmac-sha2-256;none"
    assert program.hassh == hashlib.md5(offered.encode()).hexdigest()
    assert (summary.session_count, dict(summary.client_counts), dict(summary.server_counts)) == (1, {CLIENT: 1}, {DEVICE: 1})
    assert not summary.detections
    text = render_ssh_summary(summary)
    assert "accepted, by password" in text and "OpenSSH_9.6 Debian" in text and "read from the size of the server's answers" in text


@pytest.mark.parametrize(("cipher", "mac"), [
    ("aes128-ctr", "hmac-sha2-256"), ("aes256-gcm@openssh.com", "hmac-sha2-256"), ("chacha20-poly1305@openssh.com", "hmac-sha2-256"),
    ("aes192-ctr", "umac-64-etm@openssh.com"), ("3des-cbc", "hmac-sha1"),
])
@pytest.mark.parametrize(("sizes", "expected", "refused"), [
    ((*ASKED, PASSWORD, YES, 40, -500), "accepted, by password", 0),
    ((*ASKED, PASSWORD, NO, PASSWORD, YES), "accepted, by password", 1),
    ((*ASKED, KEY, -300, 640, YES), "accepted, by key", 0),
    ((*ASKED, PASSWORD, NO, PASSWORD, NO, PASSWORD, NO), "refused", 3),
    (ASKED, "none", 0),
])
def test_how_a_logon_went(tmp_path, cipher, mac, sizes, expected, refused) -> None:
    summary = _read(tmp_path, _connection(*sizes, cipher=cipher, mac=mac))
    assert [(row.logon, row.refused_count) for row in summary.logons] == [(expected, refused)]


def test_a_session_whose_first_answer_was_glued_to_the_next(tmp_path) -> None:
    said = _handshake() + _sealed("aes128-ctr", "hmac-sha2-256", *ASKED, PASSWORD)
    glued = b"".join(data for _side, data in _sealed("aes128-ctr", "hmac-sha2-256", YES, -400))
    said += [("d", glued)] + _sealed("aes128-ctr", "hmac-sha2-256", 40, -90, 40, -60, 40, -300)
    assert _read(tmp_path, tcp(22, said)).logons[0].logon == "accepted"


def test_guessing(tmp_path) -> None:
    vain = [_connection(*ASKED, *(PASSWORD, NO) * 3, sport=40_000 + n, at=1_600_000_000.0 + 30 * n) for n in range(4)]
    summary = _read(tmp_path, *vain)
    assert _titles(summary) == [("high", "SSH password guessing", CLIENT, DEVICE)] and summary.detections[0]["attack"] == "T1110.001"
    assert "12 logons: 12 refused" in summary.detections[0]["details"] and "4 connections without a session" in summary.detections[0]["details"]
    won = _connection(*ASKED, PASSWORD, YES, 40, -500, sport=41_000, at=1_600_000_200.0)
    assert _titles(_read(tmp_path, *vain, won, name="won.pcap")) == [("critical", "SSH password guessing, one accepted", CLIENT, DEVICE)]


def test_a_job_with_an_old_key(tmp_path) -> None:
    summary = _read(tmp_path, *(_connection(*ASKED, KEY, NO, sport=40_000 + n, at=1_600_000_000.0 + 3600 * n) for n in range(12)))
    assert _titles(summary) == [("warning", "SSH logons refused many times", CLIENT, DEVICE)]


def test_a_few_refusals_are_only_listed(tmp_path) -> None:
    summary = _read(tmp_path, _connection(*ASKED, PASSWORD, NO, PASSWORD, NO, PASSWORD, YES))
    assert not summary.detections and summary.logons[0].refused_count == 2


@pytest.mark.parametrize(("listener", "severity"), [(PUBLIC, "high"), (OTHER, "warning")])
def test_a_server_that_dials_out(tmp_path, listener, severity) -> None:
    swapped = [("c" if side == "d" else "d", data) for side, data in _handshake() + _sealed("aes128-ctr", "hmac-sha2-256", *ASKED, PASSWORD, YES)]
    summary = _read(tmp_path, tcp(443, swapped, client=DEVICE, device=listener))
    assert _titles(summary) == [(severity, "SSH server dialled out", DEVICE, listener)] and summary.detections[0]["attack"] == "T1219"
    assert (summary.logons[0].client, summary.logons[0].server, summary.logons[0].logon) == (listener, DEVICE, "accepted, by password")


def test_host_keys(tmp_path) -> None:
    changed = _read(tmp_path, _connection(key=_key(1)), _connection(key=_key(2), sport=40_001, at=1_600_000_100.0))
    assert _titles(changed) == [("warning", "SSH host key changed", CLIENT, DEVICE)] and changed.detections[0]["attack"] == "T1557"
    shared = _read(tmp_path, _connection(), _connection(device=OTHER, sport=40_001, at=1_600_000_100.0), name="shared.pcap")
    found, = shared.detections
    assert (found["severity"], found["summary"]) == ("low", "One SSH host key on several servers") and "src" not in found and "attack" not in found
    # One service has many public addresses.
    assert not _read(tmp_path, _connection(device=PUBLIC), _connection(device="93.184.216.35", sport=40_001), name="public.pcap").detections


def test_weak_algorithms_only_where_they_were_agreed_on(tmp_path) -> None:
    weak = _read(tmp_path, _connection(kex="diffie-hellman-group1-sha1", cipher="3des-cbc", mac="hmac-md5"))
    assert _titles(weak) == [("low", "Weak SSH algorithms in use", CLIENT, DEVICE)] and "attack" not in weak.detections[0]
    offered = _read(tmp_path, _connection(kex="curve25519-sha256,diffie-hellman-group1-sha1,kex-strict-{}-v00@openssh.com"), name="offered.pcap")
    assert not offered.detections


def test_terrapin(tmp_path) -> None:
    chacha = "chacha20-poly1305@openssh.com"
    assert _titles(_read(tmp_path, _connection(cipher=chacha, kex="curve25519-sha256"))) == [("low", "SSH open to the Terrapin attack", CLIENT, DEVICE)]
    assert not _read(tmp_path, _connection(cipher=chacha), name="strict.pcap").detections


def test_protocol_1(tmp_path) -> None:
    exponent, modulus = b"\x00\x06\x23", struct.pack(">H", 2048) + b"\xc5" * 256
    body = b"\x02" + bytes(8) + b"\0\0\3\0" + exponent + modulus + b"\0\0\x08\0" + exponent + modulus + bytes(12)
    public_key = struct.pack(">I", len(body) + 4) + bytes(8 - (len(body) + 4) % 8) + body + b"crc!"
    used = _read(tmp_path, tcp(22, [("d", b"SSH-1.99-OpenSSH_3\n"), ("c", b"SSH-1.5-Old\n"), ("d", public_key)]))
    assert _titles(used) == [("warning", "SSH protocol 1 in use", CLIENT, DEVICE)]
    assert (used.host_keys[0].kind, used.host_keys[0].bits, used.logons[0].logon) == ("RSA1", 2048, "not readable")
    offered = _read(tmp_path, _connection(server="SSH-1.99-Cisco-1.25"), name="offered.pcap")
    assert _titles(offered) == [("low", "SSH protocol 1 still offered", CLIENT, DEVICE)]
    # A scanner asks a server of today for the old version, in vain.
    assert not _read(tmp_path, tcp(22, [("d", b"SSH-2.0-OpenSSH_9\r\n"), ("c", b"SSH-1.5-Scan\r\n")]), name="scan.pcap").detections


@pytest.mark.parametrize(("device", "port", "expected"), [
    (PUBLIC, 443, ("warning", "T1571")), (PUBLIC, 40022, ("low", None)), (DEVICE, 80, ("low", None)), (DEVICE, 40022, None), (PUBLIC, 2222, None),
])
def test_unusual_ports(tmp_path, device, port, expected) -> None:
    found = _read(tmp_path, _connection(device=device, port=port)).detections
    assert [(item["severity"], item.get("attack")) for item in found] == ([expected] if expected else [])
    assert all(item["summary"] == "SSH on an unusual port" for item in found)


def test_what_else_goes_over_port_22(tmp_path) -> None:
    web = tcp(22, [("c", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], device=PUBLIC)
    summary = _read(tmp_path, web)
    assert summary.session_count == 0 and [(row.spoken, row.connection_count) for row in summary.others] == [("HTTP", 1)]
    assert _titles(summary) == [("warning", "Something other than SSH on port 22", CLIENT, PUBLIC)]
    older = _read(tmp_path, tcp(22, [("c", bytes(range(48))), ("d", bytes(range(64)))], device=PUBLIC, opened=False), name="older.pcap")
    assert "began before the capture" in older.others[0].spoken and not older.detections


def test_ssh_inside_a_websocket(tmp_path) -> None:
    said = [("c", b"GET /x HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"), ("d", b"HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            ("d", b"\x82\x16SSH-2.0-OpenSSH_9.6 Deb")]
    summary = _read(tmp_path, tcp(8080, said))
    assert _titles(summary) == [("warning", "SSH inside a WebSocket", CLIENT, DEVICE)] and summary.detections[0]["attack"] == "T1572"
    assert "no connection of its own" in render_ssh_summary(summary)


def test_a_logon_from_the_internet(tmp_path) -> None:
    summary = _read(tmp_path, _connection(*ASKED, PASSWORD, YES, client=PUBLIC))
    assert _titles(summary) == [("warning", "SSH logon from the internet", PUBLIC, DEVICE)] and summary.detections[0]["attack"] == "T1133"


def test_a_server_that_says_something_before_its_version(tmp_path) -> None:
    said = _handshake()
    said[0] = ("d", b"Be good.\r\nReally.\r\n" + said[0][1])
    assert _read(tmp_path, tcp(22, said)).servers[0].software == "OpenSSH_9.6 Debian"


def test_connections_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(ssh, "_MAX_SESSIONS", 1)
    summary = _read(tmp_path, *(_connection(sport=40_000 + n) for n in range(3)))
    assert summary.session_count == 1 and "2 SSH connections beyond the first 1" in summary.errors[0] and "PCAPPER_MAX_SSH_SESSIONS" in summary.errors[0]


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _read(tmp_path, _connection(*ASKED, PASSWORD, YES))
    path = tmp_path / "talk.pcap"
    assert analyze_ssh(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk


def test_several_captures_as_one(tmp_path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    merged = merge_generic_rollup_summaries([
        _read(tmp_path, _connection(*ASKED, PASSWORD, NO, sport=40_000 + n, at=1_600_000_000.0 + n), name=f"{n}.pcap") for n in range(2)])
    logon, = merged.logons
    assert (logon.session_count, logon.refused_count, merged.host_keys[0].session_count, len(merged.connections)) == (2, 2, 2, 2)
    assert "all captures (2)" in render_ssh_summary(merged)
