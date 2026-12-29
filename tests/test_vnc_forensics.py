"""--vnc: how a logon went, the desktop's name and size, what was typed, pasted
or moved, and what is wrong with a desktop."""

from __future__ import annotations

import struct

import pytest
from ot_talk import CLIENT, DEVICE, save, tcp, udp
from scapy.all import rdpcap

from pcapper import vnc
from pcapper.reporting import render_vnc_summary
from pcapper.vnc import analyze_vnc

PUBLIC = "93.184.216.34"
VERSION = b"RFB 003.008\n"
OPENED = [("d", VERSION), ("c", VERSION)]
PASSWORD = [("d", b"\x01\x02"), ("c", b"\x02"), ("d", bytes(range(16))), ("c", bytes(range(100, 116)))]
IN, OUT = ("d", bytes(4)), ("d", b"\0\0\0\x01" + b"\0\0\0\x06Go now")


def _desktop(name: bytes = b"HMI-1", width: int = 1280, height: int = 800) -> list[tuple[str, bytes]]:
    return [("c", b"\x01"), ("d", struct.pack(">HH", width, height) + bytes(16) + struct.pack(">I", len(name)) + name)]


def _key(symbol: int, down: int = 1) -> bytes:
    return struct.pack(">BBHI", 4, down, 0, symbol)


def _typed(text: str) -> bytes:
    return b"".join(_key(ord(char)) + _key(ord(char), 0) for char in text)


def _read(tmp_path, *talks: list, name: str = "talk.pcap"):
    return analyze_vnc(save(tmp_path, *talks, name=name), show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst"), item.get("attack")) for item in summary.detections]


def test_a_session_with_what_was_typed_and_pasted(tmp_path) -> None:
    orders = [("c", bytes((0, 0, 0, 0)) + bytes(16)), ("c", b"\x02\0\0\x02" + bytes(8)), ("c", b"\x03\0" + bytes(8)), ("c", b"\x05\x01\0\x05\0\x06"),
              ("c", _typed("stop pumq") + _key(0xFF08) + _typed("p")), ("c", _key(0xFFE3) + _key(ord("s"))), ("c", _key(0xFFE3, 0) + _key(0xFF0D)),
              ("c", b"\x06\0\0\0\0\0\0\x05valve"), ("c", _typed("next"))]
    summary = _read(tmp_path, tcp(5900, OPENED + PASSWORD + [IN] + _desktop() + orders))
    [conv] = summary.conversations
    assert (conv.desktop, conv.screen, conv.version, conv.security, conv.logon) == ("HMI-1", "1280x800", "3.8", "VNC password", "accepted")
    assert [(row.kind, row.text) for row in summary.inputs] == [("typed", "stop pump<Ctrl+s>"), ("clipboard", "valve"), ("typed", "next")]
    assert conv.keys_typed == 17
    login, = summary.logins
    assert (login.kind, login.challenge, login.secret, login.accepted) == (
        "VNC Authentication Challenge Response", bytes(range(16)), bytes(range(100, 116)).hex(), True)
    assert _titles(summary) == [("low", "Session without encryption", CLIENT, DEVICE, None)] and "17 keys" in summary.detections[0]["details"]
    text = render_vnc_summary(summary)
    assert "HMI-1" in text and "stop pump<Ctrl+s>" in text and login.secret not in text


def test_a_refused_logon(tmp_path) -> None:
    summary = _read(tmp_path, tcp(5901, OPENED + PASSWORD + [OUT]))
    assert summary.conversations[0].handshake == "logon refused (Go now)" and summary.logons[0].logon == "refused" and not summary.detections


def test_versions_before_3_7_and_a_server_that_wants_nobody(tmp_path) -> None:
    old = [("d", VERSION), ("c", b"RFB 003.003\n"), ("d", b"\0\0\0\x02"), ("d", bytes(16)), ("c", bytes(16)), ("d", bytes(4))] + _desktop()
    [conv] = _read(tmp_path, tcp(5900, old)).conversations
    assert (conv.version, conv.logon, conv.desktop) == ("3.3", "accepted", "HMI-1")
    [away] = _read(tmp_path, tcp(5900, OPENED + [("d", b"\0" + b"\0\0\0\x08Too many")]), name="away.pcap").conversations
    assert away.handshake == "logon refused (Too many)"


def test_a_desktop_without_a_password(tmp_path) -> None:
    summary = _read(tmp_path, tcp(5900, OPENED + [("d", b"\x02\x01\x02"), ("c", b"\x01"), IN] + _desktop()))
    assert ("high", "VNC desktop without a password", CLIENT, DEVICE, None) in _titles(summary)
    offered = _read(tmp_path, tcp(5900, OPENED + [("d", b"\x02\x01\x02"), ("c", b"\x02")]), name="offered.pcap")
    assert _titles(offered) == [("warning", "VNC access without a password offered", CLIENT, DEVICE, None)]
    assert offered.conversations[0].security == "VNC password"


def test_guessing(tmp_path) -> None:
    vain = [tcp(5900, OPENED + PASSWORD + [OUT], sport=40_000 + n, at=1_600_000_000.0 + 20 * n) for n in range(10)]
    assert _titles(_read(tmp_path, *vain)) == [("high", "VNC password guessing", CLIENT, DEVICE, "T1110.001")]
    won = tcp(5900, OPENED + PASSWORD + [IN], sport=41_000, at=1_600_000_300.0)
    found = _titles(_read(tmp_path, *vain, won, name="won.pcap"))
    assert found[0] == ("critical", "VNC password guessing, one accepted", CLIENT, DEVICE, "T1110.001")


def test_from_the_internet(tmp_path) -> None:
    inside = _read(tmp_path, tcp(5900, OPENED + PASSWORD + [IN] + _desktop(), client=PUBLIC))
    assert ("high", "VNC session from the internet", PUBLIC, DEVICE, "T1133") in _titles(inside)
    answered = _read(tmp_path, tcp(5900, OPENED + PASSWORD + [OUT], client=PUBLIC), name="answered.pcap")
    assert _titles(answered) == [("warning", "VNC answers the internet", PUBLIC, DEVICE, None)]


@pytest.mark.parametrize(("chosen", "way"), [(b"\0\0\x01\x04", "VeNCrypt (TLS, certificate)"), (b"\0\0\x01\x02", "VeNCrypt (TLS, VNC password)")])
def test_vencrypt_hides_the_rest(tmp_path, chosen, way) -> None:
    said = OPENED + [("d", b"\x01\x13"), ("c", b"\x13"), ("d", b"\0\x02"), ("c", b"\0\x02"), ("d", b"\0"), ("d", b"\x01" + chosen), ("c", chosen),
                     ("d", b"\x01"), ("c", b"\x16\x03\x01" + bytes(60))]
    summary = _read(tmp_path, tcp(5900, said))
    assert summary.conversations[0].security == way and summary.conversations[0].encrypted and not summary.detections


def test_accounts_sent_as_they_are(tmp_path) -> None:
    account = struct.pack(">II", 3, 7) + b"annmade-up"
    plain = OPENED + [("d", b"\x01\x13"), ("c", b"\x13"), ("d", b"\0\x02"), ("c", b"\0\x02"), ("d", b"\0"), ("d", b"\x01\0\0\x01\0"),
                      ("c", b"\0\0\x01\0"), ("c", account), IN]
    tight = OPENED + [("d", b"\x01\x10"), ("c", b"\x10"), ("d", bytes(4)), ("d", b"\0\0\0\x01\0\0\0\x81" + bytes(12)), ("c", b"\0\0\0\x81"),
                      ("c", account), IN]
    for number, said in enumerate((plain, tight)):
        summary = _read(tmp_path, tcp(5900, said), name=f"{number}.pcap")
        login, = summary.logins
        assert (login.kind, login.account, login.secret, login.accepted) == ("VNC Account", "ann", "made-up", True)
        assert summary.logons[0].accounts == {"ann": 1} and "made-up" not in render_vnc_summary(summary)


def test_files_and_chat_of_ultravnc(tmp_path) -> None:
    def moved(kind: int, name: bytes) -> bytes:
        return bytes((7, kind, 0, 0)) + bytes(4) + struct.pack(">I", len(name)) + name

    orders = [("c", b"\x0b\0\0\0\xff\xff\xff\xff"), ("c", b"\x0b\0\0\0\0\0\0\x02hi"), ("c", moved(3, b"C:\\plan.txt")),
              ("c", moved(8, b"C:\\tool.exe,01/02/2026 03:04"))]
    summary = _read(tmp_path, tcp(5900, OPENED + PASSWORD + [IN] + _desktop() + orders))
    assert [(row.kind, row.text) for row in summary.inputs] == [
        ("chat", "hi"), ("file from the desktop", "C:\\plan.txt"), ("file to the desktop", "C:\\tool.exe")]


def test_a_session_that_began_before_the_capture(tmp_path) -> None:
    orders = [("c", b"\x03\x01" + bytes(8)), ("d", bytes(400)), ("c", b"\x05\0\0\x05\0\x06" * 2), ("c", _typed("halt"))]
    summary = _read(tmp_path, tcp(5900, orders, opened=False))
    [conv] = summary.conversations
    assert conv.handshake == "began before the capture" and summary.logons[0].logon == "before the capture"
    assert [row.text for row in summary.inputs] == ["halt"]
    # Something else that began before it proves nothing.
    noise = _read(tmp_path, tcp(5900, [("c", b"\x17\x03\x01\0\x20" + bytes(32))] * 3, opened=False), name="noise.pcap")
    assert not noise.conversations and noise.others[0].spoken == "TLS"


def test_what_else_goes_over_port_5900(tmp_path) -> None:
    web = tcp(5900, [("c", b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"), ("d", b"HTTP/1.1 200 OK\r\n\r\n")], device=PUBLIC)
    summary = _read(tmp_path, web)
    assert _titles(summary) == [("warning", "Something other than VNC on port 5900", CLIENT, PUBLIC, "T1571")]
    assert "no connection of its own" in render_vnc_summary(summary)
    assert not _read(tmp_path, udp(5900, [("c", VERSION)]), name="udp.pcap").conversations


def test_vnc_on_a_port_of_another_service(tmp_path) -> None:
    summary = _read(tmp_path, tcp(443, OPENED + PASSWORD, device=PUBLIC))
    assert _titles(summary) == [("warning", "VNC on an unusual port", CLIENT, PUBLIC, "T1571")]


def test_connections_beyond_the_limit_are_told(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(vnc, "_MAX_SESSIONS", 1)
    summary = _read(tmp_path, *(tcp(5900, OPENED, sport=40_000 + n) for n in range(3)))
    assert len(summary.conversations) == 1 and "PCAPPER_MAX_VNC_SESSIONS" in summary.errors[0]


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    from_disk = _read(tmp_path, tcp(5900, OPENED + PASSWORD + [IN] + _desktop()))
    path = tmp_path / "talk.pcap"
    assert analyze_vnc(path, show_status=False, packets=list(rdpcap(str(path)))) == from_disk


def test_several_captures_as_one(tmp_path) -> None:
    from pcapper.rollup import merge_generic_rollup_summaries

    merged = merge_generic_rollup_summaries([
        _read(tmp_path, tcp(5900, OPENED + PASSWORD + [IN] + _desktop(), at=1_600_000_000.0 + 50 * n), name=f"{n}.pcap") for n in range(2)])
    assert (len(merged.conversations), merged.logons[0].session_count, merged.desktops[0].session_count) == (2, 2, 2)
    assert "all captures (2)" in render_vnc_summary(merged)
