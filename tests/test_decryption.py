"""--decrypt: which connections the keys open, what is written of them, and
what is said of the others."""

from __future__ import annotations

import base64
import ssl
import subprocess
from pathlib import Path

import keyed_talk as talk
import pytest
from scapy.layers.inet import IP, TCP
from scapy.utils import rdpcap, wrpcap

from pcapper import decryption
from pcapper.decryption import DecryptConfig, DecryptSummary, SshStory, decrypt_capture, merge_decrypt_summaries, read_keylog
from pcapper.reporting import _style
from pcapper.reporting.decrypt import render_decrypt_summary

needs_tshark = pytest.mark.skipif(decryption._tshark_path() is None, reason="needs tshark")
ANSWER = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"


def _ask(page: int) -> bytes:
    return b"GET /page%d HTTP/1.1\r\nHost: test.example\r\n\r\n" % page


def _decrypt(tmp_path: Path, packets: list, *, tls: Path | None = None, ssh: Path | None = None, limit: int = 50) -> DecryptSummary:
    path = tmp_path / "talk.pcap"
    wrpcap(str(path), packets)
    return decrypt_capture(path, DecryptConfig(True, tls, ssh, tmp_path / "out", limit), tmp_path / "out")


def _told(summary: DecryptSummary) -> list[tuple[str, str, str, int, int]]:
    return [(row.client, row.holds, row.why_not, row.sent, row.received) for row in summary.connections]


# ---- with tshark -----------------------------------------------------------


@needs_tshark
@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3], ids=["TLS 1.2", "TLS 1.3"])
def test_only_what_a_key_opens_counts_as_decrypted(tmp_path: Path, version: ssl.TLSVersion) -> None:
    """Three connections, the keys of two, and other traffic before them:
    tshark numbers TLS connections by themselves, not as TCP ones."""
    keys = tmp_path / "keys.log"
    packets = [packet for n in range(4) for packet in talk.plain(40000 + n, talk.T0 - 60 + n)]
    for n in range(3):
        packets += talk.tls(tmp_path, 50000 + n, talk.T0 + 10 * n, _ask(n), ANSWER, keys if n < 2 else None, version)
    summary = _decrypt(tmp_path, packets, tls=keys)
    assert _told(summary) == [
        ("10.0.0.5:50000", "HTTP/1.1", "", len(_ask(0)), len(ANSWER)),
        ("10.0.0.5:50001", "HTTP/1.1", "", len(_ask(1)), len(ANSWER)),
        ("10.0.0.5:50002", "", "no key for it in the log", 0, 0),
    ]
    assert not summary.errors
    texts = [Path(row.output).read_text(encoding="utf-8") for row in summary.connections if row.output]
    assert ["GET /page0" in text and "hello" in text for text in texts] == [True, False] and "GET /page1" in texts[1]
    # The same as a capture without encryption, for the other reports.
    plain = rdpcap(summary.plain_captures[0])
    assert [bytes(packet[TCP].payload) for packet in plain if packet[TCP].payload] == [_ask(0), ANSWER, _ask(1), ANSWER]
    assert all(IP(bytes(packet)[:]).src in (talk.CLIENT, talk.WEB) for packet in plain)
    text = render_decrypt_summary(summary)
    assert "2 of 3 TLS connections decrypted" in text and "1 not decrypted: no key for it in the log" in text and "test.example" in text


@needs_tshark
def test_a_connection_without_its_beginning(tmp_path: Path) -> None:
    keys = tmp_path / "keys.log"
    whole = talk.tls(tmp_path, 50000, talk.T0, _ask(0), ANSWER, keys)
    summary = _decrypt(tmp_path, whole[6:], tls=keys)
    assert [row.why_not for row in summary.connections] == ["its beginning is not in the capture"]
    assert summary.connections[0].client == "10.0.0.5:50000" and not summary.plain_captures


@needs_tshark
def test_the_limit_counts_what_can_be_opened(tmp_path: Path) -> None:
    keys = tmp_path / "keys.log"
    packets = []
    for n in range(4):
        packets += talk.tls(tmp_path, 50000 + n, talk.T0 + 10 * n, _ask(n), ANSWER, keys if n else None)
    summary = _decrypt(tmp_path, packets, tls=keys, limit=2)
    assert [row.client[-1] for row in summary.connections if row.output] == ["1", "2"]
    assert summary.notes == ["1 more TLS connection with a key left out (--decrypt-limit 2)"]


@needs_tshark
def test_ssh_is_told_by_what_was_done(tmp_path: Path) -> None:
    one, two = talk.Ssh(51000, talk.T0), talk.Ssh(51001, talk.T0 + 100)
    for ssh in (one, two):
        for up, message in talk.session():
            ssh.say(up, message)
    keys = tmp_path / "ssh.log"
    keys.write_text(one.key)
    summary = _decrypt(tmp_path, one.packets + two.packets, ssh=keys)
    first, second = summary.connections
    assert (first.name, first.holds) == ("tester", 'command "uname -a", exit status 3; shell; connection to 10.1.1.1:3389')
    assert (first.sent, first.received) == (7 + 6, 24 + 19 + 8 + 8)
    assert second.why_not == "no key for it in the log" and not second.output
    text = Path(first.output).read_text(encoding="utf-8")
    assert "logon as tester with a password 'wrong': refused" in text and "'made-up': accepted" in text
    assert "a warning" in text and "$ whoami\ntester" in text and "\x1b" not in text and "box\x07" not in text
    assert "made-up" not in render_decrypt_summary(summary)


# ---- without ---------------------------------------------------------------


def _row(**cells: object) -> str:
    names = (*decryption._FIELDS, decryption._TLS_NUMBER)
    usual = {"frame.number": 1, "frame.time_epoch": talk.T0, "tcp.stream": 0, "ip.src": talk.CLIENT, "tcp.srcport": 50000, "ip.dst": talk.WEB,
             "tcp.dstport": 443, "tls.stream": 0}
    given = {**usual, **{name.replace("__", "."): value for name, value in cells.items()}}
    return "\t".join(str(given.get(name, "")) for name in names)


def _seen(*rows: str) -> list[decryption._Seen]:
    return decryption._seen((row.split("\t") for row in rows), {"TLS", "SSH"})


def test_who_is_the_client() -> None:
    back = {"ip.src": talk.WEB, "tcp.srcport": 443, "ip.dst": talk.CLIENT, "tcp.dstport": 50000}
    hello = {"tls.handshake.type": "1", "tls.handshake.random": "AB" * 32, "tls.handshake.extensions_server_name": "test.example"}
    names = (*decryption._FIELDS, decryption._TLS_NUMBER)

    def row(**cells: object) -> str:
        return "\t".join(str({"frame.number": 1, "frame.time_epoch": 1.0, "tcp.stream": 0, **cells}.get(name, "")) for name in names)

    seen, = _seen(row(**back), row(**{**hello, "ip.src": talk.CLIENT, "tcp.srcport": 50000, "ip.dst": talk.WEB, "tcp.dstport": 443}))
    assert (seen.client, seen.server, seen.name, seen.keys) == ("10.0.0.5:50000", "192.0.2.7:443", "test.example", {"ab" * 32})
    # A server on a high port, known by the hello of its client.
    seen, = _seen(row(**{**hello, "ip.src": talk.CLIENT, "tcp.srcport": 3000, "ip.dst": talk.WEB, "tcp.dstport": 8443}))
    assert seen.client == "10.0.0.5:3000"
    # In a tunnel the addresses inside count; IPv6 has fields of its own.
    seen, = _seen(row(**{**hello, "ip.src": f"203.0.113.1,{talk.CLIENT}", "tcp.srcport": 50000, "ip.dst": f"203.0.113.2,{talk.WEB}", "tcp.dstport": 443}))
    assert (seen.client, seen.server) == ("10.0.0.5:50000", "192.0.2.7:443")
    seen, = _seen(row(**{**hello, "ipv6.src": "fe80::1", "tcp.srcport": 50000, "ipv6.dst": "fe80::2", "tcp.dstport": 443}))
    assert (seen.client, seen.server) == ("fe80::1:50000", "fe80::2:443")


def test_a_tshark_that_does_not_number_tls_connections(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Older ones know no tls.stream and follow TLS by the TCP connection."""
    asked: list[bool] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        asked.append("tls.stream" in command)
        if asked[-1]:
            return subprocess.CompletedProcess(command, 1, "", "tshark: Some fields aren't valid:\n\ttls.stream\n")
        return subprocess.CompletedProcess(command, 0, _row(**{"tcp.stream": 7}).rpartition("\t")[0] + "\n", "")

    monkeypatch.setattr(decryption.subprocess, "run", run)
    errors: list[str] = []
    rows = list(decryption._listing(tmp_path / "x.pcap", {"TLS": tmp_path / "k"}, errors))
    assert asked == [True, False] and not errors and rows[0][-1] == "7"


def test_a_tshark_that_fails_or_hangs(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    errors: list[str] = []
    monkeypatch.setattr(decryption.subprocess, "run", lambda command, **_: subprocess.CompletedProcess(command, 2, "", "tshark: cut short\nin the middle"))
    assert not list(decryption._listing(tmp_path / "x.pcap", {"TLS": tmp_path / "k"}, errors))

    def hang(command: list[str], **_: object) -> None:
        raise subprocess.TimeoutExpired(command, 1)

    monkeypatch.setattr(decryption.subprocess, "run", hang)
    assert not list(decryption._listing(tmp_path / "x.pcap", {"TLS": tmp_path / "k"}, errors))
    assert errors[0] == "tshark: tshark: cut short in the middle" and "PCAPPER_TSHARK_TIMEOUT" in errors[1]


def _followed(port: int, *pieces: tuple[int, int, bytes]) -> list[str]:
    lines = ["peers:", "  - peer: 0", f"    host: {talk.WEB if port else ''}", f"    port: {443 if port else 0}",
             "  - peer: 1", f"    host: {talk.CLIENT if port else ''}", f"    port: {port}", "packets:"]
    for packet, peer, data in pieces:
        text = base64.b64encode(data).decode()
        lines += [f"  - packet: {packet}", f"    peer: {peer}", "    index: 0", f"    timestamp: {talk.T0 + packet}", "    data: !!binary |",
                  *(f"      {text[at : at + 76]}" for at in range(0, len(text), 76))]
    return [line + "\n" for line in lines]


def test_reading_what_tshark_follows() -> None:
    long = bytes(range(256)) * 3
    lines = decryption._Lines(iter([*_followed(50002, (9, 1, b"two"), (11, 0, long)), *_followed(0), *_followed(50000, (3, 1, b"peers:\npackets:"))]))
    found = []
    while (second := lines.second_peer()) is not None:
        found.append((second, [(piece.packet, piece.ts, piece.peer, piece.data) for piece in lines.pieces()]))
    assert found == [
        ("10.0.0.5:50002", [(9, talk.T0 + 9, 1, b"two"), (11, talk.T0 + 11, 0, long)]),
        ("", []),
        ("10.0.0.5:50000", [(3, talk.T0 + 3, 1, b"peers:\npackets:")]),
    ]


def test_what_a_key_log_has_keys_for(tmp_path: Path) -> None:
    log = tmp_path / "keys.log"
    log.write_text(f"# made\nCLIENT_RANDOM {'AB' * 32} 00\nCLIENT_TRAFFIC_SECRET_0 {'cd' * 32} 00\n0123456789ABCDEF SHARED_SECRET 00\nnonsense\n")
    assert read_keylog(log) == ({"ab" * 32, "cd" * 32, "0123456789abcdef"}, False)
    log.write_text("RSA 0011223344556677 00\n")  # which connection that is for, it doesn't say
    assert read_keylog(log) == (set(), True)
    hello = _row(**{"tls.handshake.type": "1", "tls.handshake.random": "ab" * 32})
    seen, = _seen(hello)
    assert [decryption._why_not(seen, known, others) for known, others in (({"ab" * 32}, False), ({"cd" * 32}, False), (set(), True))] == [
        "", "no key for it in the log", ""]


def test_a_log_that_is_missing_or_holds_no_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decryption, "_tshark_path", lambda: None)
    assert "was not found" in _decrypt(tmp_path, talk.plain(40000, talk.T0), tls=tmp_path / "none.log").errors[0]
    monkeypatch.undo()
    monkeypatch.setattr(decryption, "_tshark_path", lambda: "tshark")
    monkeypatch.setattr(decryption, "executable_path_warnings", lambda _tool: [])
    monkeypatch.setattr(decryption, "_listing", lambda *_: iter([]))
    empty = tmp_path / "empty.log"
    empty.write_text("nothing here\n")
    summary = _decrypt(tmp_path, talk.plain(40000, talk.T0), tls=empty, ssh=tmp_path / "none.log")
    assert [error.partition(": ")[2] for error in summary.errors] == ["no TLS key in it", "No such file or directory"]
    assert "no TLS connection in the capture" in render_decrypt_summary(summary)


def _story(*messages: tuple[bool, bytes]) -> SshStory:
    return SshStory([(up, place, talk.T0 + place, message) for place, (up, message) in enumerate(messages, 1)])


def test_ssh_messages() -> None:
    story = _story(*talk.session())
    assert story.account == "tester" and [what for _packet, _ts, what in story.logons] == [
        "logon as tester with a password 'wrong': refused", "logon as tester with a password 'made-up': accepted"]
    key = b"\x32" + talk.string(b"bob") + talk.string(b"ssh-connection") + talk.string(b"publickey")
    story = _story(
        (True, key + b"\0" + talk.string(b"ssh-ed25519")), (False, b"\x3c"), (True, key + b"\1" + talk.string(b"ssh-ed25519")), (False, b"\x34"),
        (True, b"\x50" + talk.string(b"tcpip-forward") + b"\1" + talk.string(b"") + talk.number(2222)), (False, b"\x51"),
        *talk.opened(5), talk.asked(5, b"subsystem", talk.string(b"sftp")),
        (True, b"\x5a" + talk.string(b"session") + talk.number(6) + bytes(8)), (False, b"\x5c" + talk.number(6) + talk.number(1)),
        (False, b"\x5a" + talk.string(b"forwarded-tcpip") + talk.number(0) + bytes(8) + talk.string(b"0.0.0.0") + talk.number(2222) + talk.string(b"203.0.113.9") + talk.number(40000)),
    )
    assert [what for _packet, _ts, what in story.logons] == ["logon as bob with a key: accepted"]
    assert [channel.told() for channel in story.channels] == [
        "asks the server to pass on what comes to any address, port 2222", "file transfer (SFTP)", "session: refused", "connection from outside to 0.0.0.0:2222"]


def test_ssh_messages_that_are_cut_short() -> None:
    for up, message in talk.session():
        for size in range(len(message)):
            _story(*talk.session()[:14], (up, message[:size]))
    _story((True, b"\x62\xff\xff\xff\xff"), (False, b"\x5b" + b"\xff" * 40), (True, b"\x32" + b"\xff" * 9), (True, b""))


@pytest.mark.parametrize(("source", "target"), [("10.0.0.5:50000", "192.0.2.7:443"), ("fe80::1:50000", "fe80::2:443")])
def test_the_plain_capture_is_valid(tmp_path: Path, source: str, target: str) -> None:
    plain = decryption._PlainCapture()
    data = bytes(range(256)) * 300 + b"!"
    plain.add(talk.T0 + 5, target, source, 0x18, 1, 1, b"later")
    plain.add(talk.T0 + 0.25, source, target, 0x18, 1, 1, data)
    plain.save(tmp_path / "x.pcap")
    plain.close()
    packets = rdpcap(str(tmp_path / "x.pcap"))
    assert b"".join(bytes(packet[TCP].payload) for packet in packets) == data + b"later"
    assert [float(packet.time) - talk.T0 for packet in packets] == [0.25, 0.25, 5.0]
    for packet in packets:
        sums = packet[TCP].chksum, getattr(packet, "chksum", None)
        fresh = packet.copy()
        del fresh[TCP].chksum
        if IP in fresh:
            del fresh[IP].chksum
        fresh = packet.__class__(bytes(fresh))
        assert (fresh[TCP].chksum, getattr(fresh, "chksum", None)) == sums


def test_what_is_text() -> None:
    assert decryption._shown("größe\r\n\tx\x00".encode() + b"y" * 30) == "größe\n\tx." + "y" * 30
    assert decryption._shown(bytes(range(200))).startswith("[200 bytes that are no text: 00 01 02") and decryption._shown(b"") == ""
    assert decryption._content_name(b"PRI * HTTP/2.0\r\n\r\nSM", b"") == "HTTP/2"
    assert decryption._content_name(b"", b"HTTP/1.0 200 OK\r\n") == "HTTP/1.0"
    assert (decryption._content_name(b"EHLO me\r\n", b""), decryption._content_name(b"\x16\x03\x01\x02\x00", b"")) == ("text", "binary data")


def test_several_captures(tmp_path: Path) -> None:
    def summary(name: str, at: float) -> DecryptSummary:
        found = decryption.DecryptedConnection("TLS", "0", "10.0.0.5:50000", "192.0.2.7:443", first_seen=at, holds="text", output=f"{name}.txt")
        return DecryptSummary(Path(name), tmp_path / name, {"TLS": "keys.log"}, [found], [f"{name}.pcap"], [f"{name} broken"], [])

    merged = merge_decrypt_summaries([summary("b", 20.0), summary("a", 10.0)])
    assert [row.output for row in merged.connections] == ["a.txt", "b.txt"] and merged.errors == ["b broken", "a broken"]
    text = render_decrypt_summary(merged)
    assert "-r -summarize --http --files --creds" in _style._ANSI_RE.sub("", text)


def test_the_names_of_files() -> None:
    assert decryption._label("10.0.0.5:50000", "192.0.2.7:443") == "10.0.0.5-50000_to_192.0.2.7-443"
    assert decryption._label("fe80::1:50000", "fe80::2:443") == "fe80_1-50000_to_fe80_2-443"
