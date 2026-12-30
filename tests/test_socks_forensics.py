"""--socks: connections through a proxy by their handshake, with target and
outcome, and what they prove."""

from __future__ import annotations

from ipaddress import ip_address
from pathlib import Path

import ot_talk
import pytest
from ot_talk import CLIENT, DEVICE, T0, save, tcp

import pcapper.socks as socks
from pcapper.creds import analyze_creds
from pcapper.reporting import render_socks_summary
from pcapper.socks import SocksSummary, analyze_socks

STRANGER = "45.77.1.2"
OPEN = [("c", b"\5\1\0"), ("d", b"\5\0")]
BY_PASSWORD = [("c", b"\5\1\2"), ("d", b"\5\2"), ("c", b"\1\3ann\7made-up"), ("d", b"\1\0")]


def _address(target: str, port: int) -> bytes:
    if target.replace(".", "").isdigit() or ":" in target:
        raw = ip_address(target).packed
        return (b"\1" if len(raw) == 4 else b"\4") + raw + port.to_bytes(2, "big")
    return b"\3" + bytes([len(target)]) + target.encode() + port.to_bytes(2, "big")


def ask(target: str, port: int, command: int = 1) -> tuple[str, bytes]:
    return "c", b"\5" + bytes([command, 0]) + _address(target, port)


def say(code: int = 0) -> tuple[str, bytes]:
    return "d", b"\5" + bytes([code, 0]) + _address("10.0.0.9", 40_000)


def run(folder: Path, *talks: list, name: str = "talk.pcap") -> SocksSummary:
    return analyze_socks(save(folder, *talks, name=name), show_status=False)


def told(summary: SocksSummary) -> list[tuple]:
    return [(item["severity"], item["summary"], item["src"], item["dst"], item.get("attack", "")) for item in summary.detections]


def test_socks5_with_what_went_through(tmp_path: Path) -> None:
    web = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
    summary = run(tmp_path, tcp(1080, [*OPEN, ask("www.example.com", 80), say(), ("c", web), ("d", b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 500)]))
    row, = summary.connections
    assert (row.client, row.server, row.port, row.version, row.method, row.command) == (CLIENT, DEVICE, 1080, "SOCKS5", "none", "connect")
    assert (row.target, row.target_port, row.outcome, row.carries) == ("www.example.com", 80, "granted", "HTTP (www.example.com)")
    assert (row.client_bytes, row.server_bytes, row.packet, row.dialled_out) == (3 + 22 + len(web), 2 + 10 + 519, 4, False)
    assert summary.detections == [] and summary.logons == []


@pytest.mark.parametrize("target, port", [("10.0.0.7", 22), ("fd00::7", 443), ("a", 1)])
def test_each_kind_of_address(tmp_path: Path, target: str, port: int) -> None:
    row, = run(tmp_path, tcp(9050, [*OPEN, ask(target, port), say()])).connections
    assert (row.target, row.target_port) == (target, port)


@pytest.mark.parametrize("asked, target, version, account", [
    (b"\4\1\1\xbb\x5d\xb8\xd8\x22ann\0", "93.184.216.34", "SOCKS4", "ann"), (b"\4\1\1\xbb\0\0\0\1\0example.com\0", "example.com", "SOCKS4a", "")])
def test_socks4(tmp_path: Path, asked: bytes, target: str, version: str, account: str) -> None:
    row, = run(tmp_path, tcp(1080, [("c", asked), ("d", b"\0\x5a\1\xbb\x7f\0\0\1"), ("c", b"\x16\3\1\0\2\1\0")])).connections
    assert (row.target, row.target_port, row.version, row.account, row.outcome, row.carries) == (target, 443, version, account, "granted", "TLS")
    row, = run(tmp_path, tcp(1080, [("c", asked), ("d", b"\0\x5b" + bytes(6))])).connections
    assert row.outcome == "failed"


def test_pieces_and_order_of_the_segments_do_not_matter(tmp_path: Path) -> None:
    said = [("c", b"\5\1\0"), ("d", b"\5\0"), *(("c", part) for part in (b"\5\1", b"\0\3\x0f", b"www.example", b".com\0\x50")), say()]
    packets = tcp(1080, said)
    packets[6], packets[7] = packets[7], packets[6]
    row, = run(tmp_path, packets).connections
    assert (row.target, row.target_port, row.outcome) == ("www.example.com", 80, "granted")


@pytest.mark.parametrize("said, outcome", [
    ([*OPEN, ask("10.0.0.7", 80), say(5)], "failed (target refused)"), ([*OPEN, ask("10.0.0.7", 80), say(2)], "refused (not allowed)"),
    ([*OPEN, ask("10.0.0.7", 80)], "no answer captured"), ([("c", b"\5\1\0"), ("d", b"\5\xff")], "refused (no common logon)"),
    ([*OPEN], "nothing asked for"), ([*BY_PASSWORD[:3], ("d", b"\1\1")], "logon refused")])
def test_how_it_ends(tmp_path: Path, said: list, outcome: str) -> None:
    assert [row.outcome for row in run(tmp_path, tcp(1080, said)).connections] == [outcome]


@pytest.mark.parametrize("port, said", [
    (4455, [("c", b"\x16\3\3\0\2\1\0"), ("d", b"\x16\3\3\0\2\2\0")]),
    (1080, [("c", b"\5\1\0")]),  # nobody answers
    (1080, [("c", b"\5\0\0\x83\x10\0\0\0"), ("d", b"\5\0\2\3\x10\0\0\0")]),  # RPC in pieces
    (4455, [("c", b"\5\1\0"), ("d", b"\5\0")]),  # on any other port it needs more than that
    (1080, [("c", b"\5\1\0"), ("d", b"\5\0"), ("c", b"\5\x77\0\1\1\2\3\4\0\x50")]),
    (1080, [("c", b"\5\1\0"), ("d", b"hello")]), (1080, [("c", b"\5\1\0"), ("d", b"\5\2")]),
])
def test_what_is_no_proxy(tmp_path: Path, port: int, said: list) -> None:
    summary = run(tmp_path, tcp(port, said))
    assert (summary.connections, summary.detections, summary.errors) == ([], [], []) and "no SOCKS proxy traffic" in render_socks_summary(summary)


def test_the_logon_goes_to_creds_and_not_into_the_report(tmp_path: Path) -> None:
    capture = save(tmp_path, tcp(1080, [*BY_PASSWORD, ask("example.com", 80), say()]))
    summary = analyze_socks(capture, show_status=False)
    assert [(row.account, row.secret, row.outcome, row.packet, row.ts) for row in summary.logons] == [("ann", "made-up", "accepted", 6, T0 + 5)]
    text = render_socks_summary(summary)
    assert "made-up" not in text + repr(summary) and "ann" in text and "--creds" in text
    hits = [hit for hit in analyze_creds(capture, show_status=False).hits if hit.protocol == "SOCKS"]
    assert [(hit.username, hit.secret, hit.outcome, hit.dst_ip, hit.dst_port) for hit in hits] == [("ann", "made-up", "ok", DEVICE, 1080)]


def _dialled_out(*said: tuple[str, bytes]) -> list:
    """DEVICE calls the stranger, who then speaks as the client."""
    swapped = [("d" if side == "c" else "c", data) for side, data in said]
    return tcp(443, swapped, client=DEVICE, device=STRANGER)


def test_reverse_proxy(tmp_path: Path) -> None:
    summary = run(tmp_path, _dialled_out(*OPEN, ask("10.0.0.7", 445), say()))
    assert told(summary) == [("high", "Reverse SOCKS proxy", DEVICE, STRANGER, "T1090")]
    assert summary.detections[0]["details"] == f"called {STRANGER}:443 and serves as its proxy; 1 connection: 10.0.0.7:445"
    assert "dials out" in render_socks_summary(summary)


def _through(*targets: tuple[str, int], client: str = CLIENT, proxy: str = DEVICE, code: int = 0, start: list = OPEN, at: float = T0) -> list:
    return [packet for number, (target, port) in enumerate(targets)
            for packet in tcp(1080, [*start, ask(target, port), say(code)], client=client, device=proxy, sport=41_000 + number, at=at + number)]


def test_proxy_that_the_internet_uses(tmp_path: Path) -> None:
    assert told(run(tmp_path, _through(("example.com", 25), client=STRANGER))) == [("high", "Open SOCKS proxy used from the internet", STRANGER,
        DEVICE, "T1090")]
    assert told(run(tmp_path, _through(("example.com", 25), client=STRANGER, start=BY_PASSWORD)))[0][:2] == ("warning",
        "SOCKS proxy used from the internet")
    refused = run(tmp_path, _through(("example.com", 25), client=STRANGER, code=2))
    assert told(refused) == [("low", "SOCKS proxy used from the internet, refused", STRANGER, DEVICE, "")]


def test_proxy_on_the_internet(tmp_path: Path) -> None:
    summary = run(tmp_path, _through(("example.com", 443), ("example.org", 443), proxy=STRANGER))
    assert told(summary) == [("warning", "SOCKS proxy on the internet used", CLIENT, STRANGER, "T1090.002")]
    assert summary.detections[0]["details"] == "2 connections: example.com:443, example.org:443"


def test_admin_services_through_a_proxy(tmp_path: Path) -> None:
    summary = run(tmp_path, _through(("10.0.0.7", 445), ("fileserver", 3389), ("example.com", 22), ("10.0.0.7", 8080)))
    assert told(summary) == [("warning", "Admin service reached through a SOCKS proxy", CLIENT, DEVICE, "T1090.001")]
    assert summary.detections[0]["details"] == "SMB on 10.0.0.7, RDP on fileserver"
    refused = run(tmp_path, _through(("10.0.0.7", 445), code=5))
    assert told(refused) == [("low", "Admin service reached through a SOCKS proxy, refused", CLIENT, DEVICE, "")]


def test_scan_through_a_proxy(tmp_path: Path) -> None:
    summary = run(tmp_path, _through(*((f"10.0.7.{number}", 80) for number in range(25)), code=5))
    assert told(summary) == [("high", "Scan through a SOCKS proxy", CLIENT, DEVICE, "T1046")]
    assert run(tmp_path, _through(*((f"10.0.7.{number}", 80) for number in range(25)))).detections == []
    assert told(run(tmp_path, _through(*(("fileserver", port) for port in range(8000, 8025)), code=5)))[0][1] == "Scan through a SOCKS proxy"
    assert run(tmp_path, _through(*((f"www{number}.example.com", 443) for number in range(25)), code=5)).detections == []  # a browser


def test_limits_are_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socks, "_MOST_CONNECTIONS", 3)
    summary = run(tmp_path, _through(*((f"h{number}.example", 80) for number in range(6))))
    assert len(summary.connections) == 3 and "PCAPPER_MAX_SOCKS_CONNECTIONS" in summary.errors[0]


def test_several_captures_and_packets_in_memory(tmp_path: Path) -> None:
    from pcapper.pcap_cache import load_packets
    from pcapper.rollup import merge_generic_rollup_summaries

    first = run(tmp_path, _through(("example.com", 443), proxy=STRANGER), name="a.pcap")
    second = run(tmp_path, _through(("example.org", 443), ("example.com", 443), proxy=STRANGER, at=T0 + 3600), name="b.pcap")
    both = merge_generic_rollup_summaries([first, second])
    assert "3 connections" in render_socks_summary(both)
    capture = tmp_path / "a.pcap"
    packets, meta = load_packets(capture, show_status=False)
    assert repr(analyze_socks(capture, show_status=False)) == repr(analyze_socks.__wrapped__(capture, show_status=False, packets=packets, meta=meta))
    assert ot_talk.CLIENT in render_socks_summary(both)


# ---- EarthWorm


def _worm(kind: int, number: int = 0) -> bytes:
    return bytes([1, kind]) + number.to_bytes(4, "big")


def _worm_talks(*, asks: int = 0x04D2, answers: int = 0x04D2, together: bool = False) -> list[list]:
    """The agent in the network registers, is asked for a connection, makes it, and serves over it."""
    first = tcp(8888, [("c", _worm(1)), ("d", _worm(2) + _worm(3, asks) if together else _worm(2)), *([] if together else [("d", _worm(3, asks))])], device=STRANGER)
    begins = [("d", _worm(5, answers) + b"\5\2\0\1")] if together else [("d", _worm(5, answers)), ("d", b"\5\2\0\1")]
    second = [("c", _worm(4, asks)), *begins, ("c", b"\5\0"), ("d", b"\5\1\0" + _address("10.0.0.50", 80)), ("c", b"\5\0\0" + _address("0.0.0.0", 0)),
              ("d", b"GET / HTTP/1.1\r\nHost: 10.0.0.50\r\n\r\n"), ("c", b"HTTP/1.1 200 OK\r\n\r\n")]
    return [first, tcp(8888, second, device=STRANGER, sport=41_000, at=T0 + 20)]


@pytest.mark.parametrize("together", [False, True])
def test_earthworm_with_what_it_served(tmp_path: Path, together: bool) -> None:
    summary = run(tmp_path, *_worm_talks(together=together))
    assert told(summary) == [("critical", socks.WORM, CLIENT, STRANGER, "T1090")]
    worm, = summary.worms
    assert (worm.agent, worm.server, worm.port, worm.registered, worm.asked_for, worm.tunnels, worm.packet) == (CLIENT, STRANGER, 8888, 1, 1, 1, 4)
    row, = summary.connections
    assert (row.server, row.client, row.target, row.carries, row.dialled_out) == (CLIENT, STRANGER, "10.0.0.50", "HTTP (10.0.0.50)", True)
    assert "1 connection for its users: 10.0.0.50:80" in summary.detections[0]["details"] and socks.WORM in render_socks_summary(summary)


def test_earthworm_that_waits_for_its_users(tmp_path: Path) -> None:
    summary = run(tmp_path, _worm_talks()[0])
    assert told(summary) == [("high", socks.WORM, CLIENT, STRANGER, "T1090")] and "no user came" in summary.detections[0]["details"]


def test_an_answer_for_another_connection_proves_no_earthworm(tmp_path: Path) -> None:
    summary = run(tmp_path, _worm_talks(answers=0x1337)[1])
    assert summary.worms == [] and [title for _severity, title, *_ends in told(summary)] == ["Reverse SOCKS proxy"]
    for talk in ([("c", _worm(1)), ("d", b"\1\1\0\0\0\0")], [("c", _worm(1, 7)), ("d", _worm(2))], [("c", _worm(1) + b"x"), ("d", _worm(2))]):
        assert run(tmp_path, tcp(8888, talk, device=STRANGER), name="other.pcap").worms == []


def test_services_and_protocols_name_socks_on_any_port(tmp_path: Path) -> None:
    from pcapper.protocols import analyze_protocols
    from pcapper.reporting.protocols import shown_by
    from pcapper.services import analyze_services

    path = save(tmp_path, *_worm_talks(), tcp(8080, [*OPEN, ask("www.example.com", 80), say()], sport=42_000))
    names = {(asset.ip, asset.port): asset.service_name for asset in analyze_services(path, show_status=False).assets}
    assert names == {(STRANGER, 8888): "SOCKS", (DEVICE, 8080): "SOCKS"} and shown_by("SOCKS") == "--socks"
    assert {talk.protocol for talk in analyze_protocols(path, show_status=False).conversations} == {"SOCKS"}


def test_many_earthworms_take_no_long_time(tmp_path: Path) -> None:
    import time

    worms = [socks.EarthWorm(f"10.0.{n >> 8}.{n & 255}", STRANGER, 8888, tunnels=1) for n in range(3_000)]
    rows = [socks.SocksConnection(STRANGER, 8888, worm.agent, 40_000, "SOCKS5", dialled_out=True) for worm in worms]
    began = time.process_time()
    assert len(list(socks._worm_findings(worms, rows))) == 3_000
    for _ in range(200):
        socks._worm_messages(_worm(4, 7) * 10_000)
    assert time.process_time() - began < 3


def test_earthworm_without_its_handshakes_is_no_open_proxy(tmp_path: Path) -> None:
    """Its own words show who called whom: the server on the internet is not
    the client of a proxy that waits here."""
    talks = [[packet for packet in talk if "S" not in packet["TCP"].flags] for talk in _worm_talks()]
    summary = run(tmp_path, *talks)
    assert [row["summary"] for row in summary.detections] == ["Reverse SOCKS proxy of EarthWorm"]
    assert all(row.dialled_out for row in summary.connections)
