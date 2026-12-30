"""--ntp: time servers with their clocks, ntpd's control messages, and what else
goes over port 123. Messages are built from their bytes (RFC 5905, ntp_control.h
and ntp_request.h of ntpd)."""

from __future__ import annotations

import socket
import struct

import pytest
from scapy.all import IP, UDP, Ether, Raw, rdpcap, wrpcap

from pcapper.ntp import analyze_ntp, capture_clock
from pcapper.reporting import render_ntp_summary

T0 = 1_700_000_000.0


def _time(ts: float) -> bytes:
    whole = int(ts)
    return struct.pack("!II", whole + 2208988800, int((ts - whole) * 2**32))


def _message(mode: int, *, stratum: int = 0, leap: int = 0, version: int = 4, reference: bytes = b"\0\0\0\0", sent: float = 0.0) -> bytes:
    return bytes([leap << 6 | version << 3 | mode, stratum, 6, 0xEC]) + b"\0" * 8 + reference + b"\0" * 24 + (_time(sent) if sent else b"\0" * 8)


def _packet(src: str, dst: str, data: bytes, ts: float, sport: int = 123, dport: int = 123):
    pkt = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(load=data)
    pkt.time = ts
    return pkt


def _asked_and_told(client: str, server: str, ts: float, *, off: float = 0.0, **fields):
    fields.setdefault("stratum", 2)
    fields.setdefault("reference", socket.inet_aton("192.0.2.1"))
    return [_packet(client, server, _message(3), ts, sport=40000),
            _packet(server, client, _message(4, sent=ts + off, **fields), ts + 0.01, dport=40000)]


def _analyze(tmp_path, packets):
    path = tmp_path / "ntp.pcap"
    wrpcap(str(path), packets)
    return analyze_ntp(path, show_status=False)


def _titles(summary):
    return [(item["severity"], item["summary"], item.get("src"), item.get("dst")) for item in summary.detections]


def test_short_udp_payload_on_ntp_port_is_not_classified_as_ntp(tmp_path) -> None:
    summary = _analyze(tmp_path, [_packet("10.0.0.1", "10.0.0.2", b"\x1b\x02", T0, sport=40000)])
    assert summary.ntp_packets == 0
    assert not summary.mode_counts
    assert "no NTP traffic" in render_ntp_summary(summary)


def test_a_time_server_with_its_clients_stratum_source_and_clock(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.9", T0, off=7200.0), *_asked_and_told("10.0.0.2", "10.0.0.9", T0 + 5, off=7200.0),
               _packet("10.0.0.1", "10.0.0.8", _message(3), T0 + 6, sport=40000)]
    summary = _analyze(tmp_path, packets)
    server, silent = summary.servers
    assert (server.server, server.requests, server.replies, dict(server.clients)) == ("10.0.0.9", 2, 2, {"10.0.0.1": 2, "10.0.0.2": 2})
    assert (dict(server.strata), dict(server.references), dict(server.versions)) == ({2: 2}, {"192.0.2.1": 2}, {4: 2})
    assert server.clock["p50"] == pytest.approx(7200.0, abs=0.1)
    assert (silent.server, silent.replies) == ("10.0.0.8", 0)
    assert capture_clock(summary.servers) == (pytest.approx(7200.0, abs=0.1), 1)
    assert not summary.detections
    text = render_ntp_summary(summary)
    assert "this capture's clock is 2h behind its time server" in text
    assert "2h ahead" in text and "1 without an answer" in text


def test_a_primary_server_names_its_clock_and_one_can_run_on_its_own(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.9", T0, stratum=1, reference=b"GPS\0"),
               *_asked_and_told("10.0.0.1", "10.0.0.8", T0 + 1, stratum=6, reference=b"\x7f\x7f\x01\x00")]
    rows = {row.server: row for row in _analyze(tmp_path, packets).servers}
    assert dict(rows["10.0.0.9"].references) == {"GPS": 1}
    assert dict(rows["10.0.0.8"].references) == {"its own clock": 1}


def test_the_era_after_february_2036(tmp_path) -> None:
    later = 2_090_000_000.0  # NTP's 32-bit seconds have started over
    answer = bytearray(_message(4, stratum=2, reference=b"\x0a\0\0\1", sent=1.0))
    answer[40:48] = struct.pack("!II", int(later) + 2208988800 - 2**32, 0)
    summary = _analyze(tmp_path, [_packet("10.0.0.9", "10.0.0.1", bytes(answer), later)])
    assert summary.servers[0].clock["p50"] == pytest.approx(0.0, abs=1.0)


def test_unsynchronized_servers_and_kiss_codes(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.9", T0, leap=3, stratum=16), *_asked_and_told("10.0.0.1", "10.0.0.8", T0 + 1, stratum=0, reference=b"RATE"),
               *_asked_and_told("10.0.0.1", "10.0.0.7", T0 + 2, stratum=0, reference=b"INIT")]
    assert _titles(_analyze(tmp_path, packets)) == [
        ("low", "Time server is not synchronized", "10.0.0.9", None),
        ("low", "Time server turns clients away", "10.0.0.8", None),
        ("low", "Time server is not synchronized", "10.0.0.7", None),
    ]


def test_the_server_that_differs_from_the_others_is_named(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.7", T0), *_asked_and_told("10.0.0.1", "10.0.0.8", T0 + 1),
               *_asked_and_told("10.0.0.1", "10.0.0.9", T0 + 2, off=-3600.0)]
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [("warning", "Time servers disagree", "10.0.0.9", "10.0.0.1")]
    assert "1h behind the other 2 servers" in summary.detections[0]["details"]


def test_two_servers_apart_do_not_say_which_is_wrong_and_close_ones_agree(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.7", T0), *_asked_and_told("10.0.0.1", "10.0.0.8", T0 + 1, off=600.0),
               *_asked_and_told("10.0.0.2", "10.0.0.5", T0), *_asked_and_told("10.0.0.2", "10.0.0.6", T0 + 1, off=1.5)]
    summary = _analyze(tmp_path, packets)
    assert [title for _s, title, _src, _dst in _titles(summary)] == ["Time servers disagree"]
    assert "times 10m apart" in summary.detections[0]["details"]


def _monlist(answered: bool = False, error: int = 0, size: int = 8) -> bytes:
    return bytes([0x97 if answered else 0x17, 0, 3, 42, error << 4, 0, 0, 0]) + b"\0" * (size - 8)


@pytest.mark.parametrize("answers, expected", [
    ([_monlist(True, size=440)] * 5, ("warning", "Time server answers monlist (CVE-2013-5211)")),
    ([_monlist(True, error=7)], ("low", "Monlist asked for")),
    ([], ("low", "Monlist asked for")),
])
def test_monlist_is_judged_by_its_answer(tmp_path, answers, expected) -> None:
    packets = [_packet("10.0.0.1", "10.0.0.9", _monlist(), T0, sport=40000)]
    packets += [_packet("10.0.0.9", "10.0.0.1", answer, T0 + 0.1, dport=40000) for answer in answers]
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [(*expected, "10.0.0.1", "10.0.0.9")]
    if len(answers) == 5:
        assert "8 bytes asked, 2,200 bytes answered" in summary.detections[0]["details"]


def test_monlist_answers_nobody_asked_for_read_as_a_reflection(tmp_path) -> None:
    summary = _analyze(tmp_path, [_packet("10.0.0.9", "10.0.0.1", _monlist(True, size=440), T0)])
    assert "never asked for" in summary.detections[0]["details"]


def _control(code: int, *, answered: bool = False, refused: bool = False, data: bytes = b"") -> bytes:
    return bytes([0x16, (0x80 if answered else 0) | (0x40 if refused else 0) | code]) + b"\0" * 8 + struct.pack("!H", len(data)) + data


def test_control_messages_reads_changes_and_an_administrator_at_home(tmp_path) -> None:
    told = b'version="ntpd 4.2.8p10@1.3728", processor="x86_64", system="Linux/4.4.0", leap=0'
    packets = [
        _packet("10.0.0.1", "10.0.0.9", _control(2), T0, sport=40000),
        _packet("10.0.0.9", "10.0.0.1", _control(2, answered=True, data=told), T0 + 0.1, dport=40000),
        _packet("10.0.0.1", "10.0.0.9", _control(8, data=b"server 6.6.6.6"), T0 + 1, sport=40000),
        _packet("10.0.0.9", "10.0.0.1", _control(8, answered=True), T0 + 1.1, dport=40000),
        _packet("10.0.0.2", "10.0.0.9", _control(3, data=b"x=1"), T0 + 2, sport=40000),
        _packet("10.0.0.9", "10.0.0.2", _control(3, answered=True, refused=True), T0 + 2.1, dport=40000),
        _packet("127.0.0.1", "127.0.0.1", _control(8), T0 + 3, sport=40000),
    ]
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [
        ("low", "Time server answers control queries", "10.0.0.1", "10.0.0.9"),
        ("high", "Time server reconfigured", "10.0.0.1", "10.0.0.9"),
        ("warning", "Time server reconfiguration tried", "10.0.0.2", "10.0.0.9"),
    ]
    assert "it runs ntpd 4.2.8p10@1.3728, Linux/4.4.0" in summary.detections[0]["details"]
    assert len(summary.control) == 4  # the local one is listed, not accused
    assert "configure" in render_ntp_summary(summary)


def test_timeroasting_and_a_machine_that_signs_with_its_own_account(tmp_path) -> None:
    def signed(mode: int, rid: int, digest: bytes) -> bytes:
        return _message(mode, stratum=2, reference=b"\x0a\0\0\1", sent=T0) + struct.pack("<I", rid) + digest

    packets = []
    for step, rid in enumerate(range(1103, 1115)):
        packets.append(_packet("10.0.0.66", "10.0.0.9", signed(3, rid, b"\0" * 16), T0 + step, sport=40000))
        if rid % 2:
            packets.append(_packet("10.0.0.9", "10.0.0.66", signed(4, rid, bytes(range(16))), T0 + step + 0.1, dport=40000))
        packets.append(_packet("10.0.0.5", "10.0.0.9", signed(3, 1104, b"\0" * 16), T0 + step, sport=40001))
    summary = _analyze(tmp_path, packets)
    assert _titles(summary) == [("high", "Timeroasting", "10.0.0.66", "10.0.0.9")]
    found = summary.detections[0]
    assert "12 accounts (RID 1103 to 1114)" in found["details"] and "6 given" in found["details"]
    assert found["attack"] == "T1110.002"


def test_something_else_on_port_123_needs_both_sides(tmp_path) -> None:
    def talk(client: str, server: str, answers: int):
        rows = [_packet(client, server, b"GET /tunnel HTTP/1.1\r\n", T0 + n, sport=40000) for n in range(4)]
        return rows + [_packet(server, client, b"\xff\xfe data", T0 + n + 0.5, dport=40000) for n in range(answers)]

    summary = _analyze(tmp_path, [*talk("10.0.0.1", "93.184.216.34", 4), *talk("10.0.0.2", "10.0.0.9", 0)])
    assert _titles(summary) == [("warning", "Something other than NTP on port 123", "10.0.0.1", "93.184.216.34")]
    assert "8 datagrams" in summary.detections[0]["details"]


def test_packets_held_in_memory_give_the_same_summary(tmp_path) -> None:
    packets = [*_asked_and_told("10.0.0.1", "10.0.0.9", T0), _packet("10.0.0.1", "10.0.0.9", _monlist(), T0 + 1, sport=40000)]
    from_disk = _analyze(tmp_path, packets)
    in_memory = analyze_ntp(tmp_path / "ntp.pcap", show_status=False, packets=list(rdpcap(str(tmp_path / "ntp.pcap"))))
    assert from_disk == in_memory
