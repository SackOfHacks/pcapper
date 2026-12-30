"""Tunnels through DNS by the protocol that their tools speak: iodine, dnscat2
and the malware CAV3RN; what a client says that nobody answers so is a try."""

from __future__ import annotations

import pytest
from dns_talk import A, CLIENT, MX, NULL, OTHER, RESOLVER, TXT, Talk
from scapy.all import IP, UDP, Ether, Raw

from pcapper.dns import analyze_dns
from pcapper.protocols import analyze_protocols
from pcapper.services import analyze_services

ZONE = "t.example.org"
VERSION, LOGIN = f"vaaaakaqf2a.{ZONE}", f"laaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.{ZONE}"
WELCOME, NETWORK = b"VACK\0\0\0\1\0", b"10.9.0.1-10.9.0.2-1130-27"


def _titles(folder, talk: Talk, name: str = "dns.pcap") -> list[tuple[str, str]]:
    return [(item["severity"], item["summary"]) for item in analyze_dns(talk.save(folder, name), show_status=False).detections]


def _iodine(**ends: object) -> Talk:
    return Talk().lookup(VERSION, [WELCOME], kind=NULL, **ends).lookup(LOGIN, [NETWORK], kind=NULL, **ends)


def test_iodine_from_its_first_words_on(tmp_path) -> None:
    summary = analyze_dns(_iodine().save(tmp_path), show_status=False)
    row, = summary.detections
    assert (row["summary"], row["src"], row["dst"], row["attack"]) == ("DNS tunnel opened (iodine)", CLIENT, RESOLVER, "T1071.004")
    assert "10.9.0.1" in row["details"] and "10.9.0.2" in row["details"]


def test_iodine_with_data_both_ways(tmp_path) -> None:
    talk = _iodine()
    for n in range(12):
        talk.lookup(f"0{chr(97 + n)}aaa{'abcdefgh' * 6}{n}.{ZONE}", [b"\0\0" + bytes(300)], kind=NULL)
    assert _titles(tmp_path, talk) == [("critical", "Data tunnelled through DNS (iodine)")] or \
        _titles(tmp_path, talk) == [("high", "Data tunnelled through DNS (iodine)")]


@pytest.mark.parametrize("answer, title", [(b"VNAK\0\0\5\3\0", "DNS tunnel refused (iodine)"), (b"VFUL\0\0\0\1\0", "DNS tunnel refused (iodine)")])
def test_a_server_that_takes_no_client(tmp_path, answer: bytes, title: str) -> None:
    assert [found for _severity, found in _titles(tmp_path, Talk().lookup(VERSION, [answer], kind=NULL))] == [title]


def test_a_client_of_iodine_that_nobody_answers(tmp_path) -> None:
    assert [title for _severity, title in _titles(tmp_path, Talk().lookup(VERSION, kind=NULL, result=3))] == ["DNS tunnel tried (iodine)"]


def test_iodine_past_dns(tmp_path) -> None:
    talk = Talk()
    for n in range(4):
        for ends in ((CLIENT, OTHER, 41000, 53), (OTHER, CLIENT, 53, 41000)):
            packet = Ether() / IP(src=ends[0], dst=ends[1]) / UDP(sport=ends[2], dport=ends[3]) / Raw(b"\x10\xd1\x9e\x21" + bytes(500))
            packet.time = 1_700_000_000.0 + len(talk.packets) / 10
            talk.packets.append(packet)
    assert [title for _severity, title in _titles(tmp_path, talk)] == ["Data tunnelled through DNS (iodine)"]


def _cat(kind: int, session: int, rest: bytes, number: int = 7) -> str:
    text = (number.to_bytes(2, "big") + bytes([kind]) + session.to_bytes(2, "big") + rest).hex()
    return ".".join(text[at : at + 60] for at in range(0, len(text), 60))


@pytest.mark.parametrize("kind", [TXT, MX])
def test_dnscat2(tmp_path, kind: int) -> None:
    def answer(session: int, rest: bytes, what: int) -> object:
        said = _cat(what, session, rest, 9)
        return said.replace(".", "").encode() if kind == TXT else b"\0\x0a" + b"".join(bytes([len(part)]) + part.encode() for part in f"{said}.{ZONE}".split(".")) + b"\0"

    talk = Talk().lookup(f"{_cat(0, 0x1234, bytes([0, 1, 0, 1]) + b'console' + bytes(1))}.{ZONE}", [answer(0x1234, bytes(4), 0)], kind=kind)
    for n in range(5):
        talk.lookup(f"{_cat(1, 0x1234, bytes([0, n, 0, n]) + b'made up, line %d' % n, n)}.{ZONE}", [answer(0x1234, bytes(4) + b"and an answer", 1)], kind=kind)
    row, = analyze_dns(talk.save(tmp_path), show_status=False).detections
    assert row["summary"] == "Data tunnelled through DNS (dnscat2)" and '"console"' in row["details"]


def test_hex_names_whose_answers_belong_to_no_session_are_no_dnscat2(tmp_path) -> None:
    talk = Talk()
    for n in range(3):
        talk.lookup(f"{_cat(1, 0x1234, bytes(4), n)}.{ZONE}", [_cat(1, 0x4321, bytes(4)).encode()], kind=TXT)
    assert _titles(tmp_path, talk) == []


def test_cav3rn_asks_which_way_to_go(tmp_path) -> None:
    number = b"MADEUP7".hex()
    talk = Talk().lookup(f"abc0.{number}.m.{ZONE}", ["203.0.113.120"], kind=A)
    row, = analyze_dns(talk.save(tmp_path), show_status=False).detections
    assert row["summary"] == "CAV3RN malware asks for its channel" and "Google Apps Script" in row["details"] and "MADEUP7" in row["details"]
    for other in (f"abc0.{number}.x.{ZONE}", f"q.abc0.{number}.{ZONE}", f"abc0.{number}g.m.{ZONE}"):
        assert _titles(tmp_path, Talk().lookup(other, ["203.0.113.120"], kind=A), "other.pcap") == []


# ---- on a port of its own, and in a capture whose cards don't keep step


def _moved(talk: Talk, port: int = 5533) -> Talk:
    for packet in talk.packets:
        for side in ("sport", "dport"):
            if getattr(packet[UDP], side) == 53:
                setattr(packet[UDP], side, port)
    return talk


def test_a_tunnel_on_a_port_of_its_own(tmp_path) -> None:
    summary = analyze_dns(_moved(_iodine()).save(tmp_path), show_status=False)
    row, = summary.detections
    assert row["summary"] == "DNS tunnel opened (iodine)" and "on port 5533" in row["details"]


def test_a_name_server_on_a_port_of_its_own(tmp_path) -> None:
    path = _moved(Talk().lookup("www.example.org", ["198.51.100.7"], server="93.184.216.34")).save(tmp_path)
    summary = analyze_dns(path, show_status=False)
    assert summary.lookup_count == 1
    assert [(row["severity"], row["summary"], row["attack"]) for row in summary.detections] == [("warning", "DNS on an unusual port", "T1571")]
    assert {row.protocol for row in analyze_protocols(path, show_status=False).conversations} == {"DNS"}
    assert [(row.port, row.service_name) for row in analyze_services(path, show_status=False).assets] == [(5533, "DNS")]


@pytest.mark.parametrize("talk", [
    _moved(Talk().lookup("www.example.org", lost=True)),  # a question alone proves nothing
    _moved(Talk().lookup("www.example.org", ["198.51.100.7"], asked=False)),
    _moved(Talk().lookup("www.example.org", ["198.51.100.7"]), 137),  # NetBIOS writes alike
])
def test_no_proof_of_a_name_server(tmp_path, talk: Talk) -> None:
    summary = analyze_dns(talk.save(tmp_path), show_status=False)
    assert summary.message_count == 0 and not summary.detections


def _swapped(talk: Talk, by: float) -> Talk:
    """Every answer a little before its question."""
    out = []
    for asked, said in zip(talk.packets[::2], talk.packets[1::2]):
        said.time, asked.time = float(asked.time), float(asked.time) + by
        out += [said, asked]
    talk.packets = out
    return talk


def test_answers_that_the_capture_shows_before_their_questions(tmp_path) -> None:
    summary = analyze_dns(_swapped(_iodine(), 0.0001).save(tmp_path), show_status=False)
    assert (summary.lookup_count, summary.unanswered_count) == (2, 0)
    assert [row["summary"] for row in summary.detections] == ["DNS tunnel opened (iodine)"]


def test_an_answer_long_before_its_question_is_none(tmp_path) -> None:
    summary = analyze_dns(_swapped(Talk().lookup("www.example.org", ["198.51.100.7"]), 1.0).save(tmp_path), show_status=False)
    assert (summary.lookup_count, summary.unanswered_count) == (1, 1)


def test_what_iodine_tries_before_it_says_its_version_counts(tmp_path) -> None:
    talk = Talk().lookup(f"yrbfn5a.{ZONE}", [b"\0\0"], kind=NULL).lookup("yrbfn5a.other.example.net", [b"\0\0"], kind=NULL)
    talk.lookup(VERSION, [WELCOME], kind=NULL).lookup(LOGIN, [NETWORK], kind=NULL)
    row, = analyze_dns(talk.save(tmp_path), show_status=False).detections
    assert "3 lookups" in row["details"] and row["packet"] == 1


def test_only_who_asks_there_is_a_client_of_it(tmp_path) -> None:
    """The same host answers on port 53, too, to others."""
    talk = _moved(Talk().lookup("www.example.org", ["198.51.100.7"], client="10.0.0.99"))
    for client in ("10.0.0.21", "10.0.0.22"):
        talk.lookup("www.example.org", ["198.51.100.7"], client=client)
    row, = [one for one in analyze_dns(talk.save(tmp_path), show_status=False).detections if "unusual port" in one["summary"]]
    assert (row["src"], row["details"]) == ("10.0.0.99", "UDP port 5533")


def test_many_name_servers_of_one_host_are_one_finding(tmp_path) -> None:
    talk = Talk()
    for n in range(1, 31):
        talk.lookup("www.example.org", ["198.51.100.7"], server=f"93.184.216.{n}")
    row, = [one for one in analyze_dns(_moved(talk).save(tmp_path), show_status=False).detections if "unusual port" in one["summary"]]
    assert "30 servers" in row["details"] and len(row["top_destinations"]) == 10


def test_what_else_goes_between_the_same_hosts_is_not_named_dns(tmp_path) -> None:
    talk = _moved(Talk().lookup("www.example.org", ["198.51.100.7"], server=OTHER))
    for n in range(5):
        packet = Ether() / IP(src=CLIENT, dst=OTHER) / UDP(sport=41_000, dport=47_000) / Raw(b"\x93made up")
        packet.time = 1_700_000_100.0 + n
        talk.packets.append(packet)
    rows = analyze_protocols(talk.save(tmp_path), show_status=False).conversations
    assert {(row.protocol, row.packets) for row in rows} == {("DNS", 2), ("UDP", 5)}


def test_name_servers_everywhere_take_no_long_time(tmp_path) -> None:
    import time

    talk = Talk()
    for n in range(2_000):
        talk.lookup("www.example.org", client="10.9.9.9", server=OTHER, lost=True)
    for n in range(4_000):
        talk.lookup("www.example.org", ["198.51.100.7"], server=f"93.{n >> 8}.{n & 255}.1")
    path = _moved(talk).save(tmp_path)
    began = time.process_time()
    assert len(analyze_dns(path, show_status=False).detections) < 5
    assert time.process_time() - began < 8
