"""Tunnels through DNS by the protocol that their tools speak: iodine, dnscat2
and the malware CAV3RN; what a client says that nobody answers so is a try."""

from __future__ import annotations

import pytest
from dns_talk import A, CLIENT, MX, NULL, OTHER, RESOLVER, TXT, Talk
from scapy.all import IP, UDP, Ether, Raw

from pcapper.dns import analyze_dns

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
