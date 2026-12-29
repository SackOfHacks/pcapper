"""What ``--ntlm`` says: who logged on where and whether he was let in, and as
findings of its own only what proves an attack. An NTLM logon by itself, also
an anonymous one, is ordinary."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import pytest
from auth_talk import base64_of, ntlm_challenge, ntlm_offer, ntlm_proof
from ot_talk import CLIENT, DEVICE, OTHER, T0, save, tcp
from smb_talk import logon_reply, smb2

from pcapper.ntlm import NtlmAnalysis, analyze_ntlm
from pcapper.reporting import render_ntlm_summary, set_verbose_output

WRONG = 0xC000006D
Said = list[tuple[str, bytes]]


def _read(folder: Path, *conversations: list, name: str = "talk.pcap") -> NtlmAnalysis:
    return analyze_ntlm(save(folder, *conversations, name=name), show_status=False)


def _smb(proof: Optional[bytes] = None, status: Optional[int] = 0, challenge: bytes = b"\x0a" * 8, **server: str) -> Said:
    def framed(message: bytes) -> bytes:
        return b"\0" + len(message).to_bytes(3, "big") + message

    said = [("c", framed(smb2(1, bytes(24) + ntlm_offer(), session=0))), ("d", framed(smb2(1, bytes(8) + ntlm_challenge(challenge, **server), reply=True, status=0xC0000016))),
            ("c", framed(smb2(1, bytes(24) + (proof or ntlm_proof()))))]
    return said + ([("d", framed(logon_reply(status)))] if status is not None else [])


def _http(proof: Optional[bytes] = None, answer: str = "200 OK", challenge: bytes = b"\x0a" * 8) -> Said:
    def asked(token: bytes) -> bytes:
        return f"GET / HTTP/1.1\r\nHost: wpad\r\nAuthorization: NTLM {base64_of(token)}\r\n\r\n".encode()

    return [("c", asked(ntlm_offer())), ("d", f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {base64_of(ntlm_challenge(challenge))}\r\n\r\n".encode()),
            ("c", asked(proof or ntlm_proof())), ("d", f"HTTP/1.1 {answer}\r\n\r\n".encode())]


def _own(summary: NtlmAnalysis) -> list[dict]:
    return [item for item in summary.detections if "from" not in item]


# --- who logged on where ---------------------------------------------------------------
def test_logons_with_their_outcome_and_what_the_server_says_of_itself(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(445, _smb(status=WRONG)), tcp(445, _smb(challenge=b"\x0b" * 8), sport=40_001, at=T0 + 60), tcp(445, _smb(status=None, challenge=b"\x0c" * 8), sport=40_002, at=T0 + 90))
    (row,) = summary.logons
    assert (row.account, row.client, row.server, row.port, row.carrier, row.workstation, row.scheme) == ("CORP\\bob", CLIENT, DEVICE, 445, "SMB", "WS01", "NTLMv2")
    assert (row.accepted_count, row.refused_count, row.unanswered_count, dict(row.reasons)) == (1, 1, 1, {"wrong account or password": 1})
    (server,) = summary.servers
    assert (server.address, server.name, server.domain, server.challenge_count) == (DEVICE, "fs01.corp.example", "corp.example", 3)
    assert dict(summary.message_counts) == {"negotiate": 3, "challenge": 3, "authenticate": 3} and summary.detections == []


def test_ordinary_and_anonymous_logons_are_no_finding(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(445, _smb()), tcp(445, _smb(ntlm_proof(scheme="anonymous"), challenge=b"\x0b" * 8), sport=40_001))
    assert [row.account for row in summary.logons] == ["CORP\\bob", ""] and summary.detections == []


def test_a_capture_without_ntlm(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(445, [("c", b"\0\0\0\x44" + smb2(0))]))
    assert summary.handshakes == [] and "no NTLM authentication" in render_ntlm_summary(summary)


# --- a logon that is passed on ----------------------------------------------------------
@pytest.mark.parametrize("status, severity, said", [(0, "critical", "which let it in"), (WRONG, "high", "which refused it: wrong account or password")])
def test_a_challenge_that_comes_back_from_another_server(tmp_path: Path, status: int, severity: str, said: str) -> None:
    """The victim's browser logs on to the host in the middle, which hands it
    the challenge that the file server had just made for the attacker."""
    victim = tcp(80, _http(challenge=b"\x5c" * 8), client=CLIENT, device=OTHER)
    onward = tcp(445, _smb(status=status, challenge=b"\x5c" * 8), client=OTHER, device=DEVICE, at=T0 + 0.5)
    (item,) = _own(_read(tmp_path, victim, onward))
    assert (item["summary"], item["severity"], item["attack"], item["src"], item["dst"]) == ("NTLM logon passed on to another server", severity, "T1557.001", OTHER, DEVICE)
    assert str(item["details"]).startswith(f"CORP\\bob of {CLIENT} (HTTP to SMB)") and said in str(item["details"])


def test_a_web_proxy_passes_logons_on_as_well(tmp_path: Path) -> None:
    (item,) = _own(_read(tmp_path, tcp(8080, _http(challenge=b"\x5c" * 8), device=OTHER), tcp(8080, _http(challenge=b"\x5c" * 8), client=OTHER, at=T0 + 0.5)))
    assert item["severity"] == "warning" and "a proxy does this, too" in str(item["details"])


def test_an_answer_that_was_made_for_the_host_that_sends_it(tmp_path: Path) -> None:
    """Though the first leg is not in the capture: the victim writes down whom
    it talks to, and that is the host which logs on here."""
    (item,) = _own(_read(tmp_path, tcp(445, _smb(ntlm_proof(meant_for=f"cifs/{OTHER}")), client=OTHER)))
    assert (item["severity"], item["src"]) == ("critical", OTHER) and f"the answer was made for cifs/{OTHER}, the host that sends it; accepted" in str(item["details"])
    assert _own(_read(tmp_path, tcp(445, _smb(ntlm_proof(meant_for=f"cifs/{DEVICE}"))), name="own.pcap")) == []


# --- servers that collect logons --------------------------------------------------------
def test_the_same_challenge_for_different_logons(tmp_path: Path) -> None:
    one, two = tcp(445, _smb(ntlm_proof("ann", answer=1), WRONG)), tcp(445, _smb(ntlm_proof("ben", answer=2), WRONG), client=OTHER)
    (item,) = _own(_read(tmp_path, one, two))
    assert (item["summary"], item["severity"], item["src"], item["attack"]) == ("Server collects NTLM logons", "high", DEVICE, "T1557.001")
    assert "CORP\\ann, CORP\\ben answered its challenge" in str(item["details"]) and "2 connections" in str(item["details"])


def test_one_logon_captured_on_both_sides_of_an_address_translation(tmp_path: Path) -> None:
    assert _own(_read(tmp_path, tcp(445, _smb()), tcp(445, _smb(), client="10.9.9.9", at=T0 + 0.001))) == []


def test_the_challenge_that_tools_hand_out_tells_by_itself(tmp_path: Path) -> None:
    (item,) = _own(_read(tmp_path, tcp(445, _smb(status=WRONG, challenge=bytes.fromhex("1122334455667788")))))
    assert item["summary"] == "Server collects NTLM logons" and "Responder" in str(item["details"])


# --- computers made to log on ------------------------------------------------------------
def test_a_server_that_logs_on_to_the_host_that_called_it(tmp_path: Path) -> None:
    called = tcp(445, _smb())
    back = tcp(445, _smb(ntlm_proof("FS01$", workstation="FS01"), challenge=b"\x0b" * 8, name="WS01"), client=DEVICE, device=CLIENT, at=T0 + 8)
    (item,) = _own(_read(tmp_path, called, back))
    assert (item["summary"], item["severity"], item["src"], item["dst"], item["attack"]) == ("Computer logs on to its caller", "warning", CLIENT, DEVICE, "T1187")
    late = tcp(445, _smb(ntlm_proof("FS01$"), challenge=b"\x0b" * 8), client=DEVICE, device=CLIENT, at=T0 + 300)
    assert _own(_read(tmp_path, called, late, name="late.pcap")) == []


# --- what other reports tell --------------------------------------------------------------
def test_what_a_logon_gives_away_is_told_by_creds(tmp_path: Path) -> None:
    from pcapper.creds import analyze_creds

    path = save(tmp_path, tcp(445, _smb(ntlm_proof(scheme="NTLMv1"))), tcp(80, _http(challenge=b"\x0b" * 8), device="93.184.216.34", at=T0 + 60))
    here = {(item["summary"], item["severity"], item["src"], item["dst"], item.get("from")) for item in analyze_ntlm(path, show_status=False).detections}
    there = {(item["summary"], item["severity"], item["src"], item["dst"], "Creds") for item in analyze_creds(path, show_status=False).detections}
    assert here == there and {title for title, *_rest in here} == {"NTLMv1 logon gives the password hash away", "NTLM logon sent to a public host"}


def test_guessed_passwords(tmp_path: Path) -> None:
    def tries(port: int, make: object) -> list[list]:
        return [tcp(port, make(ntlm_proof(user), at + 1), sport=40_000 + at, at=T0 + 10 * at) for at, user in enumerate(("ann", "ben", "cat", "dan", "eve", "Ann"))]  # type: ignore[operator]

    smb = _read(tmp_path, *tries(445, lambda proof, at: _smb(proof, WRONG, bytes((at,)) * 8)), name="smb.pcap")
    assert [(item["summary"], item.get("from")) for item in smb.detections] == [("SMB password spraying", "SMB")]  # told by --smb
    busy = _read(tmp_path, *tries(445, lambda proof, at: _smb(proof, 0xC00000D0, bytes((at,)) * 8)), name="busy.pcap")
    assert busy.detections == [] and set(busy.logons[0].reasons) == {"too many connections"}  # that says nothing about an account
    web = _read(tmp_path, *tries(80, lambda proof, at: _http(proof, "401 Unauthorized", bytes((at,)) * 8)), name="web.pcap")
    (item,) = web.detections
    assert (item["summary"], item["severity"], item["attack"], item["src"]) == ("NTLM password spraying", "high", "T1110.003", CLIENT) and "5 accounts" in str(item["details"])


# --- the look -------------------------------------------------------------------------------
def test_the_report(tmp_path: Path) -> None:
    summary = _read(tmp_path, tcp(445, _smb(status=WRONG)), tcp(445, _smb(ntlm_proof(scheme="anonymous"), challenge=b"\x0b" * 8), sport=40_001, at=T0 + 60))
    text = render_ntlm_summary(summary)
    assert "CORP\\bob" in text and "(anonymous)" in text and "wrong account or password" in text and "Windows 10 1809 or Server 2019" in text
    assert "2 logons: 1 let in, 1 refused" in text and "--smb" in text and max(map(len, text.splitlines())) <= 120 and "Handshakes" not in text
    set_verbose_output(True)
    assert "Handshakes" in render_ntlm_summary(summary)
