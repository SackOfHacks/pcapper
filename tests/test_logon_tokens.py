"""Tokens of NTLM and Kerberos are found in whatever protocol carries them,
each logon with the answer that the server gave."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Optional

import pytest
from auth_talk import ap_req, base64_of, bound, ntlm_challenge, ntlm_offer, ntlm_proof, refused, sasl_bind, spnego, ticket
from ot_talk import CLIENT, DEVICE, save, tcp, udp
from smb_talk import logon_reply, smb1, smb2

from pcapper import logon_tokens
from pcapper.logon_tokens import Logon, analyze_logon_tokens


def _read(folder: Path, *conversations: list) -> list[Logon]:
    reading = analyze_logon_tokens(save(folder, *conversations), show_status=False)
    assert reading.errors == []
    return reading.logons


def _framed(message: bytes) -> bytes:
    return b"\0" + len(message).to_bytes(3, "big") + message


def _smb(status: int, session: int = 0x11, user: str = "bob") -> list[tuple[str, bytes]]:
    challenge = _framed(smb2(1, bytes(8) + ntlm_challenge(bytes((session,)) * 8), reply=True, status=0xC0000016, session=session))
    return [("c", _framed(smb2(1, bytes(24) + ntlm_offer(), session=0))), ("d", challenge), ("c", _framed(smb2(1, bytes(24) + ntlm_proof(user), session=session))),
            ("d", _framed(logon_reply(status, session=session)))]


@pytest.mark.parametrize("status, accepted, reason", [(0, True, ""), (0xC000006D, False, "wrong account or password"), (0xC0000234, False, "account locked"), (0xC0000BAD, False, "status 0xC0000BAD")])
def test_smb(tmp_path: Path, status: int, accepted: bool, reason: str) -> None:
    (logon,) = _read(tmp_path, tcp(445, _smb(status)))
    assert logon.ends == (CLIENT, 40_000, DEVICE, 445) and (logon.carrier, logon.accepted, logon.reason) == ("SMB", accepted, reason)
    assert logon.proof is not None and logon.challenge is not None and logon.offer is not None and logon.proof.account == "CORP\\bob"
    assert logon.packet == 6  # of the proof


def _old_smb(user: str, number: int, answer: int = 0x11) -> bytes:
    """A logon of SMB1 without NTLMSSP: both answers and the names as they are."""
    names = b"".join(name.encode("utf-16le") + b"\0\0" for name in (user, "CORP", "Windows", "LM"))
    words = b"\xff\0" + struct.pack("<HHHHIHHII", 0, 4356, 10, 1, 0, 24, 24, 0, 0xD4)
    return _framed(smb1(0x73, words, bytes((answer,)) * 48 + (b"\0" if (32 + 1 + 26 + 2 + 48) % 2 else b"") + names, mid=number))


GREETING = _framed(smb1(0x72, struct.pack("<HBHHIIIIQhB", 0, 3, 50, 1, 4356, 65536, 0, 0x43FD, 0, 0, 8), b"\x0c" * 8 + "CORP\0FS01\0".encode("utf-16le"), reply=True))


def test_old_smb_without_ntlmssp(tmp_path: Path) -> None:
    """The server's first answer has the challenge for all logons of the
    connection; what answers a logon is known by the message's number."""
    said = [("d", GREETING), ("c", _old_smb("ann", 2)), ("d", _framed(smb1(0x73, b"\xff\0\0\0\0\0", reply=True, mid=2, uid=0x800))),
            ("c", _old_smb("ben", 3)), ("d", _framed(smb1(0x73, reply=True, mid=3, status=0xC000006D)))]
    reading = analyze_logon_tokens(save(tmp_path, tcp(445, said)), show_status=False)
    assert reading.message_counts == (0, 0, 0, 2)
    ann, ben = reading.logons
    assert ann.proof is not None and ben.proof is not None and ann.challenge is not None and ann.challenge is ben.challenge
    assert (ann.proof.account, ann.proof.scheme, ann.accepted, ann.challenge.challenge, ann.challenge.server_name) == ("CORP\\ann", "NTLMv1", True, b"\x0c" * 8, "FS01")
    assert (ben.proof.account, ben.accepted, ben.reason) == ("CORP\\ben", False, "wrong account or password")


def test_old_smb_cut_by_the_end_of_a_segment(tmp_path: Path) -> None:
    whole = _old_smb("administrator", 2)
    (logon,) = _read(tmp_path, tcp(445, [("d", GREETING), ("c", whole[:130]), ("c", whole[130:])]))
    assert logon.proof is not None and logon.proof.account == "CORP\\administrator" and logon.packet == 5


def test_two_sessions_on_one_connection_are_kept_apart(tmp_path: Path) -> None:
    """Their messages may come in any order; the session's number tells."""
    one, two = _smb(0, 0x11, "ann"), _smb(0xC000006D, 0x22, "ben")
    said = [one[0], one[1], two[0], two[1], two[2], one[2], one[3], two[3]]
    found = {logon.proof.user: (logon.challenge.challenge[:1], logon.accepted) for logon in _read(tmp_path, tcp(445, said)) if logon.proof and logon.challenge}
    assert found == {"ann": (b"\x11", True), "ben": (b"\x22", False)}


@pytest.mark.parametrize("answer, accepted, reason", [("200 OK", True, ""), ("401 Unauthorized", False, "HTTP 401"), ("302 Found", True, ""), ("503 Busy", None, "HTTP 503")])
@pytest.mark.parametrize("scheme", ["NTLM", "Negotiate", "negotiate"])
def test_http(tmp_path: Path, answer: str, accepted: Optional[bool], reason: str, scheme: str) -> None:
    def token(message: bytes) -> str:
        return base64_of(message if scheme == "NTLM" else spnego(message))

    said = [("c", f"GET / HTTP/1.1\r\nAuthorization: {scheme} {token(ntlm_offer())}\r\n\r\n".encode()),
            ("d", f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {scheme} {token(ntlm_challenge())}\r\nContent-Length: 0\r\n\r\n".encode()),
            ("c", f"GET / HTTP/1.1\r\nauthorization: {scheme} {token(ntlm_proof())}\r\n\r\n".encode()), ("d", f"HTTP/1.1 {answer}\r\n\r\n".encode())]
    (logon,) = _read(tmp_path, tcp(8530, said))  # as WSUS uses it: the port says nothing
    assert (logon.carrier, logon.accepted, logon.reason) == ("HTTP", accepted, reason) and logon.proof is not None and logon.challenge is not None


def test_mail(tmp_path: Path) -> None:
    said = [("c", b"AUTH NTLM\r\n"), ("d", b"334\r\n"), ("c", base64_of(ntlm_offer()).encode() + b"\r\n"), ("d", b"334 " + base64_of(ntlm_challenge()).encode() + b"\r\n"),
            ("c", base64_of(ntlm_proof()).encode() + b"\r\n"), ("d", b"535 5.7.3 Authentication unsuccessful\r\n")]
    (logon,) = _read(tmp_path, tcp(25, said))
    assert (logon.carrier, logon.accepted, logon.reason) == ("SMTP", False, "535 5.7.3 Authentication unsuccessful")


def test_ldap(tmp_path: Path) -> None:
    said = [("c", sasl_bind(1, "GSS-SPNEGO", spnego(ntlm_offer()))), ("d", bound(1, 14) + ntlm_challenge()), ("c", sasl_bind(2, "GSS-SPNEGO", ntlm_proof())), ("d", refused(2))]
    (logon,) = _read(tmp_path, tcp(389, said))
    assert (logon.carrier, logon.accepted, logon.reason) == ("LDAP", False, "wrong password")


def _rpc(kind: int, body: bytes = b"") -> bytes:
    return bytes((5, 0, kind, 3)) + b"\x10\0\0\0" + (24 + len(body)).to_bytes(2, "little") + bytes(6) + bytes(8) + body


@pytest.mark.parametrize("answer, accepted, reason", [(_rpc(2, bytes(20)), True, ""), (_rpc(3, b"\x05\0\0\0" + bytes(4)), False, "access denied")])
def test_rpc_tells_by_what_it_does_next(tmp_path: Path, answer: bytes, accepted: bool, reason: str) -> None:
    said = [("c", _rpc(11, ntlm_offer())), ("d", _rpc(12, ntlm_challenge())), ("c", _rpc(16, ntlm_proof())), ("c", _rpc(0, bytes(16))), ("d", answer)]
    (logon,) = _read(tmp_path, tcp(49_700, said))
    assert (logon.carrier, logon.accepted, logon.reason) == ("RPC", accepted, reason)


def test_a_token_in_two_segments(tmp_path: Path) -> None:
    token = spnego(ap_req(ticket("ldap/dc01.corp.example")))
    whole = sasl_bind(1, "GSS-SPNEGO", token)
    (logon,) = _read(tmp_path, tcp(389, [("c", whole[:150]), ("c", whole[150:]), ("d", bound(1))]))
    assert logon.ticket is not None and logon.ticket.ticket is not None and str(logon.ticket.ticket.service) == "ldap/dc01.corp.example"
    assert (logon.carrier, logon.accepted, logon.packet) == ("LDAP", True, 4)


def test_what_is_sent_again_is_one_logon(tmp_path: Path) -> None:
    packets = tcp(445, _smb(0))
    again = packets[5].copy()
    again.time = float(again.time) + 0.5
    assert len(_read(tmp_path, packets, [again])) == 1


def test_a_logon_that_stops_at_the_challenge_and_one_without_an_answer(tmp_path: Path) -> None:
    asked, proved = _read(tmp_path, tcp(445, _smb(0)[:2]), tcp(445, _smb(0)[:3], sport=40_001, at=1_600_000_100.0))
    assert asked.proof is None and asked.challenge is not None and asked.accepted is None
    assert proved.proof is not None and proved.accepted is None


def test_a_ticket_in_a_datagram(tmp_path: Path) -> None:
    (logon,) = _read(tmp_path, udp(53, [("c", bytes(12) + ap_req(ticket("DNS/dc01.corp.example")))]))
    assert logon.carrier == "DNS" and logon.ticket is not None


def test_a_limit_that_was_reached_is_told(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(logon_tokens, "MAX_LOGONS", 1)
    reading = analyze_logon_tokens(save(tmp_path, tcp(445, _smb(0)), tcp(445, _smb(0), sport=40_001)), show_status=False)
    assert len(reading.logons) == 1 and "PCAPPER_MAX_LOGONS" in reading.errors[0]
