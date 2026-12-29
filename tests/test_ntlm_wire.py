"""NTLM messages are read by the places that their headers name (MS-NLMP 2.2.1)."""

from __future__ import annotations

import hashlib
import hmac
import struct

import pytest
from auth_talk import ntlm_challenge, ntlm_offer, ntlm_proof

from pcapper import ntlm_wire
from pcapper.ntlm_wire import CHALLENGE, OFFER, PROOF, read_message


def _md4(data: bytes) -> bytes:
    """RFC 1320 (hashlib's "md4" is gone from OpenSSL 3 builds)."""
    def rol(value: int, by: int) -> int:
        return ((value << by) | (value >> (32 - by))) & 0xFFFFFFFF

    steps = [
        (lambda x, y, z: (x & y) | (~x & z), 0, (3, 7, 11, 19), range(16)),
        (lambda x, y, z: (x & y) | (x & z) | (y & z), 0x5A827999, (3, 5, 9, 13), [(i % 4) * 4 + i // 4 for i in range(16)]),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (3, 9, 11, 15), (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)),
    ]
    message = data + b"\x80" + bytes((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    for at in range(0, len(message), 64):
        words = struct.unpack("<16I", message[at : at + 64])
        a, b, c, d = state
        for mix, plus, by, order in steps:
            for index, word in enumerate(order):
                a, b, c, d = d, rol((a + mix(b, c, d) + words[word] + plus) & 0xFFFFFFFF, by[index % 4]), b, c
        state = tuple((old + new) & 0xFFFFFFFF for old, new in zip(state, (a, b, c, d)))  # type: ignore[assignment]
    return struct.pack("<4I", *state)


def test_the_three_messages_of_a_logon() -> None:
    offer, challenge, proof = map(read_message, (ntlm_offer(), ntlm_challenge(b"\x01" * 8), ntlm_proof(meant_for="cifs/fs01")))
    assert offer is not None and offer.kind == OFFER and str(offer.version) == "Windows 10 (build 19041)"
    assert challenge is not None and (challenge.kind, challenge.challenge) == (CHALLENGE, b"\x01" * 8)
    assert (challenge.server_name, challenge.server_domain, str(challenge.version)) == ("fs01.corp.example", "corp.example", "Windows 10 1809 or Server 2019 (build 17763)")
    assert proof is not None and (proof.kind, proof.account, proof.workstation, proof.scheme, proof.meant_for) == (PROOF, "CORP\\bob", "WS01", "NTLMv2", "cifs/fs01")


def test_a_server_without_a_domain_names_itself_as_one() -> None:
    message = read_message(ntlm_challenge(name="WS07", domain="WS07", dns="ws07"))
    assert message is not None and (message.server_name, message.server_domain) == ("ws07", "")


@pytest.mark.parametrize("scheme", ["NTLMv2", "NTLMv1", "NTLMv1 (ESS)"])
def test_which_kind_of_answer_was_given(scheme: str) -> None:
    message = read_message(ntlm_proof(scheme=scheme))
    assert message is not None and message.scheme == scheme and not message.anonymous


def test_what_an_offer_allows_is_not_what_is_used() -> None:
    """Every offer has the bit for NTLMv1; only the answer tells."""
    assert read_message(ntlm_offer()).scheme == read_message(ntlm_challenge()).scheme == ""  # type: ignore[union-attr]


def test_an_anonymous_logon_has_no_account() -> None:
    message = read_message(ntlm_proof(scheme="anonymous"))
    assert message is not None and message.anonymous and (message.account, message.scheme) == ("", "")


def test_accounts_as_the_client_writes_them() -> None:
    names = [read_message(ntlm_proof(user, domain)).account for user, domain in (("bob", ""), ("bob", "."), ("bob@corp.example", "CORP"), ("bob", "3B"))]  # type: ignore[union-attr]
    assert names == ["bob", "bob", "bob@corp.example", "3B\\bob"]


def test_a_message_that_is_cut_waits_for_the_rest() -> None:
    whole = ntlm_proof()
    for at in range(1, len(whole)):
        message = read_message(whole[:at])
        assert message is not None and message.kind == 0, at
    assert read_message(b"NTLMSSP\0" + struct.pack("<I", 9) + bytes(60)) is None
    assert read_message(b"HTTP/1.1 200 OK") is None


def test_a_place_outside_of_the_message_is_no_message() -> None:
    broken = bytearray(ntlm_proof())
    broken[40:44] = b"\xff\xff\xff\x7f"  # where the user stands
    assert read_message(bytes(broken)) is None


def test_the_line_for_hashcat_holds_the_password() -> None:
    """NTLMv2 is keyed by the user in capitals and the domain as it was sent
    (MS-NLMP 3.3.2). With the password the line's proof can be worked out."""
    password, challenge, rest = "made-up", bytes.fromhex("0a0b0c0d0e0f1011"), b"\x01\x01" + bytes(14) + b"\x22" * 8 + bytes(8)
    key = hmac.new(_md4(password.encode("utf-16le")), ("ALICE" + "lab").encode("utf-16le"), hashlib.md5).digest()
    proof = read_message(ntlm_proof("alice", "lab"))
    assert proof is not None
    proof = proof._replace(nt_response=hmac.new(key, challenge + rest, hashlib.md5).digest() + rest)
    mode, line = ntlm_wire.guess_line(proof, challenge)
    user, _, domain, sent, worked_out, blob = line.split(":")
    assert (mode, user, domain, sent) == (5600, "alice", "lab", challenge.hex())
    assert hmac.new(key, bytes.fromhex(sent) + bytes.fromhex(blob), hashlib.md5).hexdigest() == worked_out


def test_without_a_challenge_there_is_nothing_to_guess_from() -> None:
    proof = read_message(ntlm_proof(scheme="NTLMv1"))
    assert proof is not None
    assert ntlm_wire.guess_line(proof, b"") == (0, "") and ntlm_wire.guess_line(proof, b"\1" * 8)[0] == 5500
    assert ntlm_wire.guess_line(read_message(ntlm_proof(scheme="anonymous")), b"\1" * 8) == (0, "")  # type: ignore[arg-type]
