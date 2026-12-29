"""Kerberos messages are read by the structure that RFC 4120 gives them. Bytes
that only look alike, or a message cut in the middle, give no names."""

from __future__ import annotations

import pytest
from auth_talk import (
    AES128, AES256, KRBTGT, RC4, REALM, T0, ap_req, as_rep, as_req, change_reply, change_request, der, krb_error, number, record, sealed, seq, spnego, tgs_rep,
    tgs_req, ticket,
)

from pcapper import kerberos_wire as wire


def test_a_logon_names_client_realm_service_and_what_it_offers() -> None:
    message = wire.read_message(as_req("bob", sealed_with=AES256))
    assert message is not None and message.whole
    assert (message.name, str(message.client), message.realm, str(message.service)) == ("AS-REQ", "bob", REALM, KRBTGT)
    assert message.offered[:3] == (AES256, AES128, RC4) and message.proof == "password"
    assert message.timestamp is not None and message.timestamp.etype == AES256
    assert message.wants_pac is True and message.till == T0 + 36_000


def test_without_a_timestamp_a_logon_has_no_proof() -> None:
    message = wire.read_message(as_req("bob"))
    assert message is not None and message.proof == "" and message.timestamp is None


def test_the_ticket_and_what_is_sealed_for_the_client_have_encryptions_of_their_own() -> None:
    message = wire.read_message(as_rep("bob", ticket(etype=AES256), RC4))
    assert message is not None and message.ticket is not None and message.ticket.sealed is not None and message.sealed is not None
    assert (message.ticket.sealed.etype, message.sealed.etype) == (AES256, RC4)
    assert (str(message.client), str(message.ticket.service), message.ticket.realm) == ("bob", KRBTGT, REALM)


def test_a_request_for_a_ticket_shows_the_one_that_allows_it() -> None:
    shown = ticket(mark=7)
    message = wire.read_message(tgs_req("cifs/fs01.corp.example", shown))
    answer = wire.read_message(as_rep("bob", shown))
    assert message is not None and message.ticket is not None and answer is not None and answer.ticket is not None
    assert str(message.service) == "cifs/fs01.corp.example" and message.client.parts == ()
    assert message.ticket.mark == answer.ticket.mark != b""  # the same ticket, by its first bytes


@pytest.mark.parametrize("code, name, said", [
    (6, "KDC_ERR_C_PRINCIPAL_UNKNOWN", "no such account"), (18, "KDC_ERR_CLIENT_REVOKED", "account disabled or locked"),
    (24, "KDC_ERR_PREAUTH_FAILED", "wrong password"), (37, "KRB_AP_ERR_SKEW", "clocks too far apart"), (199, "error 199", "error 199"),
])
def test_errors_have_names(code: int, name: str, said: str) -> None:
    message = wire.read_message(krb_error(code))
    assert message is not None and message.error == code
    assert (wire.error_name(code), message.reason) == (name, said)


def test_windows_adds_why_a_logon_was_refused() -> None:
    message = wire.read_message(krb_error(18, status=0xC0000234))
    assert message is not None and message.nt_status == 0xC0000234 and message.reason == "account locked"


def test_a_kdc_names_the_encryptions_that_it_takes_with_their_salts() -> None:
    message = wire.read_message(krb_error(25, offers=[(AES256, "CORP.EXAMPLEbob"), (RC4, "")]))
    assert message is not None and message.hints == ((AES256, "CORP.EXAMPLEbob"), (RC4, "")) and message.clock == T0


def test_a_name_in_other_bytes_is_no_message() -> None:
    assert wire.read_message(b"\x6a\x03\x02\x01\x05") is None
    assert wire.read_message(b"GET / HTTP/1.1\r\n\r\n") is None
    assert wire.read_message(der(0x6A, seq(der(0xA1, number(4)), der(0xA2, number(10))))) is None  # another version


def test_a_message_cut_in_the_middle_keeps_what_was_read_before() -> None:
    whole = tgs_rep("bob", ticket("cifs/fs01.corp.example"), RC4)
    message = wire.read_message(whole[: len(whole) // 2])
    assert message is not None and not message.whole
    assert str(message.client) == "bob" and message.sealed is None


def test_every_cut_and_every_changed_byte_is_survived() -> None:
    for whole in (as_req("bob", sealed_with=RC4), tgs_req("http/web", ticket()), as_rep("bob"), krb_error(25, offers=[(RC4, "")])):
        for at in range(len(whole)):
            wire.read_message(whole[:at])
            wire.read_message(whole[:at] + bytes((whole[at] ^ 0xFF,)) + whole[at + 1 :])


def test_the_length_in_front_of_a_message_over_tcp() -> None:
    message = as_req("bob")
    assert wire.record_size(record(message)) == len(message) + 4
    assert wire.record_size(b"GET / HTTP/1.1") == 0  # none
    assert wire.record_size(record(message)[:3]) is None  # not known yet


def test_a_change_of_a_password_shows_the_ticket_and_the_answer() -> None:
    shown = ticket("kadmin/changepw")
    first, second = wire.read_change(change_request(shown))
    assert first is not None and first.kind == wire.AP_REQ and first.ticket is not None and str(first.ticket.service) == "kadmin/changepw"
    assert second is not None and second.kind == wire.KRB_PRIV
    first, second = wire.read_change(change_reply(refused=True))
    assert first is None and second is not None and second.error == 60


def test_a_ticket_is_found_inside_another_protocol() -> None:
    token = spnego(ap_req(ticket("cifs/fs01.corp.example", RC4)))
    found = list(wire.tokens_in(b"\xfeSMB" + bytes(80) + token + bytes(20)))
    assert [(message.name, str(message.ticket.service)) for _at, message in found if message.ticket] == [("AP-REQ", "cifs/fs01.corp.example")]
    assert list(wire.tokens_in(b"\xfeSMB" + bytes(200))) == []


def test_lines_for_hashcat_are_built_as_its_modules_read_them() -> None:
    """The order of the parts for each encryption; the values are made up."""
    aes = wire.read_message(as_req("bob", sealed_with=AES256)).timestamp  # type: ignore[union-attr]
    assert aes is not None
    assert wire.timestamp_line(aes, "bob", REALM, "CORP.EXAMPLEbob") == (19900, f"$krb5pa$18$bob${REALM}${aes.cipher.hex()}")
    rc4 = wire.read_message(as_req("bob", sealed_with=RC4)).timestamp  # type: ignore[union-attr]
    assert rc4 is not None
    mode, line = wire.timestamp_line(rc4, "bob", REALM)  # the checksum comes last, though it stands first in the message
    assert mode == 7500 and line.endswith(rc4.cipher[16:].hex() + rc4.cipher[:16].hex())
    reply = wire.read_message(as_rep("bob", etype=RC4)).sealed  # type: ignore[union-attr]
    assert reply is not None
    assert wire.reply_line(reply, "bob", REALM) == (18200, f"$krb5asrep$23$bob@{REALM}:{reply.cipher[:16].hex()}${reply.cipher[16:].hex()}")
    assert wire.reply_line(wire.read_message(as_rep("bob", etype=AES128)).sealed, "bob", REALM)[0] == 32100  # type: ignore[union-attr,arg-type]


def test_a_ticket_that_is_cut_gives_no_line() -> None:
    whole = as_rep("bob", etype=RC4)
    message = wire.read_message(whole[:-40])
    assert message is not None and message.sealed is not None and not message.sealed.whole
    assert wire.reply_line(message.sealed, "bob", REALM) == (0, "")


def test_what_counts_as_weak() -> None:
    assert wire.only_weak((RC4, 3)) and not wire.only_weak((AES128, RC4)) and not wire.only_weak(())
    assert wire.offers_aes((RC4, AES256)) and wire.etype_name(RC4) == "RC4"
    assert sealed(RC4) != sealed(RC4, 2)
