"""LDAP messages are read as RFC 4511 lays them out, also those that Windows
signs; what does not fit is none."""

from __future__ import annotations

import pytest
from auth_talk import (
    add, bind, bound, contains, der, done, entry, equal, every, flagged, ldap, modify, number, octets, present, refused, sasl_bind, search, seq,
)

from pcapper import ldap_ber as ber
from pcapper.ldap_ber import Edit, LdapMessage, iter_ldap_messages

BASE = "DC=corp,DC=example"


def _one(data: bytes) -> LdapMessage:
    (message,) = iter_ldap_messages(data)
    return message


def test_bind_search_and_modify_in_one_segment() -> None:
    looked_for = every(equal("objectCategory", "person"), present("servicePrincipalName"))
    messages = list(iter_ldap_messages(bind(1, "CORP\\alice", "made-up") + search(2, BASE, looked_for, ["sAMAccountName"]) + modify(3, f"CN=SRV01,{BASE}", (0, "member", ["x"]))))
    assert [message.op for message in messages] == ["BindRequest", "SearchRequest", "ModifyRequest"]
    assert (messages[0].dn, messages[0].auth, messages[0].password) == ("CORP\\alice", "simple", "made-up")
    assert (messages[1].dn, messages[1].scope, messages[1].filter, messages[1].attributes) == (BASE, "sub", "(&(objectCategory=person)(servicePrincipalName=*))", ("sAMAccountName",))
    assert messages[2].edits == (Edit("add", "member", (b"x",)),)


@pytest.mark.parametrize("looked_for, text", [
    (contains("name", "PAY"), "(name=*PAY*)"),
    (flagged("userAccountControl", 4194304), "(userAccountControl:1.2.840.113556.1.4.803:=4194304)"),
    (der(0xA1, equal("a", "1"), der(0xA2, equal("b", "2"))), "(|(a=1)(!(b=2)))"),
    (equal("objectSid", "a(b)c"), "(objectSid=a\\28b\\29c)"),
])
def test_filters_are_written_as_rfc_4515_does(looked_for: bytes, text: str) -> None:
    assert _one(search(1, BASE, looked_for)).filter == text


def test_entries_keep_their_bytes() -> None:
    message = _one(entry(7, f"CN=bob,{BASE}", sAMAccountName=["bob"], objectSid=[b"\x01\x05\x00\xff"]))
    assert (message.dn, message.values) == (f"CN=bob,{BASE}", {"sAMAccountName": [b"bob"], "objectSid": [b"\x01\x05\x00\xff"]})
    message = _one(add(8, f"CN=eve,{BASE}", objectClass=["top", "user"]))
    assert message.op == "AddRequest" and message.edits == (Edit("add", "objectClass", (b"top", b"user")),)


def test_a_segment_that_starts_in_the_middle_of_an_entry() -> None:
    message = _one(b"\x04\x03abc\x31\x00" + entry(7, f"CN=bob,{BASE}", sAMAccountName=["bob"]))
    assert (message.op, message.dn) == ("SearchResultEntry", f"CN=bob,{BASE}")


def test_other_bytes_are_no_messages() -> None:
    assert list(iter_ldap_messages(b"\x00\x00\x01\x02" + bytes(range(256)))) == []
    assert list(iter_ldap_messages(b"0123456789" * 20)) == []
    assert ber.read_message(seq(number(1), der(0x63, octets(BASE), octets("no scope"))))[0] is None


def test_every_cut_and_every_changed_byte_is_survived() -> None:
    whole = search(1, BASE, every(contains("name", "PAY"), present("cn")), ["cn"]) + modify(2, BASE, (2, "member", ["x", "y"])) + refused(3)
    for at in range(len(whole)):
        list(iter_ldap_messages(whole[:at]))
        list(iter_ldap_messages(whole[:at] + bytes((whole[at] ^ 0xFF,)) + whole[at + 1 :]))


@pytest.mark.parametrize("mechanism, credentials, account, password", [
    ("PLAIN", b"\0ann\0made-up", "ann", "made-up"), ("PLAIN", b"\0ann", "", ""), ("SCRAM-SHA-256", b"n,,n=a=2Cb,r=made-up", "a,b", ""),
    ("DIGEST-MD5", b'username="ann",realm="corp"', "ann", ""), ("CRAM-MD5", b"ann " + b"0" * 32, "ann", ""), ("GSSAPI", b"\x60\x10", "", ""),
])
def test_accounts_that_a_sasl_mechanism_names(mechanism: str, credentials: bytes, account: str, password: str) -> None:
    message = _one(sasl_bind(1, mechanism, credentials))
    assert (message.auth, message.sasl_user, message.password) == (f"sasl:{mechanism}", account, password)


def test_a_bind_that_the_segment_cuts_still_tells_its_mechanism() -> None:
    """A ticket with the groups of its owner runs into the next segment."""
    message = _one(sasl_bind(7, "GSS-SPNEGO", b"\x60\x82" + bytes(2000))[:80])
    assert (message.op, message.auth, message.message_id, message.truncated) == ("BindRequest", "sasl:GSS-SPNEGO", 7, True)


@pytest.mark.parametrize("data, reason", [("52e", "wrong password"), ("525", "no such account"), ("775", "account locked"), ("533", "account disabled"), ("999", "invalid credentials")])
def test_why_active_directory_refuses_a_logon(data: str, reason: str) -> None:
    message = _one(refused(1, data))
    assert ber.bind_refusal(message.result_code or 0, message.diagnostic) == reason
    assert ber.bind_refusal(0, message.diagnostic) == "" and ber.bind_refusal(53, "") == "unwilling to perform"


def test_the_length_of_what_a_stream_opens_with() -> None:
    message = search(1, BASE, present("cn"))
    assert ber.message_size(message + message) == len(message) and ber.message_size(message[:1]) is None
    assert ber.message_size(b"\0\0\x01\x00\x05\x04\x05\xff") == 260  # a buffer that SASL wraps around some
    assert ber.message_size(b"GET / HTTP/1.1\r\n") == 0


def test_signed_messages_stand_readable_behind_a_header() -> None:
    inside = done(9)
    aes = b"\x05\x04\x05\xff\0\x0c\0\0" + bytes(8)
    assert ber.unwrapped(aes + inside + bytes(12)) == (inside, "signed")
    turned = inside + bytes(12)
    assert ber.unwrapped(aes[:6] + b"\0\x05" + bytes(8) + turned[-5:] + turned[:-5]) == (inside, "signed")  # rotated, as Windows sends it
    assert ber.unwrapped(b"\x05\x04\x07\xff\0\x0c\0\0" + bytes(8) + inside) == (b"", "sealed")
    ntlm = b"\x01\0\0\0" + bytes(12)
    assert ber.unwrapped(ntlm + inside) == (inside, "signed") and ber.unwrapped(ntlm + b"\x9c" * 40) == (b"", "sealed")


def test_the_next_part_of_a_paged_answer_is_the_same_search() -> None:
    def paged(cookie: bytes) -> bytes:
        control = der(0xA0, seq(octets("1.2.840.113556.1.4.319"), octets(seq(number(1000), octets(cookie)))))
        return ldap(4, 0x63, octets(BASE), number(2, 0x0A), number(0, 0x0A), number(0), number(0), der(0x01, b"\0"), present("cn"), seq(), controls=control)

    assert not _one(paged(b"")).goes_on and _one(paged(b"\x01\x02")).goes_on


def test_a_new_password_by_the_extended_operation() -> None:
    """RFC 3062."""
    value = seq(octets("uid=ann", 0x80), octets("made-up", 0x82))
    message = _one(ldap(5, 0x77, octets("1.3.6.1.4.1.4203.1.11.1", 0x80), octets(value, 0x81)))
    assert (message.op, message.name, message.dn, message.password) == ("ExtendedRequest", "PasswordModify", "uid=ann", "made-up")
    assert _one(bound(1)).result_code == 0
