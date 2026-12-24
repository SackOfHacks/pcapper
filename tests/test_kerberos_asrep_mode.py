"""An AS-REP roast cracks the reply's enc-part, and its etype picks the
hashcat mode (18200 RC4, 32100 AES128, 32200 AES256 -- hashcat 7.0.0+).
The finding always said -m 18200, which rejects an AES reply."""

from __future__ import annotations

from collections import Counter

from pcapper.kerberos import _kdc_rep_enc_etype, asrep_crack_hint


def _len(n: int) -> bytes:
    return bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big"))


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _int(value: int) -> bytes:
    return _tlv(0x02, bytes([value]))


def _encrypted(etype: int) -> bytes:  # EncryptedData { etype [0], cipher [2] }
    return _tlv(0x30, _tlv(0xA0, _int(etype)) + _tlv(0xA2, _tlv(0x04, b"\x5a" * 48)))


def _as_rep(ticket_etype: int, enc_etype: int) -> bytes:
    name = _tlv(0x30, _tlv(0xA0, _int(1)) + _tlv(0xA1, _tlv(0x30, _tlv(0x1B, b"svc_backup"))))
    krbtgt = _tlv(0x30, _tlv(0xA0, _int(2)) + _tlv(0xA1, _tlv(0x30, _tlv(0x1B, b"krbtgt") + _tlv(0x1B, b"CORP"))))
    ticket = _tlv(0x61, _tlv(0x30, _tlv(0xA0, _int(5)) + _tlv(0xA1, _tlv(0x1B, b"CORP")) + _tlv(0xA2, krbtgt)
                             + _tlv(0xA3, _encrypted(ticket_etype))))
    rep = _tlv(0x30, _tlv(0xA0, _int(5)) + _tlv(0xA1, _int(11)) + _tlv(0xA3, _tlv(0x1B, b"CORP"))
               + _tlv(0xA4, name) + _tlv(0xA5, ticket) + _tlv(0xA6, _encrypted(enc_etype)))
    return _tlv(0x6B, rep)


def test_the_enc_part_etype_is_read_not_the_tickets() -> None:
    # The ticket is the krbtgt's (AES256); the part a roast cracks is RC4.
    assert _kdc_rep_enc_etype(_as_rep(ticket_etype=18, enc_etype=23)) == 23
    assert _kdc_rep_enc_etype(_as_rep(ticket_etype=18, enc_etype=18)) == 18
    # Over TCP the PDU sits behind a 4-byte record length.
    pdu = _as_rep(18, 17)
    assert _kdc_rep_enc_etype(len(pdu).to_bytes(4, "big") + pdu) == 17
    assert _kdc_rep_enc_etype(b"\x6b\x03\x02\x01\x05") is None


def test_the_hint_names_the_mode_for_the_etype() -> None:
    assert asrep_crack_hint(Counter({18: 2})) == "hashcat -m 32200 (AES256)"
    assert asrep_crack_hint(Counter({23: 3, 17: 1})) == "hashcat -m 18200 (RC4), -m 32100 (AES128)"
    assert "32100/32200" in asrep_crack_hint(Counter())  # etype not seen: both families
