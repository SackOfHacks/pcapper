"""Messages of Kerberos, NTLM and LDAP for the tests, byte by byte as the
standards write them. ``ot_talk`` puts them into packets."""

from __future__ import annotations

import base64
import struct
import time
from typing import Iterable, Optional

from ot_talk import T0

REALM = "CORP.EXAMPLE"
KRBTGT = f"krbtgt/{REALM}"
RC4, AES128, AES256 = 23, 17, 18
WINDOWS = (AES256, AES128, RC4, 24, -135)  # what Windows offers


# --- DER ---------------------------------------------------------------------------
def der(tag: int, *parts: bytes) -> bytes:
    value = b"".join(parts)
    if len(value) < 0x80:
        return bytes((tag, len(value))) + value
    size = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(size))) + size + value


def number(value: int, tag: int = 0x02) -> bytes:
    return der(tag, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def octets(value: "str | bytes", tag: int = 0x04) -> bytes:
    return der(tag, value.encode() if isinstance(value, str) else value)


def seq(*parts: bytes) -> bytes:
    return der(0x30, *parts)


# --- Kerberos (RFC 4120) --------------------------------------------------------------
def _field(place: int, *parts: bytes) -> bytes:
    return der(0xA0 | place, *parts)


def _name(name: str, kind: int = 0) -> bytes:
    return seq(_field(0, number(kind or (2 if "/" in name else 1))), _field(1, seq(*(octets(part, 0x1B) for part in name.split("/")))))


def _clock(ts: float) -> bytes:
    return octets(time.strftime("%Y%m%d%H%M%SZ", time.gmtime(ts)), 0x18)


def sealed(etype: int, mark: int = 1, size: int = 80) -> bytes:
    """Something encrypted; another ``mark`` is another text."""
    return seq(_field(0, number(etype)), _field(1, number(2)), _field(2, octets(struct.pack(">I", mark) * (size // 4))))


def ticket(service: str = KRBTGT, etype: int = AES256, *, mark: int = 1, realm: str = REALM) -> bytes:
    return der(0x61, seq(_field(0, number(5)), _field(1, octets(realm, 0x1B)), _field(2, _name(service)), _field(3, sealed(etype, mark))))


def _request(kind: int, proofs: Iterable[tuple[int, bytes]], body: Iterable[bytes]) -> bytes:
    listed = b"".join(seq(_field(1, number(what)), _field(2, octets(value))) for what, value in proofs)
    return der(0x60 | kind, seq(_field(1, number(5)), _field(2, number(kind)), _field(3, seq(listed)), _field(4, seq(*body))))


def _body(client: str, service: str, etypes: Iterable[int], nonce: int, options: int = 0x40810010, realm: str = REALM, client_kind: int = 0) -> list[bytes]:
    return [_field(0, octets(b"\0" + options.to_bytes(4, "big"), 0x03)), _field(1, _name(client, client_kind)) if client else b"", _field(2, octets(realm, 0x1B)),
            _field(3, _name(service)), _field(5, _clock(T0 + 36_000)), _field(7, number(nonce)), _field(8, seq(*map(number, etypes)))]


def as_req(client: str, *, sealed_with: Optional[int] = None, certificate: bool = False, etypes: Iterable[int] = WINDOWS, nonce: int = 1, service: str = KRBTGT, realm: str = REALM,
           mark: int = 1, client_kind: int = 0) -> bytes:
    """A logon; ``sealed_with`` is the encryption of the timestamp that proves
    the password, without one it has no proof."""
    proofs = [(128, seq(_field(0, der(0x01, b"\xff"))))]
    if certificate:
        proofs.insert(0, (16, seq(_field(0, b"\0" * 200))))
    if sealed_with is not None:
        proofs.insert(0, (2, sealed(sealed_with, mark, 56 if sealed_with != RC4 else 52)))
    return _request(10, proofs, _body(client, service, etypes, nonce, realm=realm, client_kind=client_kind))


def tgs_req(service: str, shown: bytes, *, etypes: Iterable[int] = WINDOWS, nonce: int = 2, options: int = 0x40810000, key: int = AES256, mark: int = 1,
            other: bytes = b"") -> bytes:
    """A request for a ticket, with the one shown that allows it; ``other`` is
    the ticket whose key shall seal the new one (user-to-user)."""
    body = _body("", service, etypes, nonce, options | (8 if other else 0))
    return _request(12, [(1, ap_req(shown, key, mark=mark))], [*body, _field(11, seq(other))] if other else body)


def _reply(kind: int, client: str, given: bytes, etype: int, realm: str, mark: int) -> bytes:
    return der(0x60 | kind, seq(_field(0, number(5)), _field(1, number(kind)), _field(3, octets(realm, 0x1B)), _field(4, _name(client)), _field(5, given),
                                _field(6, sealed(etype, mark, 240))))


def as_rep(client: str, given: bytes = b"", etype: int = AES256, *, realm: str = REALM, mark: int = 1) -> bytes:
    return _reply(11, client, given or ticket(), etype, realm, mark)


def tgs_rep(client: str, given: bytes, etype: int = AES256, *, realm: str = REALM, mark: int = 1) -> bytes:
    return _reply(13, client, given, etype, realm, mark)


def ap_req(shown: bytes, etype: int = AES256, *, mark: int = 1) -> bytes:
    return der(0x6E, seq(_field(0, number(5)), _field(1, number(14)), _field(2, octets(bytes(5), 0x03)), _field(3, shown), _field(4, sealed(etype, mark, 120))))


def krb_error(code: int, service: str = KRBTGT, *, offers: Iterable[tuple[int, str]] = (), status: int = 0, clock: float = T0, text: str = "") -> bytes:
    """``offers`` are the encryptions with the salts by which a KDC asks for a
    proof, ``status`` the reason that Windows adds."""
    said = b""
    if offers:
        hints = seq(*(seq(_field(0, number(etype)), _field(1, octets(salt, 0x1B)) if salt else b"") for etype, salt in offers))
        said = seq(seq(_field(1, number(19)), _field(2, octets(hints))), seq(_field(1, number(2)), _field(2, octets(b""))))
    elif status:
        said = seq(_field(1, number(3)), _field(2, octets(struct.pack("<III", status, 0, 1))))
    return der(0x7E, seq(_field(0, number(5)), _field(1, number(30)), _field(4, _clock(clock)), _field(5, number(0)), _field(6, number(code)),
                         _field(9, octets(REALM, 0x1B)), _field(10, _name(service)), _field(11, octets(text, 0x1B)) if text else b"", _field(12, octets(said)) if said else b""))


def record(message: bytes) -> bytes:
    """With the length in front, as over TCP."""
    return len(message).to_bytes(4, "big") + message


def change_request(shown: bytes, mark: int = 1) -> bytes:
    """A request for a new password (RFC 3244) without TCP's length."""
    first, second = ap_req(shown, mark=mark), der(0x75, seq(_field(0, number(5)), _field(1, number(21)), _field(3, sealed(AES256))))
    return struct.pack(">HHH", 6 + len(first) + len(second), 0xFF80, len(first)) + first + second


def change_reply(*, refused: bool = False) -> bytes:
    first = b"" if refused else der(0x6F, seq(_field(0, number(5)), _field(1, number(15)), _field(2, sealed(AES256))))
    second = krb_error(60, "kadmin/changepw") if refused else der(0x75, seq(_field(0, number(5)), _field(1, number(21)), _field(3, sealed(AES256))))
    return struct.pack(">HHH", 6 + len(first) + len(second), 1, len(first)) + first + second


def spnego(token: bytes) -> bytes:
    """The first token of a client, as SMB, LDAP and HTTP wrap it."""
    kerberos = der(0x06, bytes.fromhex("2a864886f712010202"))
    inside = der(0x60, kerberos, b"\x01\x00", token) if token[:1] == b"\x6e" else token
    kind = kerberos if token[:1] == b"\x6e" else der(0x06, bytes.fromhex("2b06010401823702020a"))
    return der(0x60, der(0x06, bytes.fromhex("2b0601050502")), der(0xA0, seq(_field(0, seq(kind)), _field(2, octets(inside)))))


# --- NTLM (MS-NLMP) ------------------------------------------------------------------------
_FLAGS = 0x628A8205  # Unicode, NTLM, target information, extended security, version


def _version(version: tuple[int, int, int]) -> bytes:
    return struct.pack("<BBHI", *version, 0x0F000000)


def _pairs(names: dict[int, str]) -> bytes:
    return b"".join(struct.pack("<HH", kind, len(raw := name.encode("utf-16le"))) + raw for kind, name in names.items() if name) + bytes(4)


def _with_values(head: bytes, at: int, values: list[bytes], tail: bytes = b"") -> bytes:
    """The head, the places of the values, the ``tail`` and the values."""
    start = at
    for value in values:
        head += struct.pack("<HHI", len(value), len(value), start)
        start += len(value)
    return head + tail + b"".join(values)


def ntlm_offer(version: tuple[int, int, int] = (10, 0, 19041)) -> bytes:
    return b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(16) + _version(version)


def ntlm_challenge(challenge: bytes = b"\x0a" * 8, name: str = "FS01", domain: str = "CORP", dns: str = "fs01.corp.example", version: tuple[int, int, int] = (10, 0, 17763)) -> bytes:
    told = _pairs({2: domain, 1: name, 4: REALM.lower() if domain != name else dns, 3: dns})
    target = domain.encode("utf-16le")
    head = b"NTLMSSP\0" + struct.pack("<IHHI", 2, len(target), len(target), 56) + struct.pack("<I", _FLAGS) + challenge + bytes(8)
    return head + struct.pack("<HHI", len(told), len(told), 56 + len(target)) + _version(version) + target + told


def ntlm_proof(user: str = "bob", domain: str = "CORP", workstation: str = "WS01", *, scheme: str = "NTLMv2", meant_for: str = "", answer: int = 0x11,
               version: tuple[int, int, int] = (10, 0, 19041)) -> bytes:
    """The client's answer; another ``answer`` is another one."""
    nt = bytes((answer,)) * 24
    lm = bytes(24) if scheme == "NTLMv2" else bytes((answer,)) * 8 + bytes(16) if scheme == "NTLMv1 (ESS)" else bytes((answer + 1,)) * 24
    if scheme == "NTLMv2":
        nt = bytes((answer,)) * 16 + b"\x01\x01" + bytes(6) + bytes(8) + b"\x22" * 8 + bytes(4) + _pairs({2: "CORP", 1: "FS01", 9: meant_for})
    if scheme == "anonymous":
        user, domain, nt, lm = "", "", b"", b"\0"
    flags = _FLAGS if scheme != "NTLMv1" else _FLAGS & ~0x80000
    values = [lm, nt, *(text.encode("utf-16le") for text in (domain, user, workstation)), b""]
    return _with_values(b"NTLMSSP\0" + struct.pack("<I", 3), 72, values, struct.pack("<I", flags) + _version(version))


def base64_of(token: bytes) -> str:
    return base64.b64encode(token).decode()


# --- LDAP (RFC 4511) ---------------------------------------------------------------------------
def ldap(message_id: int, tag: int, *parts: bytes, controls: bytes = b"") -> bytes:
    return seq(number(message_id), der(tag, *parts), controls)


def bind(message_id: int, name: str, password: str) -> bytes:
    return ldap(message_id, 0x60, number(3), octets(name), octets(password, 0x80))


def sasl_bind(message_id: int, mechanism: str, credentials: bytes = b"") -> bytes:
    return ldap(message_id, 0x60, number(3), octets(""), der(0xA3, octets(mechanism), octets(credentials) if credentials else b""))


def result(message_id: int, tag: int, code: int = 0, text: str = "") -> bytes:
    return ldap(message_id, tag, number(code, 0x0A), octets(""), octets(text))


def bound(message_id: int, code: int = 0, text: str = "") -> bytes:
    return result(message_id, 0x61, code, text)


def refused(message_id: int, data: str = "52e") -> bytes:
    """As Active Directory refuses a logon."""
    return bound(message_id, 49, f"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data {data}, v4563\0")


def equal(attribute: str, value: str) -> bytes:
    return der(0xA3, octets(attribute), octets(value))


def present(attribute: str) -> bytes:
    return octets(attribute, 0x87)


def contains(attribute: str, value: str) -> bytes:
    return der(0xA4, octets(attribute), seq(octets(value, 0x81)))


def flagged(attribute: str, bits: int) -> bytes:
    """Active Directory's rule for a value that has all these bits set."""
    return der(0xA9, octets("1.2.840.113556.1.4.803", 0x81), octets(attribute, 0x82), octets(str(bits), 0x83))


def every(*filters: bytes) -> bytes:
    return der(0xA0, *filters)


def search(message_id: int, base: str, looked_for: bytes, attributes: Iterable[str] = (), scope: int = 2) -> bytes:
    return ldap(message_id, 0x63, octets(base), number(scope, 0x0A), number(0, 0x0A), number(0), number(0), der(0x01, b"\0"), looked_for, seq(*map(octets, attributes)))


def _attributes(values: dict[str, "list[str | bytes]"]) -> bytes:
    return seq(*(seq(octets(name), der(0x31, *map(octets, listed))) for name, listed in values.items()))


def entry(message_id: int, name: str, **values: "list[str | bytes]") -> bytes:
    """An entry that comes back; ``_`` in the attributes' names is ``-``."""
    return ldap(message_id, 0x64, octets(name), _attributes({key.replace("_", "-"): listed for key, listed in values.items()}))


def done(message_id: int, code: int = 0) -> bytes:
    return result(message_id, 0x65, code)


def add(message_id: int, name: str, **values: "list[str | bytes]") -> bytes:
    return ldap(message_id, 0x68, octets(name), _attributes({key.replace("_", "-"): listed for key, listed in values.items()}))


def modify(message_id: int, name: str, *edits: "tuple[int, str, list[str | bytes]]") -> bytes:
    """Each edit is what to do (0 add, 1 delete, 2 replace), attribute and values."""
    return ldap(message_id, 0x66, octets(name), seq(*(seq(number(how, 0x0A), seq(octets(attribute), der(0x31, *map(octets, values)))) for how, attribute, values in edits)))


def modified(message_id: int, code: int = 0) -> bytes:
    return result(message_id, 0x67, code)


def added(message_id: int, code: int = 0) -> bytes:
    return result(message_id, 0x69, code)
