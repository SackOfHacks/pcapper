"""Kerberos messages read from their bytes (RFC 4120, MS-KILE, MS-SFU): who asks
for which ticket, what the KDC answers, and the tickets that clients show to
services inside other protocols.

The messages are DER. Every field is read where the standard puts it, each
element within the one that holds it; nothing is searched for. What a snaplen
or a lost segment cut off is missing from the message, and a field that is not
there in full is not given: half a name is none.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, NamedTuple, Optional

from .ntlm_wire import NT_REASONS
from .utils import text_of

AS_REQ, AS_REP, TGS_REQ, TGS_REP, AP_REQ, AP_REP, KRB_PRIV, KRB_ERROR = 10, 11, 12, 13, 14, 15, 21, 30
MESSAGES = {
    AS_REQ: "AS-REQ", AS_REP: "AS-REP", TGS_REQ: "TGS-REQ", TGS_REP: "TGS-REP", AP_REQ: "AP-REQ", AP_REP: "AP-REP", 20: "KRB-SAFE",
    KRB_PRIV: "KRB-PRIV", 22: "KRB-CRED", KRB_ERROR: "KRB-ERROR",
}
_LONGEST = 1 << 20  # of a message; a ticket with the group list of a large domain has some 60 KB

# Pre-authentication data (RFC 4120 7.5.2, RFC 4556, RFC 6113, MS-KILE 2.2, MS-SFU 2.2).
PA_TGS_REQ, PA_ENC_TIMESTAMP, PA_PK_AS_REQ, PA_ETYPE_INFO2, PA_PAC_REQUEST, PA_FOR_USER, PA_FX_FAST = 1, 2, 16, 19, 128, 129, 136
_PA_PK_AS_REQ_OLD, _PA_ENCRYPTED_CHALLENGE, _PA_SPAKE = 14, 138, 151
_PROOFS = {
    PA_ENC_TIMESTAMP: "password", _PA_ENCRYPTED_CHALLENGE: "password", _PA_SPAKE: "password", PA_PK_AS_REQ: "certificate",
    _PA_PK_AS_REQ_OLD: "certificate",
}
# KDC options (RFC 4120 5.4.1, MS-SFU 2.2.3), by their bit.
FORWARDED, FOR_ANOTHER_USER, TO_A_USER = 2, 14, 28

RC4, RC4_EXPORT = 23, 24
_AES = (17, 18, 19, 20)
_ETYPES = {
    1: "DES", 2: "DES", 3: "DES", 5: "3DES", 7: "3DES", 16: "3DES", 17: "AES128", 18: "AES256", 19: "AES128-SHA256", 20: "AES256-SHA384", 23: "RC4",
    24: "RC4 (56 bits)", 25: "Camellia128", 26: "Camellia256", -128: "RC4 (old)", -133: "RC4 (old)", -135: "RC4 (old, 56 bits)",
}
WEAK = frozenset({1, 2, 3, 23, 24, -128, -133, -135})  # DES, or keyed by the password's NT hash
_OLD_WINDOWS = frozenset({1, -133})  # what Windows XP and Server 2003 offer besides RC4

# RFC 4120 7.5.9, RFC 4556 3.1.3, RFC 6113 7.1, MS-KILE 2.2.2.
_ERRORS = {
    1: ("CLIENT_EXPIRED", "account expired"), 2: ("SERVICE_EXPIRED", "service expired"), 3: ("BAD_PVNO", "version not supported"),
    6: ("C_PRINCIPAL_UNKNOWN", "no such account"), 7: ("S_PRINCIPAL_UNKNOWN", "no such service"), 8: ("PRINCIPAL_NOT_UNIQUE", "name not unique"),
    9: ("NULL_KEY", "no key"), 10: ("CANNOT_POSTDATE", "not to be postdated"), 11: ("NEVER_VALID", "never valid"),
    12: ("POLICY", "not allowed by policy"), 13: ("BADOPTION", "option not allowed"), 14: ("ETYPE_NOSUPP", "encryption not supported"),
    15: ("SUMTYPE_NOSUPP", "checksum not supported"), 16: ("PADATA_TYPE_NOSUPP", "pre-authentication not supported"),
    18: ("CLIENT_REVOKED", "account disabled or locked"), 19: ("SERVICE_REVOKED", "service disabled"), 20: ("TGT_REVOKED", "ticket revoked"),
    21: ("CLIENT_NOTYET", "account not yet valid"), 22: ("SERVICE_NOTYET", "service not yet valid"), 23: ("KEY_EXPIRED", "password expired"),
    24: ("PREAUTH_FAILED", "wrong password"), 25: ("PREAUTH_REQUIRED", "pre-authentication required"),
    26: ("SERVER_NOMATCH", "ticket of another service"), 27: ("MUST_USE_USER2USER", "user-to-user required"),
    29: ("SVC_UNAVAILABLE", "service not available"), 31: ("BAD_INTEGRITY", "does not decrypt"), 32: ("TKT_EXPIRED", "ticket expired"),
    33: ("TKT_NYV", "ticket not yet valid"), 34: ("REPEAT", "sent before"), 35: ("NOT_US", "ticket of another service"),
    36: ("BADMATCH", "ticket of another client"), 37: ("SKEW", "clocks too far apart"), 38: ("BADADDR", "ticket of another address"),
    39: ("BADVERSION", "version not supported"), 40: ("MSG_TYPE", "message not expected"), 41: ("MODIFIED", "sealed with another key"),
    44: ("BADKEYVER", "key too old"), 45: ("NOKEY", "service has no key"), 50: ("INAPP_CKSUM", "checksum not accepted"),
    52: ("RESPONSE_TOO_BIG", "answer too big for UDP"), 60: ("GENERIC", "error of the KDC"), 61: ("FIELD_TOOLONG", "message too long"),
    62: ("CLIENT_NOT_TRUSTED", "certificate not trusted"), 63: ("KDC_NOT_TRUSTED", "KDC not trusted"), 64: ("INVALID_SIG", "signature wrong"),
    65: ("KEY_TOO_WEAK", "key too weak"), 66: ("CERTIFICATE_MISMATCH", "certificate of another account"), 67: ("NO_TGT", "no ticket"),
    68: ("WRONG_REALM", "other realm"), 69: ("USER_TO_USER_REQUIRED", "user-to-user required"),
    70: ("CANT_VERIFY_CERTIFICATE", "certificate not verified"), 71: ("INVALID_CERTIFICATE", "certificate not valid"),
    72: ("REVOKED_CERTIFICATE", "certificate revoked"), 73: ("REVOCATION_STATUS_UNKNOWN", "revocation not known"),
    75: ("CLIENT_NAME_MISMATCH", "certificate of another account"), 76: ("KDC_NAME_MISMATCH", "certificate of another KDC"),
    91: ("MORE_PREAUTH_DATA_REQUIRED", "goes on"),
}
UNKNOWN_CLIENT, UNKNOWN_SERVICE, REVOKED, WRONG_PASSWORD, PREAUTH_REQUIRED, BAD_INTEGRITY, TOO_BIG, GOES_ON = 6, 7, 18, 24, 25, 31, 52, 91


def etype_name(etype: Optional[int]) -> str:
    return "" if etype is None else _ETYPES.get(etype, f"encryption type {etype}")


def error_name(code: int) -> str:
    """``KDC_ERR_PREAUTH_FAILED``: as the standards write it."""
    name = _ERRORS.get(code, ("",))[0]
    if not name:
        return f"error {code}"
    prefix = "KRB_AP_ERR_" if 31 <= code <= 50 or code in (67, 69) else "KRB_ERR_" if code in (52, 60, 61) else "KDC_ERR_"
    return prefix + name


class Damaged(ValueError):
    """The bytes are no DER, or not the message that they announce."""


class _Element(NamedTuple):
    tag: int
    start: int  # of its content
    stop: int  # as far as it was captured
    size: int  # as announced

    @property
    def whole(self) -> bool:
        return self.stop - self.start == self.size

    @property
    def end(self) -> int:
        """Where it ends; behind the captured bytes when they lack a part of it."""
        return self.start + self.size


def _element(data: bytes, at: int, end: int) -> _Element:
    """The element at ``at`` in one that ends at ``end``."""
    if at + 2 > len(data):
        raise IndexError
    tag, size = data[at], data[at + 1]
    at += 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4:
            raise Damaged("length")
        if at + count > len(data):
            raise IndexError
        size = int.from_bytes(data[at : at + count], "big")
        at += count
    if at + size > end:
        raise Damaged("longer than what holds it")
    return _Element(tag, at, min(at + size, len(data)), size)


def _elements(data: bytes, holder: _Element) -> Iterator[_Element]:
    """What an element consists of; the last one captured may be cut."""
    at = holder.start
    while at < holder.end and at < len(data):
        try:
            item = _element(data, at, holder.end)
        except IndexError:  # not even its length was captured
            return
        yield item
        at = item.end


def _inside(data: bytes, holder: _Element, tag: int) -> _Element:
    """The one element that a tagged field holds."""
    try:
        item = _element(data, holder.start, holder.end)
    except IndexError:
        raise Damaged("cut") from None
    if item.tag != tag or item.end != holder.end:
        raise Damaged("other content")
    return item


def _all(data: bytes) -> _Element:
    """Bytes that hold an element, as if they were a field."""
    return _Element(0, 0, len(data), len(data))


class _Fields:
    """The fields of a SEQUENCE by their numbers ([0], [1] ...). A field that
    was not captured in full counts as missing, but for encrypted data.
    ``holder`` is the field that holds the SEQUENCE, or, ``listed`` among
    others, that itself."""

    def __init__(self, data: bytes, holder: _Element, listed: bool = False) -> None:
        self.data = data
        self.items: dict[int, _Element] = {}
        body = holder if listed else _inside(data, holder, 0x30)
        if body.tag != 0x30:
            raise Damaged("no sequence")
        self.whole = body.whole
        last = -1
        for item in _elements(data, body):
            number = item.tag - 0xA0
            if not last < number < 0x1F:
                raise Damaged("fields out of order")
            self.items[number] = item
            last = number

    def _read(self, number: int, tag: int) -> Optional[_Element]:
        item = self.items.get(number)
        return _inside(self.data, item, tag) if item is not None and item.whole else None

    def number(self, number: int) -> Optional[int]:
        item = self._read(number, 0x02)
        return None if item is None else _integer(self.data, item)

    def octets(self, number: int) -> bytes:
        item = self._read(number, 0x04)
        return b"" if item is None else self.data[item.start : item.stop]

    def bits(self, number: int) -> frozenset[int]:
        item = self._read(number, 0x03)
        if item is None:
            return frozenset()
        raw = self.data[item.start + 1 : item.stop]
        return frozenset(at * 8 + bit for at, byte in enumerate(raw) for bit in range(8) if byte & 0x80 >> bit)

    def text(self, number: int) -> str:
        item = self._read(number, 0x1B)
        return "" if item is None else text_of(self.data[item.start : item.stop])

    def time(self, number: int) -> Optional[float]:
        item = self._read(number, 0x18)
        if item is None:
            return None
        try:
            stamp = datetime.strptime(self.data[item.start : item.stop].decode("ascii"), "%Y%m%d%H%M%SZ")
            return stamp.replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, OSError, OverflowError):
            return None

    def name(self, number: int) -> "Principal":
        item = self.items.get(number)
        if item is None or not item.whole:
            return Principal(0, ())
        inner = _Fields(self.data, item)
        listed = inner._read(1, 0x30)
        if listed is None:
            raise Damaged("name")
        parts = []
        for part in _elements(self.data, listed):
            if part.tag != 0x1B:
                raise Damaged("name")
            parts.append(text_of(self.data[part.start : part.stop]))
        return Principal(inner.number(0) or 0, tuple(parts))

    def numbers(self, number: int) -> tuple[int, ...]:
        item = self._read(number, 0x30)
        return () if item is None else tuple(_integer(self.data, part) for part in _elements(self.data, item))

    def sealed(self, number: int) -> Optional["Sealed"]:
        item = self.items.get(number)
        return None if item is None else _sealed(self.data, item)

    def ticket(self, number: int) -> Optional["Ticket"]:
        item = self.items.get(number)
        return None if item is None else _ticket(self.data, _inside(self.data, item, 0x61))

    def tickets(self, number: int) -> tuple["Ticket", ...]:
        listed = self._read(number, 0x30)
        return () if listed is None else tuple(_ticket(self.data, item) for item in _elements(self.data, listed) if item.tag == 0x61)

    def listed(self, number: int) -> dict[int, bytes]:
        """The kinds of pre-authentication data, each with its first value."""
        item = self.items.get(number)
        return {} if item is None else _pa_data(self.data, _inside(self.data, item, 0x30))


def _ticket(data: bytes, holder: _Element) -> "Ticket":
    fields = _Fields(data, holder)
    if fields.number(0) != 5:
        raise Damaged("ticket")
    return Ticket(fields.text(1), fields.name(2), fields.sealed(3))


def _integer(data: bytes, item: _Element) -> int:
    if item.tag != 0x02 or not item.whole or not 1 <= item.size <= 8:
        raise Damaged("number")
    return int.from_bytes(data[item.start : item.stop], "big", signed=True)


class Principal(NamedTuple):
    kind: int  # RFC 4120 6.2: 1 a user, 2 a service, 10 an address-like name, 11 one that everybody knows
    parts: tuple[str, ...]

    def __str__(self) -> str:
        return "/".join(self.parts)


class Sealed(NamedTuple):
    """Encrypted data."""

    etype: int
    kvno: Optional[int]
    cipher: bytes  # as much as was captured
    size: int  # of all of it

    @property
    def whole(self) -> bool:
        return len(self.cipher) == self.size

    @property
    def mark(self) -> bytes:
        """What it is known by again: no two begin alike, for each begins with
        a checksum or with random bytes."""
        return self.cipher[:16] if len(self.cipher) >= 16 else b""


class Ticket(NamedTuple):
    realm: str
    service: Principal
    sealed: Optional[Sealed]

    @property
    def mark(self) -> bytes:
        return self.sealed.mark if self.sealed else b""


@dataclass
class Message:
    kind: int
    whole: bool = True
    client: Principal = Principal(0, ())  # who asks; the KDC's answer names the account as it knows it
    realm: str = ""  # of the client
    service: Principal = Principal(0, ())
    service_realm: str = ""
    # What a client shows (AP-REQ, and a request for a service's ticket, which
    # shows the ticket-granting one), or what the KDC hands out.
    ticket: Optional[Ticket] = None
    shown_with: Optional[Sealed] = None  # the authenticator that proves the ticket to be the client's own
    others: tuple[Ticket, ...] = ()  # user-to-user: the ticket of whom the new one is for, whose key seals it
    sealed: Optional[Sealed] = None  # a reply's part for the client: under its password in an AS-REP
    offered: tuple[int, ...] = ()  # encryption types, the client's favourite first
    options: frozenset[int] = frozenset()
    pre_authentication: tuple[int, ...] = ()
    timestamp: Optional[Sealed] = None  # the time under the client's password, by which it proves to know it
    hints: tuple[tuple[int, str], ...] = ()  # encryption types with their salts, which the KDC has for the account
    for_user: str = ""  # whose ticket a service asks for (S4U2self)
    wants_pac: Optional[bool] = None
    till: Optional[float] = None
    number: Optional[int] = None  # a request's own, new for each
    error: Optional[int] = None
    nt_status: Optional[int] = None
    text: str = ""
    clock: Optional[float] = None  # of the server that sends an error

    @property
    def name(self) -> str:
        return MESSAGES[self.kind]

    @property
    def proof(self) -> str:
        """How a client that wants a ticket shows who it is: "password",
        "certificate", "armoured" (inside FAST, which hides how) or ""."""
        found = next((_PROOFS[kind] for kind in self.pre_authentication if kind in _PROOFS), "")
        return found or ("armoured" if PA_FX_FAST in self.pre_authentication else "")

    @property
    def reason(self) -> str:
        """Why the KDC refuses, in words."""
        if self.error is None:
            return ""
        return NT_REASONS.get(self.nt_status or 0) or _ERRORS.get(self.error, ("", error_name(self.error)))[1]


def _sealed(data: bytes, holder: _Element) -> Sealed:
    fields = _Fields(data, holder)
    etype, held = fields.number(0), fields.items.get(2)
    if etype is None:
        raise Damaged("encrypted data")
    cipher = _inside(data, held, 0x04) if held is not None else _Element(0x04, 0, 0, -1)
    return Sealed(etype, fields.number(1), data[cipher.start : cipher.stop], cipher.size)


def _pa_data(data: bytes, listed: _Element) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    for item in _elements(data, listed):
        fields = _Fields(data, item, listed=True)
        kind = fields.number(1)
        if kind is not None:
            found.setdefault(kind, fields.octets(2))
    return found


def _hints(value: bytes) -> tuple[tuple[int, str], ...]:
    """ETYPE-INFO2 (RFC 4120 5.2.7.5): the encryption types that the KDC has
    keys of the account for, each with its salt."""
    return tuple((fields.number(0) or 0, fields.text(1)) for fields in (
        _Fields(value, item, listed=True) for item in _elements(value, _inside(value, _all(value), 0x30)))) if value else ()


def _read_error(message: Message, fields: _Fields) -> None:
    message.error, message.clock = fields.number(6), fields.time(4)
    message.realm, message.client = fields.text(7), fields.name(8)
    message.service_realm, message.service, message.text = fields.text(9), fields.name(10), fields.text(11)
    extra = fields.octets(12)
    listed = _inside(extra, _all(extra), 0x30) if extra else None
    if listed is None:
        return
    if extra[listed.start : listed.start + 1] == b"\x30":  # METHOD-DATA: how to pre-authenticate
        data = _pa_data(extra, listed)
        message.pre_authentication = tuple(data)
        message.hints = _hints(data.get(PA_ETYPE_INFO2, b""))
    else:  # KERB-ERROR-DATA, MS-KILE 2.2.1
        inner = _Fields(extra, _all(extra))
        value = inner.octets(2)
        if inner.number(1) == 3 and len(value) >= 4:
            message.nt_status = int.from_bytes(value[:4], "little")


def _read_request(message: Message, fields: _Fields) -> None:
    body = fields.items.get(4)
    if body is not None:
        inner = _Fields(fields.data, body)
        message.options, message.client, message.service = inner.bits(0), inner.name(1), inner.name(3)
        message.realm = message.service_realm = inner.text(2)
        message.till, message.number, message.offered = inner.time(5), inner.number(7), inner.numbers(8)
        message.others = inner.tickets(11)
    data = fields.listed(3)
    message.pre_authentication = tuple(data)
    shown = read_message(data.get(PA_TGS_REQ, b""))
    if shown is not None and shown.kind == AP_REQ:
        message.ticket, message.shown_with = shown.ticket, shown.shown_with
    if data.get(PA_ENC_TIMESTAMP):
        message.timestamp = _sealed(data[PA_ENC_TIMESTAMP], _all(data[PA_ENC_TIMESTAMP]))
    if data.get(PA_FOR_USER):
        user = _Fields(data[PA_FOR_USER], _all(data[PA_FOR_USER]))
        realm = user.text(1)
        message.for_user = str(user.name(0)) + (f"@{realm}" if realm else "")
    if data.get(PA_PAC_REQUEST):
        flag = _Fields(data[PA_PAC_REQUEST], _all(data[PA_PAC_REQUEST]))._read(0, 0x01)
        message.wants_pac = None if flag is None else data[PA_PAC_REQUEST][flag.start : flag.stop] != b"\x00"


def _read_reply(message: Message, fields: _Fields) -> None:
    message.realm, message.client = fields.text(3), fields.name(4)
    message.ticket, message.sealed = fields.ticket(5), fields.sealed(6)
    if message.ticket is not None:
        message.service, message.service_realm = message.ticket.service, message.ticket.realm
    data = fields.listed(2)
    message.pre_authentication = tuple(data)
    message.hints = _hints(data.get(PA_ETYPE_INFO2, b""))


def _read_shown(message: Message, fields: _Fields) -> None:
    message.options, message.ticket, message.shown_with = fields.bits(2), fields.ticket(3), fields.sealed(4)
    if message.ticket is not None:
        message.service, message.service_realm = message.ticket.service, message.ticket.realm


_READERS = {AS_REQ: _read_request, TGS_REQ: _read_request, AS_REP: _read_reply, TGS_REP: _read_reply, AP_REQ: _read_shown, KRB_ERROR: _read_error}


def read_message(data: bytes) -> Optional[Message]:
    """The message that ``data`` begins with, None when it is no Kerberos. Of
    a damaged one it holds what comes before the damage."""
    if len(data) < 12 or data[0] - 0x60 not in MESSAGES:
        return None
    kind = data[0] - 0x60
    first = 1 if kind in (AS_REQ, TGS_REQ) else 0
    try:
        fields = _Fields(data, _element(data, 0, _LONGEST))
        if fields.number(first) != 5 or fields.number(first + 1) != kind:
            return None
    except (Damaged, IndexError):
        return None
    message = Message(kind, fields.whole)
    try:
        if kind in _READERS:
            _READERS[kind](message, fields)
    except (Damaged, IndexError):
        message.whole = False
    return message


def record_size(data: bytes) -> Optional[int]:
    """For :class:`.tcp_order.Messages`: over TCP a message follows its length
    in four bytes (RFC 4120 7.2.2)."""
    if data[0]:
        return 0
    if len(data) < 5:
        return None
    size = int.from_bytes(data[:4], "big")
    return 4 + size if 12 <= size < _LONGEST and data[4] - 0x60 in MESSAGES else 0


# --- changing a password (RFC 3244, port 464) ----------------------------------
def change_size(data: bytes) -> Optional[int]:
    if data[0]:
        return 0
    if len(data) < 8:
        return None
    size = int.from_bytes(data[:4], "big")
    return 4 + size if size == int.from_bytes(data[4:6], "big") and data[6:8] in (b"\x00\x01", b"\xff\x80") else 0


def read_change(data: bytes) -> tuple[Optional[Message], Optional[Message]]:
    """The two parts of a message to or from the password service: the ticket
    or the answer to it, and what is sealed (or an error)."""
    if len(data) < 6 or data[2:4] not in (b"\x00\x01", b"\xff\x80"):
        return None, None
    size = int.from_bytes(data[4:6], "big")
    return read_message(data[6 : 6 + size]) if size else None, read_message(data[6 + size :])


# --- tickets inside other protocols ----------------------------------------------
OPENING = b"\xa0\x03\x02\x01\x05\xa1\x03\x02\x01"  # version 5, and what kind of message


def _header_before(data: bytes, at: int, tag: int) -> int:
    """Where the element begins whose content starts at ``at``; -1 when none
    with this tag does."""
    for size in (2, 3, 4, 5, 6):
        if at >= size and data[at - size] == tag:
            length = data[at - size + 1]
            if (length < 0x80 and size == 2) or (length & 0x80 and size == 2 + (length & 0x7F)):
                return at - size
    return -1


def tokens_in(data: bytes) -> Iterator[tuple[int, Message]]:
    """The tickets shown (AP-REQ), the services' answers (AP-REP) and errors in
    the bytes of any protocol that lets its clients log on with Kerberos, each
    with the place where it starts."""
    at = data.find(OPENING)
    while at >= 0:
        kind = data[at + len(OPENING) : at + len(OPENING) + 1]
        if kind in (b"\x0e", b"\x0f", b"\x1e"):
            start = _header_before(data, at, 0x30)
            start = _header_before(data, start, 0x60 + kind[0]) if start >= 0 else -1
            message = read_message(data[start:]) if start >= 0 else None
            if message is not None:
                yield start, message
        at = data.find(OPENING, at + len(OPENING))


# --- what can be guessed offline -------------------------------------------------
def _salted(salt: str, realm: str, user: str) -> tuple[str, str, str]:
    """(user, realm, salt to write out) from which hashcat gets the account's
    own salt: it puts the user behind the realm in capitals. Where the KDC has
    another one, that is written out."""
    if not salt or salt == realm.upper() + user:
        return user, realm, ""
    home = salt[: -len(user)] if user and salt.lower().endswith(user.lower()) else ""
    if home and home == home.upper():
        return salt[len(home) :], home, ""
    return user, realm, salt


def timestamp_line(sealed: Sealed, user: str, realm: str, salt: str = "") -> tuple[int, str]:
    """(mode, line) for hashcat of the time that a client sealed with its
    password (modes 7500, 19800, 19900); (0, "") when it takes no such."""
    if not sealed.whole:
        return 0, ""
    if sealed.etype == RC4 and 45 <= sealed.size <= 54:
        return 7500, f"$krb5pa$23${user}${realm}$${(sealed.cipher[16:] + sealed.cipher[:16]).hex()}"
    if sealed.etype in (17, 18) and 52 <= sealed.size <= 56:
        name, home, own = _salted(salt, realm, user)
        return {17: 19800, 18: 19900}[sealed.etype], f"$krb5pa${sealed.etype}${name}${home}${own + '$' if own else ''}{sealed.cipher.hex()}"
    return 0, ""


def reply_line(sealed: Sealed, user: str, realm: str, salt: str = "") -> tuple[int, str]:
    """... of a ticket's part for a client that needn't prove its password
    (modes 18200, 32100, 32200)."""
    if not sealed.whole or sealed.size < 48:
        return 0, ""
    if sealed.etype == RC4:
        return 18200, f"$krb5asrep$23${user}@{realm}:{sealed.cipher[:16].hex()}${sealed.cipher[16:].hex()}"
    if sealed.etype in (17, 18):
        name, home, own = _salted(salt, realm, user)
        body, check = sealed.cipher[:-12].hex(), sealed.cipher[-12:].hex()
        text = f"{own}${body}${check}" if own else f"{name}${home}${check}${body}"
        return {17: 32100, 18: 32200}[sealed.etype], f"$krb5asrep${sealed.etype}${text}"
    return 0, ""


def offers_aes(etypes: tuple[int, ...]) -> bool:
    return any(etype in _AES for etype in etypes)


def only_weak(etypes: tuple[int, ...]) -> bool:
    """A client that offers nothing but RC4 or DES, and is no Windows of old."""
    return bool(etypes) and all(etype in WEAK for etype in etypes) and not _OLD_WINDOWS <= set(etypes)
