"""LDAP messages read from their bytes (RFC 4511, RFC 4515), and what SASL wraps
around them once somebody has logged on (RFC 4422).

A message is decoded as the standard lays it out, each element within the one
that holds it; one that does not fit is none. What a snaplen or the end of a
segment cut off is missing from it (``truncated``). Windows signs LDAP by
default: then the messages stand readable behind a header. Where it seals
them, only their number and size can be told.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator, NamedTuple, Optional

from .utils import text_of

OPS = {
    0: "BindRequest", 1: "BindResponse", 2: "UnbindRequest", 3: "SearchRequest",
    4: "SearchResultEntry", 5: "SearchResultDone", 6: "ModifyRequest", 7: "ModifyResponse",
    8: "AddRequest", 9: "AddResponse", 10: "DelRequest", 11: "DelResponse",
    12: "ModifyDNRequest", 13: "ModifyDNResponse", 14: "CompareRequest", 15: "CompareResponse",
    16: "AbandonRequest", 19: "SearchResultReference", 23: "ExtendedRequest",
    24: "ExtendedResponse", 25: "IntermediateResponse",
}
RESPONSES = {1, 5, 7, 9, 11, 13, 15, 24}
SCOPES = {0: "base", 1: "one", 2: "sub", 3: "children"}
MODIFY_OPS = {0: "add", 1: "delete", 2: "replace", 3: "increment"}
EXTENDED_NAMES = {
    "1.3.6.1.4.1.1466.20037": "StartTLS",
    "1.3.6.1.4.1.4203.1.11.1": "PasswordModify",
    "1.3.6.1.4.1.4203.1.11.3": "WhoAmI",
    "1.3.6.1.4.1.1466.101.119.1": "DynamicRefresh",
    "1.2.840.113556.1.4.1781": "FastBind",
}
_PAGED = b"1.2.840.113556.1.4.319"  # RFC 2696: a search that is answered in parts
_LONGEST = 1 << 24  # of a message; Active Directory takes 10 MB
_SICILY = {9: "discovery", 10: "negotiation", 11: "NTLM"}  # Microsoft's own way to log on, before SASL (MS-ADTS 5.1.1.1.3)


class Edit(NamedTuple):
    """One change of a ModifyRequest, or an attribute of a new entry."""

    how: str  # "add", "delete", "replace"
    attribute: str
    values: tuple[bytes, ...]


@dataclass
class LdapMessage:
    message_id: int
    op: str
    dn: str = ""  # bind name, search base, target DN or returned entry DN
    auth: str = ""  # "simple", "sasl:<mechanism>", "sicily:NTLM"
    credentials: bytes = b""  # of a SASL or Sicily bind
    password: str = ""  # simple-bind, SASL PLAIN or new password, in the clear
    sasl_user: str = ""  # the account that a SASL mechanism names in the clear
    scope: str = ""
    filter: str = ""
    attributes: tuple[str, ...] = ()  # requested (search) or touched (writes)
    values: dict[str, list[bytes]] = field(default_factory=dict)  # of a returned entry
    edits: tuple[Edit, ...] = ()  # modify and add
    result_code: Optional[int] = None
    diagnostic: str = ""
    name: str = ""  # extended operation OID (or its name)
    goes_on: bool = False  # a search that asks for the next part of the last one's answer
    truncated: bool = False


RESULTS = {  # RFC 4511 4.1.9, appendix A
    0: "success", 1: "operations error", 2: "protocol error", 3: "time limit exceeded", 4: "size limit exceeded", 5: "compare false",
    6: "compare true",
    7: "authentication method not supported", 8: "stronger authentication required", 10: "referral", 11: "administrative limit exceeded",
    12: "extension not available", 13: "confidentiality required", 14: "goes on", 16: "no such attribute", 17: "undefined attribute type",
    18: "inappropriate matching", 19: "constraint violation", 20: "attribute or value exists", 21: "invalid attribute syntax", 32: "no such object",
    33: "alias problem", 34: "invalid name", 36: "alias not to be followed", 48: "inappropriate authentication", 49: "invalid credentials",
    50: "insufficient access rights", 51: "busy", 52: "unavailable", 53: "unwilling to perform", 54: "loop", 64: "naming violation",
    65: "object class violation", 66: "not allowed on an entry with others below", 67: "not allowed on the name", 68: "entry exists",
    69: "object class not to be changed", 71: "affects several servers", 80: "other error",
}
# What Active Directory adds to a refused bind: "AcceptSecurityContext error,
# data 52e, v4563". The number is a Windows error (MS-ERREF 2.2).
_AD_REASONS = {
    "525": "no such account", "52e": "wrong password", "52f": "account restricted", "530": "outside the logon hours",
    "531": "not from this workstation",
    "532": "password expired", "533": "account disabled", "534": "logon type not granted", "568": "in too many groups", "701": "account expired",
    "773": "password must be changed", "775": "account locked",
}
_AD_DATA = re.compile(r"(?i)\bdata ([0-9a-f]{1,8})\b")


def result_name(code: int) -> str:
    return RESULTS.get(code, f"result {code}")


def bind_refusal(code: int, diagnostic: str) -> str:
    """Why a server refuses a bind; "" when it does not."""
    if not code:
        return ""
    told = _AD_DATA.search(diagnostic or "")
    return _AD_REASONS.get(told.group(1).lower() if told else "", result_name(code))


class _Short(Exception):
    """The data ends inside an element."""


def _tlv(data: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """(tag, value start, value end) of the element at ``pos``; the value end
    may lie past ``end`` when the element is cut short."""
    if pos + 2 > end:
        raise _Short
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("multi-byte tag")
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 4:
            raise ValueError("bad length")
        if pos + n > end:
            raise _Short
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, pos, pos + length


def _int(data: bytes) -> int:
    if len(data) > 8:  # no program takes it either
        raise ValueError("number too long")
    return int.from_bytes(data, "big", signed=True) if data else 0


def shown(raw: bytes) -> str:
    """A value in the form of RFC 4515: printable text as it is, anything
    else (objectSid, GUIDs) as \\xx."""
    try:
        text = raw.decode("utf-8")
        if text.isprintable():
            return "".join("\\" + f"{ord(ch):02x}" if ch in "*()\\" else ch for ch in text)
    except UnicodeDecodeError:
        pass
    return "".join(f"\\{b:02x}" for b in raw)


def _children(data: bytes, start: int, stop: int) -> Iterator[tuple[int, int, int]]:
    pos = start
    while pos < stop:
        tag, vs, ve = _tlv(data, pos, stop)
        if ve > stop:
            raise _Short
        yield tag, vs, ve
        pos = ve


def _children_cut(data: bytes, start: int, stop: int) -> Iterator[tuple[int, int, int]]:
    """``_children``, except that a last element the segment cuts short is
    yielded ending at ``stop``: a SASL bind's token (a Kerberos AP-REQ with
    its PAC) runs on into the next segment, its mechanism does not."""
    pos = start
    while pos < stop:
        tag, vs, ve = _tlv(data, pos, stop)
        if ve > stop:
            yield tag, vs, stop
            return
        yield tag, vs, ve
        pos = ve


def _pair(data: bytes, start: int, stop: int) -> tuple[str, tuple[int, int, int]]:
    """An attribute's name, and the element behind it."""
    items = list(_children(data, start, stop))
    if len(items) != 2 or items[0][0] != 0x04:
        raise ValueError("bad assertion")
    return text_of(data[items[0][1]:items[0][2]]), items[1]


def _filter(data: bytes, pos: int, end: int, depth: int = 0) -> tuple[str, int]:
    if depth > 32:
        raise ValueError("filter too deep")
    tag, vs, ve = _tlv(data, pos, end)
    if ve > end:
        raise _Short
    if tag in (0xA0, 0xA1):  # and / or
        parts = []
        inner = vs
        while inner < ve:
            text, inner = _filter(data, inner, ve, depth + 1)
            parts.append(text)
        return f"({'&' if tag == 0xA0 else '|'}{''.join(parts)})", ve
    if tag == 0xA2:  # not
        return f"(!{_filter(data, vs, ve, depth + 1)[0]})", ve
    if tag == 0x87:  # present
        return f"({text_of(data[vs:ve])}=*)", ve
    if tag in (0xA3, 0xA5, 0xA6, 0xA8):  # equality, >=, <=, ~=
        attr, (_tag, a, b) = _pair(data, vs, ve)
        return f"({attr}{ {0xA3: '=', 0xA5: '>=', 0xA6: '<=', 0xA8: '~='}[tag]}{shown(data[a:b])})", ve
    if tag == 0xA4:  # substrings
        attr, (_tag, a, b) = _pair(data, vs, ve)
        initial = final = ""
        middle = ""
        for stag, svs, sve in _children(data, a, b):
            part = shown(data[svs:sve])
            if stag == 0x80:
                initial = part
            elif stag == 0x81:
                middle += part + "*"
            elif stag == 0x82:
                final = part
        return f"({attr}={initial}*{middle}{final})", ve
    if tag == 0xA9:  # extensible match
        rule = attr = val = ""
        dn_attrs = False
        for stag, svs, sve in _children(data, vs, ve):
            if stag == 0x81:
                rule = text_of(data[svs:sve])
            elif stag == 0x82:
                attr = text_of(data[svs:sve])
            elif stag == 0x83:
                val = shown(data[svs:sve])
            elif stag == 0x84:
                dn_attrs = bool(data[svs:sve].strip(b"\x00"))
        return f"({attr}{':dn' if dn_attrs else ''}{':' + rule if rule else ''}:={val})", ve
    raise ValueError(f"unknown filter tag {tag:#x}")


def _attribute(data: bytes, start: int, stop: int) -> tuple[str, tuple[bytes, ...]]:
    """An attribute with its values."""
    items = list(_children(data, start, stop))
    if not items or items[0][0] != 0x04:
        raise ValueError("bad attribute")
    values = tuple(data[a:b] for _t, a, b in _children(data, items[1][1], items[1][2])) if len(items) > 1 else ()
    return text_of(data[items[0][1]:items[0][2]]), values


def _attribute_list(data: bytes, start: int, stop: int, msg: LdapMessage) -> list[tuple[str, tuple[bytes, ...]]]:
    """Attributes with their values; the complete ones only when cut short."""
    found = []
    try:
        for _tag, vs, ve in _children(data, start, stop):
            found.append(_attribute(data, vs, ve))
    except _Short:
        msg.truncated = True
    return found


def _result(data: bytes, vs: int, stop: int, msg: LdapMessage) -> None:
    items = list(_children_cut(data, vs, stop))
    if not items or items[0][0] != 0x0A:
        raise ValueError("no result code")
    msg.result_code = _int(data[items[0][1]:items[0][2]])
    if len(items) > 1 and items[1][0] == 0x04:
        msg.dn = text_of(data[items[1][1]:items[1][2]])
    if len(items) > 2 and items[2][0] == 0x04:
        msg.diagnostic = text_of(data[items[2][1]:items[2][2]])


def _bind(data: bytes, vs: int, stop: int, msg: LdapMessage) -> None:
    items = list(_children_cut(data, vs, stop))  # version, name, authentication
    if items and items[0][0] != 0x02 or len(items) > 1 and items[1][0] != 0x04:
        raise ValueError("no bind")
    if len(items) >= 2:
        msg.dn = text_of(data[items[1][1]:items[1][2]])
    if len(items) < 3:
        msg.truncated = True
        return
    atag, avs, ave = items[2]
    if atag == 0x80:
        msg.auth, msg.password = "simple", text_of(data[avs:ave])
    elif atag == 0xA3:
        parts = [data[a:b] for t, a, b in _children_cut(data, avs, ave) if t == 0x04]
        mechanism = text_of(parts[0]) if parts else "?"
        msg.auth, msg.credentials = f"sasl:{mechanism}", parts[1] if len(parts) > 1 else b""
        msg.sasl_user, msg.password = _sasl_account(mechanism.upper(), msg.credentials)
    else:
        kind = atag & 0x1F
        msg.auth, msg.credentials = f"sicily:{_SICILY[kind]}" if kind in _SICILY else f"auth[{kind}]", data[avs:ave]


def _sasl_account(mechanism: str, credentials: bytes) -> tuple[str, str]:
    """(account, password) that a mechanism sends in the clear."""
    text = text_of(credentials)
    if mechanism == "PLAIN":  # RFC 4616: on whose behalf, who, password
        parts = text.split("\x00")
        return (parts[1] or parts[0], parts[2]) if len(parts) == 3 else ("", "")
    if mechanism.startswith("SCRAM-"):  # RFC 5802: "n,,n=user,r=..."
        found = re.match(r"[nyp][^,]*,[^,]*,(?:m=[^,]*,)?n=([^,]*),", text)
        return found.group(1).replace("=2C", ",").replace("=3D", "=") if found else "", ""
    if mechanism == "DIGEST-MD5":  # RFC 2831
        found = re.search(r'\busername="([^"]*)"', text)
        return found.group(1) if found else "", ""
    if mechanism == "CRAM-MD5":  # RFC 2195: "user digest"
        found = re.fullmatch(r"(.+) [0-9a-f]{32}", text)
        return found.group(1) if found else "", ""
    return "", ""


def _password_change(data: bytes, start: int, stop: int, msg: LdapMessage) -> None:
    """RFC 3062: whose password, the old one and the new one."""
    _tag, vs, ve = _tlv(data, start, stop)
    for tag, a, b in _children(data, vs, min(ve, stop)):
        if tag == 0x80:
            msg.dn = text_of(data[a:b])
        elif tag == 0x82:
            msg.password = text_of(data[a:b])


def _controls(data: bytes, start: int, stop: int, msg: LdapMessage) -> None:
    if start >= stop:
        return
    tag, vs, ve = _tlv(data, start, stop)
    if tag != 0xA0 or ve > stop:
        return
    for _tag, a, b in _children(data, vs, ve):
        parts = list(_children(data, a, b))
        if parts and data[parts[0][1]:parts[0][2]] == _PAGED and parts[-1][0] == 0x04:
            _tag, c, d = _tlv(data, parts[-1][1], parts[-1][2])
            inner = list(_children(data, c, min(d, parts[-1][2])))
            msg.goes_on = len(inner) > 1 and inner[1][2] > inner[1][1]  # it hands back the server's cookie


def _decode_op(data: bytes, msg_id: int, tag: int, vs: int, ve: int) -> LdapMessage:
    op = tag & 0x1F
    msg = LdapMessage(message_id=msg_id, op=OPS.get(op, f"op{op}"))
    if ve > len(data):
        msg.truncated = True
    stop = min(ve, len(data))
    if op == 0:
        _bind(data, vs, stop, msg)
    elif op == 3:  # SearchRequest
        items: list[tuple[int, int, int]] = []
        pos = vs
        for wanted in (0x04, 0x0A, 0x0A, 0x02, 0x02, 0x01):  # base, scope, deref, size, time, typesOnly
            tag2, a, b = _tlv(data, pos, stop)
            if tag2 != wanted:
                raise ValueError("no search")
            if b > stop:
                raise _Short
            items.append((tag2, a, b))
            pos = b
        msg.dn = text_of(data[items[0][1]:items[0][2]])
        scope = _int(data[items[1][1]:items[1][2]])
        if scope not in SCOPES:
            raise ValueError("unknown scope")
        msg.scope = SCOPES[scope]
        msg.filter, pos = _filter(data, pos, stop)
        if pos < stop:
            tag2, a, b = _tlv(data, pos, stop)
            if tag2 == 0x30 and b <= stop:
                msg.attributes = tuple(text_of(data[c:d]) for t, c, d in _children(data, a, b) if t == 0x04)
    elif op in (4, 8):  # SearchResultEntry / AddRequest: DN, attributes
        tag2, a, b = _tlv(data, vs, stop)
        if tag2 != 0x04:
            raise ValueError("no entry")
        msg.dn = text_of(data[a:min(b, stop)])
        if b < stop:
            _tag, c, d = _tlv(data, b, stop)
            found = _attribute_list(data, c, min(d, stop), msg)
            msg.attributes = tuple(name for name, _values in found)
            if op == 8:
                msg.edits = tuple(Edit("add", name, values) for name, values in found)
            else:
                msg.values = {name: list(values) for name, values in found}
    elif op == 6:  # ModifyRequest: object, changes
        tag2, a, b = _tlv(data, vs, stop)
        if tag2 != 0x04:
            raise ValueError("no object")
        msg.dn = text_of(data[a:min(b, stop)])
        edits: list[Edit] = []
        try:
            _tag, c, d = _tlv(data, b, stop)
            for _t, cs, ce in _children(data, c, min(d, stop)):
                (_k, ks, ke), (_p, ps, pe) = list(_children(data, cs, ce))[:2]
                edits.append(Edit(MODIFY_OPS.get(_int(data[ks:ke]), "?"), *_attribute(data, ps, pe)))
        except _Short:
            msg.truncated = True
        msg.attributes, msg.edits = tuple(edit.attribute for edit in edits), tuple(edits)
    elif op == 10:  # DelRequest: the DN itself
        msg.dn = text_of(data[vs:stop])
    elif op == 12:  # ModifyDNRequest: entry, newrdn, deleteoldrdn, [newSuperior]
        parts = list(_children(data, vs, stop))
        msg.dn = text_of(data[parts[0][1]:parts[0][2]]) if parts else ""
        msg.attributes = tuple(text_of(data[a:b]) for t, a, b in parts[1:] if t in (0x04, 0x80))
    elif op == 14:  # CompareRequest: entry, AVA
        parts = list(_children(data, vs, stop))
        msg.dn = text_of(data[parts[0][1]:parts[0][2]]) if parts else ""
        if len(parts) > 1:
            attr, (_t, a, b) = _pair(data, parts[1][1], parts[1][2])
            msg.attributes, msg.filter = (attr,), f"({attr}={shown(data[a:b])})"
    elif op == 23:  # ExtendedRequest: requestName [0], requestValue [1]
        for tag2, a, b in _children(data, vs, stop):
            if tag2 == 0x80:
                oid = text_of(data[a:b])
                msg.name = EXTENDED_NAMES.get(oid, oid)
            elif tag2 == 0x81 and msg.name == "PasswordModify":
                _password_change(data, a, b, msg)
    elif op in RESPONSES:
        _result(data, vs, stop, msg)
        if op == 24:
            for tag2, a, b in _children_cut(data, vs, stop):
                if tag2 == 0x8A:  # responseName [10]
                    oid = text_of(data[a:b])
                    msg.name = EXTENDED_NAMES.get(oid, oid)
    return msg


def _message_start(data: bytes, pos: int) -> bool:
    """Whether an LDAPMessage header starts at ``pos``: SEQUENCE, a 1-4 byte
    INTEGER message ID, then a known APPLICATION operation tag."""
    end = len(data)
    try:
        tag, vs, _ve = _tlv(data, pos, end)
        if tag != 0x30:
            return False
        id_tag, ivs, ive = _tlv(data, vs, end)
        if id_tag != 0x02 or not 1 <= ive - ivs <= 4 or ive >= end:
            return False
        op_tag = data[ive]
        return op_tag & 0xC0 == 0x40 and (op_tag & 0x1F) in OPS
    except (_Short, ValueError, IndexError):
        return False


def read_message(data: bytes, pos: int = 0) -> tuple[Optional[LdapMessage], int]:
    """(message, where the next one starts) of the one at ``pos``; None
    instead of the message when it is malformed or cut before it says anything."""
    end = len(data)
    stop = end
    try:
        tag, vs, ve = _tlv(data, pos, end)
        if tag != 0x30:
            return None, end
        stop = ve
        id_tag, ivs, ive = _tlv(data, vs, end)
        if id_tag != 0x02 or not 1 <= ive - ivs <= 4:
            return None, stop
        op_tag, ovs, ove = _tlv(data, ive, end)
        if op_tag & 0xC0 != 0x40 or op_tag & 0x1F not in OPS or ove > ve:
            return None, stop
        msg = _decode_op(data, _int(data[ivs:ive]), op_tag, ovs, ove)
        if msg.truncated and ve <= end:
            return None, stop  # nothing is cut off: an element is longer than the one around it
        msg.truncated = msg.truncated or ve > end
        if op_tag == 0x63 and ve <= end:
            _controls(data, ove, ve, msg)
        return msg, stop
    except (_Short, ValueError, IndexError):
        return None, stop


def iter_ldap_messages(payload: bytes, *, resync: bool = True) -> Iterator[LdapMessage]:
    """The LDAP messages in one TCP payload, in order. With ``resync`` a
    segment that starts inside a message (the tail of a large search result)
    is scanned for the next message header instead of being given up on."""
    data = bytes(payload or b"")
    pos = 0
    end = len(data)
    while pos < end:
        if not _message_start(data, pos):
            nxt = data.find(b"\x30", pos + 1) if resync else -1
            while nxt != -1 and not _message_start(data, nxt):
                nxt = data.find(b"\x30", nxt + 1)
            if nxt == -1:
                return
            pos = nxt
        msg, following = read_message(data, pos)
        if msg is None:  # look for the next one
            if not resync:
                return
            pos += 1
            continue
        yield msg
        pos = following


# --- a connection's stream -----------------------------------------------------------
_WRAPPED = (b"\x05\x04", b"\x60", b"\x01\x00\x00\x00")  # GSS-API with AES keys, with RC4 or DES keys, NTLM


def message_size(data: bytes) -> Optional[int]:
    """For :class:`.tcp_order.Messages`: the length of the LDAP message that
    the bytes open with, or of the SASL buffer around some."""
    if data[0] == 0x30:
        try:
            _tag, vs, ve = _tlv(data, 0, len(data))
        except _Short:
            return None
        except ValueError:
            return 0
        if len(data) < vs + 2:
            return None
        return ve if ve <= _LONGEST and data[vs] == 0x02 and 1 <= data[vs + 1] <= 4 else 0
    if data[0]:
        return 0
    if len(data) < 8:
        return None
    size = int.from_bytes(data[:4], "big")
    return 4 + size if 16 <= size <= _LONGEST and bytes(data[4:8]).startswith(_WRAPPED) else 0


def unwrapped(buffer: bytes) -> tuple[bytes, str]:
    """(messages, protection) of a SASL buffer without its length: "signed",
    or "sealed" with no messages to read."""
    if buffer[:2] == b"\x05\x04" and len(buffer) > 16:  # RFC 4121 4.2.6.2
        if buffer[2] & 0x02:
            return b"", "sealed"
        extra, turned = int.from_bytes(buffer[4:6], "big"), int.from_bytes(buffer[6:8], "big")
        body = buffer[16:]
        turned %= len(body)
        body = body[turned:] + body[:turned]
        return body[: len(body) - extra], "signed"
    if buffer[:1] == b"\x60":  # RFC 1964 1.2.2, RFC 4757 7.3
        at = buffer.find(b"\x02\x01", 2, 24)
        if at > 0 and buffer[at + 4 : at + 6] == b"\xff\xff" and len(buffer) > at + 32:
            return buffer[at + 32 : -1], "signed"
        return b"", "sealed"
    # NTLM (MS-NLMP 2.2.2.9): the same header either way, so the content tells.
    body = buffer[16:]
    return (body, "signed") if _message_start(body, 0) else (b"", "sealed")
