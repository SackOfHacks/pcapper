"""NTLM messages read from their bytes (MS-NLMP 2.2.1): the client's offer, the
server's challenge with what it says about itself, and the client's answer to
it, by which it logs on without sending the password."""

from __future__ import annotations

import re
from typing import NamedTuple, Optional

SIGNATURE = b"NTLMSSP\x00"
OFFER, CHALLENGE, PROOF = 1, 2, 3  # NEGOTIATE, CHALLENGE and AUTHENTICATE of the standard

# Flags of a message (MS-NLMP 2.2.2.5).
_UNICODE, _DOMAIN_GIVEN, _WORKSTATION_GIVEN, _EXTENDED_SECURITY, _TARGET_INFO, _VERSION = 0x1, 0x1000, 0x2000, 0x80000, 0x800000, 0x2000000
_LONGEST = 1 << 16
# What a server says about itself, MS-NLMP 2.2.2.1.
_NETBIOS_NAME, _NETBIOS_DOMAIN, _DNS_NAME, _DNS_DOMAIN, _TARGET = 1, 2, 3, 4, 9
_WINDOWS = {
    (5, 0): "Windows 2000", (5, 1): "Windows XP", (5, 2): "Windows Server 2003", (6, 0): "Windows Vista or Server 2008",
    (6, 1): "Windows 7 or Server 2008 R2", (6, 2): "Windows 8 or Server 2012", (6, 3): "Windows 8.1 or Server 2012 R2",
}
# Builds that only one product line has; the others are of Windows 10 and 11.
_BUILDS = {
    14393: "Windows 10 1607 or Server 2016", 17763: "Windows 10 1809 or Server 2019", 20348: "Windows Server 2022",
    26100: "Windows 11 24H2 or Server 2025",
}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Why Windows refuses a logon (MS-ERREF 2.3.1), whatever the protocol.
NT_REASONS = {
    0xC0000022: "access denied", 0xC000005E: "no logon server", 0xC0000062: "no such account", 0xC0000064: "no such account",
    0xC000006A: "wrong password", 0xC000006D: "wrong account or password", 0xC000006E: "account restricted", 0xC000006F: "outside the logon hours",
    0xC0000070: "not from this workstation", 0xC0000071: "password expired", 0xC0000072: "account disabled", 0xC00000D0: "too many connections",
    0xC00000DC: "server not in the domain",
    0xC000015B: "logon type not granted", 0xC000018D: "no trust with the domain", 0xC0000192: "logon service not started",
    0xC0000193: "account expired",
    0xC0000199: "machine account used as a user's", 0xC0000224: "password must be changed", 0xC0000234: "account locked",
    0xC0000413: "not allowed by the authentication policy", 0xC0000418: "NTLM not allowed",
}

# Of these, the ones that say nothing about the account or its password.
NOT_THE_ACCOUNT = frozenset(NT_REASONS[code] for code in (0xC000005E, 0xC00000D0, 0xC00000DC, 0xC000018D, 0xC0000192, 0xC0000418))


class Version(NamedTuple):
    major: int
    minor: int
    build: int

    def __str__(self) -> str:
        if (self.major, self.minor, self.build) == (6, 1, 0):  # Samba fills these in, whatever it runs on
            return "Samba"
        if (self.major, self.minor) == (10, 0):
            name = _BUILDS.get(self.build) or ("Windows 11" if self.build >= 22000 else "Windows 10")
        else:
            name = _WINDOWS.get((self.major, self.minor), f"Windows {self.major}.{self.minor}")
        return f"{name} (build {self.build})"


class Message(NamedTuple):
    kind: int
    size: int  # in bytes
    flags: int = 0
    version: Optional[Version] = None  # of the sender's Windows
    challenge: bytes = b""
    names: dict[int, str] = {}  # what a server says about itself; a client's answer repeats it
    domain: str = ""
    user: str = ""
    workstation: str = ""
    lm_response: bytes = b""
    nt_response: bytes = b""

    @property
    def anonymous(self) -> bool:
        return self.kind == PROOF and not self.user and len(self.nt_response) == 0

    @property
    def scheme(self) -> str:
        """Which kind of answer a client gives. A server can turn all but the
        NTLMv2 ones back into the password's hash."""
        if self.kind != PROOF or self.anonymous:
            return ""
        if len(self.nt_response) > 24:
            return "NTLMv2"
        if len(self.nt_response) == 24:
            # With extended session security the client adds a random part of its own.
            return "NTLMv1 (ESS)" if self.flags & _EXTENDED_SECURITY and not any(self.lm_response[8:]) else "NTLMv1"
        return "LM" if len(self.lm_response) == 24 and any(self.lm_response) else ""

    @property
    def account(self) -> str:
        """``CORP\\bob``; "" for an anonymous logon."""
        if self.domain in ("", ".") or "@" in self.user or not self.user:
            return self.user
        return f"{self.domain}\\{self.user}"

    @property
    def meant_for(self) -> str:
        """The service that a client believes to talk to ("cifs/fileserver")."""
        return self.names.get(_TARGET, "") if self.kind == PROOF else ""

    @property
    def server_name(self) -> str:
        return self.names.get(_DNS_NAME) or self.names.get(_NETBIOS_NAME, "")

    @property
    def server_domain(self) -> str:
        """The domain of the server, "" when it belongs to none."""
        own, domain = self.names.get(_NETBIOS_NAME, ""), self.names.get(_NETBIOS_DOMAIN, "")
        return "" if domain.lower() == own.lower() else self.names.get(_DNS_DOMAIN) or domain


def _number(data: bytes, at: int, size: int) -> int:
    return int.from_bytes(data[at : at + size], "little")


def _buffer(data: bytes, at: int) -> tuple[int, int]:
    """(start, stop) of the value that eight bytes at ``at`` point to."""
    start = _number(data, at + 4, 4)
    return start, start + _number(data, at, 2)


def _pairs(data: bytes) -> dict[int, str]:
    """The texts of a list of attribute-value pairs."""
    found: dict[int, str] = {}
    at = 0
    while at + 4 <= len(data):
        kind, size = _number(data, at, 2), _number(data, at + 2, 2)
        if not kind or at + 4 + size > len(data):
            break
        if kind in (1, 2, 3, 4, 5, _TARGET) and size:
            found[kind] = _clean(data[at + 4 : at + 4 + size].decode("utf-16le", "replace"))
        at += 4 + size
    return found


def _clean(text: str) -> str:
    return _CONTROL.sub("", text).strip()


_HEADS = {OFFER: 16, CHALLENGE: 32, PROOF: 52}  # the least that says something


def _buffers(data: bytes, kind: int) -> tuple[int, ...]:
    """Where a message points to its values. The flags of an offer and of a
    challenge tell which of them there are."""
    if kind == PROOF:
        return 12, 20, 28, 36, 44
    flags = _number(data, 12 if kind == OFFER else 20, 4)
    if kind == OFFER:
        return tuple(at for at, flag in ((16, _DOMAIN_GIVEN), (24, _WORKSTATION_GIVEN)) if flags & flag)
    return (12, 40) if flags & _TARGET_INFO else (12,)


def read_message(data: bytes) -> Optional[Message]:
    """The message that ``data`` starts with: None when it is none, one of no
    ``kind`` when more bytes are needed to tell."""
    if not data.startswith(SIGNATURE[: len(data)]):
        return None
    if len(data) < 12:
        return Message(0, 0)
    kind = _number(data, 8, 4)
    if kind not in _HEADS:
        return None
    places = _buffers(data, kind) if len(data) >= _HEADS[kind] else ()
    if len(data) < max(_HEADS[kind], *(at + 8 for at in places), 0):
        return Message(0, 0)
    values = [_buffer(data, at) for at in places]
    ends = [stop for start, stop in values if start < stop]
    size = max(_HEADS[kind], *ends, 0)
    if size > _LONGEST:
        return None
    if len(data) < size:
        return Message(0, size)
    first = min((start for start, stop in values if start < stop), default=_LONGEST)  # where the header ends
    if kind == OFFER:
        flags = _number(data, 12, 4)
        return Message(kind, size, flags, _version(data[:first], flags, 32))
    if kind == CHALLENGE:
        flags = _number(data, 20, 4)
        told = _pairs(data[slice(*values[1])]) if len(values) > 1 else {}
        return Message(kind, size, flags, _version(data[:first], flags, 48), data[24:32], told)
    flags = _number(data, 60, 4) if first >= 64 and len(data) >= 64 else _UNICODE  # old clients leave them out
    lm, nt, domain, user, workstation = (data[start:stop] for start, stop in values)
    names = [_clean(raw.decode("utf-16le" if flags & _UNICODE else "cp1252", "replace")) for raw in (domain, user, workstation)]
    # An NTLMv2 answer: 16 bytes of proof, 28 of its own, then the pairs (MS-NLMP 2.2.2.7).
    told = _pairs(nt[44:]) if len(nt) > 48 else {}
    return Message(kind, size, flags, _version(data[:first], flags, 64), b"", told, *names, lm, nt)


def _version(data: bytes, flags: int, at: int) -> Optional[Version]:
    if not flags & _VERSION or len(data) < at + 8 or not data[at]:
        return None
    return Version(data[at], data[at + 1], _number(data, at + 2, 2))


def guess_line(proof: Message, challenge: bytes) -> tuple[int, str]:
    """(mode, line) for hashcat, which tries passwords on the answer that a
    client gave to a server's challenge; (0, "") when nothing can be guessed.
    Account and domain stand as the client sent them: the answer holds them."""
    if not proof.user or len(challenge) != 8:
        return 0, ""
    nt, lm = proof.nt_response, proof.lm_response
    head = f"{proof.user}::{proof.domain}"
    if len(nt) > 24:
        return 5600, f"{head}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}"
    if len(nt) == 24:
        return 5500, f"{head}:{lm.hex() if len(lm) == 24 else '0' * 48}:{nt.hex()}:{challenge.hex()}"
    return 0, ""
