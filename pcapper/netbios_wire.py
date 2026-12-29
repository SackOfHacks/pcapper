"""NetBIOS over TCP/IP as it travels (RFC 1002): messages of the name service,
datagrams with what their mailslots carry (announcements of the browser
service, MS-BRWS; logon questions, MS-ADTS 6.3.1), requests for a session."""

from __future__ import annotations

from typing import NamedTuple, Optional

from .smb_wire import SMB1_MAGIC, smb1_blocks, smb1_text, u16, u32

NAME, STATUS = 0x20, 0x21  # what a name is asked for: its address, or everything its host is called
QUERY, REGISTER, RELEASE = 0, 5, 6
CLAIMS = frozenset({5, 8, 9, 15})  # registration, refresh (two numbers), registration by a host with several addresses
OWNED_BY_ANOTHER, IN_CONFLICT = 6, 7
OPERATIONS = {0: "query", 5: "registration", 6: "release", 7: "wait", 8: "refresh", 9: "refresh", 15: "registration"}

ANSWER = 0x82  # to a request for a session, instead of 0x83 with a reason
SESSION_REFUSALS = {0x80: "not listening for that name", 0x81: "not listening for the caller", 0x82: "no such name there", 0x83: "out of resources"}

HOST_ANNOUNCEMENT, ANNOUNCEMENT_REQUEST, ELECTION, DOMAIN_ANNOUNCEMENT, MASTER_ANNOUNCEMENT = 0x01, 0x02, 0x08, 0x0C, 0x0F
BROWSER_COMMANDS = {
    0x01: "host announcement", 0x02: "request for announcements", 0x08: "election", 0x09: "request for the backup browsers",
    0x0A: "list of backup browsers",
    0x0B: "become a backup browser", 0x0C: "workgroup announcement", 0x0D: "announcement to the domain's master", 0x0E: "browser reset",
    0x0F: "announcement of the master browser",
}
LOGON_QUESTIONS = {7: "the primary domain controller", 18: "a domain controller"}
LOGON_ANSWERS = {12: "primary domain controller", 19: "domain controller", 21: "no such user", 23: "domain controller", 25: "no such user"}


def read_name(data: bytes, at: int) -> tuple[str, int, int]:
    """(name, suffix, offset behind it) of an encoded name (RFC 1001 14.1);
    IndexError when there is none."""
    if data[at] >= 0xC0:
        name, suffix, _end = read_name(data, data[at + 1]) if data[at + 1] < at else ("", -1, 0)
        return name, suffix, at + 2
    letters = data[at + 1 : at + 33]
    if data[at] != 32 or len(letters) != 32 or not all(65 <= letter <= 80 for letter in letters):
        raise IndexError("no NetBIOS name")
    raw = bytes((letters[i] - 65) << 4 | letters[i + 1] - 65 for i in range(0, 32, 2))
    at += 33
    while data[at]:  # a scope
        at += 1 + data[at]
    return _text(raw[:15]), raw[15], at + 1


def _text(raw: bytes) -> str:
    return "".join(char for char in raw.split(b"\0", 1)[0].decode("cp437") if char.isprintable()).strip()


class StatusEntry(NamedTuple):
    name: str
    suffix: int
    group: bool


class NameMessage(NamedTuple):
    number: int  # that a question and its answer share
    operation: int
    answers: bool
    code: int  # of the answer, 0 is success
    broadcast: bool
    name: str
    suffix: int
    kind: int  # NAME or STATUS
    addresses: list[tuple[str, bool]]  # and whether the name is a group's
    status: list[StatusEntry]
    mac: str  # of the host that lists its names


def name_message(data: bytes) -> Optional[NameMessage]:
    """A message of the name service, None when ``data`` is none."""
    try:
        operation, answers, code = data[2] >> 3 & 15, bool(data[2] & 0x80), data[3] & 15
        number, *counts = [data[at] << 8 | data[at + 1] for at in (0, 4, 6, 8, 10)]
        if operation not in OPERATIONS or sum(counts) not in (1, 2) or data[2] & 0x40 and answers:
            return None
        name, suffix, at = read_name(data, 12)
        kind = data[at] << 8 | data[at + 1]
        if counts[0]:
            at += 4
            if sum(counts) == 1:  # a question
                return NameMessage(number, operation, answers, code, bool(data[3] & 0x10), name, suffix, kind, [], [], "")
            _name, _suffix, at = read_name(data, at)
            kind = data[at] << 8 | data[at + 1]
        body = data[at + 10 : at + 10 + (data[at + 8] << 8 | data[at + 9])]
    except IndexError:
        return None
    addresses, status, mac = [], [], ""
    if kind == NAME:
        addresses = [(".".join(map(str, body[start + 2 : start + 6])), bool(body[start] & 0x80)) for start in range(0, len(body) - 5, 6)]
    elif kind == STATUS and body:
        entries = [body[start : start + 18] for start in range(1, 1 + 18 * body[0], 18)]
        status = [StatusEntry(_text(entry[:15]), entry[15], bool(entry[16] & 0x80)) for entry in entries if len(entry) == 18]
        unit = body[1 + 18 * body[0] :][:6]
        mac = ":".join(f"{byte:02x}" for byte in unit) if len(unit) == 6 and any(unit) else ""
    return NameMessage(number, operation, answers, code, bool(data[3] & 0x10), name, suffix, kind, addresses, status, mac)


class Datagram(NamedTuple):
    sender: str  # the name it comes from
    sender_suffix: int
    target: str  # the name it is for
    target_suffix: int
    mailslot: str
    data: bytes


def datagram(data: bytes) -> Optional[Datagram]:
    """A datagram to a name, with what it puts into a mailslot (MS-MAIL)."""
    try:
        if data[0] not in (0x10, 0x11, 0x12):
            return None
        sender, sender_suffix, at = read_name(data, 14)
        target, suffix, at = read_name(data, at)
    except IndexError:
        return None
    message = data[at:]
    slot, inside = "", b""
    if message[:4] == SMB1_MAGIC and message[4:5] == b"\x25":
        words, texts, start = smb1_blocks(message).get(0x25, (b"", b"", 0))
        if len(words) >= 26:
            slot = smb1_text(message, texts, start).upper()
            inside = message[u16(words, 24) : u16(words, 24) + u16(words, 22)]
    return Datagram(sender, sender_suffix, target, suffix, slot, inside)


class Announcement(NamedTuple):
    command: int
    name: str = ""  # of the host, or of the workgroup
    version: tuple[int, int] = (0, 0)
    kind: int = 0  # the SV_TYPE_* bits
    comment: str = ""  # in a workgroup's announcement its master browser


def announcement(data: bytes) -> Optional[Announcement]:
    """A message of the browser service (MS-BRWS 2.2)."""
    if not data or data[0] not in BROWSER_COMMANDS:
        return None
    command = data[0]
    if command in (HOST_ANNOUNCEMENT, DOMAIN_ANNOUNCEMENT, MASTER_ANNOUNCEMENT) and len(data) >= 32:
        return Announcement(command, _text(data[6:22]), (data[22], data[23]), u32(data, 24), _text(data[32:]))
    start = {ELECTION: 14, ANNOUNCEMENT_REQUEST: 2, 0x0B: 1, 0x0D: 1}.get(command, len(data))
    return Announcement(command, _text(data[start:]))


class LogonMessage(NamedTuple):
    code: int
    computer: str = ""  # that asks, or the controller that answers
    user: str = ""
    domain: str = ""


def logon_message(data: bytes) -> Optional[LogonMessage]:
    """A question for a domain controller, or its answer (MS-ADTS 6.3.1)."""
    code = u16(data, 0)
    if len(data) < 4 or code not in (*LOGON_QUESTIONS, *LOGON_ANSWERS):
        return None
    if code in (7, 12):  # one byte per character first
        return LogonMessage(code, _text(data[2:]))
    texts, at = [], 4 if code == 18 else 2
    while code in (18, 19, 21) and at + 1 < len(data) and len(texts) < 3:
        end = next((i for i in range(at, len(data) - 1, 2) if data[i : i + 2] == b"\0\0"), len(data))
        texts.append(data[at:end].decode("utf-16le", errors="replace"))
        at = end + 2
    computer, user, domain = (texts + ["", "", ""])[:3]
    return LogonMessage(code, computer.lstrip("\\"), user, domain if code != 18 else "")


def session_request(data: bytes) -> Optional[tuple[str, str]]:
    """(the name called, the name of the caller)"""
    try:
        if data[0] != 0x81 or data[1] > 1:
            return None
        called, _suffix, at = read_name(data, 4)
        return called, read_name(data, at)[0]
    except IndexError:
        return None
