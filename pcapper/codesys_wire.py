"""CODESYS the way it goes over the network.

Version 3 (Microsoft's dissector CodeSysV3.lua and the layouts beside it,
https://github.com/microsoft/CoDe16; Kaspersky ICS CERT, "Security research:
CODESYS Runtime"): datagrams, on TCP behind their length. They carry the name
service that finds devices, or a channel: its blocks, put together, are the
requests to the components of the runtime, and their answers.

Version 2: public is only the question who a device is, with its answer
(Redpoint codesys-v2-discover)."""

from __future__ import annotations

from typing import NamedTuple, Optional

from .utils import text_of

TCP_PORTS, UDP_PORTS = frozenset(range(11740, 11744)), frozenset(range(1740, 1744))
V2_PORTS = frozenset({1200, 2455})
MAGIC, V2_MAGIC = b"\x00\x01\x17\xe8", b"\xbb\xbb"
_LONGEST = 1 << 16  # bytes of a frame; the runtime takes 520
ASKS_V2 = (bytes.fromhex("bbbb0100000001"), bytes.fromhex("bbbb0100000101"))  # little- and big-endian

NOTIFY, NOTIFIED, ASK_NAME, SAY_NAME, CHANNEL = 1, 2, 3, 4, 0x40  # the services of a datagram
RESOLVE_ADDRESS, RESOLVE_NAME, DEVICE_INFO = 0xC201, 0xC202, 0xC280
BLOCK, RECEIVED, ALIVE, INFO, OPEN, CLOSE, OPENED, FAILED = 0x01, 0x02, 0x03, 0xC2, 0xC3, 0xC4, 0x83, 0x84  # of a channel
_FIRST, _ASKS = 0x01, 0x80  # flags of a block
CHANNEL_ERRORS = {0x182: "timeout", 0x183: "service layer error", 0x184: "checksum error"}

GROUPS = {
    0x01: "CmpDevice", 0x02: "CmpApp", 0x04: "CmpVisuServer", 0x05: "CmpLog", 0x06: "CmpSettings", 0x07: "SysEthernet", 0x08: "CmpFileTransfer",
    0x09: "CmpIecVarAccess", 0x0B: "CmpIoMgr", 0x0C: "CmpUserMgr", 0x0F: "CmpTraceMgr", 0x11: "PlcShell", 0x12: "CmpAppBP", 0x13: "CmpAppForce",
    0x18: "CmpAlarmManager", 0x1B: "CmpMonitor", 0x1D: "CmpCodeMeter", 0x1F: "CmpCoreDump", 0x22: "CmpOpenSSL",
}
DEVICE, APP, FILES, USERS, SHELL = 0x01, 0x02, 0x08, 0x0C, 0x11
_COMMANDS = {
    DEVICE: ("Info", "Login", "Logout", "Reset origin", "Echo", "Set operating mode", "Get operating mode", "Interactive login", "Rename",
             "Create session"),
    APP: {
        1: "Login", 2: "Logout", 3: "Create", 4: "Delete", 5: "Download", 6: "Online change", 7: "Device download", 8: "Create device application",
        16: "Start", 17: "Stop", 18: "Reset", 19: "Set breakpoint", 20: "Get status", 21: "Delete breakpoint", 22: "Read call stack",
        23: "Get area offset", 24: "List applications", 25: "Set next statement", 32: "Release force list", 33: "Upload force list",
        34: "Single cycle", 35: "Create boot project", 36: "Reinit", 37: "List application states", 38: "Load boot project",
        39: "Register boot project", 40: "Check file consistency", 41: "Read application info", 48: "Download compact", 49: "Read project info",
        50: "Define flow", 51: "Read flow values", 52: "Download encrypted", 53: "Read application content", 54: "Save retains",
        55: "Restore retains", 56: "Get area address", 57: "Leave execpoints active", 64: "Claim execpoints",
    },
    0x05: ("Get entries", "Get component names", "List loggers"),
    FILES: ("File exists", "Open to write", "Open to write", "Write", "Open to read", "Open to read", "Read", "Close", "Close", "Read", "Read",
            "List files", "Read",
            "Delete file", "Rename file", "Create directory", "Delete directory", "Rename directory"),
    SHELL: ("Execute",), 0x1B: ("Read", "Write"),
    0x22: {1: "Import", 2: "Export", 3: "Delete", 4: "Move", 5: "List", 6: "List use cases", 7: "Create self-signed certificate", 9: "Get status"},
}
COMMANDS = {(group, number): name for group, rows in _COMMANDS.items() for number, name in (rows.items() if isinstance(rows, dict)
    else enumerate(rows, 1))}


def _number(data: bytes, at: int, size: int) -> int:
    return int.from_bytes(data[at : at + size], "little")


def size(data: bytes) -> Optional[int]:
    """How long the message is that ``data`` opens with (:class:`.tcp_order.Messages`)."""
    if data[:1] == b"\xc5" or data[:2] == V2_MAGIC:
        return len(data)  # a datagram; and of version 2 nobody has said how long a message is
    if not MAGIC.startswith(bytes(data[:4])):
        return 0
    if len(data) < 8:
        return None
    length = _number(data, 4, 4)
    return length if 14 <= length <= _LONGEST else 0


class Datagram(NamedTuple):
    service: int
    body: bytes


def datagram(data: bytes) -> Optional[Datagram]:
    """What a message of version 3 holds, None when it isn't whole."""
    data = data[8:] if data[:4] == MAGIC else data
    if len(data) < 6 or data[0] != 0xC5:
        return None
    head = 2 * (data[1] & 7)
    at = head + 2 * (data[5] >> 4) + 2 * (data[5] & 15)  # behind both addresses, on a multiple of four
    at += -at % 4
    return Datagram(data[3], data[at:]) if head >= 6 and at <= len(data) else None


class Name(NamedTuple):
    """A message of the name service."""

    what: int
    number: int
    body: bytes


def name(body: bytes) -> Optional[Name]:
    return Name(_number(body, 0, 2), _number(body, 4, 4), body) if len(body) >= 8 else None


def device(said: Name) -> list[str]:
    """What a device says about itself: its name, the product, the maker, the
    version, the serial number."""
    body = said.body
    if said.what != DEVICE_INFO or len(body) < 48:
        return []
    at, found = 48 + _number(body, 12, 2), []
    for place in (14, 16, 18):
        length = 2 * _number(body, place, 2)
        found.append(body[at : at + length].decode("utf-16le", errors="replace").strip("\0"))
        at += length + 2
    version = ".".join(str(part) for part in body[28:32][::-1])
    serial = text_of(body[at : at + body[36]]).strip("\0")
    return [text for text in (*found, version, f"serial {serial}" if serial else "") if text]


class Part(NamedTuple):
    """A message of a channel."""

    kind: int
    channel: int
    number: int  # of the block, or of the request to open the channel
    data: bytes
    size: Optional[int]  # of all that a request says, in its first block
    asks: bool
    error: int  # why a channel was not opened, or broke


def part(body: bytes) -> Optional[Part]:
    if len(body) < 4:
        return None
    kind, flags = body[0], body[1]
    if kind == BLOCK:
        start = 20 if flags & _FIRST else 12
        return Part(kind, _number(body, 2, 2), _number(body, 4, 4), body[start:], _number(body, 12, 4) if start == 20 else None, bool(flags & _ASKS),
                    0) \
            if len(body) >= start else None
    if kind in (RECEIVED, ALIVE):
        return Part(kind, _number(body, 2, 2), _number(body, 4, 4), b"", None, False, 0)
    if kind == OPENED:
        return Part(kind, _number(body, 14, 2), _number(body, 8, 4), b"", None, False, _number(body, 12, 2)) if len(body) >= 16 else None
    if kind in (OPEN, INFO):
        return Part(kind, 0, _number(body, 8, 4), b"", None, True, 0)
    if kind in (CLOSE, FAILED):
        return Part(kind, _number(body, 8, 2), 0, b"", None, kind == CLOSE, _number(body, 10, 2)) if len(body) >= 12 else None
    return None


class Service(NamedTuple):
    """A request to a component, or its answer."""

    group: int
    command: int
    answer: bool
    content: bytes
    sealed: bool  # encrypted

    @property
    def name(self) -> str:
        group = GROUPS.get(self.group, f"Component 0x{self.group:02X}")
        return f"{group}: {COMMANDS.get((self.group, self.command), f'command {self.command}')}"


def service(data: bytes) -> Optional[Service]:
    protocol, head = _number(data, 0, 2), _number(data, 2, 2)
    if protocol not in (0xCD55, 0x7557) or len(data) < 16 or head < 12:
        return None
    group = _number(data, 4, 2)
    return Service(group & 0x7F, _number(data, 6, 2), bool(group & 0x80), data[head + 4 : head + 4 + _number(data, 12, 4)], protocol == 0x7557)


def _varied(data: bytes, at: int) -> tuple[int, int]:
    """A number of seven bits to a byte, the lowest first, and where it ends."""
    value = shift = 0
    while at < len(data) and shift < 35:
        value |= (data[at] & 0x7F) << shift
        shift += 7
        at += 1
        if not data[at - 1] & 0x80:
            return value, at
    raise IndexError("cut short")


def tags(data: bytes, depth: int = 0) -> list[tuple[int, bytes]]:
    """The content of a request or an answer: each piece with its number, those
    inside others behind one another."""
    found: list[tuple[int, bytes]] = []
    at = 0
    try:
        while at < len(data):
            number, at = _varied(data, at)
            length, at = _varied(data, at)
            inside = data[at : at + length]
            at += length
            found += tags(inside, depth + 1) if number >= 0x80 and depth < 8 else [(number, inside)]
    except IndexError:
        pass
    return found


def texts(content: bytes) -> list[str]:
    """The names, paths and commands in a request."""
    words = [data.rstrip(b"\0") for _number_, data in tags(content)]
    return [text_of(word) for word in words if len(word) >= 2 and all(byte >= 0x20 and byte != 0x7F for byte in word)]


def asks_v2(data: bytes) -> bool:
    return data[:7] in ASKS_V2


def device_v2(data: bytes) -> list[str]:
    """The operating system and the product, at fixed places."""
    if data[:2] != V2_MAGIC or len(data) < 130 or asks_v2(data):
        return []
    words = [data[at:].split(b"\0", 1)[0][:64] for at in (64, 96, 128)]
    system, kind, product = (word.decode("latin-1") if all(0x20 <= byte < 0x7F for byte in word) else "" for word in words)
    return [text for text in (product, f"{system} {kind}".strip()) if text]
