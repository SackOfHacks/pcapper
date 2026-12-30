"""The messages of Mitsubishi's MELSEC controllers: SLMP, which is the MC
protocol's 3E and 4E frames in binary and in ASCII, and MELSOFT, the protocol
of GX Works.

SLMP is read after Mitsubishi's manuals SH-080956ENG and JY997D56001. MELSOFT
isn't published: its frame, the challenge and the commands that it shares with
SLMP are those of "Taking Apart and Taking Over ICS & SCADA Ecosystems"
(DEF CON 29). What only the iQ-F series uses was read off captures of GX
Works3 and an FX5U: the file commands stand 0x40 above SLMP's and have their
layout, the areas of memory have the sizes of that CPU's devices, in the order
of SLMP's device codes, and an answer that carries an end code goes on with
the time of the error by the controller's clock.
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional

from .utils import text_of

DEVICES = {
    0x91: "SM", 0xA9: "SD", 0x9C: "X", 0x9D: "Y", 0x90: "M", 0x92: "L", 0x93: "F", 0x94: "V", 0xA0: "B", 0xA8: "D", 0xB4: "W",
    0xC1: "TS", 0xC0: "TC", 0xC2: "TN", 0x51: "LTS", 0x50: "LTC", 0x52: "LTN", 0xC7: "STS", 0xC6: "STC", 0xC8: "STN",
    0x59: "LSTS", 0x58: "LSTC", 0x5A: "LSTN", 0xC4: "CS", 0xC3: "CC", 0xC5: "CN", 0x55: "LCS", 0x54: "LCC", 0x56: "LCN",
    0xA1: "SB", 0xB5: "SW", 0x98: "S", 0xA2: "DX", 0xA3: "DY", 0xCC: "Z", 0x62: "LZ", 0xAF: "R", 0xB0: "ZR", 0x2C: "RD",
}
AREAS = {  # of MELSOFT's own memory commands
    0x01: "M", 0x03: "L", 0x04: "F", 0x10: "X", 0x11: "Y", 0x14: "B", 0x15: "SB", 0x20: "D", 0x21: "SD", 0x27: "R", 0x30: "W", 0x31: "SW",
    0x42: "TN", 0x46: "CN", 0x4A: "STN", 0x56: "LCN", 0x60: "Z", 0x62: "LZ",
}
HEXADECIMAL = frozenset({"X", "Y", "B", "W", "SB", "SW", "DX", "DY", "ZR"})  # how their numbers are written
BITS = frozenset({"SM", "X", "Y", "M", "L", "F", "V", "B", "TS", "TC", "LTS", "LTC", "STS", "STC", "LSTS", "LSTC", "CS", "CC", "LCS", "LCC",
                  "SB", "S", "DX", "DY"})
LONG = frozenset({"LTN", "LSTN", "LCN", "LZ"})  # of 32 bits
_ASCII_DEVICES = {"SS": "STS", "SC": "STC", "SN": "STN"}
_REQUEST, _ANSWER = 0x57, 0xD7  # of MELSOFT
_HELLO, _HELLO_ANSWER = 0x5A, 0xDA
CHALLENGE = 0xFF  # the last byte of a hello that asks for one
_HEX = frozenset(b"0123456789ABCDEFabcdef")


class Fields:
    """Numbers, devices and names one behind the other: bytes, or in the ASCII
    form of SLMP the characters that write them. ValueError where the message
    ends too soon."""

    def __init__(self, data: bytes, ascii_form: bool = False) -> None:
        self.data, self.ascii_form, self.at = data, ascii_form, 0

    @property
    def rest(self) -> bytes:
        return self.data[self.at:]

    def take(self, size: int) -> bytes:
        part = self.data[self.at:self.at + size]
        if len(part) < size:
            raise ValueError("cut short")
        self.at += size
        return part

    def number(self, size: int) -> int:
        return int(self.take(2 * size), 16) if self.ascii_form else int.from_bytes(self.take(size), "little")

    def device(self, wide: bool) -> tuple[str, int]:
        """A device and its number; ``wide`` as the iQ-R series writes them."""
        if self.ascii_form:
            name = self.take(4 if wide else 2).decode("latin-1").rstrip("* ")
            name = _ASCII_DEVICES.get(name, name)
            return name, int(self.take(8 if wide else 6).replace(b" ", b"0"), 16 if name in HEXADECIMAL else 10)
        number, code = self.number(4 if wide else 3), self.number(2 if wide else 1)
        return DEVICES.get(code, f"device 0x{code:02X} "), number

    def text(self, count: int) -> str:
        return text_of(self.take(count)).rstrip("\0 ")

    def wide_text(self, count: int) -> str:
        """``count`` characters of UTF-16."""
        data = bytes.fromhex(self.take(4 * count).decode("latin-1")) if self.ascii_form else self.take(2 * count)
        return data.decode("utf-16-be" if self.ascii_form else "utf-16-le", "replace").rstrip("\0")


class Message(NamedTuple):
    """A request, or an answer with its ``end`` code. The answers of SLMP
    don't name the command; those of its 3E frame have no number either."""

    asks: bool
    number: Any
    command: int
    subcommand: int
    data: Fields
    end: int = 0
    melsoft: bool = False
    hello: bool = False  # what comes before the first command of MELSOFT


class _Frame(NamedTuple):
    asks: bool
    at: int  # where the length of what follows stands
    numbered: bool
    ascii_form: bool = False
    extended: bool = False  # for stations above 120


_FRAMES = {
    b"\x50\0": _Frame(True, 7, False), b"\xD0\0": _Frame(False, 7, False), b"\x54\0": _Frame(True, 11, True), b"\xD4\0": _Frame(False, 11, True),
    b"\x68\0": _Frame(True, 14, True, False, True), b"\xE8\0": _Frame(False, 14, True, False, True),
    b"5000": _Frame(True, 14, False, True), b"D000": _Frame(False, 14, False, True),
    b"5400": _Frame(True, 22, True, True), b"D400": _Frame(False, 22, True, True),
}


def _frame(data: bytes) -> Optional[_Frame]:
    return _FRAMES.get(bytes(data[:4])) or _FRAMES.get(bytes(data[:2]))


def size(data: bytes) -> Optional[int]:
    """As for :class:`.tcp_order.Messages`."""
    if data[0] in (_HELLO, _HELLO_ANSWER) and b"\0\0".startswith(data[1:3]):
        if len(data) < 4:
            return None
        return 4 if data[0] == _HELLO else 28 if data[3] == CHALLENGE else 14
    if data[0] in (_REQUEST, _ANSWER) and data[1:2] in (b"", b"\0", b"\1"):
        if len(data) < 24:
            return None
        whole = 21 + int.from_bytes(data[19:21], "little")
        return whole if data[21] & 0x7F == 0x1C and whole >= 29 + data[23] else 0
    frame = _frame(data)
    if frame is None:
        return None if len(data) < 4 and any(head.startswith(data) for head in _FRAMES) else 0
    end = frame.at + (4 if frame.ascii_form else 2)
    if len(data) < end:
        return None
    field = data[frame.at:end]
    if frame.ascii_form and not _HEX.issuperset(field):
        return 0
    length = int(field, 16) if frame.ascii_form else int.from_bytes(field, "little")
    return end + length if length >= 2 else 0


def read(raw: bytes) -> Optional[Message]:
    """A message as long as :func:`size` says; None when there is too little
    in it."""
    if raw[0] in (_HELLO, _HELLO_ANSWER):
        return Message(raw[0] == _HELLO, raw[3], 0, 0, Fields(raw[4:]), 0, True, True)
    if raw[0] in (_REQUEST, _ANSWER):
        asks, at = raw[0] == _REQUEST, 23 + raw[23]
        command = int.from_bytes(raw[at:at + 2], "big")
        return Message(asks, (command, int.from_bytes(raw[at + 2:at + 4], "little")), command, int.from_bytes(raw[at + 4:at + 6], "little"),
                       Fields(raw[at + 6:]), 0 if asks else int.from_bytes(raw[25:27], "little"), True)
    frame = _frame(raw)
    if frame is None:
        return None
    fields = Fields(raw[frame.at + (4 if frame.ascii_form else 2):], frame.ascii_form)
    number = bytes(raw[4:8] if frame.ascii_form else raw[2:4]) if frame.numbered else None
    try:
        first = fields.number(2)  # the monitoring timer, or the answer's end code
        if not frame.asks:
            return Message(False, number, 0, 0, fields, first)
        command, subcommand = fields.number(2), fields.number(2)
        if frame.extended:
            fields.take(6)
    except ValueError:
        return None
    return Message(True, number, command, subcommand, fields)


def place(device: str, number: int, octal: bool = False) -> str:
    """"D100", "Y1F"; the FX series counts its inputs and outputs in octal."""
    return f"{device}{number:o}" if octal and device in ("X", "Y") else f"{device}{number:X}" if device in HEXADECIMAL else f"{device}{number}"
