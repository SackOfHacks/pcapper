"""PCCC, the commands of Allen-Bradley's PLC-5, SLC 500 and MicroLogix
controllers. They travel in CIP (Execute_PCCC), in DF1 frames and in the older
AB/Ethernet protocol of port 2222.

The names are those of Wireshark's dissector (``tshark -G values``,
``cip.pccc.*``), the letters of the data files those of pycomm3.
"""

from __future__ import annotations

import struct
from typing import Optional

_MOST_VALUES = 8  # that are shown
_REPLY = 0x40
DIAGNOSTICS = {  # command 0x06
    0x00: "Echo", 0x01: "Read diagnostic counters", 0x02: "Set variables", 0x03: "Diagnostic status", 0x04: "Set timeout",
    0x05: "Set NAKs", 0x06: "Set ENQs", 0x07: "Reset diagnostic counters", 0x08: "Set data table size",
    0x09: "Read link parameters", 0x0A: "Set link parameters",
}
SWITCHES = {  # command 0x07
    0x00: "Disable outputs", 0x01: "Enable outputs", 0x03: "Enable PLC scanning", 0x04: "Enter download mode",
    0x05: "Exit download/upload mode", 0x06: "Enter upload mode",
}
FUNCTIONS = {  # command 0x0F
    0x00: "Word range write", 0x01: "Word range read", 0x02: "Bit write", 0x03: "File write", 0x04: "File read",
    0x05: "Download request", 0x06: "Upload", 0x07: "Shutdown", 0x08: "Physical write", 0x09: "Physical read",
    0x0A: "Restart request", 0x11: "Get edit resource", 0x12: "Return edit resource", 0x17: "Read bytes physical",
    0x18: "Write bytes physical", 0x26: "Read-modify-write", 0x29: "Read section size", 0x3A: "Set CPU mode",
    0x41: "Disable forces", 0x50: "Download all request", 0x52: "Download completed", 0x53: "Upload all request",
    0x55: "Upload completed", 0x57: "Initialize memory", 0x5E: "Modify PLC-2 compatibility file", 0x67: "Typed write",
    0x68: "Typed read", 0x79: "Read-modify-write N", 0x80: "Change CPU mode", 0x81: "Open file", 0x82: "Close file",
    0x88: "Execute multiple commands", 0x8F: "Apply port configuration", 0xA1: "Logical read, two address fields",
    0xA2: "Logical read, three address fields", 0xA7: "Typed file read", 0xA9: "Logical write, two address fields",
    0xAA: "Logical write, three address fields", 0xAB: "Logical masked write", 0xAF: "Typed file write",
}
_TABLES = {0x06: DIAGNOSTICS, 0x07: SWITCHES, 0x0F: FUNCTIONS}
_BASIC = {0x01: ("Unprotected read", "read"), 0x08: ("Unprotected write", "write")}  # commands without a function

MODES = {1: "program", 6: "run", 7: "test, continuous scan", 8: "test, single scan", 9: "test, debug"}  # of 0x0F/0x80
_WRITES = frozenset({0x00, 0x02, 0x03, 0x08, 0x18, 0x26, 0x67, 0x79, 0xA9, 0xAA, 0xAB, 0xAF})
_CONTROLS = frozenset({0x05, 0x07, 0x0A, 0x3A, 0x41, 0x50, 0x52, 0x57, 0x80})
_SETTINGS = frozenset({0x11, 0x12, 0x5E, 0x81, 0x82, 0x8F})
DOWNLOADS = frozenset({(0x0F, 0x05), (0x0F, 0x50), (0x0F, 0x52), (0x07, 0x04)})
UPLOADS = frozenset({(0x0F, 0x06), (0x0F, 0x53), (0x0F, 0x55), (0x07, 0x06)})

# The file a logical address names, by its type byte.
_LETTERS = {0x82: "O", 0x83: "I", 0x84: "S", 0x85: "B", 0x86: "T", 0x87: "C", 0x88: "R", 0x89: "N", 0x8A: "F", 0x8D: "ST",
            0x8E: "A", 0x91: "L"}
FORCES = {0xA1: "output", 0xA2: "input"}
_ADDRESSED = {0xA1: 1, 0xA9: 1, 0xA2: 2, 0xAA: 2, 0xAB: 2}  # function -> address fields behind the file type

# The high half of the status byte is the remote controller's word.
_STATUSES = {
    0x10: "Illegal command or format", 0x20: "Host has a problem and will not communicate",
    0x30: "Remote node missing, disconnected or shut down", 0x40: "Hardware fault", 0x50: "Addressing problem or protected memory",
    0x60: "Not allowed by the command protection", 0x70: "Processor is in program mode", 0x80: "Communication zone problem",
    0x90: "Remote node cannot buffer the command", 0xB0: "Remote node problem due to download",
}
_EXTENDED = {  # behind status 0xF0
    1: "A field has an illegal value", 2: "Address has too few levels", 3: "Address has too many levels", 4: "Symbol not found",
    6: "Address does not point to something usable", 7: "File is the wrong size", 11: "Access denied", 14: "Command cannot be executed",
    16: "No access", 17: "Illegal data type", 18: "Invalid parameter or data", 26: "File is open, another node owns it",
    27: "Another node is the program owner",
}


class Message:
    """A command or a reply, from its command byte on."""

    __slots__ = ("command", "function", "status", "transaction", "reply", "data")

    def __init__(self, data: bytes) -> None:
        self.reply = bool(data[0] & _REPLY)
        self.command = data[0] & ~_REPLY & 0xFF
        self.status = data[1]
        self.transaction = int.from_bytes(data[2:4], "little")
        self.function: Optional[int] = None
        self.data = data[4:]
        if not self.reply and self.command in _TABLES and self.data:
            self.function, self.data = self.data[0], self.data[1:]

    @property
    def name(self) -> str:
        if self.function is None:
            return _BASIC.get(self.command, (f"Command 0x{self.command:02X}",))[0]
        return _TABLES[self.command].get(self.function, f"Function 0x{self.command:02X}/0x{self.function:02X}")

    @property
    def kind(self) -> str:
        """``control`` changes what the controller does, ``write`` its values,
        ``setup`` the conversation with it, ``other`` nobody knows what; the
        rest is ``read``."""
        code = self.function
        if self.command not in _TABLES:
            return _BASIC.get(self.command, ("", "other"))[1]
        if self.command == 0x07:
            return "control"
        if self.command == 0x0F:
            return ("write" if code in _WRITES else "control" if code in _CONTROLS else "setup" if code in _SETTINGS else
                    "read" if code in FUNCTIONS else "other")
        return "read" if self.command != 0x06 or code in (0x00, 0x01, 0x03, 0x09) else "setup"

    @property
    def refusal(self) -> str:
        """Why a reply says no; empty when it does not."""
        if not self.status:
            return ""
        if self.status == 0xF0 and self.data:
            return _EXTENDED.get(self.data[0], f"extended status 0x{self.data[0]:02X}")
        return _STATUSES.get(self.status & 0xF0, f"status 0x{self.status:02X}")

    def target(self) -> tuple[str, str]:
        """The data file and element a logical command is about ("N7:0"), and
        whether that file forces "input" or "output"."""
        return self._address()[:2]

    def written(self) -> str:
        """The values of a logical write, whole numbers and floating ones as
        such, the rest in hex."""
        _element, _force, kind, at = self._address()
        values = self.data[at:at + 2 * _MOST_VALUES]
        if self.function not in (0xA9, 0xAA) or not at or not values:
            return ""
        size, form = (4, "<f") if kind == 0x8A else (2, "<h")
        numbers = [struct.unpack(form, values[n:n + size])[0] for n in range(0, len(values) - size + 1, size)]
        shown = [f"{number:g}" if kind == 0x8A else str(number) if kind == 0x89 else f"0x{number & 0xFFFF:04X}" for number in numbers]
        return " ".join(shown) + (" …" if len(self.data) - at > len(values) else "")

    def _address(self) -> tuple[str, str, int, int]:
        """Element, force, type of the file, and where the values begin."""
        fields = _ADDRESSED.get(self.function or 0) if self.command == 0x0F else None
        if fields is None or len(self.data) < 4:
            return "", "", 0, 0
        at, numbers, kind = 1, [], 0
        for place in range(2 + fields):
            if place == 1:
                kind, at = self.data[at] if at < len(self.data) else 0, at + 1
            elif at < len(self.data) and self.data[at] == 0xFF:
                numbers.append(int.from_bytes(self.data[at + 1:at + 3], "little"))
                at += 3
            elif at < len(self.data):
                numbers.append(self.data[at])
                at += 1
        if len(numbers) < 2:
            return "", "", 0, 0
        force = FORCES.get(kind, "")
        name = _LETTERS.get(kind) or (("O" if force == "output" else "I") if force else f"type 0x{kind:02X} file ")
        return f"{name}{numbers[0]}:{numbers[1]}", force, kind, at


_KINDS = {}
for _command, _table in _TABLES.items():
    for _function, _name in _table.items():
        _KINDS[_name] = Message(bytes((_command, 0, 0, 0, _function))).kind


def kind_of(name: str) -> str:
    """The kind of a command known by its name only."""
    return _KINDS.get(name, "read")


def read(data: bytes) -> Optional[Message]:
    return Message(data) if len(data) >= 4 else None


def in_cip(data: bytes) -> Optional[Message]:
    """The message in an Execute_PCCC request or its answer, behind the
    requestor's number, whose first byte is its length."""
    size = data[0] if data else 0
    return read(data[size:]) if 1 <= size <= 16 else None
