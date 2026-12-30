"""The two protocols of Triconex safety controllers: TriStation, with which the
engineering program TriStation 1131 programs them, and TSAA (Triconex System
Access Application), with which operator stations and gateways read and write
their points. Each UDP datagram holds one message.

TriStation isn't published: layout and names are those of Nozomi Networks'
dissector (tricotools, TriStation.lua). TSAA stands in appendix D of the
maker's "Communication Guide for Tricon v9-v10 Systems", with the structure of
a controller's status, which both protocols carry.

    TriStation  type (1) | channel (1) | length (2, LE) | block | CRC (2)
        block   direction (1) | connection (1) | code (1) | number (1)
                | unknown (2) | checksum (2) | length (2, LE) | data
    TSAA        type (1) | node (1) | number of the part (1) | version (1)
                | flag (1) | id (1) | length (2, BE) | data | CRC (4)
"""

from __future__ import annotations

import struct
import zlib
from datetime import datetime, timedelta
from typing import NamedTuple, Optional

from .utils import text_of

TRISTATION_PORT, TSAA_PORT = 1502, 1500

CONNECT, DISCONNECT, COMMAND, PING, NOT_CONNECTED = 1, 4, 5, 6, 8
LINKS = {  # types of TriStation messages; all but COMMAND are about the connection itself
    1: "Connect", 2: "Connect (answer)", 3: "Disconnect (answer)", 4: "Disconnect", 5: "Command", 6: "Ping", 7: "Connection limit reached",
    8: "Not connected", 9: "MPs are dead", 10: "Access denied", 11: "Connection failed",
}

COMMANDS = {
    0x00: "Start download all", 0x01: "Start download change", 0x02: "Update configuration", 0x03: "Upload configuration",
    0x04: "Set I/O addresses", 0x05: "Allocate network", 0x06: "Load vector table", 0x07: "Set calendar", 0x08: "Get calendar",
    0x09: "Set scan time", 0x0A: "End download all", 0x0B: "End download change", 0x0C: "Cancel download change", 0x0D: "Attach TRICON",
    0x0E: "Set I/O address limits", 0x0F: "Configure module", 0x10: "Set multiple point values", 0x11: "Enable all points",
    0x12: "Upload vector table", 0x13: "Get CP status", 0x14: "Run program", 0x15: "Halt program", 0x16: "Pause program",
    0x17: "Do single scan", 0x18: "Get chassis status", 0x19: "Get minimum scan time", 0x1A: "Set node number",
    0x1B: "Set I/O point values", 0x1C: "Get I/O point values", 0x1D: "Get MP status", 0x1E: "Set retentive values",
    0x1F: "Adjust clock calendar", 0x20: "Clear module alarms", 0x21: "Get event log", 0x22: "Set SOE block", 0x23: "Record event log",
    0x24: "Get SOE data", 0x25: "Enable OVD", 0x26: "Disable OVD", 0x27: "Enable all OVDs", 0x28: "Disable all OVDs",
    0x29: "Process MODBUS", 0x2A: "Upload network", 0x2B: "Set label", 0x2C: "Configure system variables", 0x2D: "Deconfigure module",
    0x2E: "Get system variables", 0x2F: "Get module types", 0x30: "Begin conversion table download",
    0x31: "Continue conversion table download", 0x32: "End conversion table download", 0x33: "Get conversion table", 0x34: "Set ICM status",
    0x35: "Broadcast SOE data available", 0x36: "Get module versions", 0x37: "Allocate program", 0x38: "Allocate function",
    0x39: "Clear retentives", 0x3A: "Set initial values", 0x3B: "Start TS2 program download", 0x3C: "Set TS2 data area",
    0x3D: "Get TS2 data", 0x3E: "Set TS2 data", 0x3F: "Set program information", 0x40: "Get program information", 0x41: "Upload program",
    0x42: "Upload function", 0x43: "Get point groups", 0x44: "Allocate symbol table", 0x45: "Get I/O address", 0x46: "Resend I/O address",
    0x47: "Get program timing", 0x48: "Allocate multiple functions", 0x49: "Get node number", 0x4A: "Get symbol table",
    0x50: "Go to DOWNLOAD mode",
}
ANSWERS = {
    0x64: "Command rejected", 0x65: "Download all permitted", 0x66: "Download change permitted", 0x67: "Modification accepted",
    0x68: "Download cancelled", 0x69: "Program accepted", 0x6A: "TRICON attached", 0x6B: "I/O addresses set",
    0x6C: "Get CP status response", 0x6D: "Program is running", 0x6E: "Program is halted", 0x6F: "Program is paused",
    0x70: "End of single scan", 0x71: "Get chassis configuration response", 0x72: "Scan period modified", 0x75: "Module configured",
    0x77: "Get chassis status response", 0x78: "Vectors response", 0x79: "Get I/O point values response", 0x7A: "Calendar changed",
    0x7B: "Configuration updated", 0x7C: "Get minimum scan time response", 0x7E: "Node number set", 0x7F: "Get MP status response",
    0x80: "Retentive values set", 0x81: "SOE block set", 0x82: "Module alarms cleared", 0x83: "Get event log response",
    0x84: "Symbol table accepted", 0x85: "OVD enable accepted", 0x86: "OVD disable accepted", 0x87: "Record event log response",
    0x88: "Upload network response", 0x89: "Get SOE data response", 0x8A: "Allocate network accepted", 0x8B: "Load vector table accepted",
    0x8C: "Get calendar response", 0x8D: "Label set", 0x8E: "Get module types response", 0x8F: "System variables configured",
    0x90: "Module deconfigured", 0x93: "Get conversion table response", 0x94: "ICM print data sent", 0x95: "Set ICM status response",
    0x96: "Get system variables response", 0x97: "Get module versions response", 0x98: "Process MODBUS response",
    0x99: "Allocate program response", 0x9A: "Allocate function response", 0x9B: "Clear retentives response",
    0x9C: "Set initial values response", 0x9D: "Set TS2 data area response", 0x9E: "Get TS2 data response", 0x9F: "Set TS2 data response",
    0xA0: "Set program information response", 0xA1: "Get program information response", 0xA2: "Upload program response",
    0xA3: "Upload function response", 0xA4: "Get point groups response", 0xA5: "Allocate symbol table response",
    0xA6: "Program timing response", 0xA7: "Disable points full", 0xA8: "Allocate multiple functions response",
    0xA9: "Get node number response", 0xAA: "Symbol table response",
}
REJECTED = 0x64  # the reason is the first byte of its data
REJECTS = {
    0xC8: "wrong command", 0xC9: "load is in progress", 0xCA: "bad clock calendar data", 0xCB: "control program not halted",
    0xCC: "control program checksum error", 0xCD: "no memory available", 0xCE: "control program not valid",
    0xCF: "not loading a control program", 0xD0: "network is out of range", 0xD1: "not enough arguments", 0xD2: "a network is missing",
    0xD3: "the download time mismatches", 0xD4: "key setting prohibits this operation", 0xD5: "bad control program version",
    0xD6: "command not in correct sequence", 0xD8: "bad index for a module", 0xD9: "module address is invalid",
    0xDC: "bad offset for an I/O point", 0xDD: "invalid point type", 0xDE: "invalid point location", 0xDF: "program name is invalid",
    0xE3: "invalid module type", 0xE5: "invalid table type", 0xE7: "invalid network continuation", 0xE8: "invalid scan time",
    0xE9: "load is busy", 0xEA: "an MP has re-educated", 0xEB: "invalid chassis or slot", 0xEC: "invalid SOE number",
    0xED: "invalid SOE type", 0xEE: "invalid SOE state", 0xEF: "the variable is write protected", 0xF0: "node number mismatch",
    0xF1: "command not allowed", 0xF2: "invalid sequence number", 0xF3: "time change on non-master TRICON",
    0xF4: "no free TriStation ports", 0xF5: "invalid TriStation I command", 0xF6: "invalid TriStation 1131 command",
    0xF7: "only one chassis allowed", 0xF8: "bad variable address", 0xF9: "response overflow", 0xFA: "invalid bus",
    0xFB: "disable is not allowed", 0xFC: "invalid length", 0xFD: "point cannot be disabled", 0xFE: "too many retentive variables",
    0xFF: "LOADER_CONNECT",
}

KEY_SWITCH = {0: "STOP", 1: "PROGRAM", 2: "RUN", 3: "REMOTE"}
STATES = {0: "running", 1: "halted", 2: "paused"}

# TSAA: the requests with the type of their answer.
TSAA_REQUESTS = {
    2: ("TSAA Read bins at intervals", 1), 3: ("TSAA Write data", 4), 5: ("TSAA Read clock", 6), 7: ("TSAA Set clock", 8),
    9: ("TSAA Adjust clock", 10), 11: ("TSAA Read data", 12), 13: ("TSAA Read sequence of events", 14), 15: ("TSAA Read program status", 16),
}
TSAA_ANSWERS = {answer: request for request, (_name, answer) in TSAA_REQUESTS.items()}
TSAA_EVENTS_AVAILABLE = 17  # told to everybody
_RESPONSES = {
    1: "no buffer available", 2: "bin number not in range", 3: "communication module busy", 4: "no MP is running", 5: "rejected by the MPs",
    6: "request to the MPs timed out", 7: "invalid answer of the MPs", 8: "message too big", 9: "offset or number of values invalid",
    10: "no control program", 11: "read-only port", 236: "bad SOE number", 237: "invalid SOE type", 238: "invalid SOE state",
}
OUTPUTS = frozenset({0, 10})
_BINS = {  # by number: the alias of its first point, and what the points hold
    0: (1, "BOOL"), 1: (2001, "BOOL"), 2: (10001, "BOOL"), 3: (12001, "BOOL"), 4: (30001, "DINT"), 5: (31001, "DINT"), 6: (32001, "REAL"),
    7: (33001, "REAL"), 8: (14001, "BOOL"), 9: (39631, "DINT"), 10: (40001, "DINT"), 11: (40251, "DINT"), 12: (41001, "REAL"),
}

_STATUS_SIZE = 184  # of the status and system variables of a Tricon

# The next to last word of every program that the TRITON malware builds: the
# CRC-32 of what stands before it, changed by this number.
_TRITON = 0x7B5241D3


class Message(NamedTuple):
    """A TriStation message; ``number`` belongs to a request and its answer."""

    kind: int
    answer: bool
    code: int = 0
    number: int = 0
    data: bytes = b""


class Frame(NamedTuple):
    """A TSAA message; ``number`` belongs to a request and its answer."""

    kind: int
    number: int
    data: bytes


class Block(NamedTuple):
    """A piece of a program or function on its way; counted in words of four bytes."""

    ident: int
    total: int
    offset: int
    body: bytes


class Status(NamedTuple):
    """What a controller says about itself and its control program."""

    key: str
    state: str
    project: str
    version: str = ""
    loaded: str = ""  # by the controller's own clock
    loaded_by: str = ""
    disabled: int = 0  # points that no longer follow the field


class Write(NamedTuple):
    """Values for points that lie side by side."""

    bin: int
    offset: int
    values: list[float]


def _tristation_size(data: bytes) -> int:
    return 6 + int.from_bytes(data[2:4], "little") if len(data) >= 6 and data[0] in LINKS else 0


def _tsaa_size(data: bytes) -> int:
    known = len(data) >= 12 and 1 <= data[0] <= TSAA_EVENTS_AVAILABLE and data[3] == 0 and data[4] in (0, 1, 2, 3)
    size = 4 + int.from_bytes(data[6:8], "big") if known else 0
    return size if size >= 12 else 0


def message_size(data: bytes) -> int:
    """The length of the message in a datagram, 0 for neither protocol."""
    sizes = _tristation_size(data), _tsaa_size(data)
    return len(data) if len(data) in sizes else max(size if size > len(data) else 0 for size in sizes)


def read(data: bytes) -> Optional[Message]:
    """A whole datagram as a TriStation message."""
    if _tristation_size(data) != len(data):
        return None
    kind, block = data[0], data[4:-2]
    if kind != COMMAND:
        return Message(kind, kind not in (CONNECT, DISCONNECT, PING)) if not block or _tsaa_size(data) != len(data) else None
    size = int.from_bytes(block[8:10], "little")
    if not 10 <= size <= len(block) or block[0] > 1:
        return None
    return Message(kind, block[0] == 1, block[2], block[3], bytes(block[10:size]))


def read_tsaa(data: bytes) -> Optional[Frame]:
    """A whole datagram as a TSAA message."""
    return Frame(data[0], data[5], bytes(data[8:-4])) if _tsaa_size(data) == len(data) and read(data) is None else None


def reason(code: int) -> str:
    return REJECTS.get(code, f"reason 0x{code:02X}")


def response(data: bytes) -> str:
    """Why a controller refused a TSAA request, "" when it did not."""
    if not data or not data[0]:
        return ""
    return _RESPONSES.get(data[0], f"response code {data[0]}") + (f" (reason {data[1]})" if len(data) > 1 and data[1] else "")


def block(data: bytes) -> Optional[Block]:
    """The piece of code in an allocation, or in the answer to an upload."""
    if len(data) < 10:
        return None
    ident, _following, total, offset, words = struct.unpack_from("<5H", data)
    return Block(ident, total, offset, data[10:10 + 4 * words]) if len(data) >= 10 + 4 * words else None


def is_triton(code: bytes) -> bool:
    """Whether a whole program is signed the way TRITON signs its own."""
    return len(code) > 8 and zlib.crc32(code[:-8]) ^ _TRITON == int.from_bytes(code[-8:-4], "little")


def _name(field: bytes) -> str:
    text = text_of(field.split(b"\0")[0]).strip()
    return text if text.isprintable() else ""


def _day(seconds: int) -> str:
    return f"{datetime(1970, 1, 1) + timedelta(seconds=seconds):%Y-%m-%d %H:%M:%S}" if seconds else ""


def status(data: bytes, whole: bool = True) -> Optional[Status]:
    """A control program's status, as both protocols carry it. ``whole`` when
    the order of the bytes in its numbers is known: in TriStation it is."""
    if len(data) < 74:
        return None
    key, state, project = KEY_SWITCH.get(data[5], ""), STATES.get(data[6], ""), _name(data[64:74])
    user = _name(data[162:182]) if len(data) == _STATUS_SIZE else ""  # in another layout the program's password could stand there
    if not whole:
        return Status(key, state, project, loaded_by=user)
    minor, major, loaded = struct.unpack_from("<HHI", data, 56)
    return Status(key, state, project, f"{major}.{minor}", _day(loaded), user, int.from_bytes(data[76:78], "little"))


def chassis(data: bytes) -> Optional[Status]:
    """The answer to "Get chassis status"."""
    return Status(KEY_SWITCH.get(data[4], ""), STATES.get(data[3], ""), _name(data[32:42])) if len(data) >= 42 else None


def model(data: bytes) -> str:
    """The version of the system, from the answer to "Attach TRICON"."""
    if len(data) < 5 or data[3] not in (0, 10):
        return ""
    return f"Tricon v10.{data[4]}" if data[3] else "Tricon v9" if not data[4] else ""


def project(code: int, data: bytes) -> str:
    """The name of the project that a download brings, from its first request."""
    return _name({0x01: data[:10], 0x3B: data[10:20]}.get(code, b""))


def writes(data: bytes) -> list[Write]:
    """What a TSAA "Write data" sets."""
    found, at = [], 4
    for _block in range(int.from_bytes(data[:2], "big")):
        if len(data) < at + 8:
            break
        number, offset, count = data[at], int.from_bytes(data[at + 4:at + 6], "big"), int.from_bytes(data[at + 6:at + 8], "big")
        kind = _BINS.get(number, (0, ""))[1]
        form = {"BOOL": "B", "DINT": "i", "REAL": "f"}.get(kind, "")
        size = struct.calcsize(f"<{count}{form}") if form else 0
        if not form or len(data) < at + 8 + size:
            break
        found.append(Write(number, offset, list(struct.unpack_from(f"<{count}{form}", data, at + 8))))
        at += 8 + size
    return found


def alias(number: int, offset: int) -> str:
    """The number by which a point is known outside of the controller."""
    first, _kind = _BINS[number]
    return f"{first + offset:05d}"


def write_text(write: Write, most: int = 6) -> str:
    """"alias 41001: 1.5", "aliases 00003-00004: on off"."""
    boolean = _BINS[write.bin][1] == "BOOL"
    shown = ["on" if value else "off" for value in write.values] if boolean else [f"{value:g}" for value in write.values]
    where = f"alias {alias(write.bin, write.offset)}" if len(write.values) < 2 else (
        f"aliases {alias(write.bin, write.offset)}-{alias(write.bin, write.offset + len(write.values) - 1)}")
    return f"{where}: {' '.join(shown[:most])}{' …' if len(shown) > most else ''}" if shown else where


def clock(data: bytes) -> str:
    """What a TSAA "Set clock" sets: the controller's local time."""
    return _day(int.from_bytes(data[:4], "big")) if len(data) >= 4 else ""


def shift(data: bytes) -> str:
    """By how much a TSAA "Adjust clock" changes the time."""
    if len(data) < 8:
        return ""
    seconds, milliseconds = struct.unpack_from(">ii", data)
    return f"by {seconds + milliseconds / 1000:+g} s"
