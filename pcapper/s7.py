"""S7comm, the protocol of Siemens' S7-300 and S7-400 controllers (the S7-1200
and S7-1500 answer it where PUT/GET is allowed), and S7comm-plus, which these
two speak with TIA Portal and operator panels. Both travel on ISO transport,
TCP port 102.

* S7comm (first byte 0x32): kind of message, reference that ties an answer
  to its request, parameters, data. A controller asks, too: it fetches the
  parts of a block that is downloaded to it.
* S7comm-plus (first byte 0x72): version, length, and requests that read,
  write, create and delete objects; a message may come in several blocks, the
  last of which has a trailer.

Names and codes are those of Wireshark's dissector, the PI services those of
CISA's icsnpp-s7comm; S7comm-plus follows Thomas Wiens' dissector and his
S7CommPlusDriver."""

from __future__ import annotations

import re
import struct
from collections import Counter
from contextlib import suppress
from dataclasses import dataclass, field, fields
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .osi_wire import ISO_PORT, IsoExchanges, Selectors
from .ot_acts import STARTED, STOPPED, Act, Password, Talk, Tally
from .utils import format_duration, format_ts, memoize_analysis, plural, some, text_of

S7_PORT = ISO_PORT

# ---- S7comm: names ----

_JOB, _ACK, _ACK_DATA, _USERDATA = 1, 2, 3, 7
_READ, _WRITE, _DOWNLOAD, _FETCH, _UPLOAD, _PI, _STOP = 0x04, 0x05, 0x1A, 0x1B, 0x1D, 0x28, 0x29
S7_FUNCTIONS = {
    0x00: ("CPU services", "other"), _READ: ("Read Var", "read"), _WRITE: ("Write Var", "write"), _DOWNLOAD: ("Request download", "control"),
    _FETCH: ("Download block", "read"), 0x1C: ("Download ended", "setup"), _UPLOAD: ("Start upload", "read"), 0x1E: ("Upload", "read"),
    0x1F: ("End upload", "setup"), _PI: ("PI-Service", "control"), _STOP: ("PLC Stop", "control"), 0xF0: ("Setup communication", "setup"),
}
_TIS, _CYCLIC, _BLOCKS, _CPU, _SECURITY, _TIME, _NC = 1, 2, 3, 4, 5, 7, 0x3F
_SZL = (_CPU, 1)
# What user data messages ask for, by function group and subfunction.
S7_USERDATA = {
    (_TIS, 1): ("Block status", "read"), (_TIS, 2): ("Variable status", "read"), (_TIS, 3): ("Output ISTACK", "read"),
    (_TIS, 4): ("Output BSTACK", "read"), (_TIS, 5): ("Output LSTACK", "read"), (_TIS, 6): ("Time measurement from to", "read"),
    (_TIS, 7): ("Force selection", "other"), (_TIS, 8): ("Modify variable", "write"), (_TIS, 9): ("Force", "control"),
    (_TIS, 10): ("Breakpoint", "control"), (_TIS, 11): ("Exit HOLD", "control"), (_TIS, 12): ("Memory reset", "control"),
    (_TIS, 13): ("Disable job", "setup"), (_TIS, 14): ("Enable job", "setup"), (_TIS, 15): ("Delete job", "setup"),
    (_TIS, 16): ("Read job list", "read"), (_TIS, 17): ("Read job", "read"), (_TIS, 18): ("Replace job", "setup"),
    (_TIS, 19): ("Block status v2", "read"), (_TIS, 22): ("Flash LED", "control"),
    (_CYCLIC, 1): ("Cyclic transfer", "read"), (_CYCLIC, 4): ("Unsubscribe", "setup"), (_CYCLIC, 5): ("Change driven transfer", "read"),
    (_CYCLIC, 7): ("Change driven transfer modify", "read"), (_CYCLIC, 8): ("RDREC", "read"),
    (_BLOCKS, 1): ("List blocks", "read"), (_BLOCKS, 2): ("List blocks of type", "read"), (_BLOCKS, 3): ("Get block info", "read"),
    _SZL: ("Read SZL", "read"), (_CPU, 2): ("Message service", "setup"), (_CPU, 3): ("Diagnostic message", "read"),
    (_CPU, 5): ("ALARM_8 indication", "read"), (_CPU, 6): ("NOTIFY indication", "read"), (_CPU, 7): ("ALARM_8 lock", "control"),
    (_CPU, 8): ("ALARM_8 unlock", "control"), (_CPU, 9): ("SCAN indication", "read"), (_CPU, 11): ("ALARM ack", "control"),
    (_CPU, 12): ("ALARM ack indication", "read"), (_CPU, 13): ("ALARM lock indication", "read"), (_CPU, 14): ("ALARM unlock indication", "read"),
    (_CPU, 16): ("AR_SEND indication", "read"), (_CPU, 17): ("ALARM_SQ indication", "read"), (_CPU, 18): ("ALARM_S indication", "read"),
    (_CPU, 19): ("ALARM query", "read"), (_CPU, 22): ("NOTIFY_8 indication", "read"),
    (_SECURITY, 1): ("PLC password", "setup"),
    (_TIME, 1): ("Read clock", "read"), (_TIME, 2): ("Set clock", "write"), (_TIME, 3): ("Read clock (following)", "read"),
    (_TIME, 4): ("Set clock", "write"),
    (0x20, 1): ("DRR Init", "setup"), (0x20, 2): ("DRR Finish", "setup"), (0x20, 3): ("DRR Data", "other"),
    (_NC, 1): ("NC: Request download", "control"), (_NC, 2): ("NC: Download block", "setup"), (_NC, 3): ("NC: Continue download", "setup"),
    (_NC, 4): ("NC: Download ended", "setup"), (_NC, 6): ("NC: Start upload", "read"), (_NC, 7): ("NC: Upload", "read"),
    (_NC, 8): ("NC: Continue upload", "read"),
}
_GROUPS = {
    _TIS: "Programmer commands", _CYCLIC: "Cyclic services", _BLOCKS: "Block functions", _CPU: "CPU functions", _SECURITY: "Security",
    6: "PBC BSEND", _TIME: "Time functions", 0x20: "DR Routing", _NC: "NC programming",
}
_MODES = {0: "STOP", 1: "warm restart", 2: "RUN", 3: "hot restart", 4: "HOLD", 6: "cold restart", 9: "RUN, redundant", 11: "LINK-UP", 12: "UPDATE"}
_LISTED_MODES = {1: "STOP", 2: "STOP", 3: "STOP", 4: "STOP", 5: "startup", 7: "restart", 8: "RUN", 10: "HOLD", 13: "DEFECT"}

# ---- S7comm: what an answer refuses ----

_NO_SUCH = "object does not exist"
_RETURN_CODES = {
    0x01: "hardware error", 0x03: "access not allowed", 0x05: "invalid address", 0x06: "data type not supported", 0x07: "data type inconsistent",
    0x0A: _NO_SUCH,
}
_ERROR_CLASSES = {
    0x81: "application relationship", 0x82: "object definition", 0x83: "no resources", 0x84: "service processing", 0x85: "supplies", 0x87: "access",
}
S7_ERRORS = {
    0x0110: "invalid block number", 0x0111: "invalid request length", 0x0112: "invalid parameter", 0x0113: "invalid block type",
    0x0114: "block not found", 0x0115: "block already exists", 0x0116: "block is write-protected", 0x0117: "block or update too large",
    0x0118: "invalid block number", 0x0119: "wrong password", 0x011A: "no resources at the PG", 0x011B: "no resources at the PLC",
    0x011C: "protocol error", 0x011D: "too many blocks", 0x0120: "end of the block list", 0x0140: "not enough memory", 0x0141: "not enough resources",
    0x8001: "not possible in the block's state", 0x8003: "error while transferring the block", 0x8100: "service unknown to the module",
    0x8104: "service not implemented on the module", 0x8204: "inconsistent object type", 0x8205: "copied block already exists",
    0x8301: "not enough memory", 0x8302: "not enough resources", 0x8304: "no further upload at a time", 0x8305: "function not available",
    0x8306: "not enough work memory", 0x8307: "not enough retentive memory", 0x8401: "wrong sequence of services",
    0x8402: "not possible in the object's state", 0x8404: "function cannot be performed", 0x8405: "remote block is disabled",
    0x8500: "wrong frames", 0x8503: "canceled by the module", 0x8701: "invalid address", 0x8702: "service not supported by the module",
    0x8703: "access refused", 0x8704: "object damaged",
    0xD001: "invalid job number", 0xD002: "invalid job variant", 0xD003: "function not supported by the module", 0xD011: "block does not exist",
    0xD012: "wrong address in the block", 0xD015: "invalid tag address", 0xD025: "invalid path", 0xD026: "invalid access type", 0xD041: "invalid status list ID", 0xD042: "invalid tag address",
    0xD043: "job not found", 0xD044: "invalid tag value", 0xD061: "no memory for the job", 0xD062: "job list full", 0xD081: "not permitted in this mode", 0xD082: "cannot exit HOLD",
    0xD0A1: "not permitted at this protection level", 0xD0A2: "not possible at present", 0xD0A4: "already forced", 0xD0A5: "job not found", 0xD0A6: "job cannot be disabled or enabled",
    0xD0A7: "job cannot be deleted", 0xD0A9: "job cannot be read", 0xD0AA: "time limit exceeded",
    0xD0AD: "mode already set", 0xD0AE: "job belongs to another connection", 0xD0C1: "error while accessing the tags", 0xD0C2: "changed to STOP or HOLD", 0xD201: "syntax error in the block name",
    0xD202: "syntax error in the parameters", 0xD209: "block not found", 0xD20C: "no priority class for this OB",
    0xD20E: "no such block", 0xD20D: "system data block cannot be interpreted", 0xD20F: "block too large", 0xD210: "invalid block number",
    0xD213: "too many system data blocks", 0xD216: "invalid user program", 0xD217: "protection level not permitted",
    0xD21B: "memory cannot be compressed",
    0xD21E: "parameters cannot be assigned to a module", 0xD226: "structural error in a block", 0xD230: "structural error in a block",
    0xD231: "no priority class for an OB", 0xD235: "wrong checksum in the block", 0xD236: "no checksum in the block", 0xD240: "coordination rules violated", 0xD241: "not permitted at this protection level", 0xD242: "protection of F blocks",
    0xD250: "update does not fit the module", 0xD251: "wrong order of firmware parts", 0xD252: "checksum error",
    0xD2A1: "another block function is active", 0xD2A2: "a trigger is active on a block", 0xD2A3: "block is not active or in use",
    0xD2A4: "block is already being processed", 0xD2A8: "a debugging function is active", 0xD2A9: "CPU is being given new parameters",
    0xD2AA: "modules are being given new parameters", 0xD2C1: "technology data block already exists", 0xD2C2: "not while a debugging function runs", 0xD401: "information not available",
    0xD402: "information not available", 0xD403: "already logged on or off", 0xD404: "no more logons possible", 0xD405: "service not supported",
    0xD406: "not available at the moment", 0xD407: "diagnostics error", 0xD408: "update aborted", 0xD409: "error on the DP bus", 0xD601: "syntax error", 0xD602: "wrong password",
    0xD603: "already logged on", 0xD604: "already enabled", 0xD605: "no password is set", 0xD801: "invalid tag address",
    0xD802: "job does not exist", 0xD803: "invalid job status", 0xD804: "invalid cycle time", 0xD805: "no more cyclic jobs", 0xD807: "aborted, overload", 0xDC01: "invalid date or time",
}

# ---- S7comm: addresses ----

_AREAS = {
    0x01: "data record ", 0x03: "SI", 0x05: "SM", 0x06: "AI", 0x07: "AQ", 0x80: "P", 0x81: "I", 0x82: "Q", 0x83: "M", 0x86: "L", 0x87: "V",
}
_NUMBERED = {0x1C: "C", 0x1D: "T", 0x1E: "C", 0x1F: "T"}  # counters and timers have a number instead of an address
_SYMBOLIC = {0x50: "I", 0x51: "Q", 0x52: "M", 0x53: "C", 0x54: "T"}
_IMAGES = ("I", "Q", "P", "AQ")  # what stands for the real inputs and outputs
_BIT, _BYTE, _CHAR, _REAL = 1, 2, 3, 8
# Item types: letter of the address, bytes.
_WIDTHS = {
    _BIT: ("X", 0), _BYTE: ("B", 1), _CHAR: ("B", 1), 4: ("W", 2), 5: ("W", 2), 6: ("D", 4), 7: ("D", 4), _REAL: ("D", 4), 10: ("D", 4),
    11: ("D", 4), 12: ("W", 2), 15: ("B", 8), 28: ("", 2), 29: ("", 2),
}
_TABLE_AREAS = {0: "M", 1: "I", 2: "Q", 3: "P", 5: "T", 6: "C", 7: "DB"}  # of a variable table: high half, low half says how wide


class _Item(NamedTuple):
    """A variable that a request names."""

    place: str
    size: int  # its item type, 0 when the request doesn't tell
    count: int
    spans: tuple[tuple[str, Optional[int], Optional[int]], ...]  # area, first and last byte


def _word(data: bytes, at: int, size: int = 2) -> int:
    return int.from_bytes(data[at:at + size], "big")


def _times(place: str, count: int) -> str:
    return f"{place} ×{count:,}" if count > 1 else place


@lru_cache(maxsize=16384)
def _item(spec: bytes) -> _Item:
    """An address as a request writes it: 0x12, its length, the syntax, and
    what belongs to that."""
    syntax = spec[2] if len(spec) > 2 else 0
    if syntax == 0x10 and len(spec) >= 12:
        size, count, block, area, address = spec[3], _word(spec, 4), _word(spec, 6), spec[8], _word(spec, 9, 3)
        letter, width = _WIDTHS.get(size, ("B", 1))
        if area in _NUMBERED:
            return _Item(_times(f"{_NUMBERED[area]}{address}", count), size, count, ((_NUMBERED[area], address, address + max(count, 1) - 1),))
        byte, bit = address >> 3, address & 7
        name = f"DB{block}" if area == 0x84 else f"DI{block}" if area == 0x85 else _AREAS.get(area, f"area 0x{area:02X} ")
        head = f"{name}.DB{letter}" if area in (0x84, 0x85) else name + letter.replace("X", "")
        last = byte + max(width * count, 1) - 1 if width else byte + (bit + max(count, 1) - 1) // 8
        return _Item(_times(f"{head}{byte}" + (f".{bit}" if size == _BIT else ""), count), size, count, ((name.strip(), byte, last),))
    if syntax == 0xB0 and len(spec) >= 9:  # several stretches of data blocks at once
        found = [(_word(spec, at + 1), _word(spec, at + 3), spec[at]) for at in range(4, len(spec) - 4, 5)]
        return _Item(some([_times(f"DB{block}.DBB{start}", count) for block, start, count in found], 1), _BYTE, 0,
                     tuple((f"DB{block}", start, start + max(count, 1) - 1) for block, start, count in found))
    if syntax == 0xB2 and len(spec) >= 16:  # a symbol of an S7-1200
        name = f"DB{_word(spec, 6)}" if _word(spec, 4) == 0x8A0E else _SYMBOLIC.get(_word(spec, 6), f"area 0x{_word(spec, 6):X}")
        steps = ".".join(f"0x{_word(spec, at, 4) & 0x0FFFFFFF:X}" for at in range(12, len(spec) - 3, 4))
        return _Item(f"{name} symbol {steps}", 0, 1, ((name, None, None),))
    if syntax in (0x82, 0x83, 0x84) and len(spec) >= 10:
        return _Item(f"NC module 0x{spec[8]:02X} column {_word(spec, 4)} line {_word(spec, 6)}", 0, 1, (("NC", None, None),))
    if syntax == 0xA2 and len(spec) >= 12:
        return _Item(f"drive parameter p{_word(spec, 8)}[{_word(spec, 10)}]", 0, 1, (("drive", None, None),))
    return _Item(f"item of syntax 0x{syntax:02X}", 0, 1, ())


def _specs(data: bytes, count: int) -> Iterator[bytes]:
    at = 0
    for _ in range(count):
        if at + 2 > len(data):
            return
        size = 2 + data[at + 1]
        yield data[at:at + size]
        at += size + size % 2


def _contents(data: bytes, count: int) -> Iterator[tuple[int, int, bytes]]:
    """Return code, type and bytes of each item in a message's data."""
    at = 0
    for _ in range(count):
        if at >= len(data):
            return
        kind, size = data[at + 1] if at + 1 < len(data) else 0, _word(data, at + 2)
        if kind in (3, 4, 5):  # given in bits
            size = (size + 7) // 8
        yield data[at], kind, data[at + 4:at + 4 + size]
        at += 4 + size + size % 2


_NUMBERS = {4: ">H", 5: ">h", 6: ">I", 7: ">i", _REAL: ">f"}


_AMOUNTS = {_BYTE: ">B", 4: ">H", 5: ">h", 7: ">i", _REAL: ">f"}  # a DWORD may just as well hold a REAL


def _amount(one: _Item, data: bytes) -> Optional[float]:
    """The number that a single variable stands at."""
    if one.count != 1 or not data:
        return None
    if one.size == _BIT:
        return data[0] & 1
    form = _AMOUNTS.get(one.size)
    return struct.unpack(form, data)[0] if form and len(data) == struct.calcsize(form) else None


def _number(value: Any) -> str:
    return f"{value:.7g}" if isinstance(value, float) else str(value)


def _values(size: int, kind: int, data: bytes) -> str:
    """What is written, by the item's type, else by that of the data."""
    if size == _BIT or not size and kind == 3:
        return " ".join("on" if byte & 1 else "off" for byte in data[:4]) + (" …" if len(data) > 4 else "")
    form = _NUMBERS.get(size) or (_NUMBERS.get({5: 5, 6: 7, 7: _REAL}.get(kind, 0)) if not size else None)
    width = struct.calcsize(form) if form else 0
    if form and data and len(data) % width == 0:
        shown = [_number(value) for (value,) in struct.iter_unpack(form, data[:4 * width])]
        return " ".join(shown) + (" …" if len(data) > 4 * width else "")
    if len(data) in (1, 2, 4) and size != _CHAR:
        return f"0x{data.hex().upper()}"
    if size == _CHAR and data.isascii() and data.decode().isprintable():
        return repr(data[:40].decode())
    return data[:8].hex(" ").upper() + (" …" if len(data) > 8 else "")


def error_text(error_class: int, code: int) -> str:
    """The error of an answer in words, "" for none."""
    number = error_class << 8 | code
    if not number:
        return ""
    known = S7_ERRORS.get(number)
    return known or f"error 0x{number:04X}" + (f" ({_ERROR_CLASSES[error_class]})" if error_class in _ERROR_CLASSES else "")


# ---- S7comm: blocks ----

_BLOCK_TYPES = {"08": "OB", "0A": "DB", "0B": "SDB", "0C": "FC", "0D": "SFC", "0E": "FB", "0F": "SFB"}


def block_name(params: bytes) -> str:
    """The name in a job that carries one: ``_0A00001P``."""
    size = params[8] if len(params) > 8 else 0
    return params[9:9 + size].decode("latin-1") if len(params) >= 9 + size else ""


def block_label(name: str) -> str:
    """OB1, DB1 ...; the name as sent for what is no block (firmware)."""
    match = re.fullmatch(r"_?([0-9A-F]{2})(\d{5})[A-Z]", name)
    kind = _BLOCK_TYPES.get(match[1]) if match else None
    return f"{kind}{int(match[2])}" if match and kind else name


def load_size(params: bytes) -> Optional[int]:
    """The load memory length in a download request, behind the name: its
    size, "1", six digits, then the six of the code alone."""
    at = 9 + (params[8] if len(params) > 8 else 0)
    digits = params[at + 2:at + 8]
    return int(digits) if len(digits) == 6 and digits.isdigit() else None


def is_firmware(name: str) -> bool:
    return "BESY" in name  # Betriebssystem


# ---- what requests do to a controller ----

_WRITTEN = Act("MEDIUM", "Values written over S7", "Values written", "T0836")
_IMAGE = Act("HIGH", "Inputs or outputs written over S7", "I/O written", "T0835")
_FORCED = Act("HIGH", "Values forced over S7", "Values forced", "T0831")
_LOADED = Act("HIGH", "Program downloaded over S7", "Block downloaded", "T0843", "Files")
_FIRMWARE = Act("HIGH", "Firmware written over S7", "Firmware written", "T1693.001", "Files")
_READ_OUT = Act("MEDIUM", "Program uploaded over S7", "", "T0845", "Files")
_ACTIVATED = Act("", "", "Block activated")
_DELETED = Act("", "", "Block deleted")
_RESET = Act("HIGH", "Controller memory reset over S7", "Memory reset", "T0809")
_ROM = Act("MEDIUM", "Memory copied to ROM over S7", "Saved to ROM", "T0889")
_CLOCK = Act("LOW", "Controller clock set over S7", "Clock set")
_USERDATA_ACTS = {
    (_TIS, 8): _WRITTEN, (_TIS, 9): _FORCED, (_TIS, 10): Act("MEDIUM", "Breakpoint set over S7", "Breakpoint set", "T0858"),
    (_TIS, 11): Act("MEDIUM", "Controller left HOLD over S7", "HOLD ended", "T0858"), (_TIS, 12): _RESET, (_TIS, 22): Act("", "", "LEDs flashed"),
    (_CPU, 7): Act("MEDIUM", "Alarm messages blocked over S7", "Alarm messages blocked", "T0878"),
    (_CPU, 8): Act("", "", "Alarm messages unblocked"), (_CPU, 11): Act("", "", "Alarm acknowledged"),
    (_TIME, 2): _CLOCK, (_TIME, 4): _CLOCK,
    (_NC, 1): Act("HIGH", "NC program downloaded over S7", "NC program downloaded", "T0843"),
    (_NC, 6): Act("MEDIUM", "NC program uploaded over S7", "", "T0845"),
}
_FILE_GONE = Act("HIGH", "File deleted over S7", "File deleted", "T0809")
# The program services of SINUMERIK controls that change something ...
_NC_SERVICES = {
    "_N_F_DELE": _FILE_GONE, "_N_F_DELR": _FILE_GONE, "_N_NEWPWD": Act("MEDIUM", "Password changed over S7", "Password changed", "T0892"),
    "_N_CONFIG": Act("MEDIUM", "Machine data reconfigured over S7", "Machine data reconfigured", "T0836"),
    "_N_NCKMOD": Act("MEDIUM", "NC mode set over S7", "NC mode set", "T0858"),
    **{name: Act("", "", text) for name, text in {
        "_N_CANCEL": "NC alarm canceled", "_N_DASAVE": "SRAM copied to flash", "_N_DIGIOF": "Digitizing turned off",
        "_N_DIGION": "Digitizing turned on", "_N_DZERO_": "D numbers set invalid", "_N_OST_OF": "Overstore turned off",
        "_N_OST_ON": "Overstore turned on", "_N_SCALE_": "Unit of measurement set", "_N_SETUFR": "User frame activated",
        "_N_STRTLK": "Start disabled", "_N_STRTUL": "Start no longer disabled", "_N_TMRASS": "Active status reset",
        "_N_EXTERN": "External program selected", "_N_EXTMOD": "External program selected", "_N_LOCKE_": "File locked for editing",
        "_N_SELECT": "Program selected", "_N_SRTEXT": "File marked", "_N_ASUP__": "Interrupt assigned", "_N_CRCEDN": "Cutting edge created",
        "_N_DELECE": "Cutting edge deleted", "_N_CREACE": "Cutting edge created", "_N_CREATO": "Tool created", "_N_DELETO": "Tool deleted",
        "_N_CRTOCE": "Tool created", "_N_DELVAR": "Data block deleted", "_N_F_COPY": "File copied", "_N_F_DMDA": "MDA memory deleted",
        "_N_F_PROT": "File protection changed", "_N_F_RENA": "File renamed", "_N_IBN_SS": "Set-up switch set", "_N_SEL_BL": "Block selected",
        "_N_SETTST": "Replacement tools activated", "_N_TMAWCO": "Wear group set", "_N_TMCRTC": "Tool created", "_N_TMCRTO": "Tool created",
        "_N_TMMVTL": "Tool loaded or unloaded", "_N_TMPCIT": "Piece counter set", "_N_TMPOSM": "Magazine or tool positioned",
        "_N_TRESMO": "Monitoring values reset",
    }.items()},
}
# ... and those that don't.
_NC_HARMLESS = frozenset(
    "_N_LOGIN_ _N_LOGOUT _N_F_OPER _N_F_XFER _N_F_CLOS _N_F_OPEN _N_F_SEEK _N_CHEKDM _N_CHKDNO _N_FINDBL _N_MMCSEM _N_TMFDPL _N_TMFPBP _N_TMGETT"
    " _N_TSEARC".split())

# ---- S7comm-plus ----

_ASKS, _SAYS, _SAYS_TOO, _REPORTS = 0x31, 0x32, 0x02, 0x33
_CREATE, _DELETE, _SET, _SET_MANY, _SET_STREAM, _INIT_TLS = 0x04CA, 0x04D4, 0x04F2, 0x0542, 0x057C, 0x05B3
S7PLUS_FUNCTIONS = {
    0x04B1: ("Error", "setup"), 0x04BB: ("Explore", "read"), _CREATE: ("CreateObject", "other"), _DELETE: ("DeleteObject", "other"),
    _SET: ("SetVariable", "write"), 0x04FC: ("GetVariable", "read"), 0x0506: ("AddLink", "setup"), 0x051A: ("RemoveLink", "setup"),
    0x0524: ("GetLink", "read"), _SET_MANY: ("SetMultiVariables", "write"), 0x054C: ("GetMultiVariables", "read"), 0x0556: ("BeginSequence", "setup"),
    0x0560: ("EndSequence", "setup"), 0x056B: ("Invoke", "other"), _SET_STREAM: ("SetVarSubStreamed", "write"), 0x0586: ("GetVarSubStreamed", "read"),
    0x0590: ("GetVariablesAddress", "read"), 0x059A: ("Abort", "setup"), 0x05A9: ("Error", "setup"), _INIT_TLS: ("InitSSL", "setup"),
}
_PROGRAM, _SESSIONS, _CPU_UNIT = 3, 285, 52  # objects of every controller
_MODE_REQUEST = 2167  # the attribute of the CPU's execution unit that starts and stops it
_AREA_OBJECTS = {80: "I", 81: "Q", 82: "M", 83: "C", 84: "T"}
_ATTRIBUTES = Act("MEDIUM", "Object attributes written over S7", "Attributes written", "T0836")
_MODE_ASKED = Act("HIGH", "Controller mode changed over S7", "Mode changed", "T0858")
_LOADED_PLUS = _LOADED._replace(told_by="")
_BLOCK_TEXT = re.compile(rb"\xa3\x81\x69\x00\x15")  # the attribute that holds an object's name
_ORDER_TEXT = re.compile(rb"\d;(6[A-Z0-9]{3} [0-9A-Z -]{10,18}?) *;(V[\d.]+)")
_NOT_THERE, _NO_SERVICE = "object not found", "service not implemented"
_PLUS_ERRORS = {
    -2: "wrong value type", -3: "invalid value", -12: _NOT_THERE, -30: "invalid object ID", -32: "invalid attribute", -41: "attribute is read-only",
    -50: "object is read-only", -51: "object is locked", -57: "variable type not allowed", -61: "value out of range", -76: "native object cannot be deleted",
    -86: "deletion not allowed", -95: _NO_SERVICE, -100: "access denied", -104: "invalid address", -105: "invalid object", -106: "invalid session",
    -107: "service not allowed", -108: "service not available", -109: "not connected", -110: "not the owner", -111: "timeout",
    -112: "too many requests", -113: "too many sessions", -119: "unknown request", -120: "request not understood", -124: "not possible in RUN",
    -133: "not possible in the error state", -134: "only one engineering station at a time", -135: "aborted", -255: "invalid symbol",
    -351: "integrity error", -353: "TLS handshake failed", -504: "password already used", -507: "TLS not supported",
    -510: "conflict with another engineering station", -511: "too many engineering stations", -513: "another transaction is running",
}


def _vlq(data: bytes, at: int, longest: int = 5) -> tuple[int, int]:
    """A number of variable length, seven bits a byte, and where it ends."""
    value = 0
    for _ in range(min(longest, 8)):
        byte = data[at]
        value, at = value << 7 | byte & 0x7F, at + 1
        if not byte & 0x80:
            return value, at
    if longest == 9:  # eight bytes were not enough for 64 bits: the ninth is whole
        value, at = value << 8 | data[at], at + 1
    return value, at


def _signed_vlq(data: bytes, at: int, longest: int = 5) -> tuple[int, int]:
    value, end = _vlq(data, at, longest)
    size = end - at
    sign = 7 * size - (size < 9)  # the highest bit
    return (value - (2 << sign) if value >> sign & 1 else value), end


_PLUS_NUMBERS = {2: ">B", 3: ">H", 6: ">b", 7: ">h", 14: ">f", 15: ">d"}
_PLUS_BITS = {10: 1, 11: 2, 12: 4, 13: 8, 18: 4}  # shown in hex
_TIMESTAMP, _TIMESPAN, _BLOB, _STRING = 16, 17, 20, 21


def _plus_one(kind: int, data: bytes, at: int) -> tuple[str, int]:
    """One value of a type in words, and where it ends; -1 when its length
    isn't known."""
    if kind == 0:
        return "", at
    if kind == 1:
        return "on" if data[at] else "off", at + 1
    if kind in _PLUS_NUMBERS:
        end = at + struct.calcsize(_PLUS_NUMBERS[kind])
        return (_number(struct.unpack(_PLUS_NUMBERS[kind], data[at:end])[0]), end) if end <= len(data) else ("", -1)
    if kind in _PLUS_BITS:
        end = at + _PLUS_BITS[kind]
        return f"0x{data[at:end].hex().upper()}", end
    if kind in (4, 5, 19):  # UDInt, ULInt, AID
        value, end = _vlq(data, at, 9 if kind == 5 else 5)
        return str(value), end
    if kind in (8, 9):  # DInt, LInt
        value, end = _signed_vlq(data, at, 9 if kind == 9 else 5)
        return str(value), end
    if kind == _TIMESTAMP:
        return format_ts(_word(data, at, 8) / 1e9), at + 8
    if kind == _TIMESPAN:
        value, end = _signed_vlq(data, at, 9)
        return ("-" if value < 0 else "") + format_duration(abs(value) / 1e9), end
    if kind == _STRING:
        size, at = _vlq(data, at)
        return repr(text_of(data[at:at + min(size, 80)])), at + size
    if kind == _BLOB:
        root, at = _vlq(data, at)
        if root > 1:
            if data[at + 8] not in (2, 3):
                return "", -1
            at += 9
        size, at = _vlq(data, at)
        return plural(size, "byte"), at + size
    return "", -1


def _plus_value(data: bytes, at: int) -> tuple[str, int]:
    """A value (flags, type, bytes) in words, and where it ends; -1 when its
    length isn't known."""
    flags, kind, at = data[at], data[at + 1], at + 2
    if flags & ~0x30:
        return "", -1
    count = 1
    if flags:
        count, at = _vlq(data, at)
    shown = []
    for _ in range(min(count, 10_000)):
        text, at = _plus_one(kind, data, at)
        if at < 0:
            return "", -1
        shown.append(text)
    return " ".join(shown[:4]) + (" …" if count > 4 else ""), at


def _plus_place(data: bytes, at: int) -> tuple[str, str, int]:
    """The address of a variable: its place, its area, and where it ends."""
    _checksum, at = _vlq(data, at)
    area, at = _vlq(data, at)
    count, at = _vlq(data, at)
    _part, at = _vlq(data, at)
    steps = []
    for _ in range(min(count - 1, 64)):
        step, at = _vlq(data, at)
        steps.append(f"0x{step:X}")
    name = f"DB{area & 0xFFFF}" if area >> 16 == 0x8A0E else _AREA_OBJECTS.get(area, f"object 0x{area:X}")
    return f"{name} symbol {'.'.join(steps)}", name, at


def _return_text(value: int) -> str:
    code = (value & 0xFFFF ^ 0x8000) - 0x8000
    return "" if code >= 0 else _PLUS_ERRORS.get(code, f"error {code}")


# ---- connections ----

_CALLERS = {1: "programming device", 2: "operator panel", 3: "other partner"}


def _caller(ends: Selectors) -> tuple[str, str]:
    """What a client says it is, and which module it calls."""
    called = ends.called
    if len(called) == 2:
        return _CALLERS.get(called[0], f"connection 0x{called[0]:02X}"), f"rack {called[1] >> 5} slot {called[1] & 0x1F}"
    text = text_of(called) if called else ""
    for end, role in (("-ES", "TIA Portal"), ("-HMI", "operator panel")):
        if text.endswith(end):
            return role, text
    return "", text if text.isprintable() else called.hex()


@dataclass
class S7Connection:
    """How a client presents itself to a controller, and which module it
    calls."""

    client: str
    device: str
    role: str
    module: str
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0


@dataclass
class S7Memory:
    """A data block or memory area of a controller, and who uses it."""

    device: str
    area: str
    min_byte: Optional[int] = None
    max_byte: Optional[int] = None
    read_count: int = 0
    written_count: int = 0
    readers: Counter[str] = field(default_factory=Counter)
    writers: Counter[str] = field(default_factory=Counter)


@dataclass
class S7Analysis(IndustrialAnalysis):
    memory: list[S7Memory] = field(default_factory=list)
    connections: list[S7Connection] = field(default_factory=list)


class _Reader(IsoExchanges):
    protocol = "S7"
    wrong = frozenset({S7_ERRORS[0xD602]})
    unknown = frozenset({S7_ERRORS[0x8100], S7_ERRORS[0x8104], S7_ERRORS[0x8305], S7_ERRORS[0x8702], S7_ERRORS[0xD405], _NO_SERVICE,
                         _PLUS_ERRORS[-119], _PLUS_ERRORS[-108]})
    absent = frozenset({_NO_SUCH, "invalid address", S7_ERRORS[0xD209], S7_ERRORS[0xD20E], S7_ERRORS[0xD042], S7_ERRORS[0xD801], _NOT_THERE,
                        _PLUS_ERRORS[-255], _PLUS_ERRORS[-105]})

    def __init__(self) -> None:
        super().__init__()
        # The variables of a request that waits, with the values when it writes.
        self.named: dict[tuple[Talk, bytes], tuple[list[_Item], Optional[list[Optional[float]]], Any]] = {}
        self.memory: dict[tuple[str, str], S7Memory] = {}
        self.lists: dict[tuple[Talk, int], bytearray] = {}  # answers that come in parts
        self.facts: dict[str, dict[str, str]] = {}  # what a controller says it is
        self.heard: dict[str, tuple[str, Any]] = {}  # by whom and when
        self.states: dict[str, list[tuple[str, bool, str, Any]]] = {}  # mode, reported by itself, client, origin
        self.blocks: dict[tuple[Talk, bool], tuple[bytearray, Any]] = {}  # S7comm-plus messages in parts
        self.objects: dict[Talk, set[int]] = {}  # those a session made for itself
        self.sealed: dict[tuple[str, str], int] = {}  # TLS records

    # ---- messages ----

    def gap(self, talk: Talk, asks: bool) -> None:
        super().gap(talk, asks)
        self.blocks.pop((talk, asks), None)

    def unit(self, data: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if data[0] == 0x32:
            return [self._message(data, talk if asks else talk.turned(), origin)]
        if data[0] == 0x72:
            try:
                return self._block(data, talk, asks, origin)
            except IndexError:
                return ["Damaged message"]
        if 0x14 <= data[0] <= 0x17 and data[1:2] == b"\x03":
            self.sealed[talk.pair] = self.sealed.get(talk.pair, 0) + 1
            return ["TLS record"]
        return ["Message of another protocol"]

    def _message(self, data: bytes, talk: Talk, origin: Any) -> str:
        """An S7comm message; ``talk`` as its sender asks. An answer belongs
        to the talk the other way round."""
        kind = data[1] if len(data) > 1 else 0
        head = 12 if kind in (_ACK, _ACK_DATA) else 10
        size, content = _word(data, 6), _word(data, 8)
        if kind not in (_JOB, _ACK, _ACK_DATA, _USERDATA) or len(data) < head + size + content:
            return "Damaged message"
        reference, params, content_data = data[4:6], data[head:head + size], data[head + size:head + size + content]
        if kind == _JOB:
            return self._job(talk, reference, params, content_data, origin)
        if kind == _USERDATA:
            return self._user_data(talk, reference, params, content_data, origin)
        return self._answer(talk.turned(), reference, error_text(data[10], data[11]), params, content_data)

    # ---- S7comm: jobs ----

    def _job(self, talk: Talk, reference: bytes, params: bytes, content: bytes, origin: Any) -> str:
        code = params[0] if params else -1
        name, kind = S7_FUNCTIONS.get(code, (f"Function 0x{code & 0xFF:02X}", "other"))
        act, detail = None, ""
        if code in (_READ, _WRITE):
            items = [_item(spec) for spec in _specs(params[2:], params[1] if len(params) > 1 else 0)]
            self._used(talk, items, code == _WRITE)
            carried = list(_contents(content, len(items))) if code == _WRITE else []
            self.named[talk, reference] = items, [_amount(one, data) for one, (*_, data) in zip(items, carried)] if code == _WRITE else None, origin
            if code == _WRITE:
                for index, one in enumerate(items):
                    _code, form, value = carried[index] if index < len(carried) else (0, 0, b"")
                    self.asked(talk, (reference, index), "", kind, origin, _IMAGE if one.spans and one.spans[0][0] in _IMAGES else _WRITTEN,
                               f"{one.place}: {_values(one.size, form, value)}" if value else one.place)
        elif code == _PI:
            name, kind, act, details = self._service(params)
            for index, one in enumerate(details[1:]):
                self.asked(talk, (reference, index), "", kind, origin, act, one)
            detail = details[0] if details else ""
        elif code == _STOP:
            act = STOPPED
        elif code in (_DOWNLOAD, _UPLOAD):
            label, size = block_label(block_name(params)), load_size(params) if code == _DOWNLOAD else None
            act = _READ_OUT if code == _UPLOAD else _FIRMWARE if is_firmware(label) else _LOADED
            if talk.port != ISO_PORT:  # --files reads the usual port only
                act = act._replace(told_by="")
            detail = label + (f": {plural(size, 'byte')}" if size is not None else "")
        self.asked(talk, reference, name, kind, origin, act, detail)
        return name

    @staticmethod
    def _service(params: bytes) -> tuple[str, str, Optional[Act], list[str]]:
        """A program invocation service: name, kind, act, and what it is for."""
        size = _word(params, 8)
        given, at = params[10:10 + size], 10 + size
        service = params[at + 1:at + 1 + params[at]].decode("latin-1") if at < len(params) else ""
        name = f"PI-Service {service}".rstrip()
        if service in ("_INSE", "_INS2", "_DELE"):
            blocks = [block_label(given[at:at + 8].decode("latin-1")) for at in range(2, len(given) - 7, 8)]
            return name, "control", _DELETED if service == "_DELE" else _ACTIVATED, blocks
        if service == "P_PROGRAM":
            word = given.decode("latin-1").strip()
            return name, "control", STARTED, ["warm start" if not word else "cold start" if word == "C" else f"start {word!r}"]
        if service == "_MODU":
            return name, "control", _ROM, []
        if service == "_GARB":
            return name, "control", Act("", "", "Memory compressed"), []
        if service in _NC_HARMLESS:
            return name, "setup", None, []
        act = _NC_SERVICES.get(service)
        if act is None:
            return name, "other", None, []
        words = [] if service == "_N_NEWPWD" else [text.decode("latin-1") for text in re.findall(rb"[!-~][ -~]{2,}", given)]
        return name, "control", act, [" ".join(words)] if words else []

    def _used(self, talk: Talk, items: Iterable[_Item], written: bool) -> None:
        for one in items:
            for area, first, last in one.spans:
                if area.startswith("object "):
                    continue
                row = self.memory.get((talk.server, area))
                if row is None:
                    if len(self.memory) >= 20_000:
                        continue
                    row = self.memory[talk.server, area] = S7Memory(talk.server, area, first, last)
                elif first is not None and last is not None:
                    row.min_byte = first if row.min_byte is None else min(row.min_byte, first)
                    row.max_byte = last if row.max_byte is None else max(row.max_byte, last)
                if written:
                    row.written_count += 1
                    row.writers[talk.client] += 1
                else:
                    row.read_count += 1
                    row.readers[talk.client] += 1

    def _put(self, talk: Talk, pairs: Iterable[tuple[_Item, Optional[float]]], origin: Any) -> None:
        """Values that a client wrote and the controller did not refuse."""
        for one, value in pairs:
            if value is not None:
                self.values.wrote((talk.server, one.place), value, talk.client, origin)

    def _answer(self, talk: Talk, reference: bytes, refusal: str, params: bytes, content: bytes) -> str:
        items, written, origin = self.named.pop((talk, reference), ([], None, None))
        if written is not None:
            said = [refusal or _RETURN_CODES.get(code, "" if code == 0xFF else f"return code 0x{code:02X}") for code in content[:len(items)]]
            said += [refusal] * (len(items) - len(said))
            self._put(talk, [(one, value) for one, value, no in zip(items, written, said) if not no], origin)
        elif items and not refusal:
            got = list(_contents(content, len(items)))
            said = [_RETURN_CODES.get(code, "") for code, _kind, _data in got]
            for one, no, (_code, _kind, data) in zip(items, said, got):
                if no in self.absent:
                    self.nowhere(talk, one.place, no, origin)
                elif not no and (value := _amount(one, data)) is not None:
                    self.values.saw((talk.server, one.place), value, origin[1])
        else:
            said = []
        for index in range(len(items) if written is not None else 0):
            self.answered(talk, (reference, index), said[index])
        request = self.answered(talk, reference, refusal or next(filter(None, said), ""))
        if request is None:
            return S7_FUNCTIONS.get(params[0] if params else -1, ("Acknowledgement", ""))[0] + (" (answer)" if params else "")
        index = 0
        while written is None and self.answered(talk, (reference, index), refusal) is not None:  # the further blocks of a service
            index += 1
        return f"{request.name} (answer)"

    # ---- S7comm: user data ----

    def _user_data(self, talk: Talk, reference: bytes, params: bytes, content: bytes, origin: Any) -> str:
        """Requests, answers and reports of the CPU services. ``talk`` as the
        sender asks."""
        if params[:1] == b"\x01" and len(params) >= 7:
            mode = _MODES.get(params[6], f"mode {params[6]}")
            self._state(talk.turned(), mode, True, origin)
            return f"Mode transition: {mode}"
        if len(params) < 8 or params[:3] != b"\0\1\x12":
            return "Damaged message"
        kind, where = params[5] >> 6, (params[5] & 0x3F, params[6])
        name, does = S7_USERDATA.get(where, (f"{_GROUPS.get(where[0], f'Function group {where[0]}')}, subfunction {where[1]}", "other"))
        if kind == 0:  # sent without being asked
            return name if "indication" in name or where == (_CPU, 3) else f"{name} (report)"
        number = ("user data", reference)
        if kind == 1:
            further = params[4] == 0x12 and params[7]  # asks for the next part of an answer
            details = [] if further else self._details(where, content)
            act, about = None if further else _USERDATA_ACTS.get(where), None
            if where[0] == _CYCLIC and where[1] in (1, 5) and not further:
                self._used(talk, [_item(spec) for spec in _specs(content[8:], _word(content, 4))], False)
            elif where == _SZL and not further:
                self.artifact("status list", f"SZL 0x{_word(content, 4):04X} index 0x{_word(content, 6):04X}", talk.client, talk.server, origin)
            elif where == (_SECURITY, 1):
                self.artifact("logon", "PLC password", talk.client, talk.server, origin)
                about = Password(_unscrambled(content[4:12]))
            for index, one in enumerate(details[1:]):
                self.asked(talk, (*number, index), "", does, origin, act, one)
            self.asked(talk, number, name, does, origin, act, details[0] if details else "", about)
            return name
        talk = talk.turned()
        refusal = error_text(params[10], params[11]) if len(params) >= 12 else ""
        self.answered(talk, number, refusal)
        index = 0
        while self.answered(talk, (*number, index), refusal) is not None:
            index += 1
        if where == _SZL and not refusal:
            self._list_part(talk, params, content[4:], origin)
        return f"{name} (answer)"

    @staticmethod
    def _details(where: tuple[int, int], content: bytes) -> list[str]:
        """What a user data request is about."""
        if where in ((_TIME, 2), (_TIME, 4)) and len(content) >= 12:
            digits = content[6:12].hex()  # behind the century, which is 19 whatever the year
            return [f"{'19' if digits[:2] >= '90' else '20'}{digits[:2]}-{digits[2:4]}-{digits[4:6]} {digits[6:8]}:{digits[8:10]}:{digits[10:12]}"]
        if where not in ((_TIS, 8), (_TIS, 9)) or len(content) < 10:
            return []
        at = 8 + _word(content, 4)  # behind the parameters: how many, their addresses, their values
        count = _word(content, at)
        values, places = list(_contents(content[at + 2 + 6 * count:], count)), []
        for index in range(min(count, 200)):
            entry = content[at + 2 + 6 * index:at + 8 + 6 * index]
            if len(entry) < 6:
                break
            area, width, block, start = _TABLE_AREAS.get(entry[0] >> 4, f"area {entry[0] >> 4} "), entry[0] & 3, _word(entry, 2), _word(entry, 4)
            head = f"DB{block}.DB" if area == "DB" else area
            place = f"{area}{start}" if area in "TC" else f"{head}{'XBWD'[width]}{start}" if width or area == "DB" else f"{area}{start}"
            place = f"{place}.{entry[1]}" if not width and area not in "TC" else _times(place, entry[1])
            data = values[index][2] if index < len(values) else b""
            places.append(place + (f": {_values(0 if width else _BIT, 0, data)}" if data else ""))
        return places

    def _list_part(self, talk: Talk, params: bytes, data: bytes, origin: Any) -> None:
        """A part of an answer on the system status list (SZL)."""
        key, more = (talk, params[8] if len(params) > 8 else 0), len(params) > 9 and params[9]
        whole = self.lists.pop(key, None) or bytearray()
        whole.extend(data)
        if more:
            if len(whole) < 1 << 18:
                self.lists[key] = whole
            return
        ident, size, count = _word(whole, 0), _word(whole, 4), _word(whole, 6)
        facts = {}
        for index in range(min(count, 500)):
            record = bytes(whole[8 + size * index:8 + size * (index + 1)])
            if ident & 0xFF == 0x11 and len(record) >= 28:  # order numbers and versions
                if _word(record, 0) == 1:
                    facts["order"] = record[2:22].decode("latin-1").strip()
                elif _word(record, 0) == 7:
                    facts["version"] = "V" + ".".join(str(part) for part in record[25:28])
            elif ident & 0xFF == 0x1C and len(record) >= 26:
                label = {1: "name", 2: "module", 3: "plant", 5: "serial", 7: "type"}.get(_word(record, 0))
                if label:
                    facts[label] = record[2:].split(b"\0")[0].decode("latin-1").strip()
            elif ident & 0xFF == 0x24 and len(record) >= 4:
                self._state(talk, _LISTED_MODES.get(record[3] & 0x0F, f"mode {record[3] & 0x0F}"), False, origin)
        self._learn(talk, origin, facts)

    def _learn(self, talk: Talk, origin: Any, facts: dict[str, str]) -> None:
        facts = {name: text for name, text in facts.items() if text and text.isprintable()}
        if facts:
            self.facts.setdefault(talk.server, {}).update(facts)
            self.heard.setdefault(talk.server, (talk.client, origin))

    def _state(self, talk: Talk, mode: str, reported: bool, origin: Any) -> None:
        seen = self.states.setdefault(talk.server, [])
        if (not seen or seen[-1][0] != mode) and len(seen) < 10_000:
            seen.append((mode, reported, talk.client, origin))

    # ---- S7comm-plus ----

    def _block(self, data: bytes, talk: Talk, asks: bool, origin: Any) -> list[str]:
        """A block of an S7comm-plus message; the last one has a trailer."""
        version, size = data[1], _word(data, 2)
        if version >= 0xFE:
            return ["System event" if version == 0xFE else "Keep-alive"]
        part = data[4:4 + size]
        if version == 3 and part[:1] == b"\x20":  # its digest
            part = part[33:]
        begun = self.blocks.pop((talk, asks), None)
        if begun is not None:
            if len(begun[0]) < 1 << 16:  # what matters stands at the front
                begun[0].extend(part)
            part, origin = bytes(begun[0]), begun[1]
        if data[4 + size:8 + size] != bytes((0x72, version, 0, 0)):
            self.blocks[talk, asks] = begun if begun is not None else (bytearray(part), origin)
            return []
        if not part:
            return []
        code = _word(part, 3)
        name, kind = S7PLUS_FUNCTIONS.get(code, (f"Function 0x{code:04X}", "other"))
        if part[0] == _ASKS:
            return [self._plus_request(talk if asks else talk.turned(), name, kind, code, part, origin)]
        if part[0] in (_SAYS, _SAYS_TOO):
            self._plus_answer(talk.turned() if asks else talk, code, part, origin)
            return [f"{name} (answer)"]
        return ["Notification" if part[0] == _REPORTS else f"Message 0x{part[0]:02X}"]

    def _plus_request(self, talk: Talk, name: str, kind: str, code: int, part: bytes, origin: Any) -> str:
        session, target, number = _word(part, 9, 4), _word(part, 14, 4), ("plus", _word(part, 7))
        # Clients pick the 0x7... numbers for what they subscribe to.
        own = target in (session, _SESSIONS) or target >> 28 == 7 or target in self.objects.get(talk, ())
        act: Optional[Act] = None
        details: list[str] = []
        if own and code in (_CREATE, _DELETE, _SET, _SET_MANY, _SET_STREAM):
            name, kind = f"{name}, own session", "setup"
        elif code == _SET:
            count, at = _vlq(part, 18)
            attribute, at = _vlq(part, at)
            value = _plus_value(part, at)[0] if count == 1 else ""
            if (target, attribute) == (_CPU_UNIT, _MODE_REQUEST):
                kind, act = "control", {"1": STOPPED, "3": STARTED}.get(value, _MODE_ASKED)
                details = [] if act is not _MODE_ASKED else [f"state {value or '?'}"]
            else:
                act, details = _ATTRIBUTES, [f"object 0x{target:X} attribute {attribute}" + (f": {value}" if value else "")]
        elif code == _SET_MANY:
            act, details = self._plus_writes(talk, target, part)
        elif code == _SET_STREAM:
            act, details = _ATTRIBUTES, [f"object 0x{target:X}"]
        elif code == _CREATE and target == _PROGRAM:
            named = _BLOCK_TEXT.search(part)
            text = part[named.end() + 1:named.end() + 1 + part[named.end()]] if named and named.end() < len(part) else b""
            kind, act, details = "control", _LOADED_PLUS, [f"{text_of(text) or 'a block'}: {plural(len(part), 'byte')}"]
        elif code == _DELETE:
            kind, act, details = "control", _DELETED, [f"object 0x{target:X}"]
        elif code == 0x054C and target == 0:
            self._plus_reads(talk, part)
        for index, one in enumerate(details[1:]):
            self.asked(talk, (*number, index), "", kind, origin, act, one)
        self.asked(talk, number, name, kind, origin, act, details[0] if details else "")
        return name

    def _plus_writes(self, talk: Talk, target: int, part: bytes) -> tuple[Act, list[str]]:
        """What SetMultiVariables writes: variables, or attributes of an object."""
        count, at = _vlq(part, 18)
        fields_, at = _vlq(part, at)
        places = []
        for _ in range(min(count if not target else fields_, 500)):
            if target:
                attribute, at = _vlq(part, at)
                places.append(f"object 0x{target:X} attribute {attribute}")
            else:
                place, area, at = _plus_place(part, at)
                self._used(talk, [_Item(place, 0, 1, ((area, None, None),))], True)
                places.append(place)
        values: dict[int, str] = {}
        with suppress(IndexError):  # only the front of a long message was kept
            while at >= 0 and len(values) < len(places) and part[at]:
                index, at = _vlq(part, at)
                values[index], at = _plus_value(part, at)
        return _ATTRIBUTES if target else _WRITTEN, [
            place + (f": {values[index]}" if values.get(index) else "") for index, place in enumerate(places, 1)]

    def _plus_reads(self, talk: Talk, part: bytes) -> None:
        _link, at = _word(part, 14, 4), 18
        count, at = _vlq(part, at)
        _fields, at = _vlq(part, at)
        for _ in range(min(count, 500)):
            place, area, at = _plus_place(part, at)
            self._used(talk, [_Item(place, 0, 1, ((area, None, None),))], False)

    def _plus_answer(self, talk: Talk, code: int, part: bytes, origin: Any) -> None:
        number = ("plus", _word(part, 7))
        value, at = _vlq(part, 10, 9)
        refusal = _return_text(value)
        wrong: dict[int, str] = {}
        if code == _SET_MANY and not refusal:
            while at < len(part) and part[at]:
                index, at = _vlq(part, at)
                value, at = _vlq(part, at, 9)
                wrong[index] = _return_text(value)
        elif code == _CREATE and not refusal and at < len(part):
            count, at = part[at], at + 1
            own = self.objects.setdefault(talk, set())
            for _ in range(min(count, 64)):
                made, at = _vlq(part, at)
                own.add(made)
            told = _ORDER_TEXT.search(part)
            if told:
                self._learn(talk, origin, {"order": text_of(told[1]).strip(), "version": text_of(told[2])})
        self.answered(talk, number, refusal or wrong.get(1, ""))
        index = 0
        while self.answered(talk, (*number, index), refusal or wrong.get(index + 2, "")) is not None:
            index += 1

    # ---- the end ----

    def tell(self) -> None:
        for (talk, _reference), (items, written, origin) in self.named.items():
            self._put(talk, zip(items, written or ()), origin)
        super().tell()
        told = {(client, device, act): row for (client, device, act), row in self._told.items()}
        for (client, device, act), (tally, details) in told.items():
            if act is _DELETED:
                again = {detail.partition(": ")[0] for one in (_LOADED, _LOADED_PLUS) for detail in told.get((client, device, one), (None, ()))[1]}
                gone = [label for label in details if label not in again]  # a download replaces blocks by deleting them first
                if gone:
                    self.acts.tell(client, device, tally, "HIGH", "Program blocks deleted over S7", "", some(gone), "T0809", details)
        stopped = {device for (_client, device, act), (tally, _details) in told.items() if act in (STOPPED, _RESET) and not tally.failed}
        for device, seen in self.states.items():
            before = ""
            for mode, reported, client, origin in seen:
                if mode == "STOP" and device not in stopped and (reported or before):
                    self.acts.note(client, device, Tally().add(origin, ""), "MEDIUM", "Controller went to STOP",
                                   "no command for it in the capture" + (f"; before: {before}" if before else ""))
                    break
                before = mode
        self._modules_told()
        for device, facts in self.facts.items():
            client, origin = self.heard[device]
            mode = self.states[device][-1][0] if device in self.states else ""
            text = ", ".join(filter(None, (
                facts.get("type") or facts.get("module"), facts.get("order"), f"firmware {facts['version']}" if "version" in facts else "",
                f"S/N {facts['serial']}" if "serial" in facts else "", f"plant {facts['plant']}" if "plant" in facts else "",
                f"last seen in {mode}" if mode else "")))
            self.artifact("device", ": ".join(filter(None, (facts.get("name"), text))), device, client, origin)

    def _modules_told(self) -> None:
        """Racks and slots that a client tried and nothing answered for."""
        tried: dict[tuple[str, str], dict[str, tuple[Tally, bool]]] = {}
        for (client, device, ends), tally in self.calls.items():
            if len(ends.called) == 2:
                rows, module = tried.setdefault((client, device), {}), _caller(ends)[1]
                total, found = rows.get(module, (Tally(), False))
                rows[module] = total.join(tally), found or tally.accepted > 0
        for pair, rows in tried.items():
            empty = {module: total for module, (total, found) in rows.items() if not found}
            if len(empty) >= self.IN_VAIN:
                whole = Tally()
                for total in empty.values():
                    whole.join(total)
                self.acts.note(*pair, whole, "MEDIUM", "S7 racks and slots tried in vain", f"{len(empty):,} different ones: {some(empty)}", "T0846")

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        for (client, device), count in self.sealed.items():
            analysis.errors.append(f"{plural(count, 'S7 record')} between {client} and {device} not read: encrypted (TLS).")


# ---- credentials ----


def _unscrambled(encoded: bytes) -> str:
    decoded = bytearray(encoded)
    for index in range(len(encoded)):
        decoded[index] = encoded[index] ^ 0x55 ^ (encoded[index - 2] if index >= 2 else 0)
    return decoded.decode("latin-1").rstrip(" \x00")


def plc_password(payload: bytes) -> str | None:
    """The password of an S7comm UserData "PLC password" request (function
    group 5 security, subfunction 1), or None. The CPU password travels as 8
    bytes XOR-obfuscated with 0x55 and the byte two positions earlier, which
    any capture can undo."""
    if len(payload) < 17 or payload[0] != 0x03:
        return None
    s7 = 5 + payload[4]  # TPKT (4) + COTP length byte + COTP header
    if s7 + 10 > len(payload) or payload[s7] != 0x32 or payload[s7 + 1] != _USERDATA:
        return None
    param_len, data_len = _word(payload, s7 + 6), _word(payload, s7 + 8)
    param = payload[s7 + 10:s7 + 10 + param_len]
    data = payload[s7 + 10 + param_len:s7 + 10 + param_len + data_len]
    if len(param) < 8 or param[:3] != b"\x00\x01\x12" or param[5] != 0x40 | _SECURITY or param[6] != 1 or len(data) < 12:
        return None
    text = _unscrambled(data[4:12])
    return text if text and text.isprintable() else None


def credentials(payload: bytes) -> list[tuple[str, str | None, str | None, str]]:
    """``--creds`` tuples for one TCP payload."""
    password = plc_password(payload) if payload else None
    if password is None:
        return []
    return [("S7 PLC Password", None, password, "UserData security request 'PLC password' (XOR-obfuscated on the wire, decoded)")]


@memoize_analysis
def analyze_s7(path: Path, show_status: bool = True) -> S7Analysis:
    reader = _Reader()
    seen = analyze_port_protocol(
        port_key="s7", path=path, protocol_name="S7", tcp_ports={S7_PORT}, reader=reader, show_status=show_status,
        connection_carries="S7")
    connections: dict[tuple[str, str, str, str], S7Connection] = {}
    for (client, device, ends), tally in reader.calls.items():
        key = (client, device, *_caller(ends))
        row = connections.setdefault(key, S7Connection(*key))
        row.attempt_count += tally.asked
        row.refused_count += sum(tally.refused.values())
        row.unanswered_count += tally.unanswered
    return S7Analysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        memory=sorted(reader.memory.values(), key=lambda row: (-row.written_count, -row.read_count, row.device, row.area)),
        connections=sorted(connections.values(), key=lambda row: (row.client, row.device, row.role, row.module)))
