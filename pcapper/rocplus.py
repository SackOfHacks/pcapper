"""ROC Plus, how Emerson's ROC800, DL8000 and FloBoss flow computers are read
and set (TCP and UDP 4000): logons, parameters and files written, restarts,
and what the device says to it. A CRC-16 proves a frame on any port.

All of it is from Emerson's ROC Plus Protocol Specifications Manual
(D301180X012). No message says of which type a value is: they stand as bytes."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Identities, Lookers, Password, Talk
from .utils import memoize_analysis

PROTOCOL_NAME = "ROC Plus"
ROC_PORT = 4000
_SYSTEM, _CLOCK, _TABLE, _LOGON, _FORWARD = 6, 8, 11, 17, 24
_SET, _GET, _READ, _WRITE, _FILE, _TUNNEL, _REPORT, _ERROR = 166, 167, 180, 181, 203, 205, 224, 255

_OPCODES = {
    _SYSTEM: ("Read system configuration", "read"), 7: ("Read clock", "read"), _CLOCK: ("Set clock", "control"), 10: ("Read opcode table", "read"),
    _TABLE: ("Write opcode table", "write"), _LOGON: ("Logon", "setup"), _FORWARD: ("Store and forward", "other"), 50: ("Read I/O positions", "read"),
    100: ("Read user-defined data", "read"), 105: ("Read minimum and maximum", "read"), 108: ("Read history tags", "read"),
    118: ("Read alarms", "read"), 119: ("Read events", "read"), **dict.fromkeys(range(135, 140), ("Read history", "read")),
    _SET: ("Write parameters", "write"), _GET: ("Read parameters", "read"), _READ: ("Read parameters", "read"), _WRITE: ("Write parameters", "write"),
    _FILE: ("File transfer", "other"), _TUNNEL: ("Message to the radio network", "other"), 206: ("Read transactions", "read"),
    _REPORT: ("Report by exception", ""), 225: ("Acknowledge report by exception", "setup"), _ERROR: ("Error", ""),
}
_FILE_COMMANDS = {1: ("Open file", "read"), 2: ("Read file", "read"), 3: ("Write file", "control"), 4: ("Close file", "read"),
                  5: ("Delete file", "control"),
                  6: ("List directory", "read"), 64: ("List directory", "read")}
_ERRORS = {
    1: "invalid opcode", 2: "invalid parameter number", 3: "invalid logical number", 4: "invalid point type", 5: "too many data bytes",
    6: "too few data bytes", 13: "outside the valid address range", 14: "invalid history request", 15: "invalid program request",
    16: "invalid event entry", 17: "too many alarms requested", 18: "too many events requested", 19: "read-only parameter", 20: "security error",
    21: "invalid logon", 22: "invalid path", 24: "history configuration in progress", 25: "invalid parameter range", 29: "invalid history index",
    30: "invalid history point", 31: "invalid minimum or maximum request", 32: "invalid parameter", 33: "invalid time", 34: "illegal Modbus range",
    50: "general error", 51: "invalid state for writing", 52: "invalid opcode table request", 61: "HART passthrough switched off",
    62: "HART passthrough not licensed", 63: "access level too high", 67: "no such file", 69: "file system full", 71: "radio module timed out",
    72: "invalid path", 73: "invalid offset", 74: "invalid option", 75: "too many files open", 76: "another message pending",
    77: "invalid logoff text", 78: "radio module does not communicate",
}
_DEVICES = {1: "ROC300 (ROCPAC)", 2: "FloBoss 407", 3: "ROC300 (FlashPAC)", 4: "FloBoss 503", 5: "FloBoss 504", 6: "ROC800", 11: "DL8000"}
_POINTS = {
    82: "virtual discrete output", 84: "HART point", 85: "HART point", 91: "system", 92: "logon", 95: "communication port", 96: "user program",
    97: "register tags of program", 98: "soft point", 99: "opcode table", 100: "power control", 101: "discrete input", 102: "discrete output",
    103: "analog input", 104: "analog output", 105: "pulse input", 106: "RTD", 107: "thermocouple", 108: "multi-variable sensor",
    109: "system analog input", 110: "PID loop", 111: "sampler", 112: "station", 113: "orifice meter", 114: "orifice meter values",
    115: "turbine meter", 116: "turbine meter values", 117: "Modbus configuration", 118: "Modbus register mapping", 119: "Modbus history table",
    120: "Modbus modem", 121: "Modbus master table", 122: "DS800 configuration", 123: "security group", 124: "history segment",
    **dict.fromkeys(range(125, 136), "history point"), 136: "clock", 137: "network settings", 138: "user C++ host", 139: "smart I/O module",
    140: "AC input or output", 141: "pulse module", 142: "history point", 143: "history point", 144: "transaction history",
    145: "transaction history point", 172: "discovered RTU", 173: "commissioned RTU", 174: "exported data", 175: "imported data",
    176: "IEC 62591 live list", 177: "IEC 62591 commissioned list",
}

_CLOCK_SET, _WRITTEN = Act("LOW", "Clock set over ROC Plus", "Clock set"), Act("MEDIUM", "Parameters written over ROC Plus", "Parameters written",
    "T0836")
_OUTPUT = Act("HIGH", "Outputs written over ROC Plus", "I/O written", "T0835")
_UNSCANNED = Act("HIGH", "Points taken out of scan over ROC Plus", "Scan switched off", "T0831")
_SECURITY = Act("HIGH", "Security settings written over ROC Plus", "Security settings written", "T0892")
_SECRETS = Act("MEDIUM", "Logons read over ROC Plus", "", "T0893")
_RESTARTED = Act("HIGH", "Device restarted over ROC Plus", "Device restarted", "T0816")
_CLEARED = Act("HIGH", "Memory cleared over ROC Plus", "Memory cleared", "T0809")
_STOPPED, _STARTED = Act("HIGH", "User program stopped over ROC Plus", "User program stopped", "T0858"), Act("", "", "User program started")
_FILE_WRITTEN, _FILE_READ = Act("HIGH", "File written over ROC Plus", "File written", "T0867"), Act("MEDIUM", "File read over ROC Plus", "", "T0893")
_FILE_DELETED = Act("HIGH", "File deleted over ROC Plus", "File deleted", "T0809")

_ORDERS = {(91, 26): (_RESTARTED, "warm start"), (91, 27): (_RESTARTED, "cold start"), (91, 19): (_CLEARED, "user programs"),
           (91, 20): (_CLEARED, "configuration"),
           (91, 40): (_CLEARED, "history")}  # by point type and parameter, for a value that isn't 0
_OUTPUTS = {(point, number) for point in (82, 102) for number in (8, 20, 21)} | {(104, 12), (104, 14)}
_SCANNED = {(101, 1), *((point, 2) for point in (82, 102, 103, 104, 105))}
_RUNNING, _ENHANCED = (96, 24), (91, 81)
_SECURED = (92, 123)

# Whether a message is a request or the answer only its length tells.
_ASKED = {_SYSTEM: 0, 7: 0, 10: 3, 50: 1, 100: 3, 105: 2, 118: 3, 119: 3, 135: 6, 136: 7, 137: 3, 138: 4, _GET: 4, 225: 2}
_FILE_ASKED = {1: (127,), 2: (9,), 4: (5,), 5: (126,), 6: (102, 103, 126)}


def _crc_table() -> tuple[int, ...]:
    table = []
    for value in range(256):
        crc = value
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
        table.append(crc)
    return tuple(table)


_CRC_TABLE = _crc_table()


def crc16_modbus(data: bytes, crc: int = 0xFFFF) -> int:
    """CRC-16/MODBUS, by a table: it runs on every payload. With a start of 0
    (``crc``) it is CRC-16/ARC."""
    table = _CRC_TABLE
    for byte in data:
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return crc


class RocFrame(NamedTuple):
    to: bytes  # unit and group
    by: bytes
    opcode: int
    data: bytes


def _whole(data: bytes) -> Optional[int]:
    """The size of the frame that ``data`` opens with: 0 for none, None for
    one whose end has not come."""
    size = data[5] + 8 if len(data) > 5 else 8
    if len(data) < size:
        return None
    return size if crc16_modbus(data[: size - 2]) == int.from_bytes(data[size - 2 : size], "little") else 0


def _frame(raw: bytes) -> RocFrame:
    return RocFrame(raw[:2], raw[2:4], raw[4], raw[6:-2])


def parse_roc_frames(payload: bytes) -> list[RocFrame]:
    """The frames of a payload that holds nothing else, or at the end a part
    of one more."""
    frames: list[RocFrame] = []
    at = 0
    while size := _whole(payload[at : at + 263]):
        frames.append(_frame(payload[at : at + size]))
        at += size
    return frames


def _signature(payload: bytes) -> bool:
    """Whole frames with known opcodes: on any port the CRC alone would fit
    one payload of random bytes in 65,536."""
    frames = parse_roc_frames(payload)
    return bool(frames) and all(frame.opcode in _OPCODES for frame in frames) and sum(len(frame.data) + 8 for frame in frames) == len(payload)


def _text(data: bytes) -> str:
    word = data.split(b"\0", 1)[0].strip()
    return word.decode("ascii") if all(0x20 <= byte < 0x7F for byte in word) else ""


def _logon(data: bytes) -> Optional[tuple[str, Optional[str]]]:
    """The operator and the password of a logon or logoff; None in place of
    one that is encrypted with a session key."""
    if len(data) in (6, 11):
        return _text(data[:3]), str(int.from_bytes(data[3:5], "little"))
    if len(data) in (71, 76):
        return _text(data[:30]), _text(data[30:70]) or None
    return None


def _may_hold_logon(payload: bytes) -> bool:
    """Whether a walk by the lengths alone, without a CRC, meets a logon."""
    at = 0
    while at + 8 <= len(payload):
        if payload[at + 4] == _LOGON:
            return True
        at += payload[at + 5] + 8
    return False


def credentials(payload: bytes) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """For ``--creds``, which hands over every payload: the logons in it."""
    if not _may_hold_logon(payload):
        return []
    logons = [logon for frame in parse_roc_frames(payload) if frame.opcode == _LOGON and (logon := _logon(frame.data)) is not None]
    return [("ROC Plus Login Credential", user, password, f"operator {user!r} password {password!r}") for user, password in logons
            if password is not None]


def _inner(opcode: int, data: bytes) -> Optional[tuple[str, int, bytes]]:
    """The message that one carries for a device behind this one, or from it:
    for which, its opcode and its data."""
    if opcode == _FORWARD and len(data) >= 12:
        way = [f"{data[at]}/{data[at + 1]}" for at in range(2, 10, 2) if any(data[at : at + 2])]
        return f"unit {way[-1]}" if way else "", data[10], data[12 : 12 + data[11]]
    at = _tunnelled(data) if opcode == _TUNNEL else 0
    return (f"radio {data[0]}/{int.from_bytes(data[1:at], 'little')}", data[at], data[at + 2 :]) if at else None


def _tunnelled(data: bytes) -> int:
    """Where the message for the radio network begins: behind a number of one
    byte in a request, of four in an answer. 0 when it is neither."""
    return next((at for at in (2, 5) if len(data) >= at + 2 and len(data) == at + 2 + data[at + 1]), 0)


def _asks(opcode: int, data: bytes) -> Optional[bool]:
    if opcode == _TUNNEL:
        return {2: True, 5: False}.get(_tunnelled(data))
    inner = _inner(opcode, data)
    if inner is not None:
        return _asks(*inner[1:]) if inner[1] != _FORWARD else None
    if opcode in _ASKED:
        return len(data) == _ASKED[opcode]
    if opcode in (_CLOCK, _TABLE, _SET, _WRITE):
        return bool(data)
    if opcode == _LOGON:
        return len(data) not in (0, 24)
    if opcode == _READ and data:
        return len(data) == 1 + 3 * data[0]
    if opcode == _FILE and data:
        return len(data) != 9 if data[0] == 3 else len(data) in _FILE_ASKED.get(data[0], ())
    return False if opcode == _ERROR else None


def _bytes(data: bytes) -> str:
    return data[:8].hex(" ") + ("…" if len(data) > 8 else "")


def _time(data: bytes) -> str:
    second, minute, hour, day, month = data[:5].ljust(5, b"\0")
    year = int.from_bytes(data[5:7], "little")
    return f"to {year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}" if 1970 <= year < 2100 else ""


def _parameters(opcode: int, data: bytes) -> tuple[int, int, int, int, bytes]:
    """Point type, logical number, first parameter, how many, and the value of
    a single one. Where each has its own number only the first can be read."""
    if opcode in (_SET, _GET):
        return data[0], data[1], data[3], data[2], data[4:]
    return data[1], data[2], data[3], data[0], data[4:]


def _order(opcode: int, data: bytes) -> tuple[Optional[Act], str, str]:
    """What a request for parameters does to the device, where, and the value."""
    if len(data) < 4:
        return (_WRITTEN if opcode in (_SET, _WRITE) else None), "", ""
    point, logical, first, count, value = _parameters(opcode, data)
    row = opcode in (_SET, _GET)  # they stand one behind the other
    place = f"{_POINTS[point]} {logical} parameter {first}" if point in _POINTS else f"point {logical} of type {point} parameter {first}"
    place += (f" to {first + count - 1}" if row else f" and {count - 1} more") if count > 1 else ""
    if opcode in (_GET, _READ):
        return (_SECRETS if point == 92 else None), place, ""
    if point in _SECURED or (point, first) == _ENHANCED:
        return _SECURITY, place, ""  # it may be a password
    if count == 1 and value:
        if value[0] and (point, first) in _ORDERS:
            act, what = _ORDERS[point, first]
            return act, what, ""
        if (point, first) == _RUNNING and value[0] < 2:
            return (_STARTED if value[0] else _STOPPED), f"user program {logical}", ""
        if (point, first) in _SCANNED and not value[0]:
            return _UNSCANNED, place, ""
    written = range(first, first + count) if row else (first,)
    return (_OUTPUT if any((point, number) in _OUTPUTS for number in written) else _WRITTEN), place, _bytes(value) if count == 1 else ""


class _Reader(Exchanges):
    shared = frozenset({ROC_PORT})
    protocol = PROTOCOL_NAME
    unknown = frozenset({"invalid opcode"})
    wrong = frozenset({"invalid logon"})
    absent = frozenset({"invalid parameter number", "invalid logical number", "invalid point type", "invalid parameter"})
    _UNITS = 5  # behind an address that are listed

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.looked = Lookers()
        self.files: dict[tuple[Talk, bytes], str] = {}  # that are open, by their number

    def size(self, data: bytes) -> Optional[int]:
        return _whole(data)

    def role(self, payload: bytes) -> Optional[bool]:
        frames = parse_roc_frames(payload)
        return _asks(frames[0].opcode, frames[0].data) if frames else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        frame = _frame(raw)
        inner = _inner(frame.opcode, frame.data)
        where, opcode, data = inner or ("", frame.opcode, frame.data)
        if opcode == _REPORT or asks and opcode == _ERROR:
            return [_OPCODES[opcode][0]]
        if not asks:
            return [self._answer(opcode, data, frame, talk, origin, bool(inner))]
        name, kind = _OPCODES.get(opcode, (f"Opcode {opcode}", "other"))
        act, place, value, about = None, "", "", None
        if opcode in (_SET, _GET, _READ, _WRITE):
            act, place, value = _order(opcode, data)
            if act in (_RESTARTED, _CLEARED, _STOPPED, _STARTED):
                kind = "control"
        elif opcode == _CLOCK:
            act, place = _CLOCK_SET, _time(data)
        elif opcode == _TABLE and len(data) >= 3:
            act, place, value = _WRITTEN, f"opcode table {data[0]} location {data[1]}", _bytes(data[3:])
        elif opcode == _LOGON:
            logon = _logon(data)
            name = {11: "Logoff", 13: "Request session key", 76: "Logoff"}.get(len(data), "Logon")
            about = Password.of(*logon) if logon is not None and name == "Logon" else None
        elif opcode == _FILE and data:
            name, kind, act, place = self._file(data, talk)
            about = place
        if opcode == _SYSTEM:
            self.looked.ask(talk, origin)
        else:
            self.looked.busy.add(talk.client)
        where = " at ".join(filter(None, (place, where)))
        detail = f"{where}: {value}" if value else where
        if frame.to[0]:
            self.asked(talk, (opcode, origin[0], raw), name, kind, origin, act, detail, about)
        else:  # to all units of a group: none answers
            self.done(talk, name, kind, origin, act, detail)
        return [name]

    def _file(self, data: bytes, talk: Talk) -> tuple[str, str, Optional[Act], str]:
        command = 5 if data[0] == 6 and len(data) == 126 else data[0]  # so the manual has it
        name, kind = _FILE_COMMANDS.get(command, (f"File command {command}", "other"))
        if command == 1:
            path, file = _text(data[2:102]), _text(data[102:127])
            return name, "setup" if data[1:2] != b"\0" else kind, None, f"{path.rstrip('/')}/{file}" if path else file
        if command == 5:
            path, file = _text(data[1:101]), _text(data[101:126])
            return name, kind, _FILE_DELETED, "/".join(filter(None, (path.rstrip("/"), file)))
        if command in (2, 3):
            return name, kind, _FILE_WRITTEN if command == 3 else _FILE_READ, self.files.get((talk, data[1:5]), "a file opened before the capture")
        if command == 4:
            self.files.pop((talk, data[1:5]), None)
        return name, kind, None, ""

    def _answer(self, opcode: int, data: bytes, frame: RocFrame, talk: Talk, origin: Any, forwarded: bool) -> str:
        # A host asks one thing at a time: what is still open from before was lost.
        waiting = [number for number in self.open_numbers(talk) if opcode in (_ERROR, number[0])]
        refusal = _ERRORS.get(data[0], f"error {data[0]}") if opcode == _ERROR and data else ""
        request = self.answered(talk, waiting[-1], refusal) if waiting else None
        unit, facts = f"unit {frame.by[0]}/{frame.by[1]}", self.known.facts.get(talk.server, {})
        if not forwarded and (unit in facts or len(facts) < self._UNITS):
            model = ""
            if opcode == _SYSTEM and len(data) > 18:
                model = _DEVICES.get(data[18], f"type {data[18]}") + ("" if data[0] else " in firmware update mode") + ", "
            if model or unit not in facts:
                self.known.learn(talk.server, unit, model + unit, talk.client, origin)
        if request is None:
            return f"Answer: {refusal}" if refusal else f"{_OPCODES.get(opcode, (f'Opcode {opcode}',))[0]} (answer)"
        if request.name == "Open file" and not refusal and len(data) >= 5 and len(self.files) < 10_000:
            self.files[talk, data[1:5]] = request.about
        return f"{request.name} (answer)"

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        self.looked.tell(self.acts, "ROC Plus devices identified")


@memoize_analysis
def analyze_rocplus(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="rocplus", path=path, protocol_name=PROTOCOL_NAME, tcp_ports={ROC_PORT}, udp_ports={ROC_PORT}, signature_matcher=_signature,
        reader=_Reader(), show_status=show_status)
