"""Omron FINS: what the controllers were asked for and what they answered."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Talk
from .utils import memoize_analysis, some, text_of

FINS_PORT = 9600

# Commands (MRC and SRC); names after Omron's W227 and Wireshark's table.
FINS_COMMANDS = {
    0x0101: "Memory Area Read", 0x0102: "Memory Area Write", 0x0103: "Memory Area Fill", 0x0104: "Multiple Memory Area Read",
    0x0105: "Memory Area Transfer", 0x0201: "Parameter Area Read", 0x0202: "Parameter Area Write", 0x0203: "Parameter Area Clear",
    0x0220: "Data Link Table Read", 0x0221: "Data Link Table Write", 0x0304: "Program Area Protect", 0x0305: "Program Area Protect Clear",
    0x0306: "Program Area Read", 0x0307: "Program Area Write", 0x0308: "Program Area Clear", 0x0401: "Run", 0x0402: "Stop", 0x0403: "Reset",
    0x0501: "Controller Data Read", 0x0502: "Connection Data Read", 0x0601: "Controller Status Read", 0x0602: "Network Status Read",
    0x0603: "Data Link Status Read", 0x0620: "Cycle Time Read", 0x0701: "Clock Read", 0x0702: "Clock Write", 0x0801: "Loopback Test",
    0x0802: "Broadcast Test Results Read", 0x0803: "Broadcast Test Data Send", 0x0920: "Message Read or Clear", 0x0C01: "Access Right Acquire",
    0x0C02: "Access Right Forced Acquire", 0x0C03: "Access Right Release", 0x2101: "Error Clear", 0x2102: "Error Log Read",
    0x2103: "Error Log Clear", 0x2201: "File Name Read", 0x2202: "Single File Read", 0x2203: "Single File Write", 0x2204: "Memory Card Format",
    0x2205: "File Delete", 0x2206: "Volume Label Create or Delete", 0x2207: "File Copy", 0x2208: "File Name Change", 0x2209: "File Data Check",
    0x220A: "Memory Area File Transfer", 0x220B: "Parameter Area File Transfer", 0x220C: "Program Area File Transfer",
    0x220F: "File Memory Index Read", 0x2210: "File Memory Read", 0x2211: "File Memory Write", 0x2301: "Forced Set/Reset",
    0x2302: "Forced Set/Reset Cancel", 0x230A: "Multiple Forced Status Read", 0x2601: "Name Set", 0x2602: "Name Delete", 0x2603: "Name Read",
}
_WRITTEN = Act("MEDIUM", "Memory written over FINS", "Memory written", "T0836")
_SETTINGS = Act("HIGH", "Settings changed over FINS", "Settings changed", "T0836")
_PROGRAM = Act("HIGH", "Program changed over FINS", "Program changed", "T0843")
_FORCED = Act("HIGH", "Points forced over FINS", "Points forced", "T0831")
_FILE = Act("HIGH", "File written over FINS", "File written", "T0867")
_FILE_GONE = Act("HIGH", "File deleted over FINS", "File deleted", "T0809")
# What each command does to the controller.
FINS_ACTS = {
    0x0102: _WRITTEN, 0x0103: _WRITTEN, 0x0105: _WRITTEN, 0x220A: _WRITTEN, 0x0202: _SETTINGS, 0x0221: _SETTINGS, 0x220B: _SETTINGS,
    0x0203: Act("HIGH", "Settings cleared over FINS", "Settings cleared", "T0809"),
    0x0305: Act("MEDIUM", "Program protection lifted over FINS", "Protection lifted", "T0836"),
    0x0306: Act("MEDIUM", "Program read over FINS", "", "T0845"), 0x0307: _PROGRAM, 0x220C: _PROGRAM,
    0x0308: Act("HIGH", "Program cleared over FINS", "Program cleared", "T0809"),
    0x0401: STARTED, 0x0402: STOPPED, 0x0403: Act("HIGH", "Controller restarted over FINS", "Controller restarted", "T0816"),
    0x0702: Act("LOW", "Clock set over FINS", "Clock set"),
    0x0C02: Act("MEDIUM", "Access right taken over FINS", "Access right taken", "T1692.001"),
    0x2103: Act("MEDIUM", "Error log cleared over FINS", "Error log cleared", "T0872"),
    0x2203: _FILE, 0x2207: _FILE, 0x2211: _FILE, 0x2204: Act("HIGH", "Memory card formatted over FINS", "Memory card formatted", "T0809"),
    0x2205: _FILE_GONE, 0x2301: _FORCED, 0x2302: Act("MEDIUM", "Forced points released over FINS", "Forced points released", "T0831"),
}
_SESSION = frozenset({0x0C01, 0x0C03, 0x0304, 0x0801, 0x0803, 0x2101, 0x2206, 0x2208, 0x2601, 0x2602})
_CONTROL = frozenset({0x0401, 0x0402, 0x0403, 0x2301, 0x2302})
# End codes (main and sub), for the refusals met in practice.
FINS_ERRORS = {
    0x0001: "service interrupted", 0x0201: "no such node", 0x0202: "no such node", 0x0204: "node busy", 0x0205: "no response in time",
    0x0302: "CPU error", 0x0401: "undefined command", 0x0402: "not supported by this model", 0x1001: "command too long",
    0x1002: "command too short", 0x1003: "number of items is wrong", 0x1004: "wrong format", 0x1101: "no such memory area",
    0x1102: "wrong access size", 0x1103: "address out of range", 0x1104: "range too long", 0x1106: "no such program", 0x110B: "answer too long",
    0x110C: "wrong parameter", 0x2002: "protected", 0x2006: "no such file", 0x2101: "read-only", 0x2102: "protected", 0x2106: "no such file",
    0x2107: "file exists", 0x2108: "cannot be changed", 0x2201: "not possible while running", 0x2202: "not possible while stopped",
    0x2203: "in program mode", 0x2204: "in debug mode", 0x2205: "in monitor mode", 0x2206: "in run mode", 0x2602: "wrong password",
    0x2604: "protected", 0x2605: "service is running", 0x3001: "access right held by another", 0x4001: "aborted",
}
# Memory areas; " bit" ends the name of one that is addressed bit by bit.
_AREAS = {
    0x00: "CIO bit", 0x01: "T/C bit", 0x02: "D bit", 0x09: "T/C bit", 0x30: "CIO bit", 0x31: "W bit", 0x32: "H bit", 0x33: "A bit",
    0x80: "CIO", 0x81: "T/C", 0x82: "D", 0x89: "T/C", 0x98: "EM", 0xB0: "CIO", 0xB1: "W", 0xB2: "H", 0xB3: "A",
    **{0x20 + bank: f"E{bank:X}: bit" for bank in range(13)}, **{0x90 + bank: f"E{bank:X}:" for bank in range(8)},
    **{0xA0 + bank: f"E{bank:X}:" for bank in range(13)},
}
_PARAMETERS = {0x8002: "CPU bus unit settings", 0x8010: "PLC setup", 0x8011: "peripheral settings", 0x8012: "I/O table", 0x8013: "routing tables"}
_MODES = {1: "DEBUG mode", 2: "MONITOR mode", 4: "RUN mode"}
_FORCED_TO = {0x0000: "off", 0x0001: "on", 0x8000: "released to off", 0x8001: "released to on", 0xFFFF: "released"}
_CARD_TRANSFERS = frozenset({0x220A, 0x220B, 0x220C})  # between the controller and its memory card, or a comparison
_LONGEST = 65_536


def _is_frame(data: bytes) -> bool:
    """A FINS header (information, reserved, gateway count) and a command."""
    return len(data) >= 12 and not data[0] & 0x3E and data[1] == 0 and data[2] <= 7


def _size(data: bytes) -> Optional[int]:
    if not b"FINS".startswith(data[:4]) and data[:4] != b"FINS":
        return len(data) if _is_frame(data) else 0  # a datagram, which holds one frame
    if len(data) < 12:
        return None
    size, command = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
    return 8 + size if 8 <= size <= _LONGEST and command <= 6 else 0


def _number(data: bytes, at: int) -> int:
    return int.from_bytes(data[at:at + 2], "big")


def _place(data: bytes) -> str:
    """A memory address: "D100", "CIO 0.01"."""
    name = _AREAS.get(data[0], f"area 0x{data[0]:02X}")
    if name.endswith(" bit") or data[3]:
        return f"{name.removesuffix(' bit')} {_number(data, 1)}.{data[3]:02d}"
    return f"{name}{'' if len(name) < 3 else ' '}{_number(data, 1)}"


def _points(data: bytes, values: bytes) -> Iterator[tuple[str, int]]:
    """The addresses of a stretch of memory, words or bits, with what stands
    there."""
    bits = _AREAS.get(data[0], "").endswith(" bit")
    first = _number(data, 1) * 16 + data[3] if bits else _number(data, 1)
    for index in range(min(_number(data, 4), len(values) // (1 if bits else 2)) if data[0] in _AREAS else 0):
        word, bit = divmod(first + index, 16) if bits else (first + index, 0)
        yield _place(bytes((data[0], word >> 8 & 0xFF, word & 0xFF, bit))), values[index] & 1 if bits else _number(values, 2 * index)


def _written(command: int, data: bytes) -> bytes:
    """The values of a write, or of a fill, which has one for all."""
    return data[6:] if command == 0x0102 else data[6:8] * min(_number(data, 4), 2_000)


def _detail(command: int, data: bytes) -> str:
    """What a command goes to: "D100, 2 items: 0x0001 0x0002", "MONITOR mode"."""
    if command in (0x0102, 0x0103) and len(data) >= 6:
        count, bits = _number(data, 4), _AREAS.get(data[0], "").endswith(" bit")
        carried = [value for _where, value in _points(data, _written(command, data)[:8])][:1 if command == 0x0103 else 4]
        shown = " ".join(("on" if value else "off") if bits else f"0x{value:04X}" for value in carried)
        return (_place(data) + (f", {count:,} items" if count != 1 else "") + (f": {shown}" if shown else "")
                + (" …" if shown and command == 0x0102 and count > len(carried) else ""))
    if command == 0x0105:  # a transfer names its source first
        data = data[4:]
        return _place(data) + (f", {_number(data, 4):,} items" if _number(data, 4) != 1 else "") if len(data) >= 6 else ""
    if command == 0x2301:
        points = [data[at:at + 6] for at in range(2, len(data) - 5, 6)]
        return some([f"{_place(point[2:])}: {_FORCED_TO.get(_number(point, 0), 'unknown')}" for point in points])
    if command in (0x0202, 0x0203) and len(data) >= 2:
        return _PARAMETERS.get(_number(data, 0), f"area 0x{_number(data, 0):04X}")
    if command == 0x0401 and len(data) >= 3:
        return _MODES.get(data[2], "")
    if command in (0x2203, 0x2205):
        return text_of(data[4:16].rstrip(b"\0 "))
    return text_of(data[-12:].rstrip(b"\0 ")) if command in _CARD_TRANSFERS and len(data) >= 14 else ""


class _Reader(Exchanges):
    size = staticmethod(_size)
    by_port = True
    protocol, unknown = "FINS", frozenset({"undefined command", "not supported by this model"})

    def role(self, payload: bytes) -> Optional[bool]:
        frame = payload[16:] if payload.startswith(b"FINS") else payload
        return not frame[0] & 0x40 if _is_frame(frame) else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        frame = raw
        if raw.startswith(b"FINS"):
            if int.from_bytes(raw[8:12], "big") != 2:
                return ["FINS/TCP: node address" if raw[11] < 2 else "FINS/TCP: error"]
            frame = raw[16:]
        if not _is_frame(frame):
            return ["Damaged frame"]
        command = int.from_bytes(frame[10:12], "big")
        name = FINS_COMMANDS.get(command, f"Command 0x{command:04X}")
        number = (frame[9], command)  # a request to node 0, the one it reaches, is answered with that node's own number
        if frame[0] & 0x40:
            end = int.from_bytes(frame[12:14], "big") & 0x7F3F if len(frame) >= 14 else 0
            request = self.answered(talk, number, FINS_ERRORS.get(end, f"end code 0x{end:04X}") if end else "")
            if request is not None and request.about and command == 0x0101 and not end:
                for place, value in _points(request.about[1], frame[14:]):
                    self.values.saw((talk.server, place), value, request.origin[1])
            return [f"{name} (answer)"]
        act = FINS_ACTS.get(command)
        if command in _CARD_TRANSFERS and _number(frame, 12) != 1:
            act = None  # not towards the controller
        kind = ("other" if command not in FINS_COMMANDS else "control" if command in _CONTROL else "setup" if command in _SESSION
                else "write" if act and act.action else "read")
        data = frame[12:]
        about = (command, data) if command in (0x0101, 0x0102, 0x0103) and len(data) >= 6 else None
        if frame[0] & 0x01:  # wants no answer
            self.done(talk, name, kind, origin, act, _detail(command, data), about=about)
        else:
            self.asked(talk, number, name, kind, origin, act, _detail(command, data), about)
        return [name]

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        if request.about and request.about[0] != 0x0101 and not refusal:  # a write that the controller did not refuse
            for place, value in _points(request.about[1], _written(*request.about)):
                self.values.wrote((talk.server, place), value, talk.client, request.origin)


@memoize_analysis
def analyze_fins(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="fins", path=path, protocol_name="FINS", tcp_ports={FINS_PORT}, udp_ports={FINS_PORT}, reader=_Reader(),
        show_status=show_status)
