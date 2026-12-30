"""The messages of DNP3 (IEEE 1815): link frames with their checksums,
transport segments, and application fragments with their objects. Numbers and
names are those of Wireshark's tables."""

from __future__ import annotations

import struct
from typing import Any, Hashable, NamedTuple, Optional

PORT = 20000
START = b"\x05\x64"
BROADCAST = frozenset({0xFFFD, 0xFFFE, 0xFFFF})  # link addresses that every outstation obeys

CONFIRM, READ, WRITE, SELECT, OPERATE, DIRECT, DIRECT_SILENT = range(7)
COLD_RESTART, WARM_RESTART, STOP_APPLICATION, SAVE_CONFIGURATION = 13, 14, 18, 19
ENABLE_REPORTS, DISABLE_REPORTS = 20, 21
OPEN_FILE, CLOSE_FILE, DELETE_FILE, FILE_INFO, ACTIVATE = 25, 26, 27, 28, 31
RESPONSE, UNSOLICITED, AUTHENTICATION = 129, 130, 131
FUNCTIONS = {
    CONFIRM: "Confirm", READ: "Read", WRITE: "Write", SELECT: "Select", OPERATE: "Operate", DIRECT: "Direct Operate",
    DIRECT_SILENT: "Direct Operate (No Ack)", 7: "Immediate Freeze", 8: "Immediate Freeze (No Ack)", 9: "Freeze and Clear",
    10: "Freeze and Clear (No Ack)", 11: "Freeze with Time", 12: "Freeze with Time (No Ack)", COLD_RESTART: "Cold Restart",
    WARM_RESTART: "Warm Restart", 15: "Initialize Data", 16: "Initialize Application", 17: "Start Application",
    STOP_APPLICATION: "Stop Application", SAVE_CONFIGURATION: "Save Configuration", ENABLE_REPORTS: "Enable Unsolicited",
    DISABLE_REPORTS: "Disable Unsolicited", 22: "Assign Class", 23: "Delay Measurement", 24: "Record Current Time",
    OPEN_FILE: "Open File", CLOSE_FILE: "Close File", DELETE_FILE: "Delete File", FILE_INFO: "Get File Info",
    29: "Authenticate File", 30: "Abort File", ACTIVATE: "Activate Configuration", 32: "Authentication Request",
    33: "Authentication Error", RESPONSE: "Response", UNSOLICITED: "Unsolicited Response",
    AUTHENTICATION: "Authentication Response",
}
SILENT = frozenset({CONFIRM, DIRECT_SILENT, 8, 10, 12, 33})  # nobody answers these
USER_DATA = (0x43, 0x44)  # the link functions of frames that carry something
LINK = {
    True: {0: "Reset link", 1: "Reset user process", 2: "Test link", 3: "User data", 4: "User data", 9: "Request link status"},
    False: {0: "Link acknowledged", 1: "Link refused", 11: "Link status", 14: "Link not functioning", 15: "Link service not used"},
}

# Internal indications: what an outstation says of itself with every answer.
RESTARTED, TROUBLE, CORRUPT = 0x8000, 0x4000, 0x0020
INDICATIONS = {
    0x0100: "got a broadcast", 0x0200: "class 1 events", 0x0400: "class 2 events", 0x0800: "class 3 events", 0x1000: "needs the time",
    0x2000: "switched to local control", TROUBLE: "in trouble", RESTARTED: "restarted", 0x0008: "event buffer full",
    CORRUPT: "configuration corrupt",
}
REFUSALS = {0x0001: "function not supported", 0x0002: "object unknown", 0x0004: "parameter error", 0x0010: "already executing"}
ROUTINE = 0x0F00  # events wait, a broadcast came: every outstation says so
COMMAND_STATUS = {
    0: "", 1: "select timed out", 2: "not selected", 3: "format error", 4: "not supported at this point", 5: "already active",
    6: "hardware error", 7: "switched to local", 8: "too many operations", 9: "not authorized", 10: "blocked by automation",
    11: "processing limited", 12: "out of range", 126: "not participating", 127: "undefined error",
}

ATTRIBUTES, OUTPUT, SETPOINT, CLOCK, FILES, FLAGS, SECURITY = 0, 12, 41, 50, 70, 80, 120
GROUPS = {
    ATTRIBUTES: "device attribute", 1: "binary input", 2: "binary input", 3: "double-bit input", 4: "double-bit input", 10: "output",
    11: "output", OUTPUT: "output", 13: "output", 20: "counter", 21: "frozen counter", 22: "counter", 23: "frozen counter",
    30: "analog input", 31: "frozen analog input", 32: "analog input", 33: "frozen analog input", 34: "analog input deadband",
    40: "analog output", SETPOINT: "analog output", 42: "analog output", 43: "analog output", CLOCK: "clock", 51: "clock",
    52: "time delay", 60: "class data", FILES: "file", FLAGS: "internal indication", 81: "storage", 82: "device profile",
    83: "private object", 85: "data set prototype", 86: "data set descriptor", 87: "data set", 88: "data set", 90: "application",
    101: "BCD number", 102: "unsigned number", 110: "octet string", 111: "octet string", 112: "virtual terminal",
    113: "virtual terminal", SECURITY: "authentication", 121: "security statistic", 122: "security statistic",
}

_WITHOUT_TIME = {1: "Bi", 2: "Bh", 5: "Bf", 6: "Bd"}
_ANALOG_EVENT = {**_WITHOUT_TIME, 3: "Bi6x", 4: "Bh6x", 7: "Bf6x", 8: "Bd6x"}
_COUNTER_EVENT = {1: "BI", 2: "BH", 3: "BI", 4: "BH", 5: "BI6x", 6: "BH6x", 7: "BI6x", 8: "BH6x"}
_BIT_EVENT = {1: "B", 2: "B6x", 3: "B2x"}
# How one object of (group, variation) is laid out; the value is the last
# field, but for a command block, where a status follows it.
_LAYOUTS = {
    (group, variation): "<" + layout
    for group, layouts in {
        1: {2: "B"}, 2: _BIT_EVENT, 3: {2: "B"}, 4: _BIT_EVENT, 10: {2: "B"}, 11: _BIT_EVENT, OUTPUT: {1: "BBIIB", 2: "BBIIB"},
        13: _BIT_EVENT,
        20: {1: "BI", 2: "BH", 3: "BI", 4: "BH", 5: "I", 6: "H", 7: "I", 8: "H"},
        21: {**_COUNTER_EVENT, 9: "I", 10: "H", 11: "I", 12: "H"}, 22: _COUNTER_EVENT, 23: _COUNTER_EVENT,
        30: {1: "Bi", 2: "Bh", 3: "i", 4: "h", 5: "Bf", 6: "Bd"},
        31: {1: "Bi", 2: "Bh", 3: "Bi6x", 4: "Bh6x", 5: "i", 6: "h", 7: "Bf", 8: "Bd"},
        32: _ANALOG_EVENT, 33: _ANALOG_EVENT, 34: {1: "H", 2: "I", 3: "f"}, 40: {1: "Bi", 2: "Bh", 3: "Bf", 4: "Bd"},
        SETPOINT: {1: "iB", 2: "hB", 3: "fB", 4: "dB"}, 42: _ANALOG_EVENT, 43: _ANALOG_EVENT,
        CLOCK: {1: "6s", 2: "6s4x", 3: "6s", 4: "6s5x"}, 51: {1: "6s", 2: "6s"}, 52: {1: "H", 2: "H"}, 81: {1: "3s"},
        101: {1: "2s", 2: "4s", 3: "8s"}, 102: {1: "B"}, SECURITY: {3: "6s", 4: "2s"}, 121: {1: "BHI"}, 122: {1: "BHI", 2: "BHI6x"},
    }.items() for variation, layout in layouts.items()
}
_PACKED = {(1, 1): 1, (3, 1): 2, (10, 1): 1, (OUTPUT, 3): 1, (FLAGS, 1): 1}  # bits an object takes
_BITS = frozenset({1, 2, 10, 11, 13})
_TWO_BITS = {0: "in between", 1: "off", 2: "on", 3: "undetermined"}
_WITH_DATA = frozenset({WRITE, SELECT, OPERATE, DIRECT, DIRECT_SILENT, 25, 26, 27, 28, 29, 30, ACTIVATE, 32, 33,
                        RESPONSE, UNSOLICITED, AUTHENTICATION})


def _crc_table() -> tuple[int, ...]:
    table = []
    for byte in range(256):
        for _bit in range(8):
            byte = byte >> 1 ^ (0xA6BC if byte & 1 else 0)
        table.append(byte)
    return tuple(table)


_TABLE = _crc_table()


def checksum(data: bytes) -> bytes:
    """The two bytes that follow a header or a block of 16 bytes."""
    crc = 0
    for byte in data:
        crc = crc >> 8 ^ _TABLE[(crc ^ byte) & 0xFF]
    return (crc ^ 0xFFFF).to_bytes(2, "little")


def frame_size(data: bytes) -> Optional[int]:
    """How long the link frame is that the bytes open with (see
    :class:`.tcp_order.Messages`)."""
    if data[0] != START[0] or data[1:2] not in (b"", START[1:]):
        return 0
    if len(data) < 3:
        return None
    user = data[2] - 5
    return 10 + user + 2 * ((user + 15) // 16) if user >= 0 else 0


def opens_frame(data: bytes) -> bool:
    """Whether the bytes open with a link frame's header, by its checksum."""
    return data[:2] == START and len(data) >= 10 and data[2] >= 5 and checksum(data[:8]) == data[8:10]


class Frame(NamedTuple):
    control: int
    destination: int
    source: int
    user: bytes
    intact: bool  # every checksum is right

    @property
    def from_master(self) -> bool:
        return bool(self.control & 0x80)


def read_frame(raw: bytes) -> Frame:
    """A whole link frame, its user data without the checksums in between."""
    intact = checksum(raw[:8]) == raw[8:10]
    user = bytearray()
    for at in range(10, len(raw), 18):
        block = raw[at:at + 18]
        intact = intact and checksum(block[:-2]) == block[-2:]
        user += block[:-2]
    return Frame(raw[3], int.from_bytes(raw[4:6], "little"), int.from_bytes(raw[6:8], "little"), bytes(user), intact)


class Segments:
    """Application fragments put together from the transport segments that
    carry them, by a key of the caller (who sends to whom)."""

    MOST = 4096

    def __init__(self) -> None:
        self.open: dict[Hashable, tuple[bytearray, int, Any]] = {}
        self.broken = 0  # fragments that a missing segment spoiled

    def feed(self, key: Hashable, user: bytes, origin: Any) -> Optional[tuple[bytes, Any]]:
        """The user data of a frame; the fragment that it completes, with the
        origin of its first part."""
        final, first, number = user[0] & 0x80, user[0] & 0x40, user[0] & 0x3F
        part = self.open.pop(key, None)
        if first:
            self.broken += part is not None
            part = (bytearray(), number, origin)
        elif part is None or part[1] != number or len(part[0]) > 65_535:
            self.broken += part is not None
            return None
        part[0].extend(user[1:])
        if final:
            return bytes(part[0]), part[2]
        if len(self.open) >= self.MOST:
            self.open.pop(next(iter(self.open)))
        self.open[key] = (part[0], number + 1 & 0x3F, part[2])
        return None


class Block(NamedTuple):
    """An object header and what follows it: (index, data) of each object;
    the index is None where the message gives none. ``count`` is None when all
    objects of the kind are meant."""

    group: int
    variation: int
    count: Optional[int]
    first: Optional[int]
    objects: list[tuple[Optional[int], bytes]]

    @property
    def name(self) -> str:
        if self.group == 60:
            return f"class {self.variation - 1} data" if 1 <= self.variation <= 4 else "class data"
        return GROUPS.get(self.group, f"group {self.group}")


class Fragment(NamedTuple):
    sequence: int
    first: bool
    function: int
    indications: int  # of a response, first byte high; 0 in a request
    blocks: list[Block]
    rest: int  # bytes behind them that could not be read

    @property
    def refusal(self) -> str:
        """Why the outstation did not do it, by the bits of a response and the
        status it gives each command; "" when it did."""
        for bit, reason in REFUSALS.items():
            if self.indications & bit:
                return reason
        said = (command_status(data) for block in self.blocks if block.group in (OUTPUT, SETPOINT) and block.variation <= 4
                for _index, data in block.objects)
        return next(filter(None, said), "")


def command_status(data: bytes) -> str:
    """Why an outstation does not carry out a command object that it sends
    back; "" when it does."""
    status = data[-1] & 0x7F
    return COMMAND_STATUS.get(status, f"status {status}")


def read_fragment(data: bytes) -> Optional[Fragment]:
    if len(data) < 2:
        return None
    function = data[1]
    answers = function >= RESPONSE
    if answers and len(data) < 4:
        return None
    blocks, rest = _blocks(data[4:] if answers else data[2:], function)
    return Fragment(data[0] & 0x0F, bool(data[0] & 0x80), function, int.from_bytes(data[2:4], "big") if answers else 0, blocks, rest)


def _blocks(data: bytes, function: int) -> tuple[list[Block], int]:
    found: list[Block] = []
    at = 0
    while at + 3 <= len(data):
        group, variation, qualifier = data[at:at + 3]
        prefix, rest = {1: 1, 2: 2, 3: 4}.get(qualifier >> 4 & 7, 0), qualifier & 0x0F
        head = at + 3
        first = count = None
        if rest <= 5:
            width = 1 << rest % 3
            if head + 2 * width > len(data):
                break
            first = int.from_bytes(data[head:head + width], "little")
            count = int.from_bytes(data[head + width:head + 2 * width], "little") - first + 1
            head += 2 * width
            if count < 0:
                break
        elif rest in (7, 8, 9, 11):
            width = 1 if rest == 11 else 1 << rest - 7
            if head + width > len(data):
                break
            count = int.from_bytes(data[head:head + width], "little")
            head += width
        elif rest != 6:
            break
        objects: list[tuple[Optional[int], bytes]] = []
        if rest == 11:  # each object says how long it is
            width = {4: 1, 5: 2, 6: 4}.get(qualifier >> 4 & 7, 0)
            for _number in range(count or 0):
                size = int.from_bytes(data[head:head + width], "little")
                if not width or head + width + size > len(data):
                    return found, len(data) - at
                objects.append((None, data[head + width:head + width + size]))
                head += width + size
        elif count and (function in _WITH_DATA or group == CLOCK):
            bits = _PACKED.get((group, variation))
            if bits:
                size = (count * bits + 7) // 8
                if head + size > len(data):
                    break
                packed = int.from_bytes(data[head:head + size], "little")
                objects = [((first or 0) + n, bytes((packed >> n * bits & (1 << bits) - 1,))) for n in range(count)]
                head += size
            else:
                layout = _LAYOUTS.get((group, variation))
                fixed = variation if group in (110, 111, 112, 113) else struct.calcsize(layout) if layout else 0
                for number in range(count):
                    index = int.from_bytes(data[head:head + prefix], "little") if prefix else None if first is None else first + number
                    size = fixed
                    if group == ATTRIBUTES and head + prefix + 2 <= len(data):  # its type, its length, the value
                        size = 2 + data[head + prefix + 1]
                    if not size or head + prefix + size > len(data):
                        return found, len(data) - at
                    objects.append((index, data[head + prefix:head + prefix + size]))
                    head += prefix + size
        found.append(Block(group, variation, count, first, objects))
        at = head
    return found, len(data) - at


def value(group: int, variation: int, data: bytes) -> Any:
    """What an object says: a number, True or False; None when it is no value."""
    if (group, variation) in _PACKED:
        return _TWO_BITS[data[0] & 3] if group == 3 else bool(data[0])
    if group in _BITS:
        return bool(data[0] & 0x80)
    if group in (3, 4):
        return _TWO_BITS[data[0] >> 6]
    layout = _LAYOUTS.get((group, variation))
    if layout is None or not 20 <= group <= 43 or len(data) != struct.calcsize(layout):
        return None
    fields = struct.unpack(layout, data)
    return fields[0] if group in (34, SETPOINT) else fields[-1]


def output_text(data: bytes) -> str:
    """What a control relay output block orders."""
    code, count, on, off, _status = struct.unpack("<BBIIB", data)
    order = {0: "no operation", 1: "pulse on", 2: "pulse off", 3: "latch on", 4: "latch off"}.get(code & 15, f"operation {code & 15}")
    words = [order] + ({1: ["close"], 2: ["trip"]}.get(code >> 6) or []) + (["cancel the queue"] if code & 0x20 else [])
    if code & 15 in (1, 2):
        words.append(f"{on:,} ms" + (f" on, {off:,} ms off" if count > 1 else ""))
    if count > 1:
        words.append(f"{count} times")
    return ", ".join(words)


def attribute_text(data: bytes) -> str:
    """The text of a device attribute ("" when it is a number)."""
    kind, size = data[0], data[1]
    return "".join(chr(byte) for byte in data[2:2 + size] if 32 <= byte < 127).strip() if kind == 1 else ""
