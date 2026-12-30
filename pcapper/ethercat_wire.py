"""EtherCAT on the wire.

* A frame (EtherType 0x88A4) holds datagrams. Each names a command, an address
  and a length, and ends with the working counter, which every slave raises
  that carried the command out. The frame runs through all slaves and back to
  the master: what a slave answers stands in the very same frame, later on.
* The addresses below 0x1000 are the registers of a slave. Above lie the
  process data and two mailboxes, one for each direction. Longer messages go
  through these: CoE (objects as in CANopen), FoE (files), SoE (parameters of
  drives), EoE (Ethernet frames), AoE (ADS) and VoE (a vendor's own).

The registers are named after Beckhoff's register description of its slave
controllers, the codes after SOEM's ec_print.c and SOES's esc.h, the layouts
after these and Wireshark's dissector.
"""

from __future__ import annotations

from bisect import bisect_right
from typing import Mapping, NamedTuple, Optional

from .utils import text_of

ETHERTYPE = 0x88A4
FRAME_KINDS = {1: "Datagrams", 2: "ADS", 3: "Raw I/O", 4: "Network variables", 5: "Mailbox gateway"}
DATAGRAMS, GATEWAY = 1, 5

COMMANDS = ("NOP", "APRD", "APWR", "APRW", "FPRD", "FPWR", "FPRW", "BRD", "BWR", "BRW", "LRD", "LWR", "LRW", "ARMW", "FRMW")
NOP, APRD, APWR, APRW, FPRD, FPWR, FPRW, BRD, BWR, BRW, LRD, LWR, LRW, ARMW, FRMW = range(15)
MOVING = frozenset({APRD, APWR, APRW, BRD, BWR, BRW, ARMW})  # every slave that they pass adds one to the position in them
EVERYONE = frozenset({BRD, BWR, BRW})
LOGICAL = frozenset({LRD, LWR, LRW})
READS = frozenset({APRD, APRW, FPRD, FPRW, BRD, BRW, ARMW, FRMW})
WRITES = frozenset({APWR, APRW, FPWR, FPRW, BWR, BRW})

STATION, RESET, PORTS, STATE_CONTROL, STATE, STATE_CODE = 0x0010, 0x0040, 0x0101, 0x0120, 0x0130, 0x0134
EEPROM_CONFIG, EEPROM_CONTROL, EEPROM_ADDRESS, EEPROM_DATA, EEPROM_END = 0x0500, 0x0502, 0x0504, 0x0508, 0x0510
SYNC_MANAGERS, MEMORY = 0x0800, 0x1000
_SECTIONS = (
    (0x0000, "slave information"), (0x0010, "station address"), (0x0020, "write protection"), (0x0040, "reset"), (0x0100, "DL control"),
    (0x0110, "DL status"), (0x0120, "AL control"), (0x0130, "AL status"), (0x0138, "LED override"), (0x0140, "PDI configuration"),
    (0x0200, "interrupts"), (0x0300, "error counters"), (0x0400, "watchdogs"), (0x0500, "EEPROM"), (0x0510, "PHY management"), (0x0600, "FMMU"),
    (0x0800, "SyncManager"), (0x0900, "clocks"), (0x0E00, "ESC registers"), (0x0F00, "process data"), (0x0F80, "user RAM"), (0x1000, "process data"),
)
_STARTS = [start for start, _name in _SECTIONS]

INIT, PREOP, BOOTSTRAP, SAFEOP, OP = 1, 2, 3, 4, 8
STATES = {INIT: "INIT", PREOP: "PREOP", BOOTSTRAP: "BOOTSTRAP", SAFEOP: "SAFEOP", OP: "OP"}
STATE_CODES = {
    0x0001: "unspecified error", 0x0002: "no memory", 0x0003: "invalid device setup", 0x0004: "invalid revision",
    0x0006: "EEPROM does not match the firmware", 0x0007: "firmware update failed, the old one still runs", 0x000E: "license error",
    0x0011: "invalid state change", 0x0012: "unknown state", 0x0013: "no BOOTSTRAP state", 0x0014: "no valid firmware",
    0x0015: "invalid mailbox configuration", 0x0016: "invalid mailbox configuration", 0x0017: "invalid SyncManager configuration",
    0x0018: "no valid inputs", 0x0019: "no valid outputs", 0x001A: "synchronization error", 0x001B: "SyncManager watchdog",
    0x001C: "invalid SyncManager types", 0x001D: "invalid output configuration", 0x001E: "invalid input configuration",
    0x001F: "invalid watchdog configuration", 0x0020: "needs a cold start", 0x0021: "needs INIT", 0x0022: "needs PREOP", 0x0023: "needs SAFEOP",
    0x0024: "invalid input mapping", 0x0025: "invalid output mapping", 0x0026: "inconsistent settings", 0x0027: "free run not supported",
    0x0028: "synchronization not supported", 0x0029: "free run needs three buffers", 0x002A: "background watchdog",
    0x002B: "no valid inputs and outputs", 0x002C: "fatal synchronization error", 0x002D: "no synchronization",
    0x002E: "invalid input FMMU configuration", 0x0030: "invalid SYNC configuration", 0x0031: "invalid latch configuration", 0x0032: "PLL error",
    0x0033: "synchronization I/O error", 0x0034: "synchronization timeout", 0x0035: "invalid synchronization cycle time",
    0x0036: "invalid SYNC0 cycle time", 0x0037: "invalid SYNC1 cycle time", 0x0041: "AoE mailbox error", 0x0042: "EoE mailbox error",
    0x0043: "CoE mailbox error", 0x0044: "FoE mailbox error", 0x0045: "SoE mailbox error", 0x004F: "VoE mailbox error",
    0x0050: "no access to the EEPROM", 0x0051: "EEPROM error", 0x0052: "external hardware not ready", 0x0060: "restarted by itself",
    0x0061: "device identification changed", 0x0070: "modules differ from those expected", 0x0080: "supply voltage too low",
    0x0081: "supply voltage too high", 0x0082: "temperature too low", 0x0083: "temperature too high", 0x00F0: "application controller available",
}

# What the types of a mailbox message carry.
ERROR, AOE, EOE, COE, FOE, SOE, VOE = 0, 1, 2, 3, 4, 5, 15
PROTOCOLS = {AOE: "AoE", EOE: "EoE", COE: "CoE", FOE: "FoE", SOE: "SoE", VOE: "VoE"}
MAILBOX_ERRORS = {
    1: "malformed mailbox header", 2: "protocol not supported", 3: "wrong channel", 4: "service not supported", 5: "invalid mailbox header",
    6: "message too short", 7: "out of memory", 8: "inconsistent length",
}
OBJECTS = {
    0x1000: "device type", 0x1008: "device name", 0x1009: "hardware version", 0x100A: "software version", 0x1010: "store parameters",
    0x1011: "restore defaults", 0x1018: "identity", 0x1C00: "SyncManager types", 0x1C12: "RxPDO assignment", 0x1C13: "TxPDO assignment",
}
RESTORE, LOAD = 0x1011, b"load"
SDO_ABORTS = {
    0x05030000: "toggle bit not changed", 0x05040000: "timeout", 0x05040001: "unknown command", 0x05040002: "invalid block size",
    0x05040003: "invalid sequence number", 0x05040004: "CRC error", 0x05040005: "out of memory",
    0x06010000: "access not supported", 0x06010001: "write only", 0x06010002: "read only", 0x06010003: "subindex 0 must be 0 to write",
    0x06010004: "no complete access", 0x06010005: "longer than the mailbox", 0x06010006: "mapped to an RxPDO", 0x06020000: "no such object",
    0x06040041: "cannot be mapped to a PDO", 0x06040042: "more than a PDO holds", 0x06040043: "incompatible parameter",
    0x06040047: "incompatible inside the device", 0x06060000: "hardware error", 0x06070010: "wrong length", 0x06070012: "too long",
    0x06070013: "too short", 0x06090011: "no such subindex", 0x06090030: "value out of range", 0x06090031: "value too high",
    0x06090032: "value too low", 0x06090033: "modules differ from those expected", 0x06090036: "maximum below the minimum",
    0x060A0023: "resource not available", 0x08000000: "general error", 0x08000020: "cannot be stored",
    0x08000021: "cannot be stored under local control", 0x08000022: "not in this state", 0x08000023: "no object dictionary",
    0x08000024: "no data available",
}
FOE_ERRORS = {  # as sent by most, with 0x8000 added to them
    1: "not found", 2: "access denied", 3: "disk full", 4: "illegal operation", 5: "wrong packet number", 6: "exists already", 7: "no such user",
    8: "only in BOOTSTRAP", 9: "not in BOOTSTRAP", 10: "no rights", 11: "program error", 12: "wrong checksum",
}
SOE_ERRORS = {
    0x1001: "no such parameter", 0x1009: "invalid access", 0x2001: "no name", 0x2002: "name too short", 0x2003: "name too long",
    0x2004: "name is read only", 0x2005: "name is write-protected now", 0x3002: "attribute too short", 0x3003: "attribute too long",
    0x3004: "attribute is read only", 0x3005: "attribute is write-protected now", 0x4001: "no unit", 0x4002: "unit too short", 0x4003: "unit too long",
    0x4004: "unit is read only", 0x4005: "unit is write-protected now", 0x5001: "no minimum", 0x5002: "minimum too short", 0x5003: "minimum too long",
    0x5004: "minimum is read only", 0x5005: "minimum is write-protected now", 0x6001: "no maximum", 0x6002: "maximum too short",
    0x6003: "maximum too long", 0x6004: "maximum is read only", 0x6005: "maximum is write-protected now", 0x7002: "too short", 0x7003: "too long",
    0x7004: "read only", 0x7005: "write-protected in this state", 0x7006: "value too low", 0x7007: "value too high", 0x7008: "invalid value",
    0x7009: "protected by a password", 0x700A: "configured cyclically", 0x700B: "invalid indirect address", 0x700C: "write-protected by other settings",
    0x7010: "command already active", 0x7011: "command cannot be interrupted", 0x7012: "command not possible in this state",
    0x7013: "command not possible, wrong parameters", 0x7014: "no data", 0x8001: "no default value", 0x8002: "default value too long",
    0x8004: "default value is read only", 0x800A: "invalid drive or element",
}
EOE_RESULTS = {1: "unspecified error", 2: "frame type not supported", 0x201: "no IP support", 0x202: "no DHCP support", 0x401: "no filter support"}


def _word(data: bytes, at: int, size: int = 2) -> int:
    return int.from_bytes(data[at:at + size], "little")


def code_text(table: Mapping[int, str], code: int, what: str = "error") -> str:
    """The words for a code, or its number."""
    return table.get(code) or f"{what} 0x{code:04X}"


# ---- frames ----


class Datagram(NamedTuple):
    command: int
    index: int
    position: int  # which slave: its place in the ring, or its station address
    offset: int
    data: bytes
    counter: int  # the working counter

    @property
    def logical(self) -> int:
        """The address in the process image, of LRD, LWR and LRW."""
        return self.offset << 16 | self.position

    @property
    def name(self) -> str:
        what = "" if self.command == NOP else " process data" if self.command in LOGICAL else f" {section(self.offset)}"
        return COMMANDS[self.command] + what

    def part(self, register: int, size: int = 1) -> bytes:
        """What it holds for a register; b"" when not all of that."""
        at = register - self.offset
        found = self.data[at:at + size] if at >= 0 else b""
        return found if len(found) == size else b""


def section(offset: int) -> str:
    """What stands at an address of a slave."""
    return _SECTIONS[bisect_right(_STARTS, offset) - 1][1]


def read_frame(data: bytes) -> tuple[int, list[Datagram], bool]:
    """The kind of a frame (0: this is none), its datagrams, and whether they
    are all there. What stands behind the last one is padding."""
    head = _word(data, 0)
    kind, end, at = head >> 12, 2 + (head & 0x7FF), 2
    if len(data) < 2 or kind not in FRAME_KINDS or end == 2:
        return 0, [], False
    found: list[Datagram] = []
    more = kind == DATAGRAMS
    while more:
        size = _word(data, at + 6)
        last = at + 12 + (size & 0x7FF)
        if last > len(data):
            return (kind if found or end > len(data) else 0), found, False
        if data[at] >= len(COMMANDS) or last > end:
            return (kind if found else 0), found, False
        found.append(Datagram(data[at], data[at + 1], _word(data, at + 2), _word(data, at + 4), data[at + 10:last - 2], _word(data, last - 2)))
        at, more = last, bool(size & 0x8000)
    return kind, found, True


# ---- the EEPROM ----

EEPROM_READ, EEPROM_WRITE = 1, 2  # in bits 8 to 10 of its control register
_VENDOR, _PRODUCT, _REVISION, _SERIAL, _MAILBOX_PROTOCOLS, _CATEGORIES, _STRINGS = 0x08, 0x0A, 0x0C, 0x0E, 0x1C, 0x40, 10


def eeprom_facts(words: Mapping[int, int]) -> dict[str, str]:
    """What the words of a slave's EEPROM say, as far as they were read."""
    facts = {}
    for what, at in (("vendor", _VENDOR), ("product", _PRODUCT), ("revision", _REVISION), ("serial", _SERIAL)):
        if at in words and at + 1 in words:
            facts[what] = number_text(what, words[at] | words[at + 1] << 16)
    if words.get(_MAILBOX_PROTOCOLS):
        facts["protocols"] = ", ".join(name for bit, name in enumerate(("AoE", "EoE", "CoE", "FoE", "SoE", "VoE")) if words[_MAILBOX_PROTOCOLS] >> bit & 1)
    at = _CATEGORIES
    while words.get(at, 0xFFFF) != 0xFFFF and at + 1 in words:
        if words[at] == _STRINGS:  # their number, then each with its length; the first one names the slave
            body = bytearray()
            for place in range(at + 2, at + 2 + min(words[at + 1], 130)):
                if place not in words:
                    break
                body += words[place].to_bytes(2, "little")
            if len(body) > 2 and len(body) >= 2 + body[1]:
                facts["name"] = text_of(bytes(body[2:2 + body[1]])).strip("\0 ")
            break
        at += 2 + words[at + 1]
    series = _SERIES.get(words.get(_PRODUCT, 0))
    if series and words.get(_PRODUCT + 1) and not facts.get("name") and facts.get("vendor") == VENDORS[_BECKHOFF]:
        facts["name"] = f"{series}{words[_PRODUCT + 1]}"
    return {what: text for what, text in facts.items() if text}


def number_text(what: str, number: int) -> str:
    """A number that identifies a slave; "" for none."""
    if not number:
        return ""
    return VENDORS.get(number, f"0x{number:08X}") if what == "vendor" else str(number) if what == "serial" else f"0x{number:08X}"


_BECKHOFF = 2
VENDORS = {_BECKHOFF: "Beckhoff"}
_SERIES = {0x3052: "EL", 0x2C52: "EK"}  # the lower half of Beckhoff's product codes; the upper one is the terminal's number


# ---- mailboxes ----


class Mail(NamedTuple):
    kind: int
    counter: int
    unsupported: bool  # so the slave says of the protocol
    data: bytes


def mail_size(data: bytes) -> int:
    """How long the message is that a mailbox holds, 0 when that can't be."""
    size = 6 + _word(data, 0)
    return size if len(data) >= 2 and 8 <= size <= 1486 else 0


def read_mail(data: bytes) -> Optional[Mail]:
    """The message that a mailbox holds; behind it may stand what an earlier
    one left there."""
    size = mail_size(data)
    if not size or len(data) < size or data[5] & 0x0F not in (ERROR, *PROTOCOLS):
        return None
    return Mail(data[5] & 0x0F, data[5] >> 4 & 7, bool(data[5] & 0x80), data[6:size])


def is_sound(mail: Mail) -> bool:
    """Whether the message makes sense, for memory that nobody said to be a
    mailbox."""
    data, head = mail.data, _word(mail.data, 0)
    if mail.kind == ERROR:
        return len(data) == 4 and head == 1
    if mail.kind == COE:
        return len(data) >= 6 and 1 <= head >> 12 <= 8 and not head & 0x0E00
    if mail.kind == FOE:
        return len(data) >= 6 and 1 <= data[0] <= 6 and not data[1]
    if mail.kind == SOE:
        return len(data) >= 4 and 1 <= data[0] & 7 <= 6
    if mail.kind == EOE:
        return len(data) >= 4 and head & 0x0F <= 9 and not head & 0xF800
    if mail.kind == AOE:
        return len(data) >= 32 and _word(data, 16) <= 9 and _word(data, 20, 4) == len(data) - 32
    return False


# CoE: the services of its header, and what an SDO message does.
EMERGENCY, REQUEST, RESPONSE, INFORMATION = 1, 2, 3, 8
_SERVICES = {4: "TxPDO", 5: "RxPDO", 6: "TxPDO remote request", 7: "RxPDO remote request"}
INFO_REQUESTS = {1: "List objects", 3: "Read object description", 5: "Read entry description"}


class Sdo(NamedTuple):
    """An access to an object, or a part of one that is longer than a
    mailbox."""

    what: str  # "write", "read", "abort"
    index: int
    sub: int
    first: bool = True  # else it goes on from an earlier message
    last: bool = True
    whole: bool = False  # all subindexes at once
    data: bytes = b""
    size: int = 0
    code: int = 0


def coe_service(data: bytes) -> int:
    return data[1] >> 4 if len(data) > 1 else 0


def coe_name(service: int) -> str:
    return _SERVICES.get(service, f"service {service}")


def read_sdo(data: bytes, answer: bool) -> Optional[Sdo]:
    """``data`` begins with the CoE header."""
    if len(data) < 6:
        return None
    command, index, sub, body = data[2], _word(data, 3), data[5], data[6:]
    what = command >> 5
    if what == 4:
        return Sdo("abort", index, sub, code=_word(body, 0, 4))
    if what == 0:  # a part of what is written, or of what was read
        part = data[3:]
        return Sdo("read" if answer else "write", 0, 0, False, bool(command & 1), data=part[:7 - (command >> 1 & 7)] if len(part) == 7 else part)
    if answer and what == 1 or not answer and what == 3:  # it was taken; the next one, please
        return Sdo("write" if answer else "read", 0, 0, False, False)
    carries = what == (2 if answer else 1)  # else it only says what to read, or what was written
    whole = bool(command & 0x10)
    if not carries:
        return Sdo("write" if answer else "read", index, sub, whole=whole) if what in (2, 3) else None
    if command & 2:  # the value itself, in the place of its length
        value = body[:4 - (command >> 2 & 3)] if command & 1 else body[:4]
        return Sdo("read" if answer else "write", index, sub, whole=whole, data=value, size=len(value))
    size = _word(body, 0, 4)
    return Sdo("read" if answer else "write", index, sub, last=len(body) - 4 >= size, whole=whole, data=body[4:4 + size], size=size)


def object_text(index: int, sub: int, whole: bool = False) -> str:
    """"0x1C12:01 (RxPDO assignment)"."""
    named = OBJECTS.get(index)
    return f"0x{index:04X}" + ("" if whole else f":{sub:02X}") + (f" ({named})" if named else "")


def value_text(data: bytes, whole: bool = False, size: int = 0) -> str:
    """A value whose type the message doesn't tell: "0x1600"; all subindexes
    of an object byte by byte, "01 00 00 16"."""
    size = max(size, len(data))
    if not data or size != len(data) or size > 8 or not whole and size not in (1, 2, 4, 8):
        return f"{size:,} byte{'' if size == 1 else 's'}" if size else ""
    return data.hex(" ").upper() if whole else "0x" + data[::-1].hex().upper()


ASSIGNMENTS = frozenset({0x1C12, 0x1C13})


def assignment_text(data: bytes) -> str:
    """The PDOs that a SyncManager is to carry, with their number in front:
    "0x1600 0x1601"."""
    return " ".join(f"0x{_word(data, at):04X}" for at in range(2, min(len(data) - 1, 2 + 2 * data[0]), 2)) or "none" if data else ""


class Emergency(NamedTuple):
    code: int
    register: int


def read_emergency(data: bytes) -> Optional[Emergency]:
    return Emergency(_word(data, 2), data[4]) if len(data) >= 5 else None


class Foe(NamedTuple):
    operation: int
    number: int  # of the packet, or an error's code
    data: bytes  # a name, content, or an error's text


FILE_READ, FILE_WRITE, FILE_DATA, FILE_ACK, FILE_ERROR, FILE_BUSY = 1, 2, 3, 4, 5, 6


def read_foe(data: bytes) -> Optional[Foe]:
    return Foe(data[0], _word(data, 2, 4), data[6:]) if len(data) >= 6 and 1 <= data[0] <= 6 else None


class Soe(NamedTuple):
    operation: int  # 1 read, 2 its answer, 3 write, 4 its answer, 5 notification, 6 emergency
    more: bool
    error: int
    drive: int
    elements: int
    parameter: int  # or how many parts follow
    data: bytes


def read_soe(data: bytes) -> Optional[Soe]:
    if len(data) < 4:
        return None
    head = data[0]
    return Soe(head & 7, bool(head & 8), _word(data, len(data) - 2) if head & 0x10 and len(data) >= 6 else -1 if head & 0x10 else 0, head >> 5, data[1],
               _word(data, 2), data[4:])


def parameter_text(number: int) -> str:
    """"S-0-0104", as drives name their parameters."""
    return f"{'P' if number & 0x8000 else 'S'}-{number >> 12 & 7}-{number & 0x0FFF:04d}"


class Eoe(NamedTuple):
    what: int
    last: bool
    result: int  # of a setting; for a part of an Ethernet frame, which one
    data: bytes


ETHERNET, SET_ADDRESS = 0, 2
EOE_SETTINGS = {3: "Set IP address (EoE)", 5: "Set address filter (EoE)", 7: "Get IP address (EoE)", 9: "Get address filter (EoE)"}  # by the answer's type


def read_eoe(data: bytes) -> Optional[Eoe]:
    return Eoe(data[0] & 0x0F, bool(data[1] & 1), _word(data, 2), data[4:]) if len(data) >= 4 else None


def address_text(data: bytes) -> str:
    """What an address setting gives a slave: "192.168.1.5/255.255.255.0,
    gateway 192.168.1.1"."""
    flags, sizes = data[0] if data else 0, (6, 4, 4, 4, 4, 32)
    packed = len(data) == 4 + sum(size for bit, size in enumerate(sizes) if flags >> bit & 1)
    at, values = 4, []
    for bit, size in enumerate(sizes):
        given = bool(flags >> bit & 1)
        values.append(data[at:at + size] if given else b"")
        at += size if given or not packed else 0
    _mac, address, mask, gateway, server, name = values
    dotted = [".".join(map(str, one[::-1])) for one in (address, mask, gateway, server)]
    text = "/".join(filter(None, dotted[:2]))
    return ", ".join(filter(None, (text, f"gateway {dotted[2]}" if dotted[2].strip("0.") else "", f"DNS {dotted[3]}" if dotted[3].strip("0.") else "",
                                   text_of(name.split(b"\0", 1)[0]))))
