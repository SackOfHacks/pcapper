"""HART-IP: what hosts asked field instruments and gateways for, and what
they answered."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Talk
from .utils import memoize_analysis, text_of

HART_PORT = 5094
HART_UDP_HANDOVER_PORT = 5095  # from where a server may answer over UDP

# Commands that all devices or most of them share; names after TS20183 and
# CISA's HART-IP parser (icsnpp-hart-ip).
HART_COMMANDS = {
    0: "Read Unique Identifier", 1: "Read Primary Variable", 2: "Read Loop Current", 3: "Read Dynamic Variables", 6: "Write Polling Address",
    7: "Read Loop Configuration", 8: "Read Dynamic Variable Classifications", 9: "Read Device Variable", 11: "Read Unique Identifier of Tag",
    12: "Read Message", 13: "Read Tag", 14: "Read Primary Variable Transducer Information", 15: "Read Device Information",
    16: "Read Final Assembly Number", 17: "Write Message", 18: "Write Tag, Descriptor, Date", 19: "Write Final Assembly Number",
    20: "Read Long Tag", 21: "Read Unique Identifier of Long Tag", 22: "Write Long Tag", 33: "Read Device Variables",
    34: "Write Primary Variable Damping", 35: "Write Primary Variable Range", 36: "Set Primary Variable Upper Range",
    37: "Set Primary Variable Lower Range", 38: "Reset Configuration Changed Flag", 39: "EEPROM Control", 40: "Enter/Exit Fixed Current Mode",
    41: "Perform Self-Test", 42: "Perform Device Reset", 43: "Set Primary Variable Zero", 44: "Write Primary Variable Units",
    45: "Trim Loop Current Zero", 46: "Trim Loop Current Gain", 47: "Write Primary Variable Transfer Function", 48: "Read Additional Device Status",
    49: "Write Primary Variable Transducer Serial Number", 50: "Read Dynamic Variable Assignments", 51: "Write Dynamic Variable Assignments",
    52: "Set Device Variable Zero", 53: "Write Device Variable Units", 54: "Read Device Variable Information", 55: "Write Device Variable Damping",
    56: "Write Device Variable Transducer Serial Number", 57: "Read Unit Tag, Descriptor, Date", 58: "Write Unit Tag, Descriptor, Date",
    59: "Write Number of Response Preambles", 60: "Read Analog Channel", 61: "Read Dynamic Variables and Analog Channel", 62: "Read Analog Channels",
    63: "Read Analog Channel Information", 64: "Write Analog Channel Damping", 65: "Write Analog Channel Range",
    66: "Enter/Exit Fixed Analog Channel Mode", 67: "Trim Analog Channel Zero", 68: "Trim Analog Channel Gain",
    69: "Write Analog Channel Transfer Function", 70: "Read Analog Channel Endpoint Values", 71: "Lock Device", 72: "Squawk", 73: "Find Device",
    74: "Read I/O System Capabilities", 75: "Poll Sub-Device", 76: "Read Lock Device State", 77: "Send Command to Sub-Device",
    78: "Read Aggregated Commands", 79: "Write Device Variable", 80: "Read Device Variable Trim Points",
    81: "Read Device Variable Trim Guidelines", 82: "Write Device Variable Trim Point", 83: "Reset Device Variable Trim",
    84: "Read Sub-Device Identity", 85: "Read I/O Channel Statistics", 86: "Read Sub-Device Statistics", 87: "Write I/O System Master Mode",
    88: "Write I/O System Retry Count", 89: "Set Real-Time Clock",
}
_SERVICES = {0: "Session Initiate", 1: "Session Close", 2: "Keep Alive", 5: "Read Audit Log"}
_IDENTITY = frozenset({0, 11, 21, 73, 75})  # answered with who the device is
_TO_SUB_DEVICE, _EXTENDED = 77, 31  # another command inside; the number in the first two data bytes
_WRITTEN = Act("MEDIUM", "Settings written over HART-IP", "Settings written", "T0836")
_RELEASED = Act("LOW", "Forced values released over HART-IP", "Forced value released")
# What the commands other than reads and ordinary writes do to a device.
_ACTS = {
    38: Act("LOW", "Configuration-changed flag reset", "Changed flag reset"), 41: Act("LOW", "Self-test started over HART-IP", "Self-test started"),
    40: Act("HIGH", "Loop current forced over HART-IP", "Loop current forced", "T0831"),
    66: Act("HIGH", "Analog channel forced over HART-IP", "Channel forced", "T0831"),
    79: Act("HIGH", "Device variable forced over HART-IP", "Variable forced", "T0831"),
    42: Act("HIGH", "Device restarted over HART-IP", "Device restarted", "T0816"), 71: Act("LOW", "Device locked for others over HART-IP", "Device locked"),
    89: Act("LOW", "Clock set over HART-IP", "Clock set"),
}
_SESSION = frozenset({72, _TO_SUB_DEVICE})  # "Squawk" makes a device show itself
# Data of the commands that write numbers, and how to say what was written.
_WRITES = {
    6: (">B", "polling address: {}"), 34: (">f", "damping: {:g}"), 35: (">xff", "range: {1:g} to {0:g}"), 45: (">f", "zero trim: {:g} mA"),
    46: (">f", "gain trim: {:g} mA"), 52: (">B", "zero of variable {}"), 53: (">B", "units of variable {}"),
    55: (">Bf", "damping of variable {}: {:g}"), 64: (">Bf", "damping of channel {}: {:g}"), 65: (">Bxff", "range of channel {0}: {2:g} to {1:g}"),
    66: (">Bxf", "channel {}: {:g}"), 67: (">Bxf", "zero trim of channel {}: {:g}"), 68: (">Bxf", "gain trim of channel {}: {:g}"),
    82: (">Bxxf", "trim of variable {}: {:g}"), 83: (">B", "trim of variable {}: reset"),
}
_LOCKS = {0: "unlocked", 1: "temporary", 2: "permanent", 3: "for every host"}
_NOT_IMPLEMENTED = "command not implemented"
# Response codes, after the manual of Martel's LC-110 communicator. Those from
# 128 up say what was wrong with the request on the wire.
_REFUSALS = {
    2: "invalid selection", 3: "value too large", 4: "value too small", 5: "message too short", 6: "device-specific error", 7: "write protected",
    9: "too high, or wrong mode", 10: "too low", 11: "upper range too high, or no loop current", 12: "upper range too low",
    13: "range out of limits", 14: "span too small", 16: "access restricted", 18: "invalid units", 29: "invalid span", 32: "busy",
    64: _NOT_IMPLEMENTED, 130: "buffer overflow on the wire", 136: "wrong checksum on the wire", 144: "framing error on the wire",
    160: "overrun on the wire", 192: "parity error on the wire",
}
_ACCEPTED = frozenset({0, 8, 30})  # 8: set to the nearest possible value
# What the server itself says in the header of an answer.
_SERVER_REFUSALS = {
    2: "invalid selection", 5: "message too short", 6: "device-specific error", 9: "security not initialized", 15: "all sessions in use",
    16: "access restricted",
}
_MAKERS = {
    0x11: "Endress+Hauser", 0x17: "Honeywell", 0x1A: "ABB", 0x1F: "Micro Motion", 0x26: "Rosemount", 0x2A: "Siemens", 0x37: "Yokogawa",
    0x40: "Measurement Technology", 0x60: "Baumer", 0xA6: "Fluid Components",
}
_PROFILES = {
    1: "process device", 2: "discrete device", 3: "hybrid device", 4: "I/O system", 14: "discrete adapter", 65: "HART-IP process device",
    66: "HART-IP discrete device", 67: "HART-IP hybrid device", 68: "HART-IP I/O system", 129: "WirelessHART process device",
    130: "WirelessHART discrete device", 131: "WirelessHART hybrid device", 132: "WirelessHART gateway", 140: "WirelessHART access point",
    141: "WirelessHART process adapter", 142: "WirelessHART discrete adapter", 144: "handheld maintenance tool",
}


class _Command(NamedTuple):
    number: int
    data: bytes
    refusal: str = ""  # of an answer
    device: str = ""  # its long address or that of the instrument behind it


def _size(data: bytes) -> Optional[int]:
    """Version, message type, message ID, status, sequence, length."""
    if data[0] not in (1, 2) or len(data) > 1 and data[1] & 0x0F not in (0, 1, 2, 3, 15) or len(data) > 2 and data[2] > 5:
        return 0
    if len(data) < 8:
        return None
    size = int.from_bytes(data[6:8], "big")
    return size if size >= 8 else 0


def _refusal(code: int, reads: bool) -> str:
    if code in _ACCEPTED or code == 14 and reads:  # a warning about what was read
        return ""
    return _REFUSALS.get(code, f"response code {code}")


def _said(number: int, content: bytes, answers: bool, status: int, device: str = "") -> _Command:
    """A command from its content; an answer opens with the response code and
    ``status`` bytes about the device."""
    refusal = ""
    if answers:
        refusal, content = _refusal(content[0], number not in _ACTS and not _writes(number)) if content else "", content[1 + status:]
    if number == _EXTENDED and len(content) >= 2:
        number, content = int.from_bytes(content[:2], "big"), content[2:]
    return _Command(number, content, refusal, device)


def _frame(data: bytes, exact: bool = False) -> Optional[_Command]:
    """A command as on the instruments' own wire: delimiter, address, expansion
    bytes, command, byte count, data, checksum."""
    kind = data[0] & 0x07 if data else 0
    at = 1 + (5 if data and data[0] & 0x80 else 1) + (data[0] >> 5 & 3 if data else 0)
    if kind not in (1, 2, 6) or len(data) < at + 2:
        return None
    end = at + 2 + data[at + 1]
    if len(data) < end or exact and len(data) > end + 1:
        return None
    return _said(data[at], data[at + 2:end], kind != 2, 1, data[1:6].hex() if data[0] & 0x80 else "")


def _commands(what: int, body: bytes, answers: bool) -> Optional[list[_Command]]:
    """The commands of a message; None when it is not what its header says."""
    if what == 3:
        command = _frame(body)
        return None if command is None else [command]
    found = []
    if what == 4:  # two bytes of status, then several commands
        at = 2
        while at + 3 <= len(body):
            end = at + 3 + body[at + 2]
            if end > len(body):
                return None
            found.append(_said(int.from_bytes(body[at:at + 2], "big"), body[at + 3:end], answers, 0))
            at = end
    return found


def _passed_on(command: _Command) -> Optional[_Command]:
    """The command for an instrument behind the device: a whole frame that
    ends where the data ends."""
    if command.number != _TO_SUB_DEVICE:
        return None
    return next((inner for inner in (_frame(command.data[at:], exact=True) for at in range(5)) if inner), None)


def _writes(number: int) -> bool:
    return HART_COMMANDS.get(number, "").startswith(("Write ", "Set ", "Trim ", "Reset ", "EEPROM "))


def _name(number: int) -> str:
    return HART_COMMANDS.get(number) or (f"Device-specific command {number}" if 128 <= number <= 253 else f"Command {number}")


def _packed(data: bytes) -> str:
    """HART's packed text: four characters in three bytes."""
    bits = int.from_bytes(data, "big")
    codes = [bits >> shift & 0x3F for shift in range(len(data) * 8 - 6, -1, -6)]
    return "".join(chr(code if code & 0x20 else code | 0x40) for code in codes).strip(" @?")


def _text(data: bytes) -> str:
    return text_of(data[:32].split(b"\0")[0]).strip()


def _change(command: _Command) -> tuple[Optional[Act], str]:
    """What a request does to a device, and to what."""
    number, data = command.number, command.data
    act = _ACTS.get(number) or (_WRITTEN if _writes(number) else None)
    if act is None:
        return None, ""
    form, words = _WRITES.get(number, ("", ""))
    if form and len(data) >= struct.calcsize(form):
        return act, words.format(*struct.unpack_from(form, data))
    if number == 40 and len(data) >= 4:
        level = struct.unpack_from(">f", data)[0]
        return (act, f"loop current: {level:g} mA") if level else (_RELEASED, "loop current")
    if number == 79 and len(data) >= 7:
        variable, fixed, value = struct.unpack_from(">BBxf", data)
        return (act, f"variable {variable}: {value:g}") if fixed else (_RELEASED, f"variable {variable}")
    if number == 71 and data:
        return (act, _LOCKS.get(data[0], "")) if data[0] else (Act("", "", "Device unlocked"), "")
    if number in (17, 18, 22):
        text = _text(data) if number == 22 else _packed(data[:24 if number == 17 else 6])
        return act, ("message: " if number == 17 else "tag: ") + repr(text)
    if number == 39 and data:
        return act, "settings restored" if data[0] else "settings saved"
    return act, HART_COMMANDS[number].partition(" ")[2] if act is _WRITTEN else ""


class _Reader(Exchanges):
    size = staticmethod(_size)
    home = frozenset({HART_PORT, HART_UDP_HANDOVER_PORT})
    tls = True  # HART-IP version 2
    protocol, unknown = "HART-IP", frozenset({_NOT_IMPLEMENTED})

    def __init__(self) -> None:
        super().__init__()
        self.devices: dict[tuple[str, str], dict[str, str]] = {}  # what each said about itself
        self.told: dict[tuple[str, str], tuple[str, Any]] = {}

    def role(self, payload: bytes) -> Optional[bool]:
        return payload[1] & 0x0F == 0 if len(payload) >= 8 and _size(payload) else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        kind, what, status, number = raw[1] & 0x0F, raw[2], raw[3], int.from_bytes(raw[4:6], "big")
        talk = talk._replace(port=HART_PORT)  # whichever of the two the server speaks from
        refusal = _SERVER_REFUSALS.get(status, "") if kind else ""
        if kind in (3, 15):
            for one in [one for one in self.open_numbers(talk) if one[:2] == (number, what)] if what == 4 else [(number, what, 0)]:
                self.answered(talk, one, refusal or "refused by the server")
            return ["Refusal"]
        commands = _commands(what, raw[8:], kind != 0)
        if commands is None:
            return ["Damaged message"]
        if what in _SERVICES:
            if kind == 0:
                self.asked(talk, (number, what, 0), _SERVICES[what], "read" if what == 5 else "setup", origin)
            else:
                self.answered(talk, (number, what, 0), refusal)
            return [_SERVICES[what] + (" (answer)" if kind else "")]
        names = []
        for index, command in enumerate(commands):
            inner = _passed_on(command)
            name = _name(command.number) + (f": {_name(inner.number)}" if inner else "")
            if kind == 0:
                self._ask(talk, (number, what, index), name, command, inner, origin)
            else:
                if kind == 1:
                    self.answered(talk, (number, what, index), refusal or command.refusal or (inner.refusal if inner else ""))
                self._learn(talk, inner or command, origin)
            names.append(name + ("", " (answer)", " (published)")[kind])
        return names

    def _ask(self, talk: Talk, number: Any, name: str, command: _Command, inner: Optional[_Command], origin: Any) -> None:
        about = inner or command
        act, detail = _change(about)
        if inner and act and inner.device:
            detail = f"sub-device {inner.device[4:]}, {detail}".removesuffix(", ")
        kind = "read"
        if act is not None:
            kind = "control" if act.severity == "HIGH" else "write" if act is _WRITTEN else "setup"
        elif about.number not in HART_COMMANDS:
            kind = "other"
        elif about.number in _SESSION:
            kind = "setup"
        self.asked(talk, number, name, kind, origin, act, detail)

    def _learn(self, talk: Talk, command: _Command, origin: Any) -> None:
        """What an answer says about the device: identity (command 0 and its
        like), tag (13, 20)."""
        data, found = command.data, {}
        if command.refusal:
            return
        if command.number in _IDENTITY and len(data) >= 12 and data[0] == 0xFE:
            found = {"id": data[9:12].hex(), "type": f"type 0x{data[1:3].hex().upper()} revision {data[5]}", "hart": f"HART {data[4]}"}
            maker = int.from_bytes(data[15 + 2:19], "big") if len(data) >= 22 else data[1]
            found["maker"] = _MAKERS.get(maker, f"manufacturer {maker}")
            if len(data) >= 22:
                found["profile"] = _PROFILES.get(data[21], "")
        elif command.number == 13:
            found = {"tag": _packed(data[:6])}
        elif command.number == 20:
            found = {"tag": _text(data)}
        if any(found.values()):
            key = (talk.server, found.get("id") or command.device[4:])
            self.devices.setdefault(key, {}).update({name: text for name, text in found.items() if text})
            self.told.setdefault(key, (talk.client, origin))

    def tell(self) -> None:
        super().tell()
        for (server, ident), said in self.devices.items():
            what = " ".join(filter(None, (said.get("maker"), said.get("profile") or ("device" if "maker" in said else ""))))
            text = ", ".join(filter(None, (what, said.get("type"), said.get("hart"), f"ID {ident}" if ident else "")))
            client, origin = self.told[server, ident]
            self.artifact("device", ": ".join(filter(None, (said.get("tag"), text))), server, client, origin)


@memoize_analysis
def analyze_hart(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="hart", path=path, protocol_name="HART-IP", tcp_ports={HART_PORT}, udp_ports={HART_PORT, HART_UDP_HANDOVER_PORT},
        reader=_Reader(), show_status=show_status)
