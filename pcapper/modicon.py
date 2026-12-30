"""Schneider's Modicon controllers over UMAS, the protocol of Unity Pro and
EcoStruxure Control Expert: what the engineering station asked for, what the
controller answered, and what changed.

UMAS travels in function 90 of Modbus/TCP, on connections that may carry plain
Modbus too (:mod:`pcapper.modbus`). Schneider doesn't publish it: names and
layouts are those that Kaspersky's ICS CERT, the authors of plc4x and
lirasenlared.blogspot.com worked out, and where they give no layout only the
request itself is told.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .modbus_wire import EXCEPTIONS, UMAS, Span, frame_size
from .ot_acts import STARTED, STOPPED, Act, Exchanges, Identities, Talk, Tally
from .utils import memoize_analysis, plural, text_of

MODICON_PORT = 502

UMAS_FUNCTIONS = {
    0x01: "Open session", 0x02: "Read PLC identity", 0x03: "Read project information", 0x04: "Read PLC status",
    0x06: "Read memory card information", 0x0A: "Echo", 0x10: "Take reservation", 0x11: "Release reservation", 0x12: "Keep reservation",
    0x20: "Read memory block", 0x21: "Write memory block", 0x22: "Read variables", 0x23: "Write variables",
    0x24: "Read coils or registers", 0x25: "Write coils or registers", 0x26: "Read data dictionary",
    0x30: "Begin download", 0x31: "Download block", 0x32: "End download", 0x33: "Begin upload", 0x34: "Upload block", 0x35: "End upload",
    0x36: "Memory card program", 0x39: "Read Ethernet master data", 0x40: "Start PLC", 0x41: "Stop PLC", 0x50: "Monitor variables",
    0x58: "Diagnostic buffer", 0x70: "Read I/O object", 0x71: "Write I/O object", 0x73: "Read module status",
}
_SESSION = frozenset({0x01, 0x0A, 0x10, 0x11, 0x12})
_CONTROL = frozenset({0x30, 0x31, 0x32, 0x40, 0x41})
_WRITES = frozenset({0x21, 0x23, 0x25, 0x71})
_DONE, _FAILED = 0xFE, 0xFD  # in the place of the function, in answers

_WRITTEN = Act("MEDIUM", "Values written over UMAS", "Values written", "T0836")
_RESERVED = Act("", "", "Controller reserved")
_ACTS = {
    0x10: _RESERVED, 0x11: Act("", "", "Reservation released"), 0x23: _WRITTEN, 0x25: _WRITTEN, 0x40: STARTED, 0x41: STOPPED,
    0x21: Act("MEDIUM", "Memory written over UMAS", "Memory written", "T0836"),
    0x71: Act("HIGH", "Inputs or outputs written over UMAS", "I/O written", "T0835"),
}
# The program in the controller and the copy on its memory card (0x36, first byte).
_CARD: dict[int, tuple[str, str, Optional[Act]]] = {
    1: ("Copy program to card", "control", Act("MEDIUM", "Program copied to card over UMAS", "Program copied to card", "T0889")),
    2: ("Restore program from card", "control", Act("HIGH", "Program restored from card over UMAS", "Program restored from card", "T0889")),
    3: ("Compare program with card", "read", None),
    4: ("Delete program on card", "control", Act("HIGH", "Program on card deleted over UMAS", "Program on card deleted", "T0809")),
}
_DIAGNOSTICS: dict[int, tuple[str, str, Optional[Act]]] = {  # 0x58, first byte
    1: ("Open diagnostic buffer", "setup", None), 2: ("Close diagnostic buffer", "setup", None),
    3: ("Acknowledge diagnostic error", "control", Act("", "", "Diagnostic error acknowledged")), 7: ("Read diagnostic buffer", "read", None),
}
_BLOCKS = {0x2A: "system bits", 0x2B: "system words"}
_KINDS = {2: "coil", 3: "holding register"}  # of 0x24 and 0x25
_HELD_BY_OTHER = b"\x81\x80\x80\x51"  # the answer when another station holds the reservation


def _word(data: bytes, at: int, size: int = 2) -> int:
    return int.from_bytes(data[at:at + size], "little")


def _refusal(data: bytes) -> str:
    if data.startswith(_HELD_BY_OTHER):
        return "reserved by another station"
    return f"error 0x{data[:4].hex().upper()}" if data else "no reason given"


def _request(code: int, data: bytes) -> tuple[str, str, Optional[Act], str]:
    """What a request is called, its kind as in :class:`.ot_acts.OtOperation`,
    what it does to the controller, and the place and value it is about."""
    if code in (0x36, 0x58) and data[:1] and data[0] in (_CARD if code == 0x36 else _DIAGNOSTICS):
        return (*(_CARD if code == 0x36 else _DIAGNOSTICS)[data[0]], "")
    if code == 0x50 and len(data) <= 10:  # too short to name a variable: asks for those named before
        return "Read monitored variables", "read", None, ""
    kind = ("other" if code not in UMAS_FUNCTIONS or code in (0x36, 0x50) else "setup" if code in _SESSION else "control" if code in _CONTROL
            else "write" if code in _WRITES else "read")
    detail = ""
    if code == 0x10 and len(data) > 5:
        detail = f'by "{text_of(data[5:5 + data[4]]).strip()}"'
    elif code == 0x25 and len(data) > 9 and data[2] in _KINDS:
        values = data[9:]
        step = 2 if data[2] == 3 else 1
        shown = [f"0x{values[at:at + step].hex().upper()}" for at in range(0, min(len(values), 6 * step), step)]
        detail = f"{Span(_KINDS[data[2]], _word(data, 3, 4), _word(data, 7))}: {' '.join(shown)}{' …' if len(values) > 6 * step else ''}"
    elif code == 0x23 and len(data) >= 10:
        block = _word(data, 6)
        detail = f"{_BLOCKS.get(block, f'block 0x{block:02X}')} offset {_word(data, 8)}" + (f" and {data[4] - 1} more" if data[4] > 1 else "")
    elif code in (0x21, 0x71) and data:
        detail = plural(len(data), "byte")
    return UMAS_FUNCTIONS.get(code, f"Function 0x{code:02X}"), kind, _ACTS.get(code), detail


class _Transfer:
    """The program on its way into a controller or out of it: many requests,
    one act."""

    def __init__(self, talk: Talk, out: bool) -> None:
        self.talk, self.out = talk, out
        self.tally = Tally()
        self.blocks: dict[int, int] = {}  # sizes by number; the first one is asked for twice
        self.ended = False


class _Devices(Identities):
    order = ("model", "firmware", "project")


class _Reader(Exchanges):
    size = staticmethod(frame_size)
    protocol, unknown = "UMAS", frozenset({EXCEPTIONS[1]})

    def __init__(self) -> None:
        super().__init__()
        self.known = _Devices()
        self.projects: dict[str, str] = {}
        self.transfers: list[_Transfer] = []
        self.running: dict[tuple[Talk, bool], _Transfer] = {}

    def ours(self, data: bytes) -> bool:
        """A session key and a function stand behind the Modbus header.
        Without them function 90 is only a probe of the functions of Modbus."""
        return len(data) > 9 and data[7] == UMAS and data[9] > 0 and bool(frame_size(data))

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw[7] == UMAS | 0x80 and not asks:  # Modbus itself refuses
            reason = raw[8] if len(raw) > 8 else 0
            request = self.answered(talk, raw[:2], EXCEPTIONS.get(reason, f"exception {reason}"))
            return [f"{request.name} (answer)"] if request is not None else []
        if not self.ours(raw):
            return []  # plain Modbus
        number, code, data = raw[:2], raw[9], raw[10:]
        if asks:
            name, kind, act, detail = _request(code, data)
            self.asked(talk, number, name, kind, origin, act, detail, (code, data[:1], self._transfer(talk, code, data)))
            return [name]
        request = self.answered(talk, number, "" if code == _DONE else _refusal(data))
        if request is None:
            return ["Answer"]
        if code == _DONE:
            self._learn(talk, request.about, data, origin)
        return [f"{request.name} (answer)"]

    def _transfer(self, talk: Talk, code: int, data: bytes) -> Optional[_Transfer]:
        if not 0x30 <= code <= 0x35:
            return None
        out = code >= 0x33
        transfer = self.running.get((talk, out))
        if transfer is None or code in (0x30, 0x33):
            transfer = self.running[talk, out] = _Transfer(talk, out)
            self.transfers.append(transfer)
        if code == 0x31 and len(data) >= 6:
            transfer.blocks[_word(data, 2)] = _word(data, 4)
        elif code == 0x34 and len(data) >= 4:
            transfer.blocks.setdefault(_word(data, 2), 0)
        return transfer

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        code, _first, transfer = request.about
        if transfer is not None:
            transfer.tally.add(request.origin, refusal)
            transfer.ended = transfer.ended or code in (0x32, 0x35) and not refusal

    def _learn(self, talk: Talk, about: tuple[int, bytes, Optional[_Transfer]], data: bytes, origin: Any) -> None:
        """What an answer says about the controller or the program in it."""
        code, first, transfer = about
        if code == 0x02 and len(data) > 22:
            name = text_of(data[23:23 + data[22]]).strip("\0 ")
            self.known.learn(talk.server, "model", name if name.isprintable() else "", talk.client, origin)
            self.known.learn(talk.server, "firmware", f"firmware {data[9]:x}.{data[8]:02x}", talk.client, origin)
        elif code == 0x03 and first == b"\0" and len(data) > 38:
            name = text_of(data[39:39 + data[38]]).strip("\0 ")
            if name.isprintable():
                self.projects[talk.server] = name
                self.known.learn(talk.server, "project", f'project "{name}"' if name else "", talk.client, origin)
        elif code == 0x34 and transfer is not None and len(data) >= 4 and transfer.blocks:
            transfer.blocks[next(reversed(transfer.blocks))] = _word(data, 2)

    def tell(self) -> None:
        super().tell()
        for transfer in self.transfers:
            tally = transfer.tally
            detail = ""
            if transfer.blocks:
                name = self.projects.get(transfer.talk.server, "")
                detail = (f'"{name}", ' if name else "") + f"{plural(len(transfer.blocks), 'block')}, {plural(sum(transfer.blocks.values()), 'byte')}"
                detail += "" if transfer.ended else ", not complete"
            severity, title, action, attack = (("MEDIUM", "Program uploaded over UMAS", "", "T0845") if transfer.out
                                               else ("HIGH", "Program downloaded over UMAS", "Program downloaded", "T0843"))
            self.acts.tell(*transfer.talk.pair, tally, severity, title, action, detail, attack,
                           outcome="accepted" if tally.accepted and not tally.refused else "")
        self.known.tell(self)


@memoize_analysis
def analyze_modicon(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="modicon", path=path, protocol_name="Modicon UMAS", tcp_ports={MODICON_PORT}, within="Modbus", reader=_Reader(),
        show_status=show_status)
