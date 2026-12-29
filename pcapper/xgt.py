"""XGT FEnet, how LS ELECTRIC's controllers (XGK, XGI, XGR, XGB) are read and
written (TCP 2004, UDP 2005): variables by their names, what the controller
says to it, and its state, which stands in every answer.

The layout is that of the maker's manual for the FEnet module XBL-EMTA, the
names of the errors are Wireshark's."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import SENT, Act, Exchanges, Identities, Talk, Tally
from .utils import memoize_analysis

XGT_TCP_PORT, XGT_UDP_PORT = 2004, 2005
_COMPANIES = (b"LSIS-XGT", b"LGIS-GLOFA")
_HEADER, _LONGEST_TEXT = 20, 1_000
_READ, _WRITE, _STATUS = 0x54, 0x58, 0xB0  # an answer has one more
_REQUESTS = {_READ: ("Read variables", "read"), _WRITE: ("Write variables", "write"), _STATUS: ("Read status", "read")}
_BLOCK = 0x14  # the data type of bytes one behind the other; the others are single values
_SERIES = {0xA0: "XGK", 0xA4: "XGI", 0xA8: "XGR", 0xB0: "XGB", 0xB4: "XGB (IEC)"}
_MODELS = {1: "-CPUH", 2: "-CPUS", 5: "-CPUU"}
_STATES = {1: "RUN", 2: "STOP", 4: "ERROR", 8: "DEBUG"}
_ERRORS = {
    0x1101: "no such instruction", 0x1102: "no such device", 0x1104: "invalid data size", 0x1105: "outside the range", 0x1106: "protected",
    0x1107: "invalid number of blocks", 0x1108: "no such variable", 0x1109: "variable given twice", 0x110A: "reading not allowed",
    0x110B: "writing not allowed", 0x1201: "controller is in STOP", 0x1202: "controller is in RUN", 0x1203: "CPU error", 0x1301: "wrong password",
    0x1302: "mode change not allowed", 0x1303: "timed out",
}
_WRITTEN = Act("MEDIUM", "Values written over XGT FEnet", "Values written", "T0836")
_IMAGE = Act("HIGH", "Inputs or outputs written over XGT FEnet", "I/O written", "T0835")
_IN_AND_OUT = ("%P", "%I", "%Q")  # the P area of the XGK and XGB, I and Q of the XGI and XGR


def _word(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "little")


def _pieces(data: bytes, most: int) -> list[bytes]:
    """What stands there, each behind its length."""
    pieces, at = [], 0
    while len(pieces) < most and at + 2 <= len(data):
        pieces.append(data[at + 2 : at + 2 + _word(data, at)])
        at += 2 + len(pieces[-1])
    return pieces


def _written(body: bytes) -> list[tuple[str, bytes]]:
    """The variables of a write with their data. Of several, each name has its
    data behind it, as Wireshark reads them, or all names come first."""
    count = _word(body, 6)
    pieces = _pieces(body[8:], 2 * count)
    names, data = pieces[::2], pieces[1::2]
    if not all(name[:1] == b"%" for name in names):
        names, data = pieces[:count], pieces[count:]
    return [(name.decode("ascii", "replace"), value) for name, value in zip(names, data)]


class _Reader(Exchanges):
    shared = frozenset({XGT_TCP_PORT, XGT_UDP_PORT})
    protocol = "XGT FEnet"
    unknown = frozenset({"no such instruction"})
    absent = frozenset({"no such device", "no such variable", "outside the range"})

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.states: dict[str, str] = {}
        self.stops: dict[tuple[str, str], Tally] = {}
        self.faults: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}
        self.texts: dict[tuple[str, str, str], tuple[Any, bytearray]] = {}  # what was written to a variable, one after another

    def size(self, data: bytes) -> Optional[int]:
        if not any(company.startswith(data[: len(company)]) for company in _COMPANIES):
            return 0
        return _HEADER + _word(data, 16) if len(data) >= 18 else None

    def role(self, payload: bytes) -> Optional[bool]:
        return {b"\x33": True, b"\x11": False}.get(payload[13:14])

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        body, number = raw[_HEADER:], raw[14:16]
        command, single = _word(body, 0), _word(body, 2) != _BLOCK
        if not asks:
            self._heard(raw, talk, origin)
            return [self._answer(command, single, body, talk, number, origin)]
        name, kind = _REQUESTS.get(command, (f"Command 0x{command:02X}", "other"))
        if command == _READ:
            names = [name.decode("ascii", "replace") for name in _pieces(body[8:], _word(body, 6))]
            self.asked(talk, number, name, kind, origin, None, names[0] if names else "", names)
        elif command == _WRITE:
            rows = _written(body)
            self.asked(talk, number, name, kind, origin, None, "", [(place, int.from_bytes(data, "little")) for place, data in rows if single])
            for index, (place, data) in enumerate(rows):
                value = str(int.from_bytes(data, "little")) if single else data[:8].hex(" ") + ("…" if len(data) > 8 else "")
                self.asked(talk, (number, index), "", kind, origin, _IMAGE if place[:2] in _IN_AND_OUT else _WRITTEN, f"{place}: {value}")
                self._spell((*talk.pair, place), data, origin)
        else:
            self.asked(talk, number, name, kind, origin)
        return [name]

    def _answer(self, command: int, single: bool, body: bytes, talk: Talk, number: bytes, origin: Any) -> str:
        refusal = ""
        if _word(body, 6):
            code = _word(body, 8) or _word(body, 6)
            refusal = _ERRORS.get(code, f"error 0x{code:04X}")
        request = self.answered_each(talk, number, refusal, [])
        if request is None:
            return f"{_REQUESTS.get(command - 1, (f'Command 0x{command - 1:02X}',))[0]} (answer)"
        if request.kind == "write" and not refusal:
            for place, value in request.about:
                self.values.wrote((talk.server, place), value, talk.client, request.origin)
        elif command == _READ + 1 and request.about and single and not refusal:
            for place, data in zip(request.about, _pieces(body[10:], _word(body, 8))):
                self.values.saw((talk.server, place), int.from_bytes(data, "little"), origin[1])
        return f"{request.name} (answer)"

    def _heard(self, raw: bytes, talk: Talk, origin: Any) -> None:
        """What the controller says about itself in the header."""
        said = _word(raw, 10)
        series, state = _SERIES.get(raw[12], ""), _STATES.get(said >> 8 & 0x1F, "")
        fault = "CPU error" if said & 0x80 else "state ERROR" if state == "ERROR" else ""
        self.known.learn(talk.server, "model", series and series + _MODELS.get(said & 0x3F, ""), talk.client, origin)
        self.known.learn(talk.server, "state", state and f"in {state}", talk.client, origin)
        if state == "STOP" and self.states.get(talk.server) == "RUN":
            self.stops.setdefault(talk.pair, Tally()).add(origin, SENT)
        if state:
            self.states[talk.server] = state
        if fault:
            tally, faults = self.faults.setdefault(talk.pair, (Tally(), {}))
            tally.add(origin, SENT)
            faults[fault] = None

    def _spell(self, where: tuple[str, str, str], data: bytes, origin: Any) -> None:
        said = self.texts.get(where)
        if said is None and len(self.texts) < 10_000:
            said = self.texts[where] = origin, bytearray()
        if said is not None and len(said[1]) < _LONGEST_TEXT:
            said[1].extend(data.strip(b"\0"))

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)
        for pair, tally in self.stops.items():
            self.acts.note(*pair, tally, "MEDIUM", "Controller went to STOP", "its XGT FEnet answers say so")
        for pair, (tally, faults) in self.faults.items():
            self.acts.note(*pair, tally, "LOW", "Device reports a fault over XGT FEnet", ", ".join(faults))
        for (client, device, place), (origin, data) in self.texts.items():
            text = data.decode("latin-1")
            if text.isascii() and text.isprintable() and (len(text) >= 8 or "{" in text) and 2 * sum(map(str.isalpha, text)) >= len(text):
                backwards = 0 <= text.find("}") < text.find("{")
                self.artifact("text written", f"{place}: {text[::-1] + ' (backwards)' if backwards else text}", client, device, origin)


def _signature(payload: bytes) -> bool:
    return payload.startswith(_COMPANIES) and len(payload) >= _HEADER + 2


@memoize_analysis
def analyze_xgt(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="xgt", path=path, protocol_name="XGT FEnet", tcp_ports={XGT_TCP_PORT}, udp_ports={XGT_UDP_PORT}, signature_matcher=_signature,
        reader=_Reader(), show_status=show_status)
