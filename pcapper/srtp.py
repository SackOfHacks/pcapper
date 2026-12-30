"""GE SRTP (Service Request Transport Protocol) to GE and Emerson PACSystems
controllers: memory read and written, programs loaded, modes and faults, and
what the controller says to it.

The layout is that of G. Denton et al., "Leveraging the SRTP protocol for
over-the-network memory acquisition of a GE Fanuc Series 90-30" (DFRWS 2017),
of CISA's parser (icsnpp-ge-srtp) and, for values written, of the library
uGESRTP. A request whose data stand behind its header is counted, not read:
nobody has shown where its command stands."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Identities, Talk
from .utils import memoize_analysis, plural

SRTP_PORT = 18245
_HEAD = 56
_TYPES = frozenset({0xC0, 0x80, 0xD4, 0x94, 0xD1})  # requests, acknowledgements, a refusal; the second of each with data behind the header
_LONG, _SAID_LONG = 0x80, 0x94
_SERVICES = {
    0x00: "Short status", 0x03: "Read program names", 0x04: "Read system memory", 0x05: "Read task memory", 0x06: "Read program memory",
    0x07: "Write system memory", 0x08: "Write task memory", 0x09: "Write program memory", 0x20: "Programmer logon", 0x21: "Change privilege level",
    0x22: "Set controller name", 0x23: "Run or stop the controller", 0x24: "Set time", 0x25: "Read time", 0x38: "Read fault table",
    0x39: "Clear fault table", 0x3F: "Upload program", 0x40: "Download program", 0x43: "Read controller type", 0x44: "Force system memory",
}
_AREAS = {  # by the selector: letter, bits of one element
    0x08: ("R", 16), 0x0A: ("AI", 16), 0x0C: ("AQ", 16), 0x10: ("I", 8), 0x12: ("Q", 8), 0x14: ("T", 8), 0x16: ("M", 8), 0x18: ("SA", 8),
    0x1A: ("SB", 8), 0x1C: ("SC", 8), 0x1E: ("S", 8), 0x38: ("G", 8), 0x46: ("I", 1), 0x48: ("Q", 1), 0x4A: ("T", 1), 0x4C: ("M", 1), 0x4E: ("SA", 1),
    0x50: ("SB", 1), 0x52: ("SC", 1), 0x54: ("S", 1), 0x56: ("G", 1),
}
_REFUSED = {1: "illegal service", 2: "insufficient privilege", 4: "protocol sequence error", 5: "service request error", 6: "illegal mailbox",
            7: "queue full"}
_STATES = ("running", "running, outputs off", "stopped", "stopped by a fault", "halted", "suspended", "stopped, outputs on")

_WRITTEN = Act("MEDIUM", "Values written over GE SRTP", "Values written", "T0836")
_IMAGE = Act("HIGH", "Inputs or outputs written over GE SRTP", "I/O written", "T0835")
_ACTS = {
    0x08: _WRITTEN, 0x09: Act("HIGH", "Program changed over GE SRTP", "Program changed", "T0843"),
    0x22: Act("MEDIUM", "Controller renamed over GE SRTP", "Controller renamed", "T0836"),
    0x23: Act("HIGH", "Controller mode changed over GE SRTP", "Mode changed", "T0858"), 0x24: Act("LOW", "Clock set over GE SRTP", "Clock set"),
    0x39: Act("MEDIUM", "Fault table cleared over GE SRTP", "Fault table cleared", "T0872"),
    0x3F: Act("MEDIUM", "Program uploaded over GE SRTP", "", "T0845"), 0x40: Act("HIGH", "Program downloaded over GE SRTP", "Program downloaded",
        "T0843"),
    0x44: Act("HIGH", "Points forced over GE SRTP", "Points forced", "T0831"),
}


class _Place(NamedTuple):
    area: str
    first: int
    count: int
    bits: int  # of one element

    def __str__(self) -> str:
        """ "%R39", "%Q497 to %Q512"; memory asked for by the byte begins at a bit."""
        first, count = (8 * self.first, 8 * self.count) if self.bits == 8 else (self.first, self.count)
        return f"%{self.area}{first + 1}" + (f" to %{self.area}{first + count}" if count > 1 else "")

    def numbers(self, data: bytes) -> list[tuple[int, float]]:
        """The words, or the one bit, that stand in ``data``."""
        if self.bits == 16:
            held = [data[at : at + 2] for at in range(0, min(len(data), 2 * self.count) - 1, 2)]
            return [(self.first + 1 + index, float(int.from_bytes(word, "little", signed=True))) for index, word in enumerate(held)]
        return [(self.first + 1, float(bool(data[0])))] if self.bits == 1 and self.count == 1 and data else []


def _place(raw: bytes) -> Optional[_Place]:
    area = _AREAS.get(raw[43])
    return _Place(area[0], int.from_bytes(raw[44:46], "little"), int.from_bytes(raw[46:48], "little"), area[1]) if area is not None else None


class _Reader(Exchanges):
    home = frozenset({SRTP_PORT})
    by_port = True
    protocol = "GE SRTP"
    unknown = frozenset({"illegal service"})

    def __init__(self) -> None:
        super().__init__()
        self.values.name = str
        self.known = Identities()
        self.long: Counter[tuple[str, str]] = Counter()

    def size(self, data: bytes) -> Optional[int]:
        if data[:1] not in (b"\0", b"\1", b"\2", b"\3") or data[1:2] not in (b"", b"\0"):
            return 0
        if len(data) < _HEAD:
            return None
        if data[0] < 2:
            return _HEAD if data[0] or not any(data[:_HEAD]) else 0
        return _HEAD + int.from_bytes(data[4:6], "little") if data[31] in _TYPES else 0

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if raw[0] < 2:
            if raw[0]:
                self.answered(talk, "open")
                return ["Open session (answer)"]
            self.asked(talk, "open", "Open session", "setup", origin)
            return ["Open session"]
        if raw[0] == 3:
            return [self._answer(raw, talk, origin)]
        if raw[31] == _LONG:
            self.long[talk.pair] += 1
            self.asked(talk, raw[2], "Request with data behind the header", "other", origin)
            return ["Request with data behind the header"]
        return [self._request(raw, talk, origin)]

    def _request(self, raw: bytes, talk: Talk, origin: Any) -> str:
        service = raw[42]
        name = _SERVICES.get(service, f"Service 0x{service:02X}")
        act, place = _ACTS.get(service), _place(raw) if service in (0x04, 0x07, 0x44) else None
        kind = ("write" if service in (0x07, 0x08) else "control" if act is not None and act.action else "setup" if service in (0x20, 0x21) else
                "read" if service in _SERVICES else "other")
        detail = str(place) if place is not None else ""
        if service == 0x07:
            act = _IMAGE if place is not None and place.area in ("I", "Q", "AI", "AQ") else _WRITTEN
            if place is not None:
                shown = " ".join(f"{value:g}" for _number, value in place.numbers(raw[48:56])) or raw[48 : 48
                    + min(8, (place.count * place.bits + 7) // 8)].hex(" ")
                detail += f": {shown}"
        self.asked(talk, raw[2], name, kind, origin, act, detail, (service, place, raw[48:56]))
        return name

    def _answer(self, raw: bytes, talk: Talk, origin: Any) -> str:
        major, minor = raw[42], raw[43]
        refusal = ""
        if raw[31] == 0xD1 or major:
            refusal = _REFUSED.get(major, f"error 0x{major:02X}") + (f" 0x{minor:02X}" if minor else "")
        else:
            self.known.learn(talk.server, "state", _STATES[raw[55] >> 4] if raw[55] >> 4 < len(_STATES) else "", talk.client, origin)
        request = self.answered(talk, raw[2], refusal)
        if request is None:
            return "Answer"
        if request.about is not None and not refusal and request.about[0] == 0x04 and request.about[1] is not None:
            place = request.about[1]
            for number, value in place.numbers(raw[_HEAD:] if raw[31] == _SAID_LONG else raw[44:50]):
                self.values.saw((talk.server, f"%{place.area}{number}"), value, origin[1])
        return f"{request.name} (answer)"

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        super()._settle(talk, request, refusal)
        if request.about is not None and request.about[0] == 0x07 and request.about[1] is not None and not refusal:
            place = request.about[1]
            for number, value in place.numbers(request.about[2]):
                self.values.wrote((talk.server, f"%{place.area}{number}"), value, talk.client, request.origin)

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.errors += [f"{plural(count, 'request')} between {client} and {device} not read: "
                            "the data stand behind the header, and no source shows where the command does."
                            for (client, device), count in self.long.items()]


@memoize_analysis
def analyze_srtp(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="srtp", path=path, protocol_name="GE SRTP", tcp_ports={SRTP_PORT}, reader=_Reader(),
                                 show_status=show_status)
