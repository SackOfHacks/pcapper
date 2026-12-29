"""DNP3 (IEEE 1815): what a control center commanded at which points of which
outstations, what they answered, and what they say of themselves."""

from __future__ import annotations

from collections import Counter, OrderedDict
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

from . import dnp3_wire as wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import SENT, OtReader, Place, PointOrders, Talk, Tally
from .pcap_cache import PcapMeta
from .utils import memoize_analysis, plural, some

_PROBES = 8  # different functions that an outstation does not support
_WAITING = 50_000
_FILE_MODES = {2: "written", 3: "appended to"}
# Requests besides the commands at points: what they change ("" nothing), and
# the grade, title and technique of the finding.
_DEEDS = {
    wire.COLD_RESTART: ("control", "", "", ""), wire.WARM_RESTART: ("control", "", "", ""),
    15: ("control", "MEDIUM", "Application initialized over DNP3", "T0858"),
    16: ("control", "MEDIUM", "Application initialized over DNP3", "T0858"),
    17: ("control", "MEDIUM", "Application started over DNP3", "T0858"),
    wire.STOP_APPLICATION: ("control", "HIGH", "Application stopped over DNP3", "T0881"),
    wire.SAVE_CONFIGURATION: ("write", "MEDIUM", "Configuration saved over DNP3", "T0836"),
    wire.ACTIVATE: ("control", "HIGH", "Configuration activated over DNP3", "T0836"),
    9: ("write", "", "", ""), 10: ("write", "", "", ""),  # an accumulator is read and starts again
}
_SETUP = frozenset({7, 8, 11, 12, wire.ENABLE_REPORTS, wire.DISABLE_REPORTS, 22, 23, 24, 29, 32, 33})
_RESTARTS = {wire.COLD_RESTART: "cold restart", wire.WARM_RESTART: "warm restart"}


@dataclass
class Dnp3Station:
    """An outstation: a link address at a host."""

    server: str
    address: int
    masters: list[str] = field(default_factory=list)
    request_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    report_count: int = 0  # sent without being asked
    indications: Counter[str] = field(default_factory=Counter)
    identity: str = ""


@dataclass
class Dnp3Analysis(IndustrialAnalysis):
    stations: list[Dnp3Station] = field(default_factory=list)
    secured_count: int = 0  # messages that carry Secure Authentication


class _Request(NamedTuple):
    fragment: wire.Fragment
    talk: Talk
    station: int
    origin: Any


class _Reader(OtReader):
    size = staticmethod(wire.frame_size)
    home = frozenset({wire.PORT})

    def __init__(self) -> None:
        super().__init__()
        self.segments = wire.Segments()
        self.points = PointOrders("DNP3", "outstation")
        self.pending: OrderedDict[tuple[Talk, int, int], _Request] = OrderedDict()
        self.stations: dict[tuple[str, int], Dnp3Station] = {}
        self.asked: dict[tuple[str, str], dict[int, Any]] = {}  # link addresses, with the first request to each
        self.heard: set[tuple[str, int]] = set()  # addresses that sent something
        self.damaged: dict[tuple[str, str], Tally] = {}
        self.unsupported: dict[tuple[str, str], tuple[Tally, dict[str, None]]] = {}
        self.deeds: dict[tuple[tuple[str, str], str, str], tuple[Tally, Counter[str], tuple[str, str, str]]] = {}
        self.to_all: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        self.muted: dict[tuple[str, str], dict[int, tuple[Any, Optional[str]]]] = {}
        self.state: dict[tuple[str, int], int] = {}  # the indications of the last answer
        self.restarted: dict[tuple[str, int], str] = {}  # told to, by what
        self.identities: dict[tuple[str, int], dict[int, str]] = {}
        self.secured = 0
        self.files: dict[tuple[str, str], Counter[str]] = {}

    def role(self, payload: bytes) -> Optional[bool]:
        if len(payload) < 10 or payload[:2] != wire.START:
            return None
        if len(payload) > 12 and payload[10] & 0x40 and payload[12]:  # opens a fragment with a function
            return payload[12] < wire.RESPONSE
        return bool(payload[3] & 0x80)

    # -- message by message --------------------------------------------------
    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        frame = wire.read_frame(raw)
        if not frame.intact:
            self.damaged.setdefault(talk.pair if asks else talk.pair[::-1], Tally()).add(origin, None)
            return []
        if not frame.user or frame.control & 0x4F not in wire.USER_DATA:
            self._addresses(frame, talk, asks, origin)
            primary = bool(frame.control & 0x40)
            return [f"Link: {wire.LINK[primary].get(frame.control & 15, f'function {frame.control & 15}')}"]
        whole = self.segments.feed((talk, asks, frame.source, frame.destination), frame.user, origin)
        fragment = wire.read_fragment(whole[0]) if whole else None
        if whole is None or fragment is None:
            return []
        if (fragment.function < wire.RESPONSE) != asks:
            talk, asks = talk.turned(), not asks
        self._addresses(frame, talk, asks, origin)
        self.secured += any(block.group == wire.SECURITY for block in fragment.blocks) or fragment.function in (32, 33, wire.AUTHENTICATION)
        if asks:
            self._request(_Request(fragment, talk, frame.destination, whole[1]))
        else:
            self._answer(fragment, talk, frame.source, whole[1])
        return [self._name(fragment)]

    def _addresses(self, frame: wire.Frame, talk: Talk, asks: bool, origin: Any) -> None:
        if not asks:
            self.heard.add((talk.server, frame.source))
        elif frame.destination not in wire.BROADCAST:
            self.asked.setdefault(talk.pair, {}).setdefault(frame.destination, origin)

    @staticmethod
    def _name(fragment: wire.Fragment) -> str:
        name = wire.FUNCTIONS.get(fragment.function, f"Function {fragment.function}")
        if fragment.function == wire.WRITE and fragment.blocks:
            name += ": " + some(list(dict.fromkeys(block.name for block in fragment.blocks)), 2)
        return name

    def _request(self, request: _Request) -> None:
        function = request.fragment.function
        if function == wire.CONFIRM:
            return
        if function in wire.SILENT or request.station in wire.BROADCAST:
            self._settle(request, SENT, None)
            return
        key = (request.talk, request.station, request.fragment.sequence)
        before = self.pending.pop(key, None)
        if before is None and len(self.pending) >= _WAITING:
            before = self.pending.popitem(last=False)[1]
        if before is not None:
            self._settle(before, None, None)
        self.pending[key] = request

    def _answer(self, fragment: wire.Fragment, talk: Talk, address: int, origin: Any) -> None:
        station = self._station(talk, address)
        if fragment.function == wire.UNSOLICITED:
            station.report_count += 1
        elif fragment.first:
            request = self.pending.pop((talk, address, fragment.sequence), None)
            if request is not None:
                self._settle(request, fragment.refusal, fragment)
        said = fragment.indications
        station.indications.update(text for bit, text in wire.INDICATIONS.items() if said & bit & ~wire.ROUTINE)
        self._indicated(station, talk, said, origin)
        self.state[talk.server, address] = said
        for block in fragment.blocks:
            for index, data in block.objects:
                if block.group == wire.ATTRIBUTES:
                    self.identities.setdefault((talk.server, address), {})[block.variation] = wire.attribute_text(data)
                    continue
                value = wire.value(block.group, block.variation, data)
                if isinstance(value, (int, float)) and block.group != wire.SETPOINT:
                    self.values.saw((talk.server, f"outstation {address} {block.name} {index or 0}"), value, origin[1])

    def _station(self, talk: Talk, address: int) -> Dnp3Station:
        station = self.stations.setdefault((talk.server, address), Dnp3Station(talk.server, address))
        if talk.client not in station.masters and len(station.masters) < 64:
            station.masters.append(talk.client)
        return station

    def _indicated(self, station: Dnp3Station, talk: Talk, said: int, origin: Any) -> None:
        """What is new in the state that an outstation reports."""
        place = (station.server, station.address)
        new = said & ~self.state.get(place, said)
        if new & wire.RESTARTED and place not in self.restarted:
            self._deed(talk.pair[::-1], ("MEDIUM", "Outstation restarted without a command", ""), "", f"outstation {station.address}", origin, "")
        for bit, title in ((wire.TROUBLE, "Outstation reports trouble"), (wire.CORRUPT, "Outstation's configuration is corrupt")):
            if said & bit and (new & bit or place not in self.state):
                self._deed(talk.pair[::-1], ("MEDIUM" if bit == wire.CORRUPT else "LOW", title, ""), "", f"outstation {station.address}", origin, "")

    # -- a request with its answer ---------------------------------------------
    def _deed(self, pair: tuple[str, str], finding: tuple[str, str, str], action: str, detail: str, origin: Any, refusal: Optional[str]) -> None:
        tally, details, _finding = self.deeds.setdefault((pair, finding[1] or action, action), (Tally(), Counter(), finding))
        tally.add(origin, refusal)
        details[detail] += 1

    def _settle(self, request: _Request, refusal: Optional[str], answer: Optional[wire.Fragment]) -> None:
        fragment, talk, address, origin = request
        function, pair, everyone = fragment.function, talk.pair, address in wire.BROADCAST
        kind = self._what(request, refusal, answer)
        self.operation(self._name(fragment), kind, talk, refusal, origin)
        if everyone:
            return
        station = self._station(talk, address)
        station.request_count += 1
        station.unanswered_count += refusal is None
        station.refused_count += bool(refusal)
        if refusal == wire.REFUSALS[1]:
            tally, names = self.unsupported.setdefault(pair, (Tally(), {}))
            tally.add(origin, refusal)
            names[wire.FUNCTIONS.get(function, f"function {function}")] = None
        elif refusal == wire.REFUSALS[2]:
            self.points.vain(pair, "points", [Place(address, block.name, block.first or 0) for block in fragment.blocks], origin, refusal)
        if function in _RESTARTS and not refusal:
            self.restarted[talk.server, address] = _RESTARTS[function]
        if function in (wire.ENABLE_REPORTS, wire.DISABLE_REPORTS) and not refusal:
            off = self.muted.setdefault(pair, {})
            off.pop(address, None)
            if function == wire.DISABLE_REPORTS:
                off[address] = (origin, refusal)

    def _what(self, request: _Request, refusal: Optional[str], answer: Optional[wire.Fragment]) -> str:
        """Notes what a request does; whether it is "control", "write",
        "setup" or "read"."""
        fragment, talk, address, origin = request
        function = fragment.function
        if address in wire.BROADCAST and (function in range(wire.SELECT, 7) or function in _DEEDS):
            tally, names = self.to_all.setdefault(talk.pair, (Tally(), Counter()))
            tally.add(origin, refusal)
            names[wire.FUNCTIONS[function]] += 1
            return "control"
        if function in range(wire.SELECT, 7):
            self._commands(request, refusal, answer)
            return "setup" if function == wire.SELECT else "control"
        if function == wire.WRITE:
            return self._written(request, refusal)
        if function in (wire.OPEN_FILE, wire.CLOSE_FILE, wire.DELETE_FILE, wire.FILE_INFO, 30):
            return self._file(request, refusal)
        if function in _RESTARTS:
            self.points.settle(talk.pair, "reset", _RESTARTS[function], [Place(address)], origin, refusal)
            return "control"
        if function in _DEEDS:
            kind, *finding = _DEEDS[function]
            self._deed(talk.pair, (finding[0], finding[1], finding[2]), wire.FUNCTIONS[function], f"outstation {address}", origin, refusal)
            return kind
        return "setup" if function in _SETUP else "read"

    def _commands(self, request: _Request, refusal: Optional[str], answer: Optional[wire.Fragment]) -> None:
        """The outputs and setpoints of a Select or Operate, each with the
        status that the outstation gives it."""
        fragment, talk, address, origin = request
        replied = {(block.group, index): wire.command_status(data) for block in (answer.blocks if answer else ())
                   for index, data in block.objects if block.group in (wire.OUTPUT, wire.SETPOINT) and block.variation <= 4 and data}
        for block in fragment.blocks:
            for index, data in block.objects:
                if block.group == wire.OUTPUT and block.variation in (1, 2):
                    about, value = "switch", wire.output_text(data)
                elif block.group == wire.SETPOINT:
                    level = wire.value(block.group, block.variation, data)
                    about, value = "setpoint", "" if level is None else f"{level:g}"
                else:
                    continue
                said = refusal if refusal is None else replied.get((block.group, index), refusal)
                self.points.settle(talk.pair, about, value, [Place(address, block.name, index or 0)], origin, said, select=fragment.function == wire.SELECT)
                if not said and fragment.function != wire.SELECT:
                    level = {3: 1, 4: 0}.get(data[0] & 15) if block.group == wire.OUTPUT else level  # latched on or off
                    if level is not None:
                        self.values.wrote((talk.server, f"outstation {address} {block.name} {index or 0}"), level, talk.client, origin)

    def _written(self, request: _Request, refusal: Optional[str]) -> str:
        fragment, talk, address, origin = request
        kind = "setup"
        for block in fragment.blocks:
            if block.group == wire.FLAGS or address in wire.BROADCAST and block.group == wire.CLOCK:
                continue  # clears the restart bit
            if block.group == wire.CLOCK or block.group == 51:
                self.points.settle(talk.pair, "clock", "", [Place(address)], origin, refusal)
                kind = "control" if kind == "setup" else kind
            elif block.group == wire.FILES:
                kind = "write"  # a block of a file: told when it is opened
            else:
                kind = "write"
                about = "switch" if block.group == 10 else "setpoint" if block.group in (40, wire.SETPOINT) else "parameter"
                places = [Place(address, block.name, index or 0) for index, _data in block.objects] or [Place(address, block.name, block.first or 0)]
                value = wire.value(block.group, block.variation, block.objects[0][1]) if block.objects else None
                self.points.settle(talk.pair, about, "" if value is None else f"{value}", places, origin, refusal)
                for index, data in block.objects:
                    value = wire.value(block.group, block.variation, data)
                    if not refusal and isinstance(value, (int, float)):
                        self.values.wrote((talk.server, f"outstation {address} {block.name} {index or 0}"), value, talk.client, origin)
        if not fragment.blocks:
            self._deed(talk.pair, ("LOW", "Empty writes over DNP3", ""), "", f"outstation {address}", origin, refusal)
        return kind

    def _file(self, request: _Request, refusal: Optional[str]) -> str:
        """--files tells of files with their names and contents; the commands
        show here."""
        fragment, talk, address, origin = request
        if fragment.function not in (wire.OPEN_FILE, wire.DELETE_FILE):
            return "read" if fragment.function == wire.FILE_INFO else "setup"
        for block in fragment.blocks:
            for _index, data in block.objects:
                if block.group != wire.FILES or block.variation != 3 or len(data) < 26:
                    continue
                start, size, mode = (int.from_bytes(data[at:at + 2], "little") for at in (0, 2, 20))
                name = "".join(chr(byte) for byte in data[start:start + size] if 32 <= byte < 127)
                if fragment.function == wire.DELETE_FILE or mode in _FILE_MODES:
                    done = "deleted" if fragment.function == wire.DELETE_FILE else "written"
                    self._deed(talk.pair, ("HIGH", f"File {done} over DNP3", "T0809" if done == "deleted" else "T0867"),
                               f"File {done}", f'"{name}" of outstation {address}', origin, refusal)
                    return "write"
        return "read"

    # -- at the end ------------------------------------------------------------
    def tell(self) -> None:
        for request in self.pending.values():
            self._settle(request, None, None)
        self.pending.clear()
        for pair, asked in self.asked.items():
            silent = {address: origin for address, origin in asked.items() if (pair[1], address) not in self.heard}
            if len(silent) >= PointOrders.IN_VAIN:
                for address, origin in silent.items():
                    self.points.vain(pair, "stations", [Place(address)], origin, None)
        self.points.tell(self)
        for pair, (tally, names) in self.to_all.items():
            self.acts.tell(*pair, tally, "HIGH", "Command to all outstations over DNP3", "Command to all outstations", some(names), "T1692.001", names)
        for (pair, _title, action), (tally, details, (severity, title, attack)) in self.deeds.items():
            if action:
                self.acts.tell(*pair, tally, severity, title, action, some(details), attack, details)
            else:
                self.acts.note(*pair, tally, severity, title, some(details), attack)
            if title.startswith("File "):
                self.acts.anomalies[-1].told_by = "Files"
        for pair, (tally, names) in self.unsupported.items():
            if len(names) >= _PROBES:
                self.acts.note(*pair, tally, "MEDIUM", "DNP3 functions tried in vain", f"{len(names)} different ones: {some(names)}", "T0888")
        for pair, off in self.muted.items():
            silenced = [address for address in off if self.stations[pair[1], address].report_count]
            if silenced:
                tally = Tally()
                for address in silenced:
                    tally.add(*off[address])
                self.acts.tell(*pair, tally, "LOW", "Reports of its own turned off over DNP3", "Reports turned off",
                               f"outstation {some(silenced)}, and not on again", "")
        for pair, tally in self.damaged.items():
            self.acts.note(*pair, tally, "LOW", "Damaged DNP3 frames", f"{plural(tally.asked, 'frame')} with a wrong checksum")


def _belongs(payload: bytes) -> bool:
    return wire.opens_frame(payload)


@memoize_analysis
def analyze_dnp3(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> Dnp3Analysis:
    reader = _Reader()
    seen = analyze_port_protocol(
        port_key="dnp3", path=path, protocol_name="DNP3", tcp_ports={wire.PORT}, udp_ports={wire.PORT}, signature_matcher=_belongs,
        reader=reader, show_status=show_status, packets=packets, meta=meta)
    for place, attributes in reader.identities.items():
        texts = [attributes[code] for code in (252, 250, 247, 248, 242) if attributes.get(code)]
        if texts:
            reader.stations.setdefault(place, Dnp3Station(*place)).identity = ", ".join(texts)
    if reader.segments.broken:
        seen.errors.append(f"{plural(reader.segments.broken, 'DNP3 message')} not read: a segment is missing.")
    return Dnp3Analysis(
        **{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
        stations=sorted(reader.stations.values(), key=lambda row: (-row.request_count, row.server, row.address)),
        secured_count=reader.secured)
