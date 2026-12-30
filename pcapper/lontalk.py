"""LonTalk (ISO/IEC 14908-1, LonWorks) over IP (CN/IP, EIA-852): which nodes
of a building or a plant update which network variables of others, and who
manages them. Layout and names are Wireshark's (packet-cnip.c, packet-lon.c);
the answers to management, 0x20 more than the low bits of the request where
it was done, were read off a capture."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import SENT, Act, Exchanges, Identities, Talk
from .utils import env_int, memoize_analysis

CNIP_PORTS = frozenset({1628, 1629})
_MOST = env_int("PCAPPER_MAX_LON_VARIABLES", 20_000, minimum=1)
_SAID = 20
_DATA = 0x01
CNIP_PACKET_TYPES = {
    0x01: "Data", 0x03: "Device registration request", 0x04: "Device configuration request", 0x05: "Channel membership request",
    0x06: "Send list request", 0x07: "Channel routing request", 0x08: "Channel membership", 0x09: "Send list", 0x0A: "Channel routing",
    0x0B: "Device registration", 0x0C: "Device configuration", 0x0D: "Acknowledge", 0x0E: "Segment", 0x0F: "Status request", 0x10: "Status",
    0x60: "Echelon's own", 0x7F: "Vendor's own",
}
_MANAGEMENT = {
    0x51: "Query status", 0x52: "Proxy command", 0x53: "Clear status", 0x54: "Query transceiver", 0x61: "Query ID", 0x62: "Respond to query",
    0x63: "Update domain", 0x64: "Leave domain", 0x65: "Update key", 0x66: "Update address", 0x67: "Query address",
    0x68: "Query variable configuration", 0x69: "Update group address", 0x6A: "Query domain", 0x6B: "Update variable configuration",
    0x6C: "Set node mode", 0x6D: "Read memory", 0x6E: "Write memory", 0x6F: "Recalculate checksum", 0x70: "Wink", 0x71: "Refresh memory",
    0x72: "Query variable types", 0x73: "Fetch variable", 0x7F: "Service request",
}
_PROGRAMMED = Act("HIGH", "Node programmed over LonTalk", "Node programmed", "T0836")
_KEY = Act("HIGH", "Node key written over LonTalk", "Node key written", "T0892")
_MODE = Act("HIGH", "Node mode changed over LonTalk", "Mode changed", "T0858")
_ACTS = {**dict.fromkeys((0x63, 0x64, 0x66, 0x69, 0x6B, 0x6E, 0x6F, 0x71), _PROGRAMMED), 0x65: _KEY, 0x6C: _MODE, 0x53: Act("", "", "Status cleared")}


class Packet(NamedTuple):
    kind: int  # of CN/IP
    source: str = ""  # "1/42": subnet and node
    destination: str = ""
    number: int = 0  # of the transaction
    answers: bool = False  # an acknowledgement or a response
    wants: bool = False  # the sender waits for one
    code: Optional[int] = None  # what the message is
    data: bytes = b""


def parse_cnip(payload: bytes) -> Optional[Packet]:
    """A CN/IP packet, None when its length doesn't agree."""
    if len(payload) < 20 or int.from_bytes(payload[:2], "big") != len(payload) or payload[2] not in (1, 2) or payload[3] not in CNIP_PACKET_TYPES:
        return None
    if payload[3] != _DATA:
        return Packet(payload[3])
    lon = payload[20 + 4 * payload[4] :]
    try:
        shape, form = lon[1] >> 4 & 3, lon[1] >> 2 & 3
        source, at = f"{lon[2]}/{lon[3] & 0x7F}", 4
        if form == 0:
            to, at = f"subnet {lon[at]}", at + 1
        elif form == 1:
            to, at = f"group {lon[at]}", at + 1
        elif form == 2:
            to, at = f"{lon[at]}/{lon[at + 1] & 0x7F}", at + (2 if lon[3] & 0x80 else 4)
        else:
            to, at = f"node {lon[at + 1 : at + 7].hex()}", at + 7
        at += (0, 1, 3, 6)[lon[1] & 3]
        kind = number = 0
        if shape < 3:  # else a message without transaction
            kind, number, at = lon[at] >> 4 & 7, lon[at] & 15, at + 1
        answers = kind == 2
        if shape == 2 or shape == 0 and answers or at >= len(lon):  # authentication, or a bare acknowledgement
            return Packet(_DATA, source, to, number, answers)
        return Packet(_DATA, source, to, number, answers, shape == 1 or shape == 0 and kind in (0, 5), lon[at], lon[at + 1 :])
    except IndexError:
        return Packet(_DATA)


@dataclass
class LonVariable:
    """A network variable that one node keeps up to date in another."""

    source: str
    destination: str
    selector: str
    update_count: int = 0
    refused_count: int = 0
    said: Counter[str] = field(default_factory=Counter)  # its values as bytes


@dataclass
class LonAnalysis(IndustrialAnalysis):
    variables: list[LonVariable] = field(default_factory=list)


class _Reader(Exchanges):
    shared = CNIP_PORTS
    protocol = "LonTalk"

    def __init__(self) -> None:
        super().__init__()
        self.known = Identities()
        self.rows: dict[tuple[str, str, str], LonVariable] = {}
        self.full = False

    def size(self, data: bytes) -> Optional[int]:
        return len(data) if parse_cnip(data) is not None else 0

    def role(self, payload: bytes) -> Optional[bool]:
        said = parse_cnip(payload)
        return None if said is None else said.kind not in (0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x10) and not said.answers

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        said = parse_cnip(raw)
        if said is None:
            return []
        if said.kind != _DATA:
            return [CNIP_PACKET_TYPES[said.kind]]
        if said.answers:
            return [self._answer(said, talk)]
        if said.code is None:
            return ["Authentication" if said.source else "Damaged message"]
        return [self._request(said, said.code, talk if asks else talk.turned(), origin)]  # every node asks and answers

    def _request(self, said: Packet, code: int, talk: Talk, origin: Any) -> str:
        act, detail = _ACTS.get(code), ""
        if code & 0x80:
            selector = f"0x{(code & 0x3F) << 8 | (said.data[0] if said.data else 0):04x}"
            name, kind = ("Poll variable", "read") if code & 0x40 else ("Update variable", "write")
            if kind == "write":
                self._updated(said, selector)
        elif code >= 0x60 or 0x50 <= code < 0x60:
            name = _MANAGEMENT.get(code, f"Management 0x{code:02X}")
            kind = "control" if act is not None else "read" if code in _MANAGEMENT and code != 0x52 else "other"
            detail = f"node {said.destination}" + (f": {name.lower()}" if act is _PROGRAMMED else f" to mode {said.data[0]}" if act is _MODE
                                                   and said.data else "")
            if code == 0x7F and len(said.data) >= 14:
                name_of = said.data[6:14].split(b"\0", 1)[0]
                program = name_of.decode("ascii") if name_of and all(0x20 <= byte < 0x7F for byte in name_of) else said.data[6:14].hex()
                self.known.learn(talk.client, said.source, f"node {said.source}: neuron {said.data[:6].hex()}, program {program}", talk.server,
                                 origin)
        else:
            name, kind = f"Application message 0x{code:02X}", "other"
        if said.wants:
            self.asked(talk, (said.source, said.destination, said.number), name, kind, origin, act, detail, code)
        else:
            self.done(talk, name, kind, origin, act, detail, SENT)
        return name

    def _answer(self, said: Packet, talk: Talk) -> str:
        number = said.destination, said.source, said.number
        # Where a channel's server passes everything on, answers go the way of the requests.
        talk = talk if self.waits(talk, number) is not None else talk.turned()
        waiting = self.waits(talk, number)
        if waiting is None:
            return "Answer"
        failed = waiting.about >= 0x50 and waiting.about < 0x80 and said.code is not None and said.code == waiting.about & 0x1F
        self.answered(talk, number, "failed" if failed else "")
        return f"{waiting.name} (answer)"

    def _updated(self, said: Packet, selector: str) -> None:
        key = said.source, said.destination, selector
        row = self.rows.get(key)
        if row is None:
            if len(self.rows) >= _MOST:
                self.full = True
                return
            row = self.rows[key] = LonVariable(*key)
        row.update_count += 1
        value = said.data[1:9].hex()
        if value and (value in row.said or len(row.said) < _SAID):
            row.said[value] += 1

    def tell(self) -> None:
        super().tell()
        self.known.tell(self)

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        if self.full:
            analysis.errors.append(f"More than {_MOST:,} network variables: the others are not listed (PCAPPER_MAX_LON_VARIABLES).")


@memoize_analysis
def analyze_lontalk(path: Path, show_status: bool = True) -> LonAnalysis:
    reader = _Reader()
    seen = analyze_port_protocol(port_key="lontalk", path=path, protocol_name="LonTalk", udp_ports=set(CNIP_PORTS), reader=reader,
                                 show_status=show_status)
    return LonAnalysis(**{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
                       variables=sorted(reader.rows.values(), key=lambda row: (-row.update_count, row.source, row.destination, row.selector)))
