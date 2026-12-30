"""Ethernet POWERLINK (EtherType 0x88AB; its objects also over UDP 3819): the
nodes of a machine and their state, what the managing node orders, objects
written, and a second managing node. Layout and names are Wireshark's
(packet-epl.c); of version 1 (0x3E3F) only the frames are counted."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .ethercat_wire import SDO_ABORTS
from .industrial_helpers import (
    IndustrialAnalysis,
    IndustrialAnomaly,
    absorb,
    analyze_protocols_together,
    ethertype_protocol_spec,
    port_protocol_spec,
)
from .ot_acts import SENT, Act, Exchanges, OtReader, Tally, Talk
from .utils import memoize_analysis, plural

EPL_ETHERTYPE, EPL_V1_ETHERTYPE, EPL_UDP_PORT = 0x88AB, 0x3E3F, 3819
MANAGING, EVERYBODY = 240, 255
_SOC, _PREQ, _PRES, _SOA, _ASND, _AMNI, _AINV = 0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0D
_TYPES = {_SOC: "Start of cycle", _PREQ: "Poll request", _PRES: "Poll response", _SOA: "Start of asynchronous", _ASND: "Asynchronous send",
          _AMNI: "Active managing node", _AINV: "Asynchronous invite"}
_IDENT, _STATUS, _REQUEST, _COMMAND, _OBJECTS = 1, 2, 3, 4, 5  # services of an asynchronous frame
_SERVICES = {_IDENT: "Identification", _STATUS: "Status", _REQUEST: "Request for a command"}
_STATES = {0x00: "off", 0x19: "initializing", 0x29: "resetting", 0x39: "resetting communication", 0x1C: "not active", 0x1D: "pre-operational 1",
           0x5D: "pre-operational 2",
           0x6D: "ready to operate", 0xFD: "operational", 0x4D: "stopped", 0x1E: "basic Ethernet"}
_COMMANDS = {
    0x21: "Start node", 0x22: "Stop node", 0x23: "Enter pre-operational 2", 0x24: "Enable ready to operate", 0x28: "Reset node",
    0x29: "Reset communication", 0x2A: "Reset configuration", 0x2B: "Software reset", 0x62: "Set host name", 0x63: "Flush ARP entry",
}
_ACCESS = {0x01: ("Write object", "write"), 0x02: ("Read object", "read"), 0x03: ("Write all of an object", "write"),
           0x04: ("Read all of an object", "read"),
           0x05: ("Write object by name", "write"), 0x06: ("Read object by name", "read"), 0x20: ("Write file", "control"),
           0x21: ("Read file", "read"), 0x31: ("Write several objects", "write"), 0x32: ("Read several objects", "read")}

_STARTED, _STOPPED = Act("", "", "Node started"), Act("HIGH", "Node stopped over POWERLINK", "Node stopped", "T0858")
_RESTARTED = Act("HIGH", "Node restarted over POWERLINK", "Node restarted", "T0816")
_WRITTEN = Act("MEDIUM", "Objects written over POWERLINK", "Object written", "T0836")
_FILE = Act("HIGH", "File written over POWERLINK", "File written", "T0867")
_ACTS = {0x21: _STARTED, 0x22: _STOPPED, 0x23: _STOPPED, **dict.fromkeys((0x28, 0x29, 0x2A, 0x2B), _RESTARTED)}


@dataclass
class PowerlinkNode:
    """A station of the network."""

    node: str
    address: str
    role: str  # "managing node", "controlled node"
    identity: str = ""
    states: Counter[str] = field(default_factory=Counter)
    frames: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class PowerlinkAnalysis(IndustrialAnalysis):
    nodes: list[PowerlinkNode] = field(default_factory=list)


class _Object(NamedTuple):
    """A request for an object, or the answer (SDO)."""

    number: int
    answer: bool
    refused: bool
    command: int
    data: bytes


def _object(raw: bytes) -> Optional[_Object]:
    """Behind the header of the frame and four bytes that count: None when
    these only open or close a conversation."""
    if len(raw) < 16 or raw[3] != _OBJECTS or not raw[11] and not raw[10] & 0xC0:
        return None
    size = int.from_bytes(raw[12:14], "little")
    return _Object(raw[9], bool(raw[10] & 0x80), bool(raw[10] & 0x40), raw[11], raw[16 : 16 + size])


def _node(number: int, address: str) -> int:
    """Over IP a frame leaves its nodes out: they are the last part of the
    addresses."""
    last = address.rpartition(".")[2]
    return number or (int(last) if last.isdigit() else 0)


class _Reader(Exchanges):
    shared = frozenset({EPL_UDP_PORT})
    protocol = "POWERLINK"

    def __init__(self) -> None:
        super().__init__()
        self.stations: dict[tuple[int, str], PowerlinkNode] = {}
        self.masters: dict[str, tuple[Tally, str]] = {}  # who sends the cycle, and to whom

    def size(self, data: bytes) -> Optional[int]:
        kind = data[0] & 0x7F if len(data) >= 4 else 0
        return len(data) if kind in _TYPES and (data[2] or kind == _ASND and data[3] == _OBJECTS) else 0

    def role(self, payload: bytes) -> Optional[bool]:
        if not self.size(payload):
            return None
        said = _object(payload) if payload[0] & 0x7F == _ASND else None
        if said is not None:
            return not said.answer
        return payload[2] == MANAGING if payload[2] else None  # over IP a frame leaves its nodes out

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        sender, receiver = talk.pair if asks else talk.pair[::-1]
        kind, to, by = raw[0] & 0x7F, _node(raw[1], receiver), _node(raw[2], sender)
        node = self._station(by, sender, origin)
        if kind in (_SOC, _PREQ, _SOA) and by == MANAGING:
            self.masters.setdefault(sender, (Tally(), talk.server if asks else talk.client))[0].add(origin, SENT)
        if kind in (_PRES, _SOA) and len(raw) > 3:
            node.states[_STATES.get(raw[3], f"state 0x{raw[3]:02X}")] += 1
        if kind != _ASND:
            return [_TYPES[kind]]
        service = raw[3]
        if service in (_IDENT, _STATUS) and len(raw) > 6:
            node.states[_STATES.get(raw[6], f"state 0x{raw[6]:02X}")] += 1
            if service == _IDENT and len(raw) >= 114:
                name = raw[82:114].split(b"\0", 1)[0].decode("latin-1").strip()
                numbers = [int.from_bytes(raw[at : at + 4], "little") for at in (30, 34)]
                node.identity = ", ".join(filter(None, (name, f"vendor 0x{numbers[0]:08X} product 0x{numbers[1]:X}")))
        elif service == _COMMAND and len(raw) > 4:
            command = raw[4] - 0x20 if 0x40 <= raw[4] < 0x60 else raw[4]  # 0x20 more with a list of nodes
            name = _COMMANDS.get(command, f"Command 0x{raw[4]:02X}")
            whom = "all nodes" if to == EVERYBODY and command == raw[4] else "several nodes" if to == EVERYBODY else f"node {to}"
            line = talk if asks else talk.turned()
            self.done(line, name, "control" if command < 0x80 else "setup", origin, _ACTS.get(command), whom
                      + (f": {name.lower()}" if command in (0x23, 0x29, 0x2A, 0x2B) else ""))
            return [name]
        elif service == _OBJECTS:
            return [self._access(raw, to, talk if asks else talk.turned(), origin)]
        return [_SERVICES.get(service, f"Service {service}")]

    def _access(self, raw: bytes, to: int, talk: Talk, origin: Any) -> str:
        said = _object(raw)
        if said is None:
            return "Object access: open, close or receipt"
        if said.answer:
            code = int.from_bytes(said.data[:4], "little")
            request = self.answered(talk.turned(), said.number, SDO_ABORTS.get(code, f"error 0x{code:08X}") if said.refused else "")
            return f"{request.name} (answer)" if request is not None else "Answer"
        name, kind = _ACCESS.get(said.command, (f"Object command 0x{said.command:02X}", "other"))
        detail = f"node {to}"
        if said.command in (0x01, 0x02) and len(said.data) >= 4:
            value = said.data[4:12].hex(" ")
            detail += f" object 0x{int.from_bytes(said.data[:2], 'little'):04X}/{said.data[2]}" + (f": {value}" if value and said.command == 1
                else "")
        act = _FILE if said.command == 0x20 else _WRITTEN if kind == "write" else None
        self.asked(talk, said.number, name, kind, origin, act, detail)
        return name

    def _station(self, number: int, address: str, origin: Any) -> PowerlinkNode:
        row = self.stations.get((number, address))
        if row is None:
            row = self.stations[number, address] = PowerlinkNode(str(number), address, "managing node" if number == MANAGING else "controlled node",
                first_seen=origin[1])
        row.frames += 1
        row.last_seen = origin[1]
        return row

    def tell(self) -> None:
        super().tell()
        first, *others = sorted(self.masters.items(), key=lambda row: row[1][0].packet) or [("", (Tally(), ""))]
        for address, (tally, _to) in others:
            self.acts.anomalies.append(IndustrialAnomaly(
                "HIGH", "Second managing node over POWERLINK",
                f"{plural(tally.asked, 'frame')} that only the managing node sends; the first was {first[0]}", address, first[0], tally.first or 0.0,
                attack="T0848", evidence=[f"packet {tally.packet}"]))


class _Version1(OtReader):
    """Its frames are only counted."""

    def size(self, data: bytes) -> Optional[int]:
        return len(data)

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        return ["Frame of version 1"]


@memoize_analysis
def analyze_powerlink(path: Path, show_status: bool = True) -> PowerlinkAnalysis:
    frames, routed = _Reader(), _Reader()
    seen, datagrams, old = analyze_protocols_together(path, [
        ethertype_protocol_spec(path, "POWERLINK", EPL_ETHERTYPE, reader=frames),
        port_protocol_spec(path, "POWERLINK", port_key="powerlink", udp_ports={EPL_UDP_PORT}, reader=routed),
        ethertype_protocol_spec(path, "POWERLINK", EPL_V1_ETHERTYPE, reader=_Version1()),
    ], show_status=show_status)
    if old.protocol_packets:
        seen.errors.append(f"{plural(old.protocol_packets, 'frame')} of POWERLINK version 1 not read.")
    absorb(seen, datagrams)
    absorb(seen, old)
    return PowerlinkAnalysis(**{part.name: getattr(seen, part.name) for part in fields(IndustrialAnalysis)},
                             nodes=sorted([*frames.stations.values(), *routed.stations.values()], key=lambda row: (int(row.node), row.address)))
