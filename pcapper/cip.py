"""EtherNet/IP and CIP, the protocol of Rockwell's and other vendors'
controllers: what was asked of which object and what came back, what of it
changes a controller -- its program, firmware, operating mode, settings or
values -- and which devices, sessions and I/O connections there are.

``--cip`` and ``--enip`` are two views of this one analysis. The requests come
from :mod:`pcapper.cip_wire`, their meaning from :mod:`pcapper.cip_names`.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import cip_names as names
from . import cip_wire, pccc_wire
from .industrial_helpers import IndustrialAnomaly, IndustrialFlow, exposure_anomaly, unusual_port_anomalies
from .lite import UNSUPPORTED, LitePacket
from .ot_acts import Act, Acts, OtAction, OtOperation, Tally
from .ot_ports import on_server_port
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .port_overrides import extra_ports
from .process_values import ProcessValue, Values, ValueWrite
from .transport import size_stats
from .utils import (
    display_safe,
    env_int,
    format_bytes_as_mb,
    format_duration,
    format_ts,
    is_unicast_host_ip,
    memoize_analysis,
    packet_length,
    plural,
    some,
    tcp_ack_of,
    time_of,
    transport_of,
)

CIP_PORT = 44818
CIP_IO_PORT = 2222  # I/O data over UDP, without the encapsulation header
CIP_SECURITY_PORT = 2221  # EtherNet/IP inside TLS or DTLS
_MAX_ROWS = env_int("PCAPPER_MAX_CIP_ROWS", 20_000, minimum=100)
_APART = 120.0  # seconds without a change between two downloads
_IN_VAIN = frozenset({0x04, 0x05, 0x08, 0x14, 0x16})  # what asking for something that is not there gets
_LOGON = 0x378  # Rockwell's object that the software logs on to a second time
_PROBES = 8  # different services or objects that one client tries in vain on one device
# What a project consists of, in the order a finding lists it.
_PARTS = {names.PROGRAM: "program", names.ROUTINE: "routine", names.TASK: "task", names.MODULE: "module", names.TEMPLATE: "data type"}

Pair = tuple[str, str, str]  # client, device, and the slot of the module behind it


@dataclass
class CipTag:
    """A controller tag, or a data file element of a PCCC controller."""

    name: str
    device: str
    read_count: int = 0
    write_count: int = 0
    refused_count: int = 0
    values: Counter[str] = field(default_factory=Counter)  # that were written
    clients: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EngineeringSession:
    """Who the engineering software says is working on the controller."""

    client: str
    device: str
    user: str
    station: str
    program: str
    first_seen: Optional[float] = None


@dataclass
class IdentityInfo:
    """What a device says it is. ``place`` is the slot of a module that was
    asked through the one at ``src_ip``."""

    src_ip: str
    vendor_id: int
    device_type: int
    product_code: int
    revision: str
    serial_number: int
    product_name: str
    place: str = ""
    own_address: str = ""  # that it gives, when it answers from another one

    @property
    def vendor_name(self) -> str:
        return names.VENDORS.get(self.vendor_id, f"vendor {self.vendor_id}")

    @property
    def device_type_name(self) -> str:
        return names.DEVICE_TYPES.get(self.device_type, f"type {self.device_type}")


@dataclass
class EnipSession:
    client: str
    device: str
    port: int
    opened_count: int = 0
    refused_count: int = 0
    message_count: int = 0  # requests of the encapsulation layer
    packets: int = 0
    bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class CipConnection:
    """A connection that a Forward_Open asked for."""

    originator: str
    target: str
    place: str
    kind: str  # "I/O" or "messages"
    points: str  # the assemblies of an I/O connection
    to_target_ms: float
    to_originator_ms: float
    open_count: int = 0
    refused_count: int = 0
    refusals: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class IoFlow:
    producer: str
    consumer: str
    packets: int = 0
    bytes: int = 0
    connections: set[int] = field(default_factory=set)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class CIPAnalysis:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    enip_packets: int = 0  # with EtherNet/IP in them, I/O data included
    enip_bytes: int = 0
    cip_packets: int = 0  # that end a CIP message
    cip_bytes: int = 0
    io_packets: int = 0
    secured_packets: int = 0  # EtherNet/IP over TLS: nothing of it can be read
    requests: int = 0  # those in a Multiple_Service_Packet one by one
    refused: int = 0
    unanswered: int = 0
    lone_answers: int = 0  # whose request was not captured
    first_seen: Optional[float] = None  # of this traffic
    last_seen: Optional[float] = None
    duration_seconds: float = 0.0
    client_ips: Counter[str] = field(default_factory=Counter)
    server_ips: Counter[str] = field(default_factory=Counter)
    enip_commands: Counter[str] = field(default_factory=Counter)  # requests
    enip_errors: Counter[str] = field(default_factory=Counter)
    operations: list[OtOperation] = field(default_factory=list)
    tags: list[CipTag] = field(default_factory=list)
    actions: list[OtAction] = field(default_factory=list)
    values: list[ProcessValue] = field(default_factory=list)  # for --control-loop: tags written or moved
    value_writes: list[ValueWrite] = field(default_factory=list)
    engineers: list[EngineeringSession] = field(default_factory=list)
    identities: list[IdentityInfo] = field(default_factory=list)
    sessions: list[EnipSession] = field(default_factory=list)
    connections: list[CipConnection] = field(default_factory=list)
    io_flows: list[IoFlow] = field(default_factory=list)
    rtt_by_server: dict[str, dict[str, float]] = field(default_factory=dict)  # milliseconds
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def cip_services(self) -> Counter[str]:
        return Counter({row.name: row.request_count for row in self.operations})

    @property
    def targets(self) -> Counter[str]:
        """What was written to, by how often: "10.0.0.9 Motor_Speed"."""
        return Counter({f"{row.device} {row.name}": row.write_count for row in self.tags if row.write_count})

    @property
    def service_endpoints(self) -> dict[str, Counter[str]]:
        return {row.name: row.flows for row in self.operations}


# -- reading requests --------------------------------------------------------
def _address(data: bytes) -> str:
    return ".".join(str(byte) for byte in data[3::-1]) if len(data) >= 4 else ""


def _setting(service: int, path: cip_wire.Path, data: bytes) -> str:
    """What an attribute write sets, in words where the meaning is known."""
    if service == 0x10:
        number, value = path.attribute, data
    elif service == 0x04 and len(data) >= 4:  # a list: its first attribute
        number, value = int.from_bytes(data[2:4], "little"), data[4:]
    else:
        return ""
    word = int.from_bytes(value[:2], "little")
    if path.cls == names.TCP_IP and number == 5 and len(value) >= 12:
        return f"address {_address(value)}, mask {_address(value[4:])}, gateway {_address(value[8:])}"
    if path.cls == names.TCP_IP and number == 3 and value:
        return {0: "fixed address", 1: "address by BOOTP", 2: "address by DHCP"}.get(value[0] & 0x0F, "")
    if path.cls == names.ETHERNET_LINK and number == 6 and len(value) >= 4:
        speed = int.from_bytes(value[2:4], "little")
        return "auto-negotiation on" if word & 1 else f"auto-negotiation off, {speed:,} Mbit/s {'full' if word & 2 else 'half'} duplex"
    if path.cls == names.ETHERNET_LINK and number == 9 and value:
        return {1: "port enabled", 2: "port disabled"}.get(value[0], "")
    if path.cls == names.CLOCK and number == 6 and len(value) >= 8:
        return f"clock set to {format_ts(int.from_bytes(value[:8], 'little') / 1e6)}"
    return ""


def _object(path: cip_wire.Path, rockwell: bool) -> str:
    """ "Ethernet Link instance 1 attribute 6"."""
    return names.class_name(path.cls, rockwell) + (f" instance {path.instance}" if path.instance is not None else "") + (
        f" attribute {path.attribute}" if path.attribute is not None else "")


def _given_name(data: bytes) -> str:
    """The name that a Set_Attribute_List gives to a symbol or a project:
    attribute 1, a length and the text."""
    raw = data[6:6 + int.from_bytes(data[4:6], "little")] if data[2:4] == b"\x01\x00" else b""
    return raw.decode("ascii") if raw.isascii() and raw.decode("ascii").isprintable() else ""


def _wide_texts(data: bytes) -> list[str]:
    """Texts that are each a length and as many two-byte characters."""
    found: list[str] = []
    at = 0
    while at + 2 <= len(data) and len(found) < 8:
        size = int.from_bytes(data[at:at + 2], "little")
        raw = data[at + 2:at + 2 + 2 * size]
        text = raw.decode("utf-16-le", "replace")
        if 2 <= size <= 128 and len(raw) == 2 * size and text.isprintable():
            found.append(text.strip())
            at += 2 * size
        at += 2
    return found


def identity_of(data: bytes) -> Optional[dict[str, Any]]:
    """The Identity object as Get_Attributes_All and ListIdentity give it:
    vendor, type, product code, revision, status, serial number, name."""
    if len(data) < 15 or len(data) < 15 + data[14]:
        return None
    text = data[15:15 + data[14]].decode("utf-8", "replace")
    return {
        "vendor_id": int.from_bytes(data[:2], "little"), "device_type": int.from_bytes(data[2:4], "little"),
        "product_code": int.from_bytes(data[4:6], "little"), "revision": f"{data[6]}.{data[7]}",
        "serial_number": int.from_bytes(data[10:14], "little"),
        "product_name": " ".join("".join(ch if ch.isprintable() else " " for ch in text).split()),
    }


def forward_open(service: int, data: bytes) -> Optional[dict[str, Any]]:
    """A Forward_Open's connection: what it leads to, whether it carries I/O
    data, and how often each side is to send."""
    size = 4 if service == 0x5B else 2  # of the connection parameters
    end = 30 + 2 * size
    if service not in (0x54, 0x5B) or len(data) < end + 2:
        return None
    path = cip_wire.Path(data[end + 2:end + 2 + 2 * data[end + 1]])
    io = data[end] & 0x0F in (0, 1)  # transport class; messages use class 3
    return {
        "place": path.route, "kind": "I/O" if io else "messages",
        "points": (", ".join(map(str, path.points)) or path.tag) if io else "",
        "to_target_ms": round(int.from_bytes(data[22:26], "little") / 1000, 1),
        "to_originator_ms": round(int.from_bytes(data[26 + size:30 + size], "little") / 1000, 1),
    }


# -- sorting them ------------------------------------------------------------
class _Transfer:
    """A program download or upload, or a firmware update: many requests, one act."""

    def __init__(self) -> None:
        self.tally = Tally()
        self.made: Counter[int] = Counter()  # objects created, by class; routines read, by number
        self.touched: Counter[str] = Counter()
        self.given: list[str] = []  # the symbols' names
        self.name = ""  # the project's
        self.size = self.bytes = 0


class _Study:
    """The exchanges of a capture, sorted into rows and acts."""

    def __init__(self) -> None:
        self.requests = self.refused = self.unanswered = self.lone_answers = 0
        self.operations: dict[str, OtOperation] = {}
        self.tags: dict[tuple[str, str], CipTag] = {}
        self.values = Values()  # of the tags that hold a single number
        self.sessions: dict[tuple[str, str, int], EnipSession] = {}
        self.connections: dict[tuple, CipConnection] = {}
        self.io: dict[tuple[str, str], IoFlow] = {}
        self.identities: dict[tuple[str, str], IdentityInfo] = {}
        self.engineers: dict[tuple[str, ...], EngineeringSession] = {}
        self.routes: dict[tuple[str, str, int], str] = {}  # where the messages of a connection go
        self.strangers: set[str] = set()  # devices that say they are not Rockwell's
        self.delays: dict[str, Counter[int]] = defaultdict(Counter)  # microseconds
        self.full = False
        # What was done, in the order it was asked for.
        self.downloads: dict[Pair, list[_Transfer]] = defaultdict(list)
        self.updates: dict[Pair, list[_Transfer]] = defaultdict(list)
        self.uploads: dict[Pair, _Transfer] = {}
        self.modes: list[tuple[Pair, str, Tally]] = []
        self.resets: list[tuple[Pair, int, Tally]] = []
        self.locks: list[tuple[Pair, bool, Tally]] = []
        self.held: dict[Pair, bool] = {}  # whether the last lock was a user's
        self.commands: dict[tuple[Pair, str], Tally] = defaultdict(Tally)
        self.settings: dict[tuple[Pair, str], tuple[Tally, Counter[str], Counter[str]]] = {}
        self.writes: dict[tuple[Pair, bool], tuple[Tally, Counter[str]]] = {}
        self.forces: dict[Pair, tuple[Tally, Counter[str]]] = {}
        self.probes: dict[tuple[str, str], tuple[Tally, set[tuple]]] = {}

    def row(self, rows: dict, key: Any, new: Callable[[], Any], ts: Optional[float] = None) -> Any:
        row = rows.get(key)
        if row is None:
            row = new()
            if len(rows) < _MAX_ROWS:
                rows[key] = row
            else:
                self.full = True
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            if hasattr(row, "last_seen"):
                row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
        return row

    def session(self, client: str, device: str, port: int, ts: Optional[float]) -> EnipSession:
        return self.row(self.sessions, (client, device, port), lambda: EnipSession(client, device, port), ts)

    def identity(self, address: str, told: Optional[dict[str, Any]], place: str = "", own: str = "") -> None:
        if told is None:
            return
        self.identities.setdefault((address, place), IdentityInfo(
            src_ip=address, place=place, own_address=own if own not in ("", "0.0.0.0", address) else "", **told))
        if told["vendor_id"] != 1 and not place:
            self.strangers.add(address)

    def message(self, message: cip_wire.Encapsulated, client: str, device: str, port: int, asked: bool, ts: Optional[float],
                analysis: CIPAnalysis) -> None:
        """An encapsulation message: a session, an error, a device's identity."""
        session = self.session(client, device, port, ts)
        if asked:
            analysis.enip_commands[message.name] += 1
            session.message_count += 1
            return
        if message.status:
            analysis.enip_errors[cip_wire.STATUSES[message.status]] += 1
        if message.command == 0x65:
            session.opened_count += not message.status
            session.refused_count += bool(message.status)
        elif message.command == 0x63:
            for kind, data in cip_wire.items(message.body):
                if kind == 0x0C:  # protocol version, socket address, the Identity object, state
                    self.identity(device, identity_of(data[18:]), own=".".join(map(str, data[6:10])))

    # one request with its answer
    def exchange(self, x: cip_wire.Exchange) -> None:
        if not x.request:
            self.lone_answers += 1
            return
        cls, service, ts = x.path.cls, x.service, x.origin[1]
        rockwell = x.server not in self.strangers
        refusal = None if x.status is None else names.refusal(x.status, x.extended)
        pccc = pccc_wire.in_cip(x.data) if cls == names.PCCC and service == 0x4B else None
        if pccc is not None:
            said = pccc_wire.in_cip(x.answer) if refusal == "" else None
            refusal = said.refusal if said is not None else refusal
            name, kind = f"PCCC {pccc.name}", pccc.kind
        else:
            name, kind = names.service_label(service, cls, rockwell), names.service_kind(service, cls, rockwell)
        self.requests += 1
        row = self.row(self.operations, name, lambda: OtOperation(name, kind))
        row.add(x.client, x.server, refusal, ts)
        self.unanswered += refusal is None
        self.refused += bool(refusal)
        if x.answer_origin is not None and ts is not None and x.answer_origin[1] is not None:
            self.delays[x.server][max(0, round((x.answer_origin[1] - ts) * 1e6))] += 1
        if x.status in _IN_VAIN and not x.path.tag:
            tally, tried = self.probes.setdefault((x.client, x.server), (Tally(), set()))
            tally.add(x.origin, refusal)
            tried.add((cls, service))
        pair = (x.client, x.server, x.route or self.routes.get((x.client, x.server, x.connection or 0), ""))
        if pccc is not None:
            self._pccc(x, pccc, refusal, pair)
        elif cls == names.CONNECTION_MANAGER:
            self._connection(x, refusal)
        elif x.path.tag or cls == names.SYMBOL and service in names.TAG_SERVICES:
            self._tag(x, refusal, pair, x.path.tag or f"tag number {x.path.instance}")
        elif cls == names.IDENTITY and service == 0x01:
            self.identity(x.server, identity_of(x.answer), pair[2])
        elif not rockwell:
            self._standard(x, refusal, pair, kind, False)
        elif not self._rockwell(x, refusal, pair, kind):
            self._standard(x, refusal, pair, kind, True)

    def _connection(self, x: cip_wire.Exchange, refusal: Optional[str]) -> None:
        asked = forward_open(x.service, x.data)
        if asked is None:
            return
        row = self.row(self.connections, (x.client, x.server, *asked.values()), lambda: CipConnection(x.client, x.server, **asked), x.origin[1])
        row.open_count += 1
        if refusal:
            row.refused_count += 1
            row.refusals[refusal] += 1
        elif refusal == "" and asked["place"] and len(self.routes) < _MAX_ROWS:
            self.routes[(x.client, x.server, int.from_bytes(x.answer[:4], "little"))] = asked["place"]

    def _tag(self, x: cip_wire.Exchange, refusal: Optional[str], pair: Pair, name: str, value: Optional[str] = None) -> None:
        """``value`` is what a PCCC command writes, None for a read of one."""
        writes = value is not None or x.path.cls != names.PCCC and x.service in names.TAG_WRITES
        row = self.row(self.tags, (x.server, name), lambda: CipTag(name, x.server), x.origin[1])
        row.clients[x.client] += 1
        row.refused_count += bool(refusal)
        number = names.amount(x.service, x.data, x.answer or b"") if not refusal and x.path.cls != names.PCCC else None
        if number is not None and writes:
            self.values.wrote((x.server, name), number, x.client, x.origin)
        elif number is not None:
            self.values.saw((x.server, name), number, x.origin[1])
        if not writes:
            row.read_count += x.path.cls == names.PCCC or x.service in names.TAG_READS
            return
        row.write_count += 1
        value = names.written_value(x.service, x.data) if value is None else value
        if value and (value in row.values or len(row.values) < 50):
            row.values[value] += 1
        tally, written = self.writes.setdefault((pair, names.is_safety_tag(name)), (Tally(), Counter()))
        tally.add(x.origin, refusal)
        written[f"{name}: {value}" if value else name] += 1

    def _pccc(self, x: cip_wire.Exchange, message: pccc_wire.Message, refusal: Optional[str], pair: Pair) -> None:
        code = (message.command, message.function or 0)
        element, force = message.target()
        if code == (0x0F, 0x80) and message.data:
            self.modes.append((pair, pccc_wire.MODES.get(message.data[0], f"number {message.data[0]}"), Tally().add(x.origin, refusal)))
        elif code in pccc_wire.DOWNLOADS:
            _current(self.downloads[pair], x.origin[1]).tally.add(x.origin, refusal)
        elif code in pccc_wire.UPLOADS:
            self.uploads.setdefault(pair, _Transfer()).tally.add(x.origin, refusal)
        elif message.kind == "control":
            self.commands[(pair, f"PCCC {message.name}")].add(x.origin, refusal)
        elif force and message.kind == "write":
            tally, places = self.forces.setdefault(pair, (Tally(), Counter()))
            tally.add(x.origin, refusal)
            places[f"{force} {element}"] += 1
        elif element or message.kind == "write":
            self._tag(x, refusal, pair, element or "data file", message.written() if message.kind == "write" else None)

    def _rockwell(self, x: cip_wire.Exchange, refusal: Optional[str], pair: Pair, kind: str) -> bool:
        """A request to one of Rockwell's own objects; False when it says no
        more than a standard one."""
        cls, service, ts = x.path.cls, x.service, x.origin[1]
        if cls == names.MODE:
            if service in (0x06, 0x07):
                self.modes.append((pair, "run" if service == 0x06 else "program", Tally().add(x.origin, refusal)))
            elif service == 0x5C:
                self._engineer(x)
            elif kind != "read" and self.downloads.get(pair):
                _current(self.downloads[pair], ts).tally.add(x.origin, refusal)
            else:
                return False
        elif cls == _LOGON and service == 0x4B:
            self._engineer(x)
        elif cls == names.LOCK:
            # With data 1 it is the lock that a user asks for; the software
            # also locks for a moment around each edit of its own.
            if service == 0x4B:
                self.held[pair] = x.data[:1] == b"\x01"
            if service in (0x4B, 0x4C) and self.held.get(pair, True):
                self.locks.append((pair, service == 0x4B, Tally().add(x.origin, refusal)))
        elif cls == names.FIRMWARE and kind == "control":
            update = _current(self.updates[pair], ts)
            update.tally.add(x.origin, refusal)
            if service == 0x4B:
                update.size = int.from_bytes(x.data[:4], "little")
            elif refusal == "":
                update.made[cls] += 1
                update.bytes += len(x.data)
        elif cls == names.ROUTINE and service == 0x4C:
            if refusal == "":
                upload = self.uploads.setdefault(pair, _Transfer())
                upload.tally.add(x.origin, refusal)
                upload.made[x.path.instance or 0] += 1
                upload.bytes += len(x.answer)
        elif cls == names.DATA and service in (0x50, 0x51) and not self.downloads.get(pair):
            value = names.written_value(0x4E, x.data[4:]) if service == 0x51 else plural(len(x.data) - 6, "byte")
            self._tag(x, refusal, pair, f"data block {x.path.instance}", value)
        elif cls in names.PROJECT_CLASSES and kind == "control":
            change = _current(self.downloads[pair], ts)
            change.tally.add(x.origin, refusal)
            change.touched[names.service_label(service, cls)] += 1
            if service == 0x08 and not refusal:
                change.made[cls or 0] += 1
            elif service == 0x04 and cls == names.PROJECT:
                change.name = _given_name(x.data) or change.name
            elif service == 0x04 and cls == names.SYMBOL and len(change.given) < 5000:
                change.given.append(_given_name(x.data))
        else:
            return cls in names.PROJECT_CLASSES or cls in names.SESSION_CLASSES or cls == names.FIRMWARE
        return True

    def _engineer(self, x: cip_wire.Exchange) -> None:
        """The engineering software logs on: user, computer, and in the
        second of its two messages its own name."""
        user, station, program = (_wide_texts(x.data) + ["", "", ""])[:3]
        if user:
            row = self.engineers.setdefault((x.client, x.server, user), EngineeringSession(x.client, x.server, user, station, "", x.origin[1]))
            row.program = row.program or (program if x.path.cls == _LOGON else "")

    def _standard(self, x: cip_wire.Exchange, refusal: Optional[str], pair: Pair, kind: str, rockwell: bool) -> None:
        cls, service = x.path.cls, x.service
        if service == 0x05 and cls == names.IDENTITY:
            self.resets.append((pair, x.data[0] if x.data else 0, Tally().add(x.origin, refusal)))
        elif kind == "control":
            self.commands[(pair, f"{names.service_name(service, cls, rockwell)} of {_object(x.path, rockwell) or 'the device'}")].add(x.origin, refusal)
        elif kind == "write":
            tally, targets, said = self.settings.setdefault((pair, _about(cls, rockwell)), (Tally(), Counter(), Counter()))
            tally.add(x.origin, refusal)
            name = (_object(x.path, rockwell) or "an object whose path is damaged") + (f" ({names.service_name(service, cls, rockwell)})" if service not in names.SETS else "")
            if name in targets or len(targets) < 1000:
                targets[name] += 1
            words = _setting(service, x.path, x.data)
            if words and len(said) < 100:
                said[words] += 1


def _about(class_id: Optional[int], rockwell: bool) -> str:
    """What kind of settings an object holds: a key of :data:`_SETTINGS`."""
    for kind, classes in (("network", names.NETWORK_CLASSES), ("security", names.SECURITY_CLASSES), ("safety", names.SAFETY_CLASSES),
                          ("file", {names.FILE}), ("clock", {names.TIME_SYNC, names.CLOCK} if rockwell else {names.TIME_SYNC})):
        if class_id in classes:
            return kind
    return "other"


def _current(transfers: list[_Transfer], ts: Optional[float]) -> _Transfer:
    """The transfer that a request belongs to: the last one, unless that has
    been over for a while."""
    last = transfers[-1].tally.last if transfers else None
    if not transfers or (ts is not None and last is not None and ts - last > _APART):
        transfers.append(_Transfer())
    return transfers[-1]


# -- what was done -----------------------------------------------------------
_SETTINGS = {
    "network": Act("HIGH", "Network settings changed over CIP", "Network settings changed", "T0836"),
    "security": Act("HIGH", "CIP Security settings changed", "Security settings changed", "T0836"),
    "safety": Act("HIGH", "CIP Safety object changed", "Safety object changed", "T0836"),
    "file": Act("HIGH", "File written to a device over CIP", "File written", "T0867", "Files"),
    "clock": Act("LOW", "Controller clock set over CIP", "Clock set"),
    "other": Act("MEDIUM", "Object attributes written over CIP", "Attributes written", "T0836"),
}


class _Acts(Acts):
    """What was done to the controllers, in order of time and as findings."""

    def done(self, pair: Pair, tally: Tally, severity: str, title: str, action: str, detail: str, attack: str,
             counted: Optional[Counter[str]] = None, one: bool = False, told_by: str = "") -> None:
        """``one``: the requests that the tally counts are one act."""
        client, device, place = pair
        self.tell(client, device, tally, severity, title, action, ", ".join(text for text in (detail, place) if text), attack, counted,
                  "accepted" if one and tally.accepted == tally.asked else "", told_by)

    def download(self, pair: Pair, change: _Transfer, modes: Iterable[tuple[str, Tally]]) -> None:
        stopped = started = None
        for mode, tally in modes:
            if mode == "program" and stopped is None:
                stopped = tally.first
            elif mode == "run":
                started = tally.first
        parts = [plural(change.made[cls], noun) for cls, noun in _PARTS.items() if change.made[cls]]
        tags = sum(name != "" and ":" not in name for name in change.given)
        parts += [plural(tags, "tag")] if tags else []
        if change.name:
            parts[:1] = [f'"{display_safe(change.name)}": {parts[0]}' if parts else f'"{display_safe(change.name)}"']
        detail = ", ".join(parts)
        if stopped is not None:
            pause = f"stopped for {format_duration(started - stopped)}" if started is not None and started >= stopped else "left in program mode"
            detail += ("; " if detail else "") + pause
        if change.touched and not (change.name or change.made[names.PROGRAM] or change.made[names.TASK]):
            code = change.made[names.ROUTINE] or any(label.endswith((" Program", " Routine", " Task")) for label in change.touched)
            self.done(pair, change.tally, "HIGH" if code else "MEDIUM", "Controller project changed online", "Project changed online",
                      detail or some(change.touched), "T0889" if code else "T0836", change.touched, one=True)
            return
        given = Counter(name for name in change.given if name.startswith(("Program:", "Routine:", "Task:")))
        self.done(pair, change.tally, "HIGH", "Program downloaded to a controller", "Program downloaded", detail, "T0843", given, one=True)

    def firmware(self, pair: Pair, update: _Transfer, restarted: bool, device: Optional[IdentityInfo]) -> None:
        blocks = update.made[names.FIRMWARE]
        whole = blocks and not update.tally.refused and update.bytes >= update.size
        detail = f"{format_bytes_as_mb(update.size or update.bytes)} in {plural(blocks, 'block')}"
        detail += (", then restarted" if restarted else ", no restart captured") if whole else ", not complete"
        module = device is not None and device.device_type_name != names.DEVICE_TYPES[0x0E]
        self.done(pair, update.tally, "HIGH", "Firmware written to a device", "Firmware written", detail,
                  "T1693.002" if module else "T1693.001", one=True)

    def command(self, pair: Pair, label: str, tally: Tally) -> None:
        pccc = label.startswith("PCCC ")
        restart = "Shutdown" in label or "Restart" in label
        self.done(pair, tally, "HIGH", "Controller command sent over PCCC" if pccc else "Device command sent over CIP",
                  "Controller command sent" if pccc else "Device command sent", label.removeprefix("PCCC "),
                  "T0816" if restart else "T0858" if pccc else "T1692.001")


def _near(tally: Tally, other: Tally) -> bool:
    """Whether something happened during a transfer, or right around it."""
    if tally.first is None or tally.last is None or other.first is None or other.last is None:
        return True
    return other.first - _APART / 4 <= tally.first and tally.last <= other.last + _APART


def _acts_of(study: _Study) -> _Acts:
    acts = _Acts()
    told: set[int] = set()  # mode changes and restarts that belong to a transfer
    for pair, changes in study.downloads.items():
        for change in changes:
            its = [(mode, tally) for where, mode, tally in study.modes if where == pair and _near(tally, change.tally)]
            told.update(id(tally) for _mode, tally in its)
            told.update(id(tally) for (where, about), (tally, _targets, _said) in study.settings.items()
                        if where == pair and about in ("other", "clock") and _near(tally, change.tally))
            acts.download(pair, change, its)
    for pair, updates in study.updates.items():
        for update in updates:
            restarts = [tally for where, _kind, tally in study.resets if where[:2] == pair[:2] and _near(tally, update.tally)]
            told.update(map(id, restarts))
            acts.firmware(pair, update, any(not tally.failed for tally in restarts), study.identities.get(pair[1:]))
    for pair, upload in study.uploads.items():
        code = f"the code of {plural(len(upload.made), 'routine')}, {format_bytes_as_mb(upload.bytes)}" if upload.made else ""
        acts.done(pair, upload.tally, "MEDIUM", "Program uploaded from a controller", "", code, "T0845", one=True)
    for pair, mode, tally in study.modes:
        if id(tally) not in told:
            short, _comma, rest = mode.partition(", ")
            acts.done(pair, tally, "HIGH", f"Controller switched to {short} mode", f"Set to {short} mode", rest, "T0858")
    for pair, kind, tally in study.resets:
        if id(tally) in told:
            continue
        if kind:
            acts.done(pair, tally, "CRITICAL", "Device reset to factory settings", "Reset to factory settings",
                      "address and configuration are lost" if kind == 1 else "configuration is lost, the address kept", "T0816")
        else:
            acts.done(pair, tally, "HIGH", "Device restarted over CIP", "Device restarted", "", "T0816")
    for (pair, label), tally in study.commands.items():
        acts.command(pair, label, tally)
    for pair, (tally, places) in study.forces.items():
        acts.done(pair, tally, "HIGH", "Inputs or outputs forced over PCCC", "I/O forced",
                  f"{some(places)}: a value that overrides the real one", "T0835", places)
    for (pair, about), (tally, targets, said) in study.settings.items():
        if id(tally) in told:
            continue
        act = _SETTINGS[about]
        probed = tally.failed and len(study.probes.get(pair[:2], (None, ()))[1]) >= _PROBES  # told as such below
        acts.done(pair, tally, "" if probed else act.severity, act.title, act.action, some(said or targets), act.attack, targets,
                  told_by=act.told_by)
    for (pair, safety), (tally, written) in study.writes.items():
        shown = some([name for name, _count in written.most_common()])
        acts.done(pair, tally, "HIGH" if safety else "MEDIUM", "Safety tags written" if safety else "Values written to controller tags",
                  "Safety tags written" if safety else "Tags written", shown, "T0836", written)
    for pair, locks, tally in study.locks:
        acts.done(pair, tally, "LOW" if locks else "", "Controller locked for others", "Controller locked" if locks else "Controller unlocked", "", "")
    for (client, device), (tally, tried) in study.probes.items():
        if len(tried) >= _PROBES:
            objects = len({cls for cls, _service in tried})
            acts.anomalies.append(IndustrialAnomaly(
                "MEDIUM", "CIP services tried in vain", f"{len(tried):,} different requests to {plural(objects, 'object')} got: {some(tally.refused)}",
                client, device, tally.first or 0.0, attack="T0888", evidence=[f"packet {tally.packet}"]))
    return acts


def _enip_findings(study: _Study, path: Path) -> list[IndustrialAnomaly]:
    """What concerns the EtherNet/IP sessions, whatever was asked in them."""
    rows = list(study.sessions.values())
    exposed = exposure_anomaly("EtherNet/IP", [(row.client, row.device, row.packets, row.first_seen) for row in rows]
                               + [(flow.producer, flow.consumer, flow.packets, flow.first_seen) for flow in study.io.values()])
    found = [exposed] if exposed is not None else []
    for row in rows:
        if row.refused_count:
            found.append(IndustrialAnomaly(
                "LOW", "EtherNet/IP session refused", f"{row.refused_count:,} of {plural(row.refused_count + row.opened_count, 'attempt')}",
                row.client, row.device, row.first_seen or 0.0))
    found += unusual_port_anomalies(
        "EtherNet/IP", ("enip", "cip"), path,
        [IndustrialFlow(row.client, row.device, row.port, "TCP", row.packets, 0, row.first_seen, row.last_seen) for row in rows if row.packets],
        frozenset({("TCP", CIP_PORT)}))
    for one in found:
        one.told_by = "EtherNet/IP"
    return found


# -- the capture -------------------------------------------------------------
def _wanted(ports: frozenset[int]) -> Callable[[LitePacket], bool]:
    """Which records the loop below can use, told by their headers."""
    known: set[tuple[int, int]] = set()

    def keep(record: LitePacket) -> bool:
        l4 = record.lite_ports()
        if l4 is None:
            return False
        if l4 is UNSUPPORTED:
            return True
        sport, dport, data, start = l4[1], l4[2], record.original, l4[7]
        if on_server_port(sport, dport, ports) or CIP_IO_PORT in (sport, dport) or CIP_SECURITY_PORT in (sport, dport) or (sport, dport) in known:
            return True
        if data[start + 1:start + 2] != b"\x00" or data[start] not in (0x65, 0x6F, 0x70):
            return False
        whole = record.wire_payload()
        if whole is None or not cip_wire.proves(whole[0]):
            return False
        known.update(((sport, dport), (dport, sport)))
        return True

    return keep


def _asks(message: cip_wire.Encapsulated) -> bool:
    """Whether a message is a client's, where the ports don't tell."""
    if message.command == 0x65:
        return not message.session  # a session is asked for with none
    if message.command in (0x6F, 0x70):
        for kind, data in cip_wire.items(message.body[6:]):
            if kind in (0xB1, 0xB2):
                return not (data[2:3] if kind == 0xB1 else data[:1]) >= b"\x80"
    return not message.body


@memoize_analysis
def analyze_cip(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> CIPAnalysis:
    analysis = CIPAnalysis(path=path)
    study = _Study()
    reader = cip_wire.CipReader()
    ports = frozenset({CIP_PORT}).union(*(extra_ports(step, kind, path) for step in ("cip", "enip") for kind in ("tcp", "udp")))
    clients: dict[tuple, bool] = {}  # the ends of a flow that has shown a message -> whether they are the client's
    unproven: dict[tuple, list[tuple[Optional[float], int]]] = {}  # packets of one that has not yet
    stats = PassStats()

    def count(ends: tuple, ts: Optional[float], size: int, carries: bool) -> None:
        """A packet with EtherNet/IP in it."""
        analysis.enip_packets += 1
        analysis.enip_bytes += size
        if carries:
            analysis.cip_packets += 1
            analysis.cip_bytes += size
        _span(analysis, ts)
        client, device, port = _roles(ends, clients[ends])
        for address, roles in ((client, analysis.client_ips), (device, analysis.server_ips)):
            if is_unicast_host_ip(address):
                roles[address] += 1
        session = study.session(client, device, port, ts)
        session.packets += 1
        session.bytes += size

    def told(messages: list[cip_wire.Encapsulated], ts: Optional[float]) -> None:
        """What a packet brought to light: its own messages, or some that
        were held back for a missing one."""
        for message in messages:
            ends = message.ends
            if ends not in clients:
                back = (ends[2], ends[3], ends[0], ends[1])
                clients[ends] = ends[3] in ports if (ends[1] in ports) != (ends[3] in ports) else _asks(message)
                clients[back] = not clients[ends]
                for early_ends in (ends, back):
                    for early, its_size in unproven.pop(early_ends, []):
                        count(early_ends, early, its_size, False)
            study.message(message, *_roles(ends, clients[ends]), clients[ends], ts if ts is not None else message.origin[1], analysis)
        for exchange in reader.exchanges():
            study.exchange(exchange)

    try:
        for position, pkt in enumerate(iter_packets(
                path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_wanted(ports), stats=stats), 1):
            size = packet_length(pkt)
            analysis.total_packets += 1
            analysis.total_bytes += size
            flow = transport_of(pkt)
            if flow is None:
                continue
            is_tcp, src, dst, sport, dport, seq, flags, payload, lost = flow
            ends, back = (src, sport, dst, dport), (dst, dport, src, sport)
            ts = time_of(pkt)
            if is_tcp and flags & 0x02:
                told(reader.opened(ends, seq), ts)
                for key in (ends, back):  # another connection, which may be another program's
                    clients.pop(key, None)
                    unproven.pop(key, None)
            if reader.waiting and is_tcp and flags & 0x10:
                told(reader.acknowledged(ends, tcp_ack_of(pkt) or 0), ts)
            if not payload:
                continue
            if CIP_IO_PORT in (sport, dport) and not is_tcp:
                io = cip_wire.io_data(payload)
                if io is not None:
                    analysis.enip_packets += 1
                    analysis.enip_bytes += size
                    analysis.io_packets += 1
                    _span(analysis, ts)
                    row = study.row(study.io, (src, dst), lambda: IoFlow(src, dst), ts)  # noqa: B023 - called at once
                    row.packets += 1
                    row.bytes += size
                    row.connections.add(io[0])
                    continue
            if CIP_SECURITY_PORT in (sport, dport):
                analysis.secured_packets += payload[:1] in (b"\x16", b"\x17") and payload[1:2] in (b"\x03", b"\xfe")
                continue
            if ends not in clients and not on_server_port(sport, dport, ports) and not cip_wire.proves(payload):
                continue
            messages = reader.feed(ends, seq if is_tcp else None, payload, lost, (frame_number(pkt, stats.position(position)), ts))
            told(messages, ts)
            if ends in clients:
                count(ends, ts, size, any(message.command in (0x6F, 0x70) for message in messages))
            elif len(unproven) < _MAX_ROWS:
                unproven.setdefault(ends, []).append((ts, size))
        told(reader.rest(), None)
    except Exception as exc:  # noqa: BLE001 - what was read so far is still true
        analysis.errors.append(f"Reading stopped at an error: {type(exc).__name__}: {exc}")
    for exchange in reader.finish():
        study.exchange(exchange)
    if stats.active:
        analysis.total_packets, analysis.total_bytes = stats.packets, stats.bytes
    _finish(analysis, study)
    return analysis


def _roles(ends: tuple, from_client: bool) -> tuple[str, str, int]:
    """Client, device and the device's port."""
    return (ends[0], ends[2], ends[3]) if from_client else (ends[2], ends[0], ends[1])


def _span(analysis: CIPAnalysis, ts: Optional[float]) -> None:
    if ts is not None:
        analysis.first_seen = ts if analysis.first_seen is None else min(analysis.first_seen, ts)
        analysis.last_seen = ts if analysis.last_seen is None else max(analysis.last_seen, ts)


def _finish(analysis: CIPAnalysis, study: _Study) -> None:
    analysis.requests, analysis.refused, analysis.unanswered, analysis.lone_answers = (
        study.requests, study.refused, study.unanswered, study.lone_answers)
    analysis.duration_seconds = max(0.0, (analysis.last_seen or 0.0) - (analysis.first_seen or 0.0))
    analysis.operations = sorted(study.operations.values(), key=lambda row: (-row.request_count, row.name))
    analysis.values, analysis.value_writes = study.values.rows(), study.values.writes
    analysis.tags = sorted(study.tags.values(), key=lambda row: (-row.write_count, -row.read_count, row.device, row.name))
    analysis.sessions = sorted(study.sessions.values(), key=lambda row: (-row.packets, row.client, row.device, row.port))
    analysis.connections = sorted(
        study.connections.values(), key=lambda row: (row.kind, row.originator, row.target, row.place, row.points, row.to_target_ms))
    analysis.io_flows = sorted(study.io.values(), key=lambda row: (-row.packets, row.producer, row.consumer))
    analysis.identities = sorted(study.identities.values(), key=lambda row: (row.src_ip, row.place))
    analysis.engineers = list(study.engineers.values())
    analysis.rtt_by_server = {
        server: {name: value if name == "count" else round(value / 1000, 3) for name, value in size_stats(delays).items()}
        for server, delays in sorted(study.delays.items())}
    acts = _acts_of(study)
    analysis.actions = acts.in_order()
    analysis.anomalies = acts.anomalies + _enip_findings(study, analysis.path)
    if study.full:
        analysis.errors.append(f"Only the first {_MAX_ROWS:,} tags, sessions and connections are listed (PCAPPER_MAX_CIP_ROWS)")
