"""Modbus/TCP: who polls what and how often, what was written and whether the
device took it, what else was done to a device, and what was tried in vain.

The messages come from :mod:`pcapper.modbus_wire`, each request with its
answer. A write is an ordinary act of an operator station, so it is a MEDIUM
finding to check against the plant's masters and change times; a refused one
changed nothing and is LOW.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import modbus_wire as wire
from .industrial_helpers import IndustrialAnomaly, IndustrialFlow, exposure_anomaly, unusual_port_anomalies
from .lite import UNSUPPORTED, LitePacket
from .ot_acts import Act, Acts, Foreign, OtAction, OtOperation, Talk, Tally, foreign_anomalies
from .ot_ports import on_server_port
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .port_overrides import extra_ports
from .process_values import ProcessValue, Values, ValueWrite
from .transport import size_stats
from .utils import env_int, memoize_analysis, packet_length, plural, some, tcp_ack_of, time_of, transport_of

MODBUS_TCP_PORT = 502
# Named as the timeline and older callers know them.
_MAX_ROWS = env_int("PCAPPER_MAX_MODBUS_ROWS", 20_000, minimum=100)
_MAX_REGISTERS = 50_000  # whose values are followed: a large plant reads tens of thousands
_IN_VAIN = 8  # different functions, or 10 addresses or units, that one client tries on one device
_IN_VAIN_PLACES = 10
_MANY, _SHARE = 20, 0.2  # requests or answers without their counterpart that are worth a word
_IDENTITY = frozenset({17, 43})

Pair = tuple[str, str]  # client and device


@dataclass
class ModbusTalk:
    """What one client asked of one device."""

    client: str
    server: str
    port: int
    request_count: int = 0
    write_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    lone_count: int = 0  # answers whose request was not captured
    packets: int = 0
    bytes: int = 0
    units: set[int] = field(default_factory=set)
    intervals: Counter[int] = field(default_factory=Counter)  # milliseconds between two equal reads
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ModbusWrites:
    """The writes of one client with one function to one unit."""

    client: str
    server: str
    unit: int
    function: str
    write_count: int = 0
    accepted_count: int = 0
    refused_count: int = 0
    places: Counter[str] = field(default_factory=Counter)  # "holding registers 5-7"
    values: Counter[str] = field(default_factory=Counter)
    refusals: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ModbusWrite:
    """One write, for the log and for the reports on commands."""

    ts: Optional[float]
    packet: int
    client: str
    server: str
    unit: int
    function: str
    place: str
    value: str
    outcome: str


@dataclass
class ModbusRead:
    """A range of coils or registers that is polled."""

    server: str
    unit: int
    place: str
    read_count: int = 0
    refused_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)
    intervals: Counter[int] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ModbusDevice:
    """A device, or one of several behind a gateway, with what it says it is."""

    server: str
    unit: int
    identity: str = ""
    request_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    write_count: int = 0
    texts: Counter[str] = field(default_factory=Counter)  # readable text in its registers


@dataclass
class ModbusAnalysis:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    modbus_packets: int = 0
    modbus_bytes: int = 0
    request_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    lone_count: int = 0  # answers whose request was not captured
    first_seen: Optional[float] = None  # of this traffic
    last_seen: Optional[float] = None
    duration: float = 0.0
    client_ips: Counter[str] = field(default_factory=Counter)  # requests
    server_ips: Counter[str] = field(default_factory=Counter)  # answers
    operations: list[OtOperation] = field(default_factory=list)
    talks: list[ModbusTalk] = field(default_factory=list)
    writes: list[ModbusWrites] = field(default_factory=list)
    reads: list[ModbusRead] = field(default_factory=list)
    devices: list[ModbusDevice] = field(default_factory=list)
    write_log: list[ModbusWrite] = field(default_factory=list)
    actions: list[OtAction] = field(default_factory=list)
    targets: Counter[str] = field(default_factory=Counter)  # "10.0.0.5 unit 1 holding register 40", by its writes
    rtt_by_server: dict[str, dict[str, float]] = field(default_factory=dict)  # milliseconds
    values: list[ProcessValue] = field(default_factory=list)  # for --control-loop: those written or moved
    value_writes: list[ValueWrite] = field(default_factory=list)
    # For --baseline, from reads and writes: (server, unit, type, address) ->
    # [lowest, highest, samples, time of the first lowest, of the first highest].
    register_ranges: dict[tuple[str, int, str, int], list] = field(default_factory=dict)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def request_func_counts(self) -> Counter[str]:
        return Counter({row.name: row.request_count for row in self.operations})


# -- sorting the requests ----------------------------------------------------
class _Study:
    def __init__(self) -> None:
        self.operations: dict[str, OtOperation] = {}
        self.talks: dict[tuple[str, str, int], ModbusTalk] = {}
        self.writes: dict[tuple, ModbusWrites] = {}
        self.reads: dict[tuple, ModbusRead] = {}
        self.devices: dict[tuple[str, int], ModbusDevice] = {}
        self.log: list[ModbusWrite] = []
        self.values = Values(lambda unit, kind, number: f"unit {unit} {kind} {number}", _MAX_REGISTERS)
        self.delays: dict[str, Counter[int]] = defaultdict(Counter)  # microseconds
        self.asked_at: dict[tuple, float] = {}  # when a range was last read
        self.full: set[str] = set()
        self.targets: Counter[str] = Counter()
        # For the findings: what was changed by (client and device, kind of change, unit).
        self.tallies: dict[tuple[Pair, str, int], tuple[Tally, Counter[str]]] = {}
        self.refused_reads: dict[Pair, Tally] = defaultdict(Tally)
        self.functions_in_vain: dict[Pair, tuple[Tally, set[str]]] = {}
        self.places_in_vain: dict[Pair, tuple[Tally, set[tuple]]] = {}
        self.units: dict[Pair, dict[int, list]] = defaultdict(dict)  # unit: [answered by it, in vain, first origin]
        self.asked_identity: dict[str, tuple[Tally, Counter[str]]] = {}
        self.asked_other: Counter[str] = Counter()
        self.undefined: dict[Pair, tuple[Tally, Counter[str]]] = {}
        self.confirmed_other: dict[Pair, tuple[Tally, list[str]]] = {}
        self.oversized: dict[Pair, tuple[Tally, list[str]]] = {}

    def row(self, rows: dict, key: Any, new: Callable[[], Any], what: str, ts: Optional[float] = None) -> Any:
        row = rows.get(key)
        if row is None:
            row = new()
            if len(rows) < _MAX_ROWS:
                rows[key] = row
            else:
                self.full.add(what)
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)
        return row

    def talk(self, client: str, server: str, port: int) -> ModbusTalk:
        return self.row(self.talks, (client, server, port), lambda: ModbusTalk(client, server, port), "conversations")

    def exchange(self, x: wire.Exchange) -> None:
        """One request with its answer."""
        code, refusal, ts = x.function, x.refusal, x.origin[1]
        pair, name = (x.client, x.server), wire.function_name(code, x.data)
        writes, span, kind = code in wire.WRITES, wire.span_of(code, x.data), wire.kind_of(code, name)
        self.operations.setdefault(name, OtOperation(name, kind, told_by="Modicon UMAS" if x.function == wire.UMAS else "")).add(x.client, x.server, refusal, ts)
        device = self.row(self.devices, (x.server, x.unit), lambda: ModbusDevice(x.server, x.unit), "devices")
        talk = self.talk(x.client, x.server, x.port)
        talk.units.add(x.unit)
        for row in (device, talk):
            row.request_count += 1
            row.write_count += writes
            row.refused_count += bool(refusal)
            row.unanswered_count += refusal is None
        if x.answer_origin is not None and ts is not None and x.answer_origin[1] is not None:
            self.delays[x.server][max(0, round((x.answer_origin[1] - ts) * 1e6))] += 1
        self._places(x, pair, name, refusal, span)
        if x.confirms_other:
            tally, shown = self.confirmed_other.setdefault(pair, (Tally(), []))
            tally.add(x.origin, refusal)
            if len(shown) < 2:
                shown.append(f"asked for {_told(x, x.data)}, answered {_told(x, x.answer or b'')}")
        if x.oversized:
            tally, shown = self.oversized.setdefault(pair, (Tally(), []))
            tally.add(x.origin, refusal)
            if len(shown) < 2:
                shown.append(f"{name} with {len(x.data):,} bytes")
        if writes:
            self._write(x, pair, name, refusal, span)
        elif span is not None:
            self._read(x, refusal, span, talk)
        if refusal == "":
            self._values_read(x)
        if kind == "control":
            self.tally(pair, name, x.unit).add(x.origin, refusal)
        if x.answer and refusal == "" and code in _IDENTITY:
            said = wire.identity_of(x.answer) if code == 43 else {"id": wire.server_id_of(x.answer)}
            text = ", ".join(dict.fromkeys(value for key, value in said.items() if value and key != "vendor URL"))
            device.identity = max(device.identity, text, key=len)

    def answer_alone(self, ends: wire.Ends, message: wire.Message) -> None:
        """An answer whose request the capture lacks. One to a write tells of
        it all the same: it repeats the place, and a single value; a refusal
        says what was asked for, if not where."""
        x = wire.Exchange(ends, message)
        x.answer, x.error = message.data, message.error
        if message.refused:
            x.data = b""
        pair, name = (x.client, x.server), wire.function_name(x.function, x.data)
        if x.function in wire.WRITES:
            self.talk(x.client, x.server, x.port).write_count += 1
            self._write(x, pair, name, x.refusal, wire.span_of(x.function, x.data) if x.data and x.function != 23 else None, "request not captured")
        elif x.refusal:
            self.refused_reads[pair].add(x.origin, x.refusal)

    def tally(self, pair: Pair, about: str, unit: int, place: str = "") -> Tally:
        tally, places = self.tallies.setdefault((pair, about, unit), (Tally(), Counter()))
        if place in places or len(places) < 1000:
            places[place] += 1
        return tally

    def _places(self, x: wire.Exchange, pair: Pair, name: str, refusal: Optional[str], span: Optional[wire.Span]) -> None:
        """What shows a client that looks around: identity requests, and
        functions, addresses and units that the device doesn't have."""
        code = x.function
        if code in _IDENTITY:
            tally, devices = self.asked_identity.setdefault(x.client, (Tally(), Counter()))
            tally.add(x.origin, refusal)
            devices[x.server] += 1
        elif code != 8:
            self.asked_other[x.client] += 1
        if wire.is_undefined(code):
            tally, names = self.undefined.setdefault(pair, (Tally(), Counter()))
            tally.add(x.origin, refusal)
            names[name] += 1
        if x.error == 1 or refusal is None and wire.is_undefined(code):
            tally, tried = self.functions_in_vain.setdefault(pair, (Tally(), set()))
            tally.add(x.origin, refusal)
            tried.add(name)
        elif x.error == 2 and span is not None:
            tally, places = self.places_in_vain.setdefault(pair, (Tally(), set()))
            tally.add(x.origin, refusal)
            places.add((x.unit, span.kind, span.start))
        if refusal and wire.kind_of(code, name) not in ("write", "control"):  # those are told as what they are
            self.refused_reads[pair].add(x.origin, refusal)
        unit = self.units[pair].setdefault(x.unit, [0, 0, x.origin])
        unit[refusal is None or x.error in (10, 11)] += 1

    def _write(self, x: wire.Exchange, pair: Pair, name: str, refusal: Optional[str], span: Optional[wire.Span], unknown: str = "message cut short") -> None:
        ts, value = x.origin[1], wire.written_text(x.function, x.data)
        place = str(span) if span is not None else "file records" if x.function == 21 else unknown
        row = self.row(self.writes, (*pair, x.unit, name), lambda: ModbusWrites(*pair, x.unit, name), "writes", ts)
        row.write_count += 1
        row.accepted_count += refusal == ""
        if refusal:
            row.refused_count += 1
            row.refusals[refusal] += 1
        for counter, text in ((row.places, place), (row.values, value)):
            if text and (text in counter or len(counter) < 1000):
                counter[text] += 1
        about = "coils" if x.function in (5, 15) else "files" if x.function == 21 else "registers"
        # Of the registers only the holding ones can be written: "register 5" says enough.
        detail = value if about == "files" else (f"{place}: {value}" if value else place).removeprefix("holding ")
        self.tally(pair, about, x.unit, detail).add(x.origin, refusal)
        target = f"{x.server} unit {x.unit} {place}"
        if target in self.targets or len(self.targets) < _MAX_ROWS:
            self.targets[target] += 1
        if len(self.log) < _MAX_REGISTERS:
            self.log.append(ModbusWrite(ts, x.origin[0], *pair, x.unit, name, place, value, str(Tally().add(x.origin, refusal))))
        else:
            self.full.add("single writes")
        if span is not None and not refusal:
            for number, new in enumerate(wire.values_written(x.function, x.data), span.start):
                self.values.wrote((x.server, x.unit, span.kind, number), new, x.client, x.origin)

    def _read(self, x: wire.Exchange, refusal: Optional[str], span: wire.Span, talk: ModbusTalk) -> None:
        ts, key = x.origin[1], (x.server, x.unit, span)
        row = self.row(self.reads, key, lambda: ModbusRead(x.server, x.unit, str(span)), "polled ranges", ts)
        row.read_count += 1
        row.refused_count += bool(refusal)
        row.clients[x.client] += 1
        before = self.asked_at.get((x.client, *key))
        if ts is not None and (before is not None or len(self.asked_at) < _MAX_REGISTERS):
            self.asked_at[(x.client, *key)] = ts
            if before is not None and ts > before:
                interval = _rounded(1000 * (ts - before))
                row.intervals[interval] += 1
                talk.intervals[interval] += 1

    def _values_read(self, x: wire.Exchange) -> None:
        """What registers stood at. Coils and inputs that are only read say
        little, and a poll holds up to 2,000 of them."""
        if x.function not in (1, 2):
            span, values = wire.values_read(x.function, x.data, x.answer or b"")
            if span is not None:
                ts, saw = (x.answer_origin or x.origin)[1], self.values.saw
                for number, value in enumerate(values, span.start):
                    saw((x.server, x.unit, span.kind, number), value, ts)


def _rounded(milliseconds: float) -> int:
    """Three digits: enough for a polling interval, and few enough to count."""
    size = max(0, len(str(int(milliseconds))) - 3)
    return max(1, round(milliseconds / 10 ** size) * 10 ** size)


def median_interval(intervals: Counter[int], least: int = 3) -> Optional[float]:
    """How often a range is polled, in seconds; None for fewer than ``least``
    intervals."""
    total = sum(intervals.values())
    if total < least:
        return None
    passed = 0
    for milliseconds, count in sorted(intervals.items()):
        passed += count
        if 2 * passed >= total:
            return milliseconds / 1000
    return None


def _register_text(regs: dict[int, int], minimum: int = 6) -> str:
    """Longest printable run across consecutive register addresses.

    Tries one character per register (value < 0x80) and two per register
    (big-endian bytes): names are stored both ways, and so are CTF flags.
    """
    best = ""
    for mode in ("char", "pair"):
        run = ""
        previous = None
        for address in sorted(regs):
            value = regs[address]
            if mode == "char":
                piece = chr(value) if 32 <= value < 127 else ""
            else:
                hi, lo = value >> 8, value & 0xFF
                piece = "".join(chr(b) for b in (hi, lo) if 32 <= b < 127) if all(
                    b == 0 or 32 <= b < 127 for b in (hi, lo)
                ) and (hi or lo) else ""
            if piece and previous is not None and address == previous + 1 and run:
                run += piece
            elif piece:
                run = piece
            else:
                run = ""
            previous = address
            if len(run) > len(best):
                best = run
    best = best.strip()
    return best if len(best) >= minimum and sum(ch.isalnum() for ch in best) >= max(4, len(best) // 2) else ""


# -- findings ----------------------------------------------------------------
_EVERYONE = "broadcast"
_ACTS = {
    "registers": Act("MEDIUM", "Registers written over Modbus", "Registers written", "T0836"),
    "coils": Act("MEDIUM", "Coils written over Modbus", "Coils written", "T1692.001"),
    "files": Act("MEDIUM", "File records written over Modbus", "File records written", "T0836"),
    _EVERYONE: Act("HIGH", "Broadcast write over Modbus", "Written to all devices", "T1692.001"),
    wire.DIAGNOSTICS[wire.LISTEN_ONLY]: Act("HIGH", "Device silenced over Modbus", "Device silenced", "T0814"),
    wire.DIAGNOSTICS[wire.RESTART]: Act("HIGH", "Device port restarted over Modbus", "Port restarted", "T0816"),
}
_CLEARED = Act("MEDIUM", "Device counters cleared over Modbus", "Counters cleared", "T0872")
_MEANS = {
    _EVERYONE: "for every device behind the gateway",
    wire.DIAGNOSTICS[wire.LISTEN_ONLY]: "answers no more until it is restarted",
    wire.DIAGNOSTICS[wire.RESTART]: "with its power-up tests",
}


def _told(x: wire.Exchange, data: bytes) -> str:
    """The place of a write with its value, or how many it says there are."""
    span, value = wire.span_of(x.function, data), wire.written_text(x.function, data) if x.function in (5, 6, 22) else ""
    return f"{span}: {value}".removesuffix(": ").removeprefix("holding ") if span is not None else "less"


def _places_text(places: Counter[tuple[int, str]]) -> str:
    """The most frequent first: "register 5: 10, coil 3: on +2, unit 1", for
    several units "unit 1 register 5: 10, unit 2 register 5: 10"."""
    units = {unit for unit, _place in places}
    if len(units) > 1:
        return some([f"unit {unit} {place}".strip() for (unit, place), _count in places.most_common()])
    return ", ".join(text for text in (some([place for (_unit, place), _count in places.most_common()]), f"unit {units.pop()}") if text)


def _acts_of(study: _Study) -> Acts:
    acts = Acts()
    rows: dict[tuple[Pair, str], tuple[Tally, Counter[tuple[int, str]]]] = {}
    for (pair, about, unit), (tally, places) in study.tallies.items():
        # Unit 0 is everyone behind a gateway, and then nobody answers. A
        # device that is asked directly answers to unit 0 as to any other.
        units = study.units[pair]
        if about in ("registers", "coils", "files") and unit == 0 and not units[0][0] and any(row[0] for row in units.values()):
            about = _EVERYONE
        total, written = rows.setdefault((pair, about), (Tally(), Counter()))
        total.join(tally)
        written.update({(unit, place): count for place, count in places.items()})
    for (pair, about), (tally, written) in rows.items():
        act, means = _ACTS.get(about, _CLEARED), _MEANS.get(about, "")
        # "No response returned" is what the specification says of both.
        silent = about in (_EVERYONE, wire.DIAGNOSTICS[wire.LISTEN_ONLY]) and tally.unanswered == tally.asked
        acts.tell(*pair, tally, act.severity, act.title, act.action, "; ".join(text for text in (_places_text(written), means) if text), act.attack,
                  Counter({f"unit {unit} {place}".strip(): count for (unit, place), count in written.items()}) if about in ("registers", "coils") else None,
                  outcome="no answer, as when it works" if silent else "")
    return acts


def _discovery(study: _Study, acts: Acts) -> None:
    """What a client looked for on the devices."""
    probed: set[Pair] = set()
    for (client, server), (tally, tried) in study.functions_in_vain.items():
        if len(tried) >= _IN_VAIN:
            probed.add((client, server))
            acts.note(client, server, tally, "MEDIUM", "Modbus functions tried in vain", f"{len(tried):,} different ones: {some(sorted(tried))}", "T0888")
    for (client, server), (tally, places) in study.places_in_vain.items():
        if len(places) >= _IN_VAIN_PLACES:
            probed.add((client, server))
            acts.note(client, server, tally, "MEDIUM", "Modbus addresses tried in vain",
                      f"{len(places):,} coils or registers that the device does not have", "T0861")
    for (client, server), units in study.units.items():
        missing = {unit: row for unit, row in units.items() if row[1] and not row[0]}
        if len(missing) >= _IN_VAIN_PLACES and len(missing) > len(units) / 2:
            probed.add((client, server))
            tally = Tally()
            for row in missing.values():
                tally.add(row[2], None)
            acts.note(client, server, tally, "MEDIUM", "Modbus units tried in vain",
                      f"{len(missing):,} of {plural(len(units), 'unit number')} did not answer", "T0846")
    for client, (tally, devices) in study.asked_identity.items():
        only = not study.asked_other[client]
        acts.anomalies.append(IndustrialAnomaly(
            "MEDIUM" if only else "LOW", "Modbus devices identified",
            f"{plural(tally.asked, 'request')} for the identity" + ("; this client read and wrote no value" if only else ""),
            client, "" if len(devices) > 1 else next(iter(devices)), tally.first or 0.0, attack="T0888" if only else "",
            evidence=[f"packet {tally.packet}"], top_destinations=devices.most_common() if len(devices) > 1 else []))
    for pair, (tally, names) in study.undefined.items():
        if pair not in probed:
            acts.note(*pair, tally, "LOW", "Undefined Modbus functions", some([name for name, _n in names.most_common()]))
    for pair, (tally, shown) in study.confirmed_other.items():
        acts.note(*pair, tally, "LOW", "Modbus answers confirm another write",
                  f"{'; '.join(shown)}: an answer repeats what was written, unless the device or somebody between changed it")
    for pair, (tally, shown) in study.oversized.items():
        acts.note(*pair, tally, "LOW", "Oversized Modbus requests", f"{'; '.join(shown)}, where the protocol has room for 252")
    for pair, tally in study.refused_reads.items():
        if pair not in probed:
            acts.note(*pair, tally, "LOW", "Modbus requests refused", "")


# -- the capture -------------------------------------------------------------
class _Connection:
    """The packets of one connection to a Modbus port."""

    __slots__ = ("packets", "bytes", "first", "last", "messages", "heard", "gap", "opened", "said", "is_tcp")

    def __init__(self, is_tcp: bool) -> None:
        self.is_tcp = is_tcp  # any datagram may have come from this port
        self.packets = self.bytes = self.messages = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.heard = [False, False]  # whether packets of the device, of the client were captured
        self.gap = False
        self.opened = False  # its first packet was
        self.said = [1, 1]  # of datagrams: the position of the next byte of the device, of the client


_DATAGRAMS = frozenset({MODBUS_TCP_PORT})


def _wanted(ports: frozenset[int]) -> Callable[[LitePacket], bool]:
    def keep(record: LitePacket) -> bool:
        l4 = record.lite_ports()
        return l4 is UNSUPPORTED or l4 is not None and on_server_port(l4[1], l4[2], ports if l4[0] else _DATAGRAMS)

    return keep


@memoize_analysis
def analyze_modbus(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ModbusAnalysis:
    analysis = ModbusAnalysis(path=path)
    ports = frozenset({MODBUS_TCP_PORT}) | extra_ports("modbus", "tcp", path)
    study, reader = _Study(), wire.ModbusReader()
    connections: dict[wire.Ends, _Connection] = {}
    foreign: dict[wire.Ends, Foreign] = {}
    stats = PassStats()

    def told(heard: Iterable[wire.Said]) -> None:
        for ends, asks, what, origin in heard:
            if isinstance(what, wire.Message):
                connections[ends].messages += 1
            elif what is None:
                connections[ends].gap = True
            elif ends[3] == MODBUS_TCP_PORT:
                foreign.setdefault(ends, Foreign()).add(what, asks, origin)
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
            if not on_server_port(sport, dport, ports if is_tcp else _DATAGRAMS):
                continue
            ends = (src, sport, dst, dport)
            back = (dst, dport, src, sport)
            asks = back not in connections if sport in ports and dport in ports else dport in ports
            client = ends if asks else back
            connection = connections.get(client)
            if connection is None:
                connection = connections[client] = _Connection(bool(is_tcp))
            connection.heard[asks] = True
            if flags & 0x02:
                connection.opened |= asks
                told(reader.opened(client, asks, seq))
            if reader.waiting and flags & 0x10:
                told(reader.acknowledged(client, asks, tcp_ack_of(pkt) or 0))
            if not payload:
                continue
            origin = (frame_number(pkt, stats.position(position)), time_of(pkt))
            _count(connection, size, origin[1])
            if not is_tcp:  # some gateways take the same messages in datagrams
                seq, connection.said[asks] = connection.said[asks], connection.said[asks] + len(payload) + lost
            told(reader.feed(client, asks, seq, payload, lost, origin))
        told(reader.rest())
    except Exception as exc:  # noqa: BLE001 - what was read so far is still true
        analysis.errors.append(f"Reading stopped at an error: {type(exc).__name__}: {exc}")
    for exchange in reader.finish():
        study.exchange(exchange)
    if stats.active:
        analysis.total_packets, analysis.total_bytes = stats.packets, stats.bytes
    _finish(analysis, study, reader, connections, foreign)
    return analysis


def _count(connection: _Connection, size: int, ts: Optional[float]) -> None:
    connection.packets += 1
    connection.bytes += size
    if ts is not None:
        connection.first = ts if connection.first is None else min(connection.first, ts)
        connection.last = ts if connection.last is None else max(connection.last, ts)


def _finish(analysis: ModbusAnalysis, study: _Study, reader: wire.ModbusReader,
            connections: dict[wire.Ends, _Connection], foreign: dict[wire.Ends, Foreign]) -> None:
    lone: Counter[wire.Ends] = Counter()
    unasked: dict[Pair, Counter[str]] = defaultdict(Counter)
    for number, (ends, message) in enumerate(reader.lone):
        lone[ends] += 1
        connection = connections[ends]
        if number in reader.again:
            pass
        elif connection.opened and connection.heard[True] and not connection.gap:
            unasked[(ends[0], ends[2])][_answer_text(message)] += 1
        else:
            study.answer_alone(ends, message)
        study.row(study.devices, (ends[2], message.unit), lambda: ModbusDevice(ends[2], message.unit), "devices")  # noqa: B023 - called at once
    whole: dict[Pair, bool] = defaultdict(lambda: True)  # nothing of the pair's requests is missing
    heard: dict[Pair, bool] = defaultdict(bool)  # packets of the device were captured
    for (client, cport, server, port), connection in connections.items():
        if not connection.messages:
            continue
        row = study.talk(client, server, port)
        row.packets += connection.packets
        row.bytes += connection.bytes
        row.lone_count += lone[(client, cport, server, port)]
        if connection.first is not None:
            row.first_seen = connection.first if row.first_seen is None else min(row.first_seen, connection.first)
        if connection.last is not None:
            row.last_seen = connection.last if row.last_seen is None else max(row.last_seen, connection.last)
        whole[(client, server)] &= connection.heard[True] and not connection.gap
        heard[(client, server)] |= connection.heard[False]
    analysis.talks = sorted((row for row in study.talks.values() if row.packets),
                            key=lambda row: (-row.packets, row.client, row.server, row.port))
    for row in analysis.talks:
        analysis.modbus_packets += row.packets
        analysis.modbus_bytes += row.bytes
        analysis.request_count += row.request_count
        analysis.refused_count += row.refused_count
        analysis.unanswered_count += row.unanswered_count
        analysis.lone_count += row.lone_count
        analysis.client_ips[row.client] += row.request_count
        analysis.server_ips[row.server] += row.request_count - row.unanswered_count + row.lone_count
    times = [ts for row in analysis.talks for ts in (row.first_seen, row.last_seen) if ts is not None]
    if times:
        analysis.first_seen, analysis.last_seen = min(times), max(times)
        analysis.duration = analysis.last_seen - analysis.first_seen
    analysis.operations = sorted(study.operations.values(), key=lambda row: (-row.request_count, row.name))
    analysis.writes = sorted(study.writes.values(), key=lambda row: (-row.write_count, row.client, row.server, row.unit, row.function))
    analysis.reads = sorted(study.reads.values(), key=lambda row: (row.server, row.unit, row.place))
    registers: dict[tuple[str, int, str], dict[int, int]] = defaultdict(dict)
    for (server, unit, kind, number), point in study.values.points.items():
        registers[(server, unit, kind)][number] = int(point.last)
        analysis.register_ranges[(server, unit, kind.replace(" ", "_"), number)] = [point.low, point.high, point.seen, point.low_ts or 0.0, point.high_ts or 0.0]
    for (server, unit, kind), held in registers.items():
        text = _register_text(held) if "register" in kind else ""
        if text and (server, unit) in study.devices:
            study.devices[(server, unit)].texts[f"{kind}s: {text}"] += 1
    analysis.devices = sorted(study.devices.values(), key=lambda row: (row.server, row.unit))
    analysis.write_log, analysis.values, analysis.value_writes = study.log, study.values.rows(), study.values.writes
    if study.values.full:
        study.full.add("register values")
    analysis.rtt_by_server = {
        server: {name: value if name == "count" else round(value / 1000, 3) for name, value in size_stats(delays).items()}
        for server, delays in sorted(study.delays.items())}
    acts = _acts_of(study)
    _discovery(study, acts)
    analysis.actions, analysis.targets = acts.in_order(), study.targets
    analysis.anomalies = acts.anomalies + _gaps(analysis.talks, whole, heard, unasked) + _on_the_port(analysis) + foreign_anomalies(
        "Modbus", [(Talk(*ends), strange, connections[ends].messages > 0) for ends, strange in foreign.items()
                   if connections[ends].messages or connections[ends].is_tcp])
    if study.full:
        analysis.errors.append(f"Too many to keep all: {', '.join(sorted(study.full))} (PCAPPER_MAX_MODBUS_ROWS)")


def _answer_text(message: wire.Message) -> str:
    name = wire.function_name(message.function, b"" if message.refused else message.data)
    return f"{name} refused ({wire.EXCEPTIONS.get(message.error, f'exception {message.error}')})" if message.refused else name


def _gaps(talks: list[ModbusTalk], whole: dict[Pair, bool], heard: dict[Pair, bool], unasked: dict[Pair, Counter[str]]) -> list[IndustrialAnomaly]:
    """Requests without an answer, and answers that nobody asked for."""
    found = []
    for row in talks:
        pair = (row.client, row.server)
        answers = row.request_count - row.unanswered_count + row.lone_count
        if heard[pair] and row.unanswered_count >= max(_MANY, _SHARE * row.request_count):
            found.append(IndustrialAnomaly(
                "LOW", "Modbus requests without an answer", f"{row.unanswered_count:,} of {row.request_count:,}: the device or its link failed",
                *pair, row.first_seen or 0.0))
        many = whole[pair] and row.lone_count >= max(_MANY, _SHARE * answers)
        if many or unasked.get(pair):
            what = some([name for name, _n in unasked[pair].most_common()], 3) if pair in unasked else ""
            found.append(IndustrialAnomaly(
                "MEDIUM" if many else "LOW", "Modbus answers nobody asked for", f"{row.lone_count if many else sum(unasked.pop(pair).values()):,} of "
                f"{answers:,}, although no request is missing from the capture" + (f": {what}" if what else ""),
                row.server, row.client, row.first_seen or 0.0, attack="T1692.002" if many else ""))
    return found


def _on_the_port(analysis: ModbusAnalysis) -> list[IndustrialAnomaly]:
    """Modbus where it is not expected."""
    exposed = exposure_anomaly("Modbus", [(row.client, row.server, row.packets, row.first_seen) for row in analysis.talks])
    flows = [IndustrialFlow(row.client, row.server, row.port, "TCP", row.packets, row.bytes, row.first_seen, row.last_seen) for row in analysis.talks]
    return ([exposed] if exposed is not None else []) + unusual_port_anomalies(
        "Modbus", "modbus", analysis.path, flows, frozenset({("TCP", MODBUS_TCP_PORT)}))
