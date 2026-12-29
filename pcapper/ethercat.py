"""EtherCAT: the slaves of a network, what their master had them do, and what
came of it.

* A frame leaves the master, runs through all slaves and comes back. What a
  slave answers stands in the same frame, seen later: a capture at the master
  shows each frame twice, one inside the ring as often as it passes there.
  The first slave marks the source address of every frame, so what comes back
  seems to be another host's.
* A slave goes by its place in the ring, by the station address that the
  master gives it at the start, or is meant along with all others.
* At every start the master writes to all slaves: addresses, mailboxes,
  settings. That is listed, and a finding only where a slave was in operation.

UDP and TCP port 34980 carry the same frames through an IP network, and the
mailbox messages of tools that reach the slaves by way of their master.
"""

from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from . import ads
from . import ethercat_wire as wire
from .industrial_helpers import (
    IndustrialAnalysis,
    IndustrialAnomaly,
    IndustrialFlow,
    absorb,
    analyze_protocols_together,
    ethertype_protocol_spec,
    port_protocol_spec,
)
from .ipmac import mac_manufacturer
from .ot_acts import SENT, Act, OtOperation, OtReader, Talk, Tally
from .utils import format_duration, memoize_analysis, plural, some, text_of

PORT = 34980
_LATE = 0.1  # seconds: a frame is back within a few milliseconds
_ROUNDS, _NETWORKS, _SLAVES, _CYCLES = 64, 256, 10_000, 5_000
_NOBODY = "no slave took it"
_SOEM = "01:01:01:01:01:01"  # what this master sends from, whatever its network card is
_SOEM_SECOND = "04:04:04:04:04:04"  # on its second line
_RAM = 0x0F00  # process data from here on: small slaves keep theirs below 0x1000

_SET_UP = Act("", "", "Settings written")
_SETTINGS = Act("MEDIUM", "Settings written over EtherCAT", "Settings written", "T0836")
_FACTORY = Act("CRITICAL", "Device reset to factory settings", "Reset to factory settings", "T0816")
_EEPROM = Act("HIGH", "EEPROM written over EtherCAT", "EEPROM written", "T0836")
_RESTART = Act("HIGH", "Device restarted over EtherCAT", "Device restarted", "T0816")
_CLOSED = Act("MEDIUM", "Slave ports closed over EtherCAT", "Ports closed", "T0814")
_ADDRESSED = Act("", "", "Address assigned")
_NETWORK = Act("HIGH", "Network settings changed over EtherCAT", "Network settings changed", "T0836")
_MODE = Act("HIGH", "Device mode changed over EtherCAT", "Mode changed", "T0858")
_FILE = Act("HIGH", "File written over EtherCAT", "File written", "T0867")
_FIRMWARE = Act("HIGH", "Firmware written over EtherCAT", "Firmware written", "T1693.001")
_FILE_READ = Act("MEDIUM", "File read over EtherCAT", "", "T0893")
_STATE = Act("", "", "State changed")
_DOWN = Act("MEDIUM", "Slaves taken out of operation over EtherCAT", "", "T0858")
_UPDATE = Act("HIGH", "Firmware update mode set over EtherCAT", "", "T0800")
_OBJECT_FACTS = {(0x1008, 0): "name", (0x1018, 1): "vendor", (0x1018, 2): "product", (0x1018, 3): "revision", (0x1018, 4): "serial"}
_IN_VAIN = 10  # different objects that a slave does not have


@dataclass
class EthercatSlave:
    """A device of a network, and what its EEPROM and its state say."""

    slave: str
    master: str
    position: Optional[int] = None  # its place in the ring
    name: str = ""
    vendor: str = ""
    product: str = ""
    revision: str = ""
    serial: str = ""
    protocols: str = ""  # of its mailbox
    state: str = ""
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EthercatCyclic:
    """Process data, exchanged again and again. Every slave that takes part
    raises the working counter of the frame."""

    master: str
    command: str
    address: str
    size: str
    frames: int = 0
    max_counter: int = 0
    low_count: int = 0  # frames that fewer slaves took part in than before
    lost_count: int = 0  # that none did
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class EthercatAnalysis(IndustrialAnalysis):
    slaves: list[EthercatSlave] = field(default_factory=list)
    cyclic: list[EthercatCyclic] = field(default_factory=list)


class _Round:
    """A frame that the master sent, and what it held each time it came by."""

    __slots__ = ("sent", "datagrams", "marked", "seen", "origin", "last", "counted", "numbers", "ended")

    def __init__(self, datagrams: list[wire.Datagram], marked: bool, origin: Any) -> None:
        self.sent = self.datagrams = datagrams
        self.marked, self.seen, self.origin, self.last = marked, 1, origin, origin[1] or 0.0
        self.counted = [0] * len(datagrams)  # the working counters that were dealt with
        self.numbers: list[Optional[int]] = [None] * len(datagrams)  # of the slaves that are meant by their places
        self.ended = False  # what came of it is settled

    def goes_on(self, datagrams: list[wire.Datagram], marked: bool, ts: float, depth: int) -> bool:
        """Whether this is the same frame further on its way; ``depth`` is how
        often frames are seen here."""
        if abs(ts - self.last) > _LATE:
            return False
        if marked != self.marked:
            return marked
        for old, new in zip(self.datagrams, datagrams):
            if new.command in wire.MOVING:
                return 0 < (new.position - old.position & 0xFFFF) < 0x8000
        grown = [new.counter - old.counter for old, new in zip(self.datagrams, datagrams)]
        return min(grown) >= 0 if any(grown) else self.seen < depth


class _Order:
    """A state that the master asked for."""

    __slots__ = ("origin", "value", "working", "before", "refusal", "code", "own")

    def __init__(self, origin: Any, value: int, working: bool, before: int, refusal: Optional[str], own: bool = True) -> None:
        self.origin, self.value, self.working, self.refusal, self.code = origin, value, working, refusal, 0
        self.before = before  # what the slave showed until then
        self.own = own  # else it went to all slaves

    @property
    def state(self) -> int:
        return self.value & 0x0F

    def outcome(self) -> Optional[str]:
        """What the slave made of it, as for any request."""
        return wire.code_text(wire.STATE_CODES, self.code) if self.code and self.refusal else self.refusal


class _Fall:
    """A slave that left operation without being told to."""

    __slots__ = ("origin", "value", "code")

    def __init__(self, origin: Any, value: int) -> None:
        self.origin, self.value, self.code = origin, value, 0

    def text(self) -> str:
        return _state_text(self.value, self.code)


class _Request:
    """A mailbox message that may be answered."""

    __slots__ = ("name", "kind", "origin", "act", "detail", "more", "quiet")

    def __init__(self, name: str, kind: str, origin: Any, act: Optional[Act], detail: str, more: bool, quiet: bool) -> None:
        self.name, self.kind, self.origin, self.act, self.detail = name, kind, origin, act, detail
        self.more = more  # parts of it follow
        self.quiet = quiet  # no answer is due


class _Box:
    """A mailbox in the memory of a slave."""

    __slots__ = ("start", "size", "out", "data", "done", "last", "full")

    def __init__(self, start: int, size: int, out: bool) -> None:
        self.start, self.size, self.out = start, size, out  # ``out``: the master writes it
        self.data = bytearray()
        self.done = False  # its message was read, and is still there
        self.last: Any = None
        self.full: Any = None  # a message that it did not take, and when that was sent


class _File:
    """A file on its way through the mailboxes."""

    __slots__ = ("write", "name", "boot", "origin", "size", "part", "number", "heard", "whole")

    def __init__(self, write: bool, name: str, boot: bool, origin: Any) -> None:
        self.write, self.name, self.boot, self.origin = write, name, boot, origin
        self.size, self.part, self.number = 0, -1, 0  # bytes so far, bytes in a full packet, the packet's number
        self.heard = self.whole = False


class _Cycle:
    """The frames that carry one piece of process data."""

    __slots__ = ("frames", "seen", "top", "low", "lost", "first", "last")

    def __init__(self, ts: Optional[float]) -> None:
        self.frames = self.seen = self.top = self.low = self.lost = 0
        self.first = self.last = ts


class _Slave:
    __slots__ = ("number", "station", "same", "heard", "first", "last", "facts", "words", "word_at", "word", "wide", "reading", "writes", "eeprom",
                 "state", "shown", "operated", "orders", "states", "falls", "trouble", "boxes", "requests", "latest", "parts", "file", "closed", "reset",
                 "missing", "faults")

    def __init__(self, number: Optional[int] = None, station: Optional[int] = None) -> None:
        self.number, self.station = number, station
        self.same: Optional[_Slave] = None  # met under its other address as well
        self.heard = False
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.facts: dict[str, str] = {}
        self.words: dict[int, int] = {}  # of the EEPROM
        self.word_at: Optional[int] = None  # which is asked for
        self.word = 0  # that is to be written
        self.wide = self.reading = False
        self.writes: dict[int, int] = {}
        self.eeprom: Optional[tuple[Tally, Any]] = None  # its tally, and the write that waits for its result
        self.state = 0  # as last seen: the state, 0x10 for an error
        self.shown = 0  # the same as it stood there
        self.operated = False  # since it was last asked to come down
        self.orders: list[_Order] = []
        self.states: list[tuple[float, int]] = []
        self.falls: list[_Fall] = []
        self.trouble: Any = None  # the order or fall whose reason is not known yet
        self.boxes: dict[Any, _Box] = {}
        self.requests: dict[Any, _Request] = {}
        self.latest: Any = None
        self.parts: dict[Any, bytes] = {}
        self.file: Optional[_File] = None
        self.closed: frozenset[int] = frozenset()  # ports
        self.reset = b""
        self.missing: dict[str, None] = {}  # objects
        self.faults: dict[str, Tally] = {}

    @property
    def name(self) -> str:
        return f"slave 0x{self.station:04X}" if self.station is not None else f"slave {self.number}"

    @property
    def working(self) -> bool:
        """In operation; with safe outputs only when it had been before."""
        state = self.state & 0x0F
        return state == wire.OP or state == wire.SAFEOP and self.operated

    def join(self, other: "_Slave") -> None:
        """Take in what was learnt of this slave under its other address."""
        other.same, self.heard = self, self.heard or other.heard
        for ts in filter(None, (other.first, other.last)):
            self.met(ts)
        self.words, self.facts, self.boxes = {**other.words, **self.words}, {**other.facts, **self.facts}, self.boxes or other.boxes
        self.state, self.operated = self.state or other.state, self.operated or other.operated
        known = {order.origin[0] for order in self.orders}
        self.orders = sorted(self.orders + [order for order in other.orders if order.origin[0] not in known], key=lambda order: order.origin[0])
        self.states = sorted(self.states + other.states)
        self.falls += other.falls
        self.requests = {**other.requests, **self.requests}
        self.file = self.file or other.file
        for detail, tally in other.faults.items():
            self.faults.setdefault(detail, Tally()).join(tally)

    def met(self, ts: float) -> None:
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)


class _Network:
    """A master and the slaves on its line."""

    def __init__(self, address: str, gateway: str = "") -> None:
        self.address = address
        self.gateway = gateway  # the device that hands mailbox messages on to the slaves
        self.slaves: list[_Slave] = []
        self.by_number: dict[int, _Slave] = {}
        self.by_station: dict[int, _Slave] = {}
        self.everyone = _Slave()
        self.rounds: OrderedDict[tuple, _Round] = OrderedDict()  # frames that may be seen again
        self.open: deque[_Round] = deque()  # those of them that are not settled, in the order they were sent
        self.sightings: Counter[int] = Counter()  # how many frames were seen once, how many of these a second time, and so on
        self.passed: dict[tuple[bool, int], int] = {}  # how many slaves a frame has behind it where the capture sees it
        self.lengths: Counter[int] = Counter()
        self.said = -1  # by all slaves together about their states
        self.stirred = True  # since then something may have changed
        self.cycles: dict[tuple, _Cycle] = {}
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.frames = self.bytes = 0
        self.answers = False
        self.there: Optional[list[_Slave]] = None  # once all frames were read

    @property
    def depth(self) -> int:
        """How often a frame is seen until it is back; 0 when that is not
        clear yet."""
        seen = self.sightings
        depth = max((times for times, frames in seen.items() if frames * 2 > seen[1]), default=0)
        return depth if depth > 1 or seen[1] > 8 else 0

    @property
    def count(self) -> int:
        """How many slaves there are, by how far their frames have come."""
        most = max(self.lengths.values(), default=0)
        return max((length for length, times in self.lengths.items() if times * 10 >= most), default=0)

    def sight(self, datagrams: list[wire.Datagram], marked: bool, origin: Any) -> _Round:
        """The frame, which may have come by before."""
        key = tuple([(one.command, one.index, one.offset, 0 if one.command in wire.MOVING else one.position, len(one.data)) for one in datagrams])
        known = self.rounds.get(key)
        if known is not None and known.goes_on(datagrams, marked, origin[1] or 0.0, self.depth):
            known.seen += 1
            known.datagrams, known.marked, known.last = datagrams, marked, origin[1] or 0.0
        else:
            self.rounds.pop(key, None)
            known = self.rounds[key] = _Round(datagrams, marked, origin)
            self.open.append(known)
        self.sightings[known.seen] += 1
        return known

    def settled(self, known: _Round) -> Iterator[_Round]:
        """The frames whose way is over now: those that nobody will see again,
        and the one at hand when it is back. None overtakes another."""
        for key, old in list(self.rounds.items())[:4]:
            if len(self.rounds) > _ROUNDS or known.last - old.last > _LATE:
                del self.rounds[key]
        back = known if known.seen >= self.depth > 0 else None
        while self.open and (not (back is None or back.ended) or len(self.open) > _ROUNDS or known.last - self.open[0].last > _LATE):
            old = self.open.popleft()
            old.ended = True
            yield old

    def find(self, number: Optional[int] = None, station: Optional[int] = None) -> Optional[_Slave]:
        table, key = (self.by_number, number) if station is None else (self.by_station, station)
        slave = table.get(key)  # type: ignore[arg-type]
        if slave is None and len(self.slaves) < _SLAVES:
            slave = table[key] = _Slave(number, station)  # type: ignore[index]
            slave.orders = [_Order(order.origin, order.value, order.working, 0, order.refusal, False) for order in self.everyone.orders]
            slave.state, slave.operated, slave.states = self.everyone.state, self.everyone.operated, list(self.everyone.states)
            self.slaves.append(slave)
        return slave

    def assign(self, slave: _Slave, station: int) -> None:
        """A slave is given its station address."""
        known = self.by_station.get(station)
        if known is slave:
            return
        if known is not None and known.number is None:
            slave.join(known)
            self.slaves.remove(known)
        elif known is not None:
            known.station = None
        if slave.station is not None and self.by_station.get(slave.station) is slave:
            del self.by_station[slave.station]
        slave.station = station
        self.by_station[station] = slave

    def listed(self) -> list[_Slave]:
        """The slaves that are there, once all frames were read; where the
        capture shows no answers, all that were spoken to."""
        if self.there is not None:
            return self.there
        if not self.gateway and all(slave.number is not None for slave in self.slaves):
            for number in range(1, min(self.count, _SLAVES) + 1):
                slave = self.find(number)
                if slave is not None and self.answers:
                    slave.heard = True
        self.there = sorted([slave for slave in self.slaves if slave.heard or not self.answers],
                            key=lambda slave: (slave.number is None, slave.number or 0, slave.station or 0))
        return self.there

    @property
    def total(self) -> int:
        """Of its slaves, also those that nobody spoke to by name."""
        return max(len(self.listed()), min(self.count, _SLAVES) if self.answers else 0)

    def text(self, slaves: Iterable[_Slave]) -> str:
        """"slave 0x1001", "slave 0x1001 +2", "all 5 slaves"."""
        if self.gateway:
            return self.gateway
        slaves = list(slaves)
        if self.everyone in slaves:
            return f"all {self.total} slaves" if self.total > 1 else "all slaves"
        if len(slaves) == self.total > 1:
            return f"all {self.total} slaves"
        return slaves[0].name + (f" +{len(slaves) - 1}" if len(slaves) > 1 else "")


def _number(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _state_text(value: int, code: int = 0) -> str:
    name = wire.STATES.get(value & 0x0F, f"state {value & 0x0F}")
    return name + (f" ({wire.code_text(wire.STATE_CODES, code)})" if code else " with an error" if value & 0x10 else "")


def _words_text(words: dict[int, int]) -> str:
    """"word 0x0004: 0x0001"; "words 0x0000-0x007F, 0x0100"."""
    if len(words) == 1:
        return "".join(f"word 0x{at:04X}: 0x{word:04X}" for at, word in words.items())
    runs: list[list[int]] = []
    for at in sorted(words):
        if runs and at == runs[-1][1] + 1:
            runs[-1][1] = at
        else:
            runs.append([at, at])
    return f"{len(words):,} words, " + some([f"0x{start:04X}" + (f"-0x{end:04X}" if end > start else "") for start, end in runs])


class _Reader(OtReader):
    """The networks right on Ethernet."""

    home = frozenset({0})
    over_ip = False

    def __init__(self) -> None:
        super().__init__()
        self.networks: dict[tuple[str, str], _Network] = {}
        self.tallies: dict[tuple[_Network, _Slave, str, str, Optional[Act], str], Tally] = {}
        self.names: list[str] = []  # of the messages in the frame at hand
        self.cut = self.inside = 0  # frames that lack something; Ethernet frames that travel in mailboxes
        self.full: set[str] = set()  # the limits that were reached
        self.slaves: list[EthercatSlave] = []
        self.cyclic: list[EthercatCyclic] = []

    def size(self, data: bytes) -> Optional[int]:
        return len(data) if wire.read_frame(data)[0] else 0

    def role(self, payload: bytes) -> Optional[bool]:
        return True  # every frame is the master's, on its way back too

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> list[str]:
        kind, datagrams, whole = wire.read_frame(raw)
        self.cut += not whole
        address, marked = talk.client, False
        if not self.over_ip:
            address, marked = f"{int(address[:2], 16) & 0xFD:02x}{address[2:]}", bool(int(address[:2], 16) & 2)
            address = _SOEM if address == _SOEM_SECOND else address
        key = address, talk.server if kind == wire.GATEWAY and self.over_ip else ""
        network = self.networks.get(key)
        if network is None:
            if len(self.networks) >= _NETWORKS:
                self.full.add(f"{_NETWORKS:,} networks")
                return []
            network = self.networks[key] = _Network(*key)
        network.frames, network.bytes = network.frames + 1, network.bytes + len(raw)
        ts = origin[1]
        if ts is not None:
            network.first = ts if network.first is None else min(network.first, ts)
            network.last = ts if network.last is None else max(network.last, ts)
        self.names = []
        if kind == wire.GATEWAY:
            self._handed_on(network, raw[2:], asks, origin)
        elif kind != wire.DATAGRAMS:
            self.names.append(f"{wire.FRAME_KINDS[kind]} frame")
        elif datagrams:
            if marked and not any(one.counter or one.command in wire.EVERYONE and one.position for one in datagrams) \
                    and any(one.command in wire.EVERYONE for one in datagrams):
                network.address = talk.client  # its own, with what looks like the mark
            known = network.sight(datagrams, marked, origin)
            self._follow(network, known, origin)
            if known.seen == 1:
                self.names += [self._name(network, known, index) for index in range(len(datagrams))]
            for old in network.settled(known):
                self._ends(network, old)
        return self.names

    # ---- frames on their way ----

    def _follow(self, network: _Network, known: _Round, origin: Any) -> None:
        """Deal with what was done since the frame was seen last."""
        spot = known.marked, known.seen
        passed = next((one.position for one in known.datagrams if one.command in wire.EVERYONE), None)
        if passed is not None:
            network.passed[spot] = passed
            if passed:
                network.lengths[passed] += 1
        else:
            passed = network.passed.get(spot, None if known.marked or known.seen > 1 else 0)
        for index, one in enumerate(known.datagrams):
            if passed is not None and known.numbers[index] is None and one.command in wire.MOVING and one.command not in wire.EVERYONE:
                number = (passed - one.position & 0xFFFF) + 1
                known.numbers[index] = number if number <= _SLAVES else None
            before = known.counted[index]
            if one.counter > before:
                network.answers, known.counted[index] = True, one.counter
                slave = None if one.command in wire.LOGICAL else self._slave(network, known, index)
                if slave is not None:
                    if slave is not network.everyone:
                        slave.heard = True
                        slave.met(origin[1] or 0.0)
                    if not before:
                        self._done(network, slave, known, index, "")
                    if one.command in wire.READS:
                        self._said(network, slave, one, origin)

    def _name(self, network: _Network, known: _Round, index: int) -> str:
        """What a datagram counts under."""
        one = known.datagrams[index]
        if one.offset >= wire.MEMORY and one.command not in wire.LOGICAL:
            slave = self._slave(network, known, index)
            if slave is not None and any(box.out == (one.command in wire.WRITES) and box.start <= one.offset < box.start + box.size
                                         for box in slave.boxes.values()):
                return f"{wire.COMMANDS[one.command]} mailbox"
        return one.name

    def _slave(self, network: _Network, known: _Round, index: int) -> Optional[_Slave]:
        """Whom a datagram is meant for."""
        one = known.datagrams[index]
        if one.command in wire.EVERYONE:
            return network.everyone
        by_place, number = one.command in wire.MOVING, known.numbers[index]
        if one.command in wire.LOGICAL or one.command == wire.NOP or by_place and number is None:
            return None
        slave = network.find(number) if by_place else network.find(station=one.position)
        if slave is None:
            self.full.add(f"{_SLAVES:,} slaves")
        return slave

    def _ends(self, network: _Network, known: _Round) -> None:
        """The frame has come as far as the capture sees it."""
        for index, one in enumerate(known.datagrams):
            slave = None if one.command in wire.LOGICAL else self._slave(network, known, index)
            if one.command in wire.LOGICAL or slave is not None and slave is not network.everyone and one.offset >= _RAM and self._box(slave, one) is None:
                self._cycle(network, slave, known, one)
            elif slave is not None and not known.counted[index]:
                there = slave.heard or slave is network.everyone and network.answers
                self._done(network, slave, known, index, _NOBODY if there and known.seen >= network.depth else None)

    def _cycle(self, network: _Network, slave: Optional[_Slave], known: _Round, one: wire.Datagram) -> None:
        key = slave, one.command, one.logical if slave is None else one.offset, len(one.data)
        ts = known.origin[1]
        row = network.cycles.get(key)
        if row is None:
            if len(network.cycles) >= _CYCLES:
                self.full.add(f"{_CYCLES:,} pieces of process data")
                return
            row = network.cycles[key] = _Cycle(ts)
        row.frames += 1
        if ts is not None:
            row.first = ts if row.first is None else min(row.first, ts)
            row.last = ts if row.last is None else max(row.last, ts)
        if known.seen > row.seen or one.counter > row.top and known.seen == row.seen:  # more slaves take part: it is still beginning
            row.seen, row.top, row.low, row.lost = known.seen, one.counter, 0, 0
        elif known.seen == row.seen and one.counter < row.top:
            row.low += 1
            row.lost += not one.counter

    # ---- registers ----

    def _count(self, network: _Network, slave: _Slave, name: str, kind: str, origin: Any, refusal: Optional[str], act: Optional[Act] = None,
               detail: str = "") -> None:
        self.tallies.setdefault((network, slave, name, kind, act, detail), Tally()).add(origin, refusal)

    def _done(self, network: _Network, slave: _Slave, known: _Round, index: int, refusal: Optional[str]) -> None:
        """What a datagram asked for was done, was not ("refusal"), or nobody
        knows (None)."""
        one, origin = known.sent[index], known.origin
        writes = one.command in wire.WRITES
        if one.offset >= _RAM:
            box = self._box(slave, one) if writes else None
            if box is not None:
                self._posted(network, slave, box, one, origin, refusal)
            return
        if not writes:
            if not wire.EEPROM_CONFIG <= one.offset < wire.EEPROM_END:  # there it only fetches what was asked for before
                self._count(network, slave, "Read registers", "read", origin, refusal)
            return
        if one.part(wire.STATE_CONTROL):
            self._ordered(network, slave, one.part(wire.STATE_CONTROL)[0], origin, refusal)
            return
        if one.part(wire.EEPROM_CONTROL, 2) or one.part(wire.EEPROM_DATA, 2):
            if self._eeprom_asked(network, slave, one, origin, refusal):
                return
        self._count(network, slave, "Set up registers", "setup", origin, refusal)
        if refusal:
            return
        slaves = network.slaves if slave is network.everyone else [slave]
        station, ports, reset = _number(one.part(wire.STATION, 2)), one.part(wire.PORTS), one.part(wire.RESET)
        if station and slave is not network.everyone and one.command in wire.MOVING:
            network.assign(slave, station)
        if ports:
            closed = frozenset(port for port in range(4) if ports[0] >> 2 * port & 3 == 3)
            fresh = [str(port) for port in sorted(closed - slave.closed)]
            if fresh and (slave.working or slave is network.everyone and any(other.working for other in slaves)):
                self._count(network, slave, "Close ports", "control", origin, refusal, _CLOSED, f"port{'s' if len(fresh) > 1 else ''} {some(fresh)}")
            for other in {slave, *slaves}:
                other.closed = closed
        if reset:
            slave.reset = (slave.reset + reset)[-3:]
            if slave.reset == b"RES":  # in three frames that follow one another
                self._count(network, slave, "Reset slave", "control", origin, refusal, _RESTART)
        for number in range(16):
            setting = one.part(wire.SYNC_MANAGERS + 8 * number, 8)
            if setting:
                start, size, control, active = _number(setting[:2]), _number(setting[2:4]), setting[4], setting[6] & 1
                for other in slaves:
                    other.boxes.pop(number, None)
                    if active and size and control & 3 == 2:
                        other.boxes[number] = _Box(start, size, control >> 2 & 3 == 1)

    def _said(self, network: _Network, slave: _Slave, one: wire.Datagram, origin: Any) -> None:
        """What stands in a datagram that slaves answered."""
        if one.offset >= _RAM:
            box = self._box(slave, one)
            if box is not None and slave is not network.everyone:
                self._fetched(network, slave, box, one, origin)
            return
        state = one.part(wire.STATE)
        if state:
            self._in_state(network, slave, state[0], origin)
        code = _number(one.part(wire.STATE_CODE, 2))
        if code and slave.trouble is not None:
            slave.trouble.code = code
            slave.trouble = None
        if wire.EEPROM_CONFIG <= one.offset < wire.EEPROM_END and slave is not network.everyone:
            self._eeprom_said(network, slave, one)
        if one.command == wire.APRD and _number(one.part(wire.STATION, 2)):
            network.assign(slave, _number(one.part(wire.STATION, 2)))

    # ---- states ----

    def _ordered(self, network: _Network, slave: _Slave, value: int, origin: Any, refusal: Optional[str]) -> None:
        state, before = value & 0x0F, slave.orders[-1] if slave.orders else None
        if before is not None and before.value == value and before.refusal in (None, _NOBODY) and (refusal or before.refusal):
            before.refusal = before.refusal and refusal or None  # sent again, as the slave had not read it yet; or now it has
            return
        if state not in wire.STATES or len(slave.orders) >= 10_000:
            self._count(network, slave, "Change state", "control", origin, refusal)
            return
        everyone = slave is network.everyone
        for one in [slave, *network.slaves] if everyone else [slave]:
            working = one.working or one is network.everyone and any(other.working for other in network.slaves)
            one.orders.append(_Order(origin, value, working, one.shown, refusal or None, one is slave))
            if state < wire.SAFEOP:
                one.operated = False
        network.stirred = True
        if state < wire.OP and not refusal:
            for row in network.cycles.values():  # with fewer slaves in it from now on
                row.top = 0

    def _in_state(self, network: _Network, slave: _Slave, value: int, origin: Any) -> None:
        """The state that a slave shows, or all of them together: their
        answers are laid over one another then, so only what each of them
        must have said counts."""
        if slave is network.everyone:
            if value != network.said or network.stirred:
                network.said, network.stirred = value, False
                if value & 0x0F in (wire.INIT, wire.PREOP, wire.SAFEOP, wire.OP) and (not value & 0x10 or slave.orders and slave.orders[-1].value == value):
                    for one in [slave, *network.slaves]:
                        self._shows(one, value & 0x0F, origin)
        elif value != slave.shown or slave.orders and slave.orders[-1].refusal is None:
            network.stirred = True
            self._shows(slave, value, origin)
            slave.shown = value

    @staticmethod
    def _shows(slave: _Slave, value: int, origin: Any) -> None:
        state, order = value & 0x0F, slave.orders[-1] if slave.orders else None
        if value & 0x10 and order is not None and value in (order.value, order.before):
            if value != order.value and order.refusal is None:
                return  # as it was before the order
            value = state if value == order.value else value  # a simple slave shows what was written to it
        if order is not None and order.refusal is None and (value & 0x10 or state == order.state):
            order.refusal = "error" if value & 0x10 else ""
            slave.trouble = order if value & 0x10 else None
        elif slave.state & 0x0F == wire.OP and state in (wire.INIT, wire.PREOP, wire.SAFEOP) and (order is None or order.state == wire.OP):
            slave.trouble = _Fall(origin, value)
            if len(slave.falls) < 1_000:
                slave.falls.append(slave.trouble)
        if value != slave.state and len(slave.states) < 10_000:
            slave.states.append((origin[1] or 0.0, value))
        slave.state, slave.operated = value, slave.operated or state == wire.OP

    # ---- the EEPROM ----

    def _eeprom_asked(self, network: _Network, slave: _Slave, one: wire.Datagram, origin: Any, refusal: Optional[str]) -> bool:
        """A command to the EEPROM, or the word that one is to write."""
        word, control = one.part(wire.EEPROM_DATA, 2), one.part(wire.EEPROM_CONTROL, 2)
        if word:
            slave.word = _number(word)
        if not control:
            return False
        what, address = control[1] & 7, one.part(wire.EEPROM_ADDRESS, 4) or one.part(wire.EEPROM_ADDRESS, 2)
        slave.reading = what == wire.EEPROM_READ
        if address:
            slave.word_at = _number(address)
        if slave.reading:
            self._count(network, slave, "Read EEPROM", "read", origin, refusal)
        elif what == wire.EEPROM_WRITE and slave.word_at is not None:
            tally = slave.eeprom[0] if slave.eeprom else Tally()
            self._eeprom_told(network, slave, None)
            slave.eeprom = tally, (slave.word_at, slave.word, origin)
            if refusal is not None and refusal:
                self._eeprom_told(network, slave, refusal)
        return slave.reading or what == wire.EEPROM_WRITE

    def _eeprom_told(self, network: _Network, slave: _Slave, refusal: Optional[str]) -> None:
        """What became of the word that was to be written."""
        if slave.eeprom is None or slave.eeprom[1] is None:
            return
        tally, (at, word, origin) = slave.eeprom
        tally.add(origin, refusal)
        self._count(network, slave, "Write EEPROM", "write", origin, refusal)
        slave.writes[at] = word
        slave.eeprom = tally, None

    def _eeprom_said(self, network: _Network, slave: _Slave, one: wire.Datagram) -> None:
        status = _number(one.part(wire.EEPROM_CONTROL, 2))
        if status & 0x8000:
            return  # busy
        if one.part(wire.EEPROM_CONTROL, 2):
            slave.wide = bool(status & 0x40)
            self._eeprom_told(network, slave, "not acknowledged" if status & 0x2000 else "not enabled" if status & 0x4000 else "")
        address = one.part(wire.EEPROM_ADDRESS, 4)
        at = _number(address) if address else slave.word_at
        if slave.reading and at is not None and len(slave.words) < 8_192:
            for step in range(4 if slave.wide else 2):
                word = one.part(wire.EEPROM_DATA + 2 * step, 2)
                if word:
                    slave.words[at + step] = _number(word)

    # ---- mailboxes ----

    @staticmethod
    def _box(slave: _Slave, one: wire.Datagram) -> Optional[_Box]:
        """The mailbox that a datagram writes to or reads from: as the master
        set it up, else known by a message that makes sense."""
        out, settled = one.command in wire.WRITES, False
        for box in slave.boxes.values():
            if box.out == out:
                settled = True
                if box.start <= one.offset < box.start + box.size:
                    return box
        if not settled and one.offset >= wire.MEMORY and len(one.data) >= 8:
            mail = wire.read_mail(one.data)
            if mail is not None and wire.is_sound(mail):
                slave.boxes[out] = _Box(one.offset, len(one.data), out)
                return slave.boxes[out]
        return None

    def _posted(self, network: _Network, slave: _Slave, box: _Box, one: wire.Datagram, origin: Any, refusal: Optional[str]) -> None:
        """The master writes to a mailbox."""
        if refusal:  # what it holds was not read yet; the same message will come again
            mail = wire.read_mail(one.data)
            if mail is not None and (box.full is None or box.full[0].data != mail.data):
                self._given_up(network, slave, box)
                box.full = mail, origin
            return
        if one.offset == box.start:
            box.data = bytearray(one.data)
        elif one.offset == box.start + len(box.data):
            box.data += one.data
        else:
            return  # its last byte, which hands the message over
        mail = wire.read_mail(box.data)
        if mail is None:
            return
        box.data = bytearray()
        if box.full is not None and box.full[0].data == mail.data:
            origin, box.full = box.full[1], None
        self._given_up(network, slave, box)
        if not mail.counter or (mail.counter, mail.data) != box.last:
            self._mail(network, slave, mail, True, origin)
        box.last = mail.counter, mail.data

    def _given_up(self, network: _Network, slave: _Slave, box: _Box) -> None:
        """A message that the slave never took."""
        if box.full is not None:
            (mail, origin), box.full = box.full, None
            self._mail(network, slave, mail, True, origin)
            self._answer(network, slave, slave.latest, "mailbox full")

    def _fetched(self, network: _Network, slave: _Slave, box: _Box, one: wire.Datagram, origin: Any) -> None:
        """The master reads a mailbox, perhaps the length first. The message
        is gone once the last byte was read."""
        if not box.done:
            if one.offset == box.start:
                box.data = bytearray(one.data)
            elif one.offset == box.start + len(box.data):
                box.data += one.data
            mail = wire.read_mail(box.data)
            if mail is not None:
                box.done = True
                if not mail.counter or (mail.counter, mail.data) != box.last:
                    self._mail(network, slave, mail, False, origin)
                box.last = mail.counter, mail.data
        if one.offset + len(one.data) >= box.start + box.size:
            box.done, box.data = False, bytearray()

    def _handed_on(self, network: _Network, data: bytes, asks: bool, origin: Any) -> None:
        """A mailbox message by way of the master, which names the slave."""
        mail = wire.read_mail(data)
        slave = network.find(station=_number(data[2:4])) if mail is not None else None
        if mail is None or slave is None:
            self.names.append("Mailbox message, incomplete")
            return
        slave.met(origin[1] or 0.0)
        if not asks:
            slave.heard = network.answers = True
        self._mail(network, slave, mail, asks, origin)

    def _mail(self, network: _Network, slave: _Slave, mail: wire.Mail, asks: bool, origin: Any) -> None:
        if mail.kind == wire.ERROR:
            self.names.append("Mailbox error")
            self._answer(network, slave, slave.latest, wire.code_text(wire.MAILBOX_ERRORS, _number(mail.data[2:4])))
            return
        if mail.unsupported and not asks:
            self.names.append("Mailbox error")
            self._answer(network, slave, slave.latest, wire.MAILBOX_ERRORS[2])
            return
        read = {wire.COE: self._coe, wire.FOE: self._foe, wire.SOE: self._soe, wire.EOE: self._eoe, wire.AOE: self._aoe}.get(mail.kind)
        if read is not None:
            name = read(network, slave, mail.data, asks, origin)
        else:
            name = "Vendor message (VoE)"
            if asks:
                self._ask(network, slave, wire.VOE, name, "other", origin, quiet=True)
        if name:
            self.names.append(name if asks else f"{name} (answer)")

    def _ask(self, network: _Network, slave: _Slave, key: Any, name: str, kind: str, origin: Any, act: Optional[Act] = None, detail: str = "",
             more: bool = False, quiet: bool = False) -> str:
        self._answer(network, slave, key, None)
        if len(slave.requests) >= 100:
            self._answer(network, slave, next(iter(slave.requests)), None)
        slave.requests[key] = _Request(name, kind, origin, act, detail, more, quiet)
        slave.latest = key
        return name

    def _answer(self, network: _Network, slave: _Slave, key: Any, refusal: Optional[str] = "") -> Optional[_Request]:
        request = slave.requests.pop(key, None)
        if request is not None:
            detail = request.detail
            if network.gateway and request.act is not None:
                detail = f"{slave.name} {detail}"
            self._count(network, slave, request.name, request.kind, request.origin, SENT if refusal is None and request.quiet else refusal, request.act, detail)
        return request

    @staticmethod
    def _setting(slave: _Slave) -> Act:
        """While a network starts, its master writes settings to all slaves."""
        return _SETTINGS if slave.working or not slave.state else _SET_UP

    def _coe(self, network: _Network, slave: _Slave, data: bytes, asks: bool, origin: Any) -> str:
        service = wire.coe_service(data)
        if service == wire.EMERGENCY:
            fault = wire.read_emergency(data)
            if fault is not None and fault.code and not asks:
                slave.faults.setdefault(f"emergency 0x{fault.code:04X}, error register 0x{fault.register:02X}", Tally()).add(origin, "")
            self.names.append("Emergency (CoE)")
            return ""
        if service == wire.INFORMATION and len(data) >= 6:
            what, key = data[2] & 0x7F, (wire.COE, "information")
            if asks:
                return self._ask(network, slave, key, f"{wire.INFO_REQUESTS.get(what, f'Object information {what}')} (CoE)", "read", origin)
            request = slave.requests.get(key)
            if not data[2] & 0x80:
                self._answer(network, slave, key, wire.code_text(wire.SDO_ABORTS, _number(data[6:10])) if what == 7 else "")
            return request.name if request is not None else "Object information (CoE)"
        said = wire.read_sdo(data, not asks) if service in (wire.REQUEST, wire.RESPONSE) else None
        if said is None:
            return f"{wire.coe_name(service)} (CoE)"
        request, name = slave.requests.get(wire.COE), f"{'Read' if said.what == 'read' else 'Write'} object (CoE)"
        place = wire.object_text(said.index, said.sub, said.whole)
        if said.what == "abort":
            self._answer(network, slave, wire.COE, ("cancelled: " if asks else "") + wire.code_text(wire.SDO_ABORTS, said.code))
            if not asks and said.code in (0x06020000, 0x06090011) and len(slave.missing) < 1_000:
                slave.missing[place] = None
            return "Abort (CoE)"
        if asks and said.first and said.what == "write":
            text = wire.assignment_text(said.data) if said.whole and said.index in wire.ASSIGNMENTS else wire.value_text(said.data, said.whole, said.size)
            act = _FACTORY if said.index == wire.RESTORE and said.data == wire.LOAD else self._setting(slave)
            return self._ask(network, slave, wire.COE, name, "write", origin, act, place + (f": {text}" if text else ""), more=not said.last)
        if asks and said.first:
            return self._ask(network, slave, wire.COE, name, "read", origin)
        if request is None:
            return name
        if asks:
            request.more = not said.last if said.what == "write" else request.more
        elif said.what == "write" and not request.more or said.what == "read" and said.last:
            self._answer(network, slave, wire.COE)
        fact = _OBJECT_FACTS.get((said.index, said.sub)) if said.first and not asks and said.what == "read" and said.last and not said.whole else None
        if fact:
            slave.facts[fact] = text_of(said.data).strip("\0 ") if fact == "name" else wire.number_text(fact, _number(said.data))
        return name

    def _soe(self, network: _Network, slave: _Slave, data: bytes, asks: bool, origin: Any) -> str:
        said = wire.read_soe(data)
        if said is None or said.operation not in range(1, 7):
            return "Damaged message (SoE)"
        key, drive = (wire.SOE, said.drive), f"drive {said.drive} " if said.drive else ""
        if said.operation in (5, 6):
            if said.operation == 6 and not asks:
                slave.faults.setdefault(f"emergency of {drive or 'the drive'}".strip(), Tally()).add(origin, "")
            self.names.append(f"{'Notification' if said.operation == 5 else 'Emergency'} (SoE)")
            return ""
        name = f"{'Read' if said.operation < 3 else 'Write'} drive parameter (SoE)"
        if not asks:
            if not said.more:
                self._answer(network, slave, key, wire.code_text(wire.SOE_ERRORS, said.error) if said.error > 0 else "error" if said.error else "")
            return name
        body = slave.parts.pop(key, b"")[:65_536] + said.data
        if said.more:
            slave.parts[key] = body  # the last part names the parameter
            return ""
        if said.operation == 1:
            return self._ask(network, slave, key, name, "read", origin)
        text = wire.value_text(body)
        return self._ask(network, slave, key, name, "write", origin, self._setting(slave),
                         drive + wire.parameter_text(said.parameter) + (f": {text}" if text else ""))

    def _eoe(self, network: _Network, slave: _Slave, data: bytes, asks: bool, origin: Any) -> str:
        said = wire.read_eoe(data)
        if said is None:
            return "Damaged message (EoE)"
        if said.what == wire.ETHERNET:
            if not said.last:
                return ""
            self.inside += 1
            name = "Ethernet frame (EoE)"
            if asks:
                return self._ask(network, slave, wire.EOE, name, "other", origin, quiet=True)
            self.names.append(f"{name} from a slave")
            return ""
        key, name = (wire.EOE, said.what | 1), wire.EOE_SETTINGS.get(said.what | 1, f"Setting {said.what} (EoE)")
        if said.what & 1:
            self._answer(network, slave, key, wire.code_text(wire.EOE_RESULTS, said.result) if said.result else "")
        elif said.what == wire.SET_ADDRESS:
            act = _NETWORK if slave.working or not slave.state else _ADDRESSED
            self._ask(network, slave, key, name, "write", origin, act, wire.address_text(said.data))
        else:
            self._ask(network, slave, key, name, "read" if said.what in (6, 8) else "write", origin)
        return name

    def _aoe(self, network: _Network, slave: _Slave, data: bytes, asks: bool, origin: Any) -> str:
        if len(data) < 32:
            return "Damaged message (AoE)"
        said = ads.read_ams(b"\0" * 6 + data)  # as over TCP, without the length in front
        name, body = f"{ads.COMMANDS.get(said.command, f'Command {said.command}')} (AoE)", said.data
        if said.answers:
            result = _number(body[:4]) if len(body) == 4 or "Write" not in name or "Read" in name else 0  # some just send back what was written
            self._answer(network, slave, (wire.AOE, said.invoke), ads.error_text(said.error or result))
            return name
        if not asks:
            return name
        kind, act, detail = {"Write": "write", "ReadWrite": "other", "WriteControl": "control"}.get(ads.COMMANDS.get(said.command, ""), "read"), None, ""
        if kind == "write" and len(body) >= 12:
            group, offset, value = _number(body[:4]), _number(body[4:8]), ads.value_text(body[12:])
            act, detail = self._setting(slave), f"{ads.INDEX_GROUPS.get(group) or f'index group 0x{group:X}'}, offset {offset}" + (f": {value}" if value else "")
        elif kind == "control" and len(body) >= 2:
            state = _number(body[:2])
            act, detail = _MODE, ads.ADS_STATES.get(state, f"state {state}")
        return self._ask(network, slave, (wire.AOE, said.invoke), name, kind, origin, act, detail)

    def _foe(self, network: _Network, slave: _Slave, data: bytes, asks: bool, origin: Any) -> str:
        said, file = wire.read_foe(data), slave.file
        if said is None:
            return "Damaged message (FoE)"
        if asks and said.operation in (wire.FILE_READ, wire.FILE_WRITE):
            self._filed(network, slave)
            write = said.operation == wire.FILE_WRITE
            boot = slave.state & 0x0F == wire.BOOTSTRAP or bool(slave.orders) and slave.orders[-1].state == wire.BOOTSTRAP
            slave.file = _File(write, text_of(said.data).strip("\0 "), boot, origin)
            slave.latest = None
            return f"{'Write' if write else 'Read'} file (FoE)"
        if said.operation == wire.FILE_ERROR:
            text = text_of(said.data).strip("\0 ")
            reason = wire.code_text(wire.FOE_ERRORS, said.number & 0x7FFF)
            self._filed(network, slave, reason + (f": {text}" if text else ""))
            return "File error (FoE)"
        if file is not None:
            file.heard = file.heard or not asks
            if said.operation == wire.FILE_DATA and asks == file.write and said.number != file.number:
                file.number = said.number
                file.size += len(said.data)
                file.part = len(said.data) if file.part < 0 else file.part
                file.whole = len(said.data) < file.part or not said.data
            elif said.operation == wire.FILE_ACK and file.whole and asks != file.write:
                self._filed(network, slave)
        return {wire.FILE_DATA: "File data (FoE)", wire.FILE_ACK: "File data received (FoE)"}.get(said.operation, "Busy (FoE)")

    def _filed(self, network: _Network, slave: _Slave, refusal: Optional[str] = None) -> None:
        """A transfer has ended, one way or another."""
        file, slave.file = slave.file, None
        if file is None:
            return
        size = f", {plural(file.size, 'byte')}" if file.size else ""
        detail = f'"{file.name}"{size}' + (", not complete" if not file.whole and refusal is None and file.size else "")
        self._count(network, slave, f"{'Write' if file.write else 'Read'} file (FoE)", "write" if file.write else "read", file.origin,
                    refusal or ("" if file.heard else None), _FILE_READ if not file.write else _FIRMWARE if file.boot else _FILE,
                    f"{slave.name} {detail}" if network.gateway else detail)

    # ---- the end ----

    def disown(self, analysis: IndustrialAnalysis) -> None:
        """A frame that comes back is no other host's, and it is addressed to
        nobody: the devices are the slaves."""
        super().disown(analysis)
        gateways = {network.gateway for network in self.networks.values()}
        devices, masters, flows = Counter({host: count for host, count in analysis.server_ips.items() if host in gateways}), Counter(), []
        for network in self.networks.values():
            while network.open:
                self._ends(network, network.open.popleft())
            masters[network.address] += network.frames
            if network.gateway:
                continue
            for slave in network.listed():
                name = slave.name if slave.name not in devices else f"{slave.name} of {network.address}"
                devices[name] += network.frames
            flows.append(IndustrialFlow(network.address, plural(network.total, "slave"), PORT if self.over_ip else 0,
                                        "UDP" if self.over_ip else "", network.frames, network.bytes, network.first or 0.0, network.last or 0.0))
        analysis.client_ips, analysis.server_ips = masters, devices
        analysis.flows = [flow for flow in analysis.flows if flow.server in gateways] + flows
        if not self.over_ip:
            sent = sum(network.sightings[1] for network in self.networks.values())
            analysis.requests, analysis.responses = sent, analysis.protocol_packets - sent

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        if self.cut:
            analysis.errors.append(f"{plural(self.cut, 'EtherCAT frame')} not complete in the capture: read as far as they go.")
        if self.inside:
            analysis.errors.append(f"{plural(self.inside, 'Ethernet frame')} carried in EtherCAT mailboxes not read.")
        for limit in sorted(self.full):
            analysis.errors.append(f"Only the first {limit} are followed.")

    def tell(self) -> None:
        for network in self.networks.values():
            for slave in [network.everyone, *network.slaves]:
                self._filed(network, slave)
                for box in slave.boxes.values():
                    self._given_up(network, slave, box)
                for key in list(slave.requests):
                    self._answer(network, slave, key, None)
                self._eeprom_told(network, slave, None)
                for order in slave.orders:
                    if order.own:
                        self._count(network, slave, "Change state", "control", order.origin, order.outcome())
        self._counted()
        for network in self.networks.values():
            self._states_told(network)
            self._faults_told(network)
            self._rows(network)
        self._masters_told()

    def _counted(self) -> None:
        told: dict[tuple[_Network, _Slave, Act], tuple[Tally, Counter[str]]] = {}
        for (network, slave, name, kind, act, detail), tally in self.tallies.items():
            while slave.same is not None:
                slave = slave.same
            device = network.text([slave])
            self.operations.setdefault(name, OtOperation(name, kind)).join(network.address, device, tally)
            if act is not None:
                total, details = told.setdefault((network, slave, act), (Tally(), Counter()))
                total.join(tally)
                details[detail] += tally.asked
                if kind in ("control", "write") and detail:
                    self.targets[f"{device} {detail.partition(': ')[0]}"] += tally.asked
        for network in self.networks.values():
            for slave in network.slaves:
                if slave.eeprom is not None:
                    total, details = told.setdefault((network, slave, _EEPROM), (Tally(), Counter()))
                    total.join(slave.eeprom[0])
                    details[_words_text(slave.writes)] += 1
        groups: dict[tuple[_Network, Act, str, bool], tuple[Tally, dict[_Slave, int], Counter[str]]] = {}
        for (network, slave, act), (tally, details) in told.items():
            row = groups.setdefault((network, act, some(details), tally.failed), (Tally(), {}, Counter()))
            row[0].join(tally)
            row[1][slave] = tally.asked
            row[2].update(details)
        for (network, act, text, _failed), (tally, slaves, details) in groups.items():
            self._tell(network, slaves, tally, act, text, details)

    def _tell(self, network: _Network, slaves: dict[_Slave, int], tally: Tally, act: Act, detail: str, details: Optional[Counter[str]] = None) -> None:
        """An act, once for all slaves that saw the same."""
        before, outcome = len(self.acts.anomalies), ""
        if details is None:  # one act, however many orders it took
            outcome = "accepted" if tally.accepted == tally.asked else "no answer captured" if tally.unanswered == tally.asked else ""
        self.acts.tell(network.address, network.text(slaves), tally, act.severity, act.title, act.action, detail, act.attack, details, outcome)
        self._named(network, slaves, before)

    def _named(self, network: _Network, slaves: dict[_Slave, int], before: int) -> None:
        for finding in self.acts.anomalies[before:]:
            if " +" in finding.dst:
                finding.dst, finding.top_destinations = "", [(slave.name, count) for slave, count in slaves.items()]

    def _states_told(self, network: _Network) -> None:
        """The steps that the slaves were taken through, those with the same
        ones together."""
        runs: dict[tuple[int, tuple[int, ...]], dict[_Slave, list[_Order]]] = {}
        for slave in network.listed() or [network.everyone]:
            run: list[_Order] = []
            index = 0
            for order in [*slave.orders, None]:
                if order is None or run and (order.state < run[-1].state or order.state == wire.INIT != run[-1].state):
                    if run:
                        runs.setdefault((index, tuple(dict.fromkeys(one.state for one in run))), {})[slave] = run
                        index += 1
                    run = []
                if order is not None:
                    run.append(order)
        for (_index, steps), slaves in runs.items():
            tally, down, refused = Tally(), Tally(), {}
            back: list[Optional[float]] = []
            for slave, run in slaves.items():
                for order in run:
                    refusal = order.outcome()
                    tally.add(order.origin, refusal)
                    if order.refusal and order.refusal != _NOBODY:
                        refused.setdefault(f"{_state_text(order.state)}: {refusal}", ({}, Tally()))[0][slave] = 1
                        refused[f"{_state_text(order.state)}: {refusal}"][1].add(order.origin, refusal)
                if run[0].working and run[0].state < wire.OP:
                    down.add(run[0].origin, run[0].refusal)
                    back.append(next((ts - run[0].origin[1] for ts, value in slave.states if value & 0x0F == wire.OP and ts > (run[0].origin[1] or 0.0)), None))
            counts = {slave: len(run) for slave, run in slaves.items()}
            self._tell(network, counts, tally, _STATE, " -> ".join(_state_text(state) for state in steps))
            if wire.BOOTSTRAP in steps:
                self._tell(network, counts, tally, _UPDATE, "BOOTSTRAP, the state for firmware updates")
            elif down.asked:
                times = [one for one in back if one is not None]
                self._tell(network, counts, down, _DOWN, _state_text(steps[0]) + (
                    f"; back in operation after {format_duration(max(times))}" if times and len(times) == len(back) else "; not all back in operation later"
                    if times else "; not back in operation in this capture"))
            for text, (which, times_refused) in refused.items():
                self._note(network, which, times_refused, "LOW", "State change refused over EtherCAT", text, said=False)

    def _note(self, network: _Network, slaves: dict[_Slave, int], tally: Tally, severity: str, title: str, detail: str, said: bool = True) -> None:
        before = len(self.acts.anomalies)
        if not said:  # the detail holds the reason already
            tally, asked = Tally(), tally
            tally.asked, tally.accepted, tally.first, tally.packet = asked.asked, asked.asked, asked.first, asked.packet
        self.acts.note(network.address, network.text(slaves), tally, severity, title, detail)
        self._named(network, slaves, before)

    def _faults_told(self, network: _Network) -> None:
        faults: dict[tuple[str, str, str, str], tuple[dict[_Slave, int], Tally]] = {}
        for slave in network.slaves:
            for fall in slave.falls:
                rows = faults.setdefault(("MEDIUM", "Slave left operation by itself", fall.text(), ""), ({}, Tally()))
                rows[0][slave] = rows[0].get(slave, 0) + 1
                rows[1].add(fall.origin, "")
            for text, tally in slave.faults.items():
                rows = faults.setdefault(("LOW", "Slaves report faults over EtherCAT", text, ""), ({}, Tally()))
                rows[0][slave] = tally.asked
                rows[1].join(tally)
            if len(slave.missing) >= _IN_VAIN:
                tally = Tally().add((0, slave.first), "")
                self._note(network, {slave: len(slave.missing)}, tally, "LOW", "EtherCAT objects tried in vain",
                           f"{len(slave.missing):,} objects that the slave does not have: {some(slave.missing)}")
        for (severity, title, text, _), (slaves, tally) in faults.items():
            self._note(network, slaves, tally, severity, title, text + (f", {tally.asked:,} times" if tally.asked > 1 else ""))

    def _rows(self, network: _Network) -> None:
        """The tables of slaves and process data; and where slaves missed some."""
        for slave in network.listed():
            facts = {**slave.facts, **wire.eeprom_facts(slave.words)}
            self.slaves.append(EthercatSlave(
                slave.name if not network.gateway else f"{slave.name} at {network.gateway}", network.address, slave.number,
                state=_state_text(slave.state, slave.falls[-1].code if slave.falls and slave.falls[-1].value == slave.state else 0) if slave.state else "",
                first_seen=slave.first, last_seen=slave.last, **facts))
        if network.address == _SOEM:
            self.artifact("software", "EtherCAT master SOEM, by the address that it sends from", network.address, "", (0, network.first))
        elif not self.over_ip:
            maker = (mac_manufacturer(network.address) or "").strip("- ")
            self.artifact("device", "EtherCAT master" + (f", network card by {maker}" if maker else ""), network.address, "", (0, network.first))
        falls = any(slave.falls for slave in network.slaves)
        for (slave, command, address, size), row in network.cycles.items():
            place = f"0x{address:08X}" if slave is None else f"{slave.name} 0x{address:04X}"
            self.cyclic.append(EthercatCyclic(network.address, wire.COMMANDS[command], place, plural(size, "byte"), row.frames, row.top, row.low, row.lost,
                                              row.first, row.last))
            if row.low and not falls:
                self.acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM" if row.low >= 10 else "LOW", "Cyclic data missed by slaves",
                    f"{wire.COMMANDS[command]} {place}: {row.low:,} of {plural(row.frames, 'frame')} reached fewer slaves than before"
                    + (f", {row.lost:,} none" if row.lost else ""), network.address, network.text([slave or network.everyone]), row.first or 0.0))

    def _masters_told(self) -> None:
        """Two masters on one line would fight over its slaves."""
        lines = sorted((network for network in self.networks.values() if not network.gateway and network.first is not None), key=lambda one: one.first or 0.0)
        for index, network in enumerate(lines):
            others = [other for other in lines[:index] if other.address != network.address and (other.last or 0.0) > (network.first or 0.0)]
            if others:
                self.acts.anomalies.append(IndustrialAnomaly(
                    "MEDIUM", "Several EtherCAT masters at the same time", f"besides {some([other.address for other in others])}: a second master, "
                    "or two networks in one capture", network.address, "", network.first or 0.0, attack="T0848"))


class _IpReader(_Reader):
    """The same through an IP network: whose port it is hands the messages on
    to the slaves."""

    home = frozenset({PORT})
    by_port = True
    over_ip = True

    def size(self, data: bytes) -> Optional[int]:
        if len(data) < 2:
            return None
        size = 2 + (_number(data[:2]) & 0x7FF)
        return size if data[1] >> 4 in wire.FRAME_KINDS and size > 2 else 0

    def role(self, payload: bytes) -> Optional[bool]:
        return None


@memoize_analysis
def analyze_ethercat(path: Path, show_status: bool = True) -> EthercatAnalysis:
    frames, packets = _Reader(), _IpReader()
    analysis, other = analyze_protocols_together(
        path,
        [
            ethertype_protocol_spec(path, "EtherCAT", wire.ETHERTYPE, reader=frames),
            port_protocol_spec(path, "EtherCAT", port_key="ethercat", tcp_ports={PORT}, udp_ports={PORT}, reader=packets),
        ],
        show_status=show_status,
    )
    absorb(analysis, other)
    analysis.operations.sort(key=lambda row: (-row.request_count, row.name))
    analysis.actions.sort(key=lambda act: (act.ts is None, act.ts or 0.0, act.packet))
    return EthercatAnalysis(
        **{part.name: getattr(analysis, part.name) for part in fields(IndustrialAnalysis)},
        slaves=frames.slaves + packets.slaves,
        cyclic=sorted(frames.cyclic + packets.cyclic, key=lambda row: (-row.frames, row.master, row.command, row.address)))
