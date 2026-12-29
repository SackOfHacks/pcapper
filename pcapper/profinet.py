"""PROFINET: which controller runs which device, what was set at the devices
and what they answered, their alarms, and what they say about themselves.

A device is met under two addresses: by its MAC address in the frames on
Ethernet (names, addresses, cyclic data, alarms) and by its IP address in the
RPC calls that connect it, write its records and read its identification."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, Optional

from . import profinet_wire as wire
from .industrial_helpers import (
    IndustrialAnalysis,
    absorb,
    analyze_protocols_together,
    ethertype_protocol_spec,
    is_group_mac,
    port_protocol_spec,
)
from .ot_acts import Act, Exchanges, Identities, Talk, Tally
from .utils import memoize_analysis, plural, some

PROFINET_PORTS = {34962, 34963, wire.RPC_PORT}

_NETWORK = Act("HIGH", "Network settings changed over PROFINET", "Network settings changed", "T0836")
_ASSIGNED = Act("MEDIUM", "Network settings changed over PROFINET", "Address assigned", "T0836")
_SETTINGS = Act("MEDIUM", "Settings written over PROFINET", "Settings written", "T0836")
_RESET = Act("CRITICAL", "Device reset to factory settings", "Reset to factory settings", "T0816")
_CLEARED = Act("HIGH", "Device settings reset over PROFINET", "Settings reset", "T0836")
_SIGNAL = Act("", "", "LED flashed")
_WRITTEN = Act("MEDIUM", "Records written over PROFINET", "Records written", "T0836")
_FAULTS = frozenset({"Diagnosis", "Pull", "Pull module", "Plug wrong submodule", "Redundancy", "Network component problem", "Isochronous mode problem",
                     "Dynamic Frame Packing problem", "Multicast communication mismatch"})
_CONTROLS = {
    0x0110: "End of parameters", 0x0111: "End of parameters (plugged)", 0x0112: "Application ready", 0x0113: "Application ready (plugged)",
    0x0114: "Release", 0x0116: "Ready for companion", 0x0117: "Ready for isochronous data", 0x0118: "Begin of parameters",
}


@dataclass
class ProfinetConnection:
    """What a controller or an engineering tool connected to a device."""

    client: str
    device: str
    name: str  # that the client gives itself
    role: str
    attempt_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ProfinetStream:
    """Cyclic data from one end to the other."""

    src: str
    dst: str
    frame_id: str
    size: str
    frames: int = 0
    stop_count: int = 0  # changes from running to stopped
    problem_count: int = 0  # frames that report a problem
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    state: Counter[str] = field(default_factory=Counter)


@dataclass
class ProfinetAnalysis(IndustrialAnalysis):
    connections: list[ProfinetConnection] = field(default_factory=list)
    streams: list[ProfinetStream] = field(default_factory=list)


class _Known(Identities):
    """What both readers learn of the devices."""

    order = ("name", "alias name", "type of station", "identification", "device role", "network", "device ID", "MAC")

    def __init__(self) -> None:
        super().__init__()
        self.address: dict[str, str] = {}  # IP address of a MAC address
        self.controllers: set[str] = set()  # MAC addresses that connected to a device

    def join(self) -> None:
        """One line for a device that was met under both of its addresses."""
        for mac, address in self.address.items():
            if address in self.facts:
                under = self.facts.pop(mac, {})
                for what in ("network", "MAC"):
                    under.pop(what, None)
                self.heard.pop(mac, None)
                self.facts[address] = {**under, **{what: text for what, text in self.facts[address].items() if what != "MAC"}, "MAC": f"MAC {mac}"}


class _Frames(Exchanges):
    """The frames on Ethernet. Hosts are MAC addresses."""

    protocol = "PROFINET"

    def __init__(self, known: _Known) -> None:
        super().__init__()
        self.known = known
        self.askers: set[str] = set()
        self.streams: dict[tuple[str, str, int], ProfinetStream] = {}
        self._running: dict[tuple[str, str, int], bool] = {}
        self.stops: dict[tuple[str, str], Tally] = {}
        self.missing: dict[str, dict[str, Tally]] = {}
        self._searched: dict[tuple[str, bytes], str] = {}
        self.listed: dict[str, tuple[Tally, set[str]]] = {}
        self._lists: set[tuple[str, bytes]] = set()
        self._sought: dict[tuple[str, bytes], Talk] = {}  # Identify requests go to a group address, the answers come from the devices
        self.alarms: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        self.ends: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        self.conflicts: dict[str, tuple[Tally, str, str]] = {}

    def size(self, data: bytes) -> int:
        return len(data) if len(data) >= 2 else 0

    def role(self, payload: bytes) -> Optional[bool]:
        kind = wire.frame_kind(int.from_bytes(payload[:2], "big"))
        if kind == "DCP" and len(payload) > 3:
            return not payload[3] & 1 and payload[2] != wire.HELLO
        if kind == "Alarm" and len(payload) > 6:
            return {1: False, 2: True, 3: True}.get(payload[6] & 0x0F)  # the notification comes from the device
        return None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> list[str]:
        number = int.from_bytes(raw[:2], "big")
        kind = wire.frame_kind(number)
        sender, receiver = talk.pair if asks else talk.pair[::-1]
        if kind != "Clock":
            self.askers.add(talk.client)
        if kind == "DCP":
            said = wire.read_dcp(raw)
            if said is None or not said.whole:
                return ["Damaged message"]
            (self._dcp_answer if said.answer else self._dcp_request)(said, talk, origin)
            return [said.name]
        if kind == "Cyclic data":
            self._cyclic(raw, number, sender, receiver, origin)
        elif kind == "Alarm":
            alarm = wire.read_alarm(raw)
            if not alarm.kind:
                return ["Alarm acknowledged"]
            seen = self.alarms if alarm.kind == "alarm" else self.ends if not alarm.ordinary else None
            text = f"{alarm.place}: {alarm.text}" if alarm.place else alarm.text
            self.artifact("alarm" if alarm.kind == "alarm" else "end of a connection", text, sender, receiver, origin)
            if seen is not None:
                tally, texts = seen.setdefault((receiver, sender), (Tally(), Counter()))
                tally.add(origin, "")
                texts[text] += 1
            return ["Alarm" if alarm.kind == "alarm" else "End of a connection"]
        return [kind]

    # ---- names and addresses ----

    def _dcp_request(self, said: wire.Dcp, talk: Talk, origin: Any) -> None:
        service = wire.DCP_SERVICES.get(said.service)
        if said.service == wire.HELLO:  # a device announces itself
            self._learn(said, talk.server, talk.client, origin)
            return
        asked = {block.option: block for block in said.blocks}
        everyone = Talk(talk.client, 0, talk.server, 0)
        if said.service == wire.IDENTIFY:
            wanted = asked.get(wire.NAME) or asked.get(wire.ALIAS)
            if wire.EVERYTHING in asked:
                self.listed.setdefault(talk.client, (Tally(), set()))[0].add(origin, "")
                self._lists.add((talk.client, said.number))
            elif wanted is not None:
                name = wire.words(wanted.value)
                self.missing.setdefault(talk.client, {}).setdefault(name, Tally()).add(origin, None)
                self._searched[talk.client, said.number] = name
            self._sought[talk.client, said.number] = everyone
            self.asked(everyone, said.number, "Identify", "read", origin)
        elif said.service != wire.SET:
            self.asked(talk, said.number, service or said.name, "read" if service else "other", origin)
        else:
            self._set(said, talk, origin)

    def _set(self, said: wire.Dcp, talk: Talk, origin: Any) -> None:
        deeds = [self._setting(block) for block in said.blocks if block.option not in (wire.START, wire.END)]
        name, kind = "Set", "write"
        if deeds and all(act is _ASSIGNED for act, _detail in deeds):
            name = "Assign address"
        elif any(act in (_RESET, _CLEARED) for act, _detail in deeds):
            name, kind = "Reset", "control"
        elif deeds and all(act is _SIGNAL for act, _detail in deeds):
            name, kind = "Flash LED", "control"
        self.asked(talk, said.number, name, kind, origin)
        for block, (act, detail) in zip([block for block in said.blocks if block.option not in (wire.START, wire.END)], deeds):
            self.asked(talk, (said.number, block.option), "", kind, origin, act, detail, block)

    @staticmethod
    def _setting(block: wire.Block) -> tuple[Act, str]:
        """What a part of a Set request does, and to what."""
        what, kept = wire.DCP_OPTIONS.get(block.option, f"option {block.option[0]}/{block.option[1]}"), bool(block.info and block.info & 1)
        if block.option == wire.NAME:
            return _NETWORK, f'name: "{wire.words(block.value)}"'
        if block.option in (wire.IP, wire.IP_SUITE):
            return _NETWORK if kept else _ASSIGNED, f"IP address: {wire.address_text(block.value)}" + ("" if kept else " (until it is switched off)")
        if block.option == wire.SIGNAL:
            return _SIGNAL, ""
        if block.option in (wire.FACTORY, wire.RESET):
            mode = (block.info or 0) >> 1 if block.option == wire.RESET else 8
            return _RESET if mode in (2, 4, 8) else _CLEARED, wire.RESETS.get(mode, f"mode {mode}")
        return _SETTINGS, f"{what}: 0x{block.value[:16].hex().upper()}" if block.value else what

    def _dcp_answer(self, said: wire.Dcp, talk: Talk, origin: Any) -> None:
        if said.service == wire.SET:
            refusal = "service not supported" if said.refused else ""
            why = {(block.value[0], block.value[1]): block.value[2] for block in said.blocks if block.option == wire.RESPONSE and len(block.value) > 2}
            errors = {option: wire.DCP_ERRORS[code] if code < len(wire.DCP_ERRORS) else f"error {code}" for option, code in why.items()}
            for number in [one for one in self.open_numbers(talk) if isinstance(one, tuple) and one[0] == said.number]:
                self.answered(talk, number, refusal or errors.get(number[1], ""))
            self.answered(talk, said.number, refusal or next(filter(None, errors.values()), ""))
            return
        if said.service == wire.IDENTIFY:
            name = self._searched.get((talk.client, said.number))
            if name is not None and name in self.missing.get(talk.client, ()):
                del self.missing[talk.client][name]
            if (talk.client, said.number) in self._lists:
                self.listed[talk.client][1].add(talk.server)
            sought = self._sought.pop((talk.client, said.number), None)
            if sought is not None:
                self.answered(sought, said.number)
        else:
            self.answered(talk, said.number, "service not supported" if said.refused else "")
        self._learn(said, talk.server, talk.client, origin)

    def _learn(self, said: wire.Dcp, device: str, to: str, origin: Any) -> None:
        """What a device says about itself."""
        for block in said.blocks:
            value, text = block.value, ""
            if block.option in (wire.NAME, wire.ALIAS):
                text = wire.words(value)
                text = f'"{text}"' if text else ""
            elif block.option == wire.TYPE:
                text = wire.words(value)
            elif block.option == wire.ROLE and value:
                text = " and ".join(name for bit, name in enumerate(wire.ROLES) if value[0] >> bit & 1)
            elif block.option == wire.DEVICE_ID and len(value) >= 4:
                text = f"vendor 0x{value[:2].hex().upper()}, device 0x{value[2:4].hex().upper()}"
            elif block.option in (wire.IP, wire.IP_SUITE) and len(value) >= 12:
                address = ".".join(str(byte) for byte in value[:4])
                if address != "0.0.0.0":
                    self.known.address[device] = address
                    text = f"IP {wire.address_text(value)}"
                    if (block.info or 0) & 0x80:
                        tally, _text, _to = self.conflicts.setdefault(device, (Tally(), address, to))
                        tally.add(origin, "")
            else:
                continue
            what = "network" if block.option in (wire.IP, wire.IP_SUITE) else wire.DCP_OPTIONS[block.option]
            self.known.learn(device, what, text, to, origin)

    # ---- cyclic data ----

    def _cyclic(self, raw: bytes, number: int, sender: str, receiver: str, origin: Any) -> None:
        key = (sender, receiver, number)
        row = self.streams.get(key)
        if row is None:
            if len(self.streams) >= 5_000:
                return
            row = self.streams[key] = ProfinetStream(sender, receiver, f"0x{number:04X}", plural(len(raw) - 6, "byte"), first_seen=origin[1])
        row.frames += 1
        row.last_seen = origin[1]
        state = wire.read_cyclic(raw)
        if state is None:
            return
        row.state["running" if state.running else "stopped"] += 1
        row.problem_count += not state.healthy
        if self._running.get(key) and not state.running:
            row.stop_count += 1
            self.stops.setdefault((receiver, sender), Tally()).add(origin, "")
        self._running[key] = state.running

    # ---- the end ----

    def disown(self, analysis: IndustrialAnalysis) -> None:
        """A group address is no host, and a port that measures its cable is
        no client."""
        super().disown(analysis)
        analysis.flows = [flow for flow in analysis.flows if not is_group_mac(flow.client) and not is_group_mac(flow.server)]
        for hosts in (analysis.client_ips, analysis.server_ips):
            for host in [host for host in hosts if is_group_mac(host)]:
                del hosts[host]
        for host in [host for host in analysis.client_ips if host not in self.askers]:
            del analysis.client_ips[host]

    def tell(self) -> None:
        cyclic = {frozenset((row.src, row.dst)) for row in self.streams.values()}
        self._give_up()
        for client, device, act in [key for key in self._told if key[2] is _ASSIGNED]:
            if client in self.known.controllers or frozenset((client, device)) in cyclic:  # so a controller begins with each of its devices
                del self._told[client, device, act]
                if "Assign address" in self.operations:
                    self.operations["Assign address"].kind = "setup"
        super().tell()
        note = self.acts.note
        for (to, device), tally in self.stops.items():
            note(to, device, tally, "MEDIUM", "Controller went to STOP" if device in self.known.controllers else "Sender of cyclic data went to STOP",
                 "its cyclic data says so")
        for (to, device), (tally, texts) in self.ends.items():
            note(to, device, tally, "MEDIUM", "PROFINET connection broke off", some(texts))
        for (to, device), (tally, texts) in self.alarms.items():
            faults = [text for text in texts if text.rpartition(": ")[2] in _FAULTS]
            if faults:
                note(to, device, tally, "LOW", "Device reports a fault over PROFINET", some(faults))
        for device, (tally, address, to) in self.conflicts.items():
            note(to, device, tally, "MEDIUM", "Device reports an address conflict", f"its IP address {address} is in use elsewhere")
        for client, (tally, devices) in self.listed.items():
            note(client, "", tally, "LOW", "PROFINET devices listed",
                 f"asked all to identify themselves; {plural(len(devices), 'answer')} captured")
        for client, names in self.missing.items():
            if names:
                tally = Tally()
                for one in names.values():
                    tally.join(one)
                note(client, "", tally, "LOW", "PROFINET devices do not answer", f"looked for by name: {some(names, 6)}; no answer captured")
        self.known.join()
        self.known.tell(self)


class _Calls(Exchanges):
    """The RPC calls of the connection management."""

    protocol = "PROFINET"
    home = frozenset({wire.RPC_PORT})
    one_port = wire.RPC_PORT
    absent = frozenset({wire.NO_INDEX, wire.NO_SLOT})
    size = staticmethod(wire.call_size)

    def __init__(self, known: _Known) -> None:
        super().__init__()
        self.known = known
        self.connections: dict[tuple[str, str, str, str], ProfinetConnection] = {}
        self._parts: dict[tuple[Talk, bool, Any], tuple[int, bytearray]] = {}
        self.writes: list[tuple[Talk, Any, Any, Optional[str]]] = []
        self._opened: dict[bytes, bool] = {}  # a connection that begins with its parameters
        self._ready: dict[bytes, list[int]] = {}  # the packets that end them

    def role(self, payload: bytes) -> Optional[bool]:
        call = wire.read_call(payload)
        return None if call is None else (call.kind in (wire.REQUEST, 1, 7, 8)) == call.to_device

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> list[str]:
        call = wire.read_call(raw)
        if call is None:
            return ["Other RPC message"]
        if not call.to_device:  # the device is the one who asks
            if any(call.target):
                self.known.learn(talk.client, "device ID", "vendor 0x{:04X}, device 0x{:04X}".format(*call.target), talk.server, origin)
            talk = Talk(talk.server, 0, talk.client, talk.port)
        body: Optional[bytes] = call.body
        if call.part is not None:
            body = self._whole(call, talk, asks)
        if body is None:
            return ["Fragment"]
        refusal, data = wire.arguments(call, body)
        if call.kind == wire.REQUEST:
            self._request(call, data, talk, origin)
        elif call.kind in (wire.ANSWER, wire.FAULT, wire.REJECT):
            self._answer(call, data, refusal if call.kind == wire.ANSWER else "RPC fault" if call.kind == wire.FAULT else "RPC call rejected", talk, origin)
        return [call.name]

    def _whole(self, call: wire.Call, talk: Talk, asks: bool) -> Optional[bytes]:
        """The parts of a message in fragments, once the last has come."""
        key = (talk, asks, call.number)
        if call.part == 0:
            if len(self._parts) >= 1_000:
                del self._parts[next(iter(self._parts))]
            self._parts[key] = 0, bytearray()
        due, held = self._parts.get(key, (-1, bytearray()))
        if due != call.part or len(held) > 1 << 20:
            return None
        held += call.body
        self._parts[key] = due + 1, held
        return bytes(self._parts.pop(key)[1]) if call.last else None

    def _request(self, call: wire.Call, data: bytes, talk: Talk, origin: Any) -> None:
        number, first = call.number, next(wire.blocks(data), (0, b""))
        if self.waits(talk, number) is not None:
            return  # sent again, since no answer had come
        name, kind, about, detail = call.name, "setup", None, ""
        if call.operation == wire.CONNECT:
            about = self._connect(call, first, talk, origin)
        elif call.operation == wire.CONTROL:
            name = _CONTROLS.get(first[0], name)
            if first[0] == wire.PRM_END and len(first[1]) >= 18:
                self._ready.setdefault(first[1][2:18], []).append(origin[0])
        elif call.operation in (wire.READ, wire.READ_IMPLICIT):
            name, kind, about = "Read", "read", wire.records(data)
            detail = ", ".join(f"{one.place} {wire.index_text(one.index)}" for one in about[:1])
        elif call.operation == wire.WRITE:
            self.asked(talk, number, "", "", origin, about=wire.records(data))
            return
        elif call.operation != wire.RELEASE:
            kind = "other"
        self.asked(talk, number, name, kind, origin, detail=detail, about=about)

    def _connect(self, call: wire.Call, first: tuple[int, bytes], talk: Talk, origin: Any) -> Optional[wire.Relation]:
        said = wire.relation(first[1]) if first[0] == 0x0101 else None
        if said is None:
            return None
        self._opened[said.connection] = said.kind != "supervisor"
        self.known.controllers.add(said.mac)
        self.known.address[said.mac] = talk.client
        if said.name:
            self.known.learn(talk.client, "name", f'"{said.name}"', talk.server, origin)
        self.known.learn(talk.client, "device role", said.kind.partition(" (")[0], talk.server, origin)
        self.known.learn(talk.client, "MAC", f"MAC {said.mac}", talk.server, origin)
        if any(call.target):
            self.known.learn(talk.server, "device ID", "vendor 0x{:04X}, device 0x{:04X}".format(*call.target), talk.client, origin)
        return said

    def _answer(self, call: wire.Call, data: bytes, refusal: str, talk: Talk, origin: Any) -> None:
        request = self.waits(talk, call.number)
        if request is not None and call.operation == wire.WRITE and not refusal:
            refusals = [one.refusal for one in wire.records(data) if one.index != wire.MULTIPLE]
            wanted = [one for one in request.about or () if one.index != wire.MULTIPLE]
            if any(refusals) and len(refusals) == len(wanted):
                self._taken(talk, call.number)
                for one, no in zip(wanted, refusals):
                    self._settle(talk, request._replace(about=[one]), no)
                return
            refusal = next(filter(None, refusals), "")
        self.answered(talk, call.number, refusal)
        if refusal:
            return
        if call.operation == wire.CONNECT:
            for kind, body in wire.blocks(data):
                if kind == 0x8101 and len(body) >= 26:
                    address = wire.mac(body[20:26])
                    self.known.address[address] = talk.server
                    self.known.learn(talk.server, "MAC", f"MAC {address}", talk.client, origin)
                elif kind == 0x8104:
                    self.artifact("modules", "differ from what the controller expects", *talk.pair[::-1], origin)
        elif call.operation in (wire.READ, wire.READ_IMPLICIT):
            for one in wire.records(data):
                if one.index == 0xAFF0:
                    self.known.learn(talk.server, "identification", wire.identification(one.data), talk.client, origin)
                elif one.index in (0xF841, 0x8080):
                    name, address = wire.interface_facts(one.data)
                    self.known.learn(talk.server, "name", f'"{name}"' if name else "", talk.client, origin)
                    if address:
                        self.known.address[address] = talk.server
                        self.known.learn(talk.server, "MAC", f"MAC {address}", talk.client, origin)

    def _settle(self, talk: Talk, request: Any, refusal: Optional[str]) -> None:
        if not request.name:
            self.writes.append((talk, request.about, request.origin, refusal))
            return
        super()._settle(talk, request, refusal)
        if isinstance(request.about, wire.Relation):
            said, now = request.about, request.origin[1]
            row = self.connections.setdefault((*talk.pair, said.name, said.kind), ProfinetConnection(*talk.pair, said.name, said.kind))
            row.attempt_count += 1
            row.refused_count += bool(refusal)
            row.unanswered_count += refusal is None
            row.first_seen = now if row.first_seen is None or now is None else min(row.first_seen, now)
            row.last_seen = now if row.last_seen is None or now is None else max(row.last_seen, now)

    def tell(self) -> None:
        self._give_up()
        for talk, written, origin, refusal in self.writes:
            real = [one for one in written if one.index != wire.MULTIPLE] or written
            number = real[0].connection if real else b""
            ends = self._ready.get(number, [])
            if any(end > origin[0] for end in ends) or not ends and self._opened.get(number):
                self.operation("Start-up parameters", "setup", talk, refusal, origin)
                continue
            self.operation("Write", "write", talk, refusal, origin)
            tally, details = self._told.setdefault((*talk.pair, _WRITTEN), (Tally(), Counter()))
            tally.add(origin, refusal)
            for one in real:
                details[_written(one)] += 1
                self.targets[f"{talk.server} {one.place}"] += 1
        super().tell()


def _written(one: wire.Record) -> str:
    """"slot 1/1 index 0x01F4: 0x0103"."""
    return f"{one.place} {wire.index_text(one.index)}: " + (
        f"0x{one.data.hex().upper()}" if 0 < one.length == len(one.data) <= 8 else plural(one.length, "byte"))


def _datagram(payload: bytes) -> Iterable[str]:
    """Cyclic data over UDP: the frame without its Ethernet header."""
    return [wire.frame_kind(int.from_bytes(payload[:2], "big"))] if len(payload) >= 2 else []


@memoize_analysis
def analyze_profinet(path: Path, show_status: bool = True) -> ProfinetAnalysis:
    known = _Known()
    calls, frames = _Calls(known), _Frames(known)
    analysis, datagrams, ethernet = analyze_protocols_together(
        path,
        [
            port_protocol_spec(path, "PROFINET", port_key="profinet", udp_ports={wire.RPC_PORT}, signature_matcher=wire.is_call, reader=calls),
            port_protocol_spec(path, "PROFINET", udp_ports=PROFINET_PORTS - {wire.RPC_PORT}, command_parser=_datagram),
            ethertype_protocol_spec(path, "PROFINET", wire.ETHERTYPE, reader=frames),  # tells of the devices: the last
        ],
        show_status=show_status,
    )
    for other in (datagrams, ethernet):
        absorb(analysis, other)
    # The same device under its MAC and its IP address is one.
    for name in ("client_ips", "server_ips"):
        hosts: Counter[str] = Counter()
        for host, count in getattr(analysis, name).items():
            hosts[known.address.get(host, host) if known.address.get(host) in known.facts else host] += count
        setattr(analysis, name, hosts)
    analysis.operations.sort(key=lambda row: (-row.request_count, row.name))
    analysis.actions.sort(key=lambda act: (act.ts is None, act.ts or 0.0, act.packet))
    analysis.flows.sort(key=lambda row: (-row.packets, row.client, row.server, row.port))
    return ProfinetAnalysis(
        **{part.name: getattr(analysis, part.name) for part in fields(IndustrialAnalysis)},
        connections=sorted(calls.connections.values(), key=lambda row: (row.client, row.device, row.first_seen or 0.0, row.name)),
        streams=sorted(frames.streams.values(), key=lambda row: (-row.frames, row.src, row.dst, row.frame_id)))
