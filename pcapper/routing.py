"""Routing: the routers with their roles and neighbours, the networks they
announce, the gateways that several routers share -- and what of it does not fit:
an adjacency that was lost, a gateway taken over, a router that came later and
announces what others announce, a prefix of two origins."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import routing_wire as wire
from .lite import UNSUPPORTED, LitePacket, frame_bytes
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .routing_wire import Said, Share
from .tcp_order import SEQ, Directions, Messages, Piece
from .utils import env_int, format_duration, memoize_analysis, plural, safe_float, some, tcp_ack_of, transport_of

MAX_ROWS = env_int("PCAPPER_MAX_ROUTING_ROWS", 20_000, minimum=100)
_BGP = 179
_READERS = {wire.OSPF: ("OSPF", wire.ospf), wire.EIGRP: ("EIGRP", wire.eigrp), wire.PIM: ("PIM", wire.pim)}
_BY_PORT = {520: "RIP", 521: "RIPng", 1985: "HSRP", 2029: "HSRP", 3222: "GLBP", 3784: "BFD", 4784: "BFD"}
_LATER = 60.0  # seconds: a router repeats its hello every 5 to 30
_CAN_SIGN = frozenset({"OSPF", "IS-IS", "EIGRP", "RIP", "BGP"})  # where a missing signature is a choice


@dataclass
class Router:
    protocol: str
    address: str  # IS-IS has none: the MAC address
    identity: str = ""  # router ID, system ID
    name: str = ""
    area: str = ""  # or the number of the autonomous system
    roles: list[str] = field(default_factory=list)
    priority: str = ""
    protection: str = ""
    neighbours: set[str] = field(default_factory=set)
    messages: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class GatewayMember:
    """A router's part in an address that several share (HSRP, VRRP, CARP, GLBP)."""

    protocol: str
    group: str
    address: str  # the shared one
    router: str
    state: str = ""  # the last it told
    priority: str = ""
    protection: str = ""
    message_count: int = 0
    active_count: int = 0  # messages as the one that forwards
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class BgpSession:
    peer_a: str
    peer_b: str
    systems: dict[str, str] = field(default_factory=dict)  # address -> number
    identities: dict[str, str] = field(default_factory=dict)
    state: str = "no open captured"
    signed: bool = False  # by the MD5 option of TCP
    messages: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class RoutingChange:
    ts: Optional[float]
    packet: int
    protocol: str
    router: str
    other: str
    what: str


@dataclass
class Network:
    network: str
    protocol: str
    router: str  # that announces it
    via: str = ""
    origin: str = ""  # the autonomous system it belongs to
    announced_count: int = 0
    withdrawn_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class MulticastGroup:
    group: str
    members: set[str] = field(default_factory=set)
    left: set[str] = field(default_factory=set)
    report_count: int = 0


@dataclass
class RoutingSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    protocols: Counter[str] = field(default_factory=Counter)
    routers: dict[str, Router] = field(default_factory=dict)
    gateways: dict[str, GatewayMember] = field(default_factory=dict)
    sessions: dict[str, BgpSession] = field(default_factory=dict)
    changes: list[RoutingChange] = field(default_factory=list)
    networks: dict[str, Network] = field(default_factory=dict)
    groups: dict[str, MulticastGroup] = field(default_factory=dict)
    queriers: Counter[str] = field(default_factory=Counter)  # who asks for the members of multicast groups
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    # Passwords in clear, for --creds alone: protocol, src, dst, password, ts, packet.
    cleartext_auth: list[dict[str, Any]] = field(default_factory=list, metadata={"export": False})


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)


@dataclass
class _Origin:
    src: str
    dst: str
    packet: int
    ts: Optional[float]


@dataclass
class _Lost:
    router: str
    other: str
    origin: _Origin
    count: int = 1


class _Reader:
    def __init__(self) -> None:
        self.routers: dict[str, Router] = {}
        self.gateways: dict[str, GatewayMember] = {}
        self.sessions: dict[str, BgpSession] = {}
        self.networks: dict[str, Network] = {}
        self.groups: dict[str, MulticastGroup] = {}
        self.queriers: Counter[str] = Counter()
        self.changes: list[RoutingChange] = []
        self.protocols: Counter[str] = Counter()
        self.passwords: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.elected: dict[tuple[str, str], tuple[tuple[str, str], ...]] = {}  # (protocol, speaker) -> whom its last hello names
        self.roles: dict[tuple[str, str], dict[str, None]] = defaultdict(dict)  # (protocol, router's identity or address) -> roles
        self.heard: dict[tuple[str, str], frozenset[str]] = {}
        self.lost: dict[tuple[str, str, str], _Lost] = {}
        self.states: dict[tuple[str, str, str], str] = {}  # of BFD and of IS-IS between two routers
        self.active: dict[tuple[str, str], tuple[str, Share, _Origin]] = {}  # (protocol, group) -> who forwards
        self.taken: dict[tuple[str, str, str, str], tuple[Share, Share, _Origin]] = {}
        self.wrong_port: dict[tuple[str, str], list] = {}
        self.asked: dict[tuple[str, str], list] = {}
        self.last_number: dict[tuple[str, str], _Origin] = {}
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.full = False

    def _row(self, rows: dict, key: Any, kind: type, *start: Any) -> Any:
        row = rows.get(key)
        if row is None:
            row = kind(*start)
            if len(rows) < MAX_ROWS:
                rows[key] = row
            else:
                self.full = True
        return row

    def _count(self, protocol: str, origin: _Origin) -> None:
        self.protocols[protocol] += 1
        if origin.ts is not None:
            self.first = origin.ts if self.first is None else min(self.first, origin.ts)
            self.last = origin.ts if self.last is None else max(self.last, origin.ts)

    def _change(self, protocol: str, router: str, other: str, what: str, origin: _Origin) -> None:
        if len(self.changes) < MAX_ROWS:
            self.changes.append(RoutingChange(origin.ts, origin.packet, protocol, router, other, what))
        else:
            self.full = True

    def _password(self, protocol: str, password: str, origin: _Origin) -> None:
        if password and len(self.passwords) < MAX_ROWS:
            self.passwords.setdefault((protocol, origin.src, password), {
                "protocol": protocol, "src": origin.src, "dst": origin.dst, "password": password, "ts": origin.ts, "packet": origin.packet})

    # --- routers

    def router(self, protocol: str, said: Said, origin: _Origin) -> None:
        self._count(protocol, origin)
        row = self._row(self.routers, f"{protocol}|{origin.src}", Router, protocol, origin.src)
        _seen(row, origin.ts)
        row.messages[said.kind] += 1
        row.identity, row.name = said.router or row.identity, said.name or row.name
        row.area, row.priority = said.area or row.area, said.priority or row.priority
        row.protection = said.protection or row.protection
        self._password(protocol, said.password, origin)
        if said.kind == "hello" and protocol != "PIM":
            before = self.elected.get((protocol, origin.src), said.roles)
            self.elected[(protocol, origin.src)] = said.roles
            for who, role in said.roles:
                if (who, role) not in before:
                    self._change(protocol, origin.src, who, f"names it {role}", origin)
        else:
            for who, role in said.roles:
                self.roles[(protocol, who)][role] = None
        for route in said.routes:
            self._route(protocol, route, origin)
        if said.neighbours is not None:
            self._neighbours(protocol, row, said.neighbours, origin)
        if protocol == "BFD" or protocol == "IS-IS" and said.kind == "hello" and said.note:
            self._state(protocol, said.note, origin)
        elif said.note == "goodbye":
            self._change(protocol, origin.src, "", "says goodbye", origin)
        elif protocol == "OSPF" and said.note:
            self.last_number.setdefault((origin.src, said.note.split(" ")[0]), origin)

    def _route(self, protocol: str, route: wire.Route, origin: _Origin) -> None:
        row = self._row(self.networks, f"{protocol}|{route.network}|{route.by}", Network, route.network, protocol, route.by)
        _seen(row, origin.ts)
        if route.gone:
            row.withdrawn_count += 1
        else:
            row.announced_count += 1
            row.via, row.origin = route.via or row.via, route.origin or row.origin

    def _neighbours(self, protocol: str, row: Router, now: frozenset[str], origin: _Origin) -> None:
        key = (protocol, origin.src)
        before = self.heard.get(key)
        self.heard[key] = now
        if before is None:
            row.neighbours |= now
            return
        for other in sorted(before - now):
            self._change(protocol, origin.src, other, "lost", origin)
            lost = self.lost.setdefault((protocol, origin.src, other), _Lost(origin.src, other, origin, 0))
            lost.count += 1
        for other in sorted(now - before):
            self._change(protocol, origin.src, other, "heard again" if other in row.neighbours else "found", origin)
        row.neighbours |= now

    def _state(self, protocol: str, state: str, origin: _Origin) -> None:
        key = (protocol, origin.src, origin.dst)
        before = self.states.get(key)
        self.states[key] = state
        if before not in (None, state):
            self._change(protocol, origin.src, "" if protocol == "IS-IS" else origin.dst, f"link is {state}", origin)
            if before == "up":
                self.lost.setdefault((protocol, origin.src, origin.dst), _Lost(origin.src, origin.dst, origin, 0)).count += 1

    def rip(self, protocol: str, said: Said, sport: int, origin: _Origin) -> None:
        home = 520 if protocol == "RIP" else 521
        if said.kind == "response":
            if sport != home:
                self.wrong_port.setdefault((protocol, origin.src), [0, origin, sport])[0] += 1
            self.router(protocol, said, origin)
            return
        self._count(protocol, origin)
        if said.note == "whole table":
            self.asked.setdefault((protocol, origin.src), [set(), origin, sport])[0].add(origin.dst)

    # --- gateways that several routers share

    def share(self, protocol: str, said: Share, origin: _Origin) -> None:
        self._count(protocol, origin)
        key = f"{protocol}|{said.group}|{said.address}|{origin.src}"
        row = self._row(self.gateways, key, GatewayMember, protocol, said.group, said.address, origin.src)
        _seen(row, origin.ts)
        row.message_count += 1
        row.priority, row.protection = str(said.priority), said.protection
        self._password(protocol, said.password, origin)
        if said.state != row.state and row.state:
            self._change(protocol, origin.src, f"group {said.group}", said.state, origin)
        row.state = said.state
        if said.state not in ("active", "takes over"):
            if said.state == "resigns" and self.active.get((protocol, said.group), ("",))[0] == origin.src:
                del self.active[(protocol, said.group)]
            return
        row.active_count += 1
        before = self.active.get((protocol, said.group))
        self.active[(protocol, said.group)] = (origin.src, said, origin)
        if before is None or before[0] == origin.src:
            return
        who, old, then = before
        silent = origin.ts - then.ts if origin.ts is not None and then.ts is not None else 0.0
        if silent <= old.hold or protocol == "HSRP" and said.state == "takes over":  # the other one was there and forwarding
            self.taken.setdefault((protocol, said.group, origin.src, who), (said, old, origin))

    # --- BGP

    def bgp(self, said: Said, origin: _Origin, signed: bool) -> None:
        self._count("BGP", origin)
        peers = sorted((origin.src, origin.dst))
        session = self._row(self.sessions, "|".join(peers), BgpSession, *peers)
        _seen(session, origin.ts)
        session.messages[said.kind] += 1
        session.signed = session.signed or signed
        if said.kind == "open":
            session.systems[origin.src], session.identities[origin.src] = said.area, said.router
            session.state = "opening"
        elif said.kind == "notification":
            session.state = f"closed: {said.note}"
            self._change("BGP", origin.src, origin.dst, f"closes: {said.note}", origin)
        elif said.kind == "keepalive" and session.state == "opening" and len(session.systems) == 2:
            session.state = "up"
            self._change("BGP", origin.src, origin.dst, "session is up", origin)
        elif session.state == "no open captured":
            session.state = "up before the capture"
        row = self._row(self.routers, f"BGP|{origin.src}", Router, "BGP", origin.src)
        _seen(row, origin.ts)
        row.messages[said.kind] += 1
        row.neighbours.add(origin.dst)
        row.identity, row.area = said.router or row.identity, said.area or row.area
        row.protection = "MD5 signature" if signed else row.protection or "none"
        for route in said.routes:
            self._route("BGP", route, origin)

    def cut_off(self, origin: _Origin) -> None:
        """A reset of the TCP connection under a session."""
        session = self.sessions.get("|".join(sorted((origin.src, origin.dst))))
        if session is not None and session.state.startswith("up"):
            session.state = "cut off by a TCP reset"
            self._change("BGP", origin.src, origin.dst, "cut off by a TCP reset", origin)

    def membership(self, kind: str, groups: list[str], origin: _Origin) -> None:
        self._count("IGMP", origin)
        if kind == "asks":
            self.queriers[origin.src] += 1
            return
        for name in groups:
            row = self._row(self.groups, name, MulticastGroup, name)
            row.report_count += 1
            if len(row.members) < MAX_ROWS:
                (row.members if kind == "joins" else row.left).add(origin.src)

    # --- the end

    def finish(self) -> list[dict[str, object]]:
        for (protocol, _speaker), roles in self.elected.items():
            for who, role in roles:
                self.roles[(protocol, who)][role] = None
        for row in self.routers.values():
            row.roles = list(dict.fromkeys(role for name in (row.address, row.identity) for role in self.roles.get((row.protocol, name), ())))
        return [*self._gateways_taken(), *self._later(), *self._lost_ones(), *self._bgp_findings(), *self._odd(), *self._open_to_all(),
                *self._logons()]

    def _name(self, protocol: str, other: str) -> str:
        """The address of a router that another one knows by its identity."""
        return next((row.address for row in self.routers.values() if row.protocol == protocol and other in (row.identity, row.address)), "")

    def _gateways_taken(self) -> Iterable[dict[str, object]]:
        told = set()
        for (protocol, group, new, old), (said, had, origin) in self.taken.items():
            if (protocol, group, old, new) in told:
                continue
            told.add((protocol, group, new, old))
            address = said.address or had.address
            what = f"{address or 'group ' + group} of {protocol}"
            if (protocol, group, old, new) in self.taken:
                title, severity = "Two routers act as one gateway", "warning"
                text = f"{new} (priority {said.priority}) and {old} (priority {had.priority}) both answer for {what}"
            else:
                title, severity = "Gateway role taken over", "high" if said.priority >= 255 > had.priority and new not in address else "warning"
                text = f"{new} with priority {said.priority} took {what} from {old} with priority {had.priority}, which was still there"
            yield _finding(severity, title, text, new, old, origin, "T1557")

    def _later(self) -> Iterable[dict[str, object]]:
        """A router that is first heard when others have been talking for a
        while. That can be a restart; one that then announces what another
        announced before draws its traffic."""
        by_place: dict[tuple[str, str], list[Router]] = defaultdict(list)
        for row in self.routers.values():
            if row.first_seen is not None and row.protocol not in ("BGP", "BFD"):
                by_place[(row.protocol, row.area)].append(row)
        for (protocol, area), rows in by_place.items():
            start = min(row.first_seen or 0 for row in rows)
            for row in rows:
                waited = (row.first_seen or 0) - start
                others = [other for other in rows if other is not row and (other.first_seen or 0) < (row.first_seen or 0)]
                if waited < _LATER or not others:
                    continue
                known = [network for network in self.networks.values() if network.protocol == protocol and network.announced_count]
                own = {network.network for network in known if network.router in (row.address, row.identity)}
                same = [network for network in known if network.network in own and network.router not in (row.address, row.identity)
                        and (network.first_seen or 0) < (row.first_seen or 0)]
                where = f" in {area}" if area else ""
                text = f"{row.address} was first heard {format_duration(waited)} after the other {protocol} routers{where}"
                origin = _Origin(row.address, "", 0, row.first_seen)
                if same:
                    names = some(sorted({network.network for network in same}), 3)
                    yield _finding("high", "Late router announces others' networks",
                                   f"{text} and announces {names}, which {same[0].router} announced before", row.address,
                                   self._name(protocol, same[0].router), origin, "T1557")
                else:
                    yield _finding("low", "Router joined during the capture", text, row.address, "", origin)

    def _lost_ones(self) -> Iterable[dict[str, object]]:
        for (protocol, router, other), lost in self.lost.items():
            address = other if protocol == "BFD" else self._name(protocol, other)
            still = self.routers.get(f"{protocol}|{address}")
            there = still is not None and still.last_seen is not None and lost.origin.ts is not None and still.last_seen > lost.origin.ts
            times = "" if lost.count == 1 else f" {lost.count:,} times"
            text = f"{router} lost {address or other or 'its neighbour'}{times}, " + ("which kept sending" if there else "which had fallen silent")
            yield _finding("warning" if there else "low", f"{protocol} adjacency lost", text, router, address, lost.origin)

    def _bgp_findings(self) -> Iterable[dict[str, object]]:
        for change in self.changes:
            if change.protocol == "BGP" and change.what.startswith(("closes", "cut off")):
                cut = change.what.startswith("cut off")
                yield _finding("warning" if cut else "low", "BGP session cut off" if cut else "BGP session closed", f"{change.router} {change.what}",
                               change.router, change.other, _Origin(change.router, change.other, change.packet, change.ts))
        origins: dict[str, dict[str, Network]] = defaultdict(dict)
        for row in self.networks.values():
            if row.protocol == "BGP" and row.origin and row.announced_count:
                origins[row.network].setdefault(row.origin, row)
        for network, rows in origins.items():
            if len(rows) > 1:
                first, second = sorted(rows.values(), key=lambda row: row.first_seen or 0)[:2]
                yield _finding("warning", "Network announced by two origins",
                               f"{network} belongs to AS {first.origin} by {first.router} and to AS {second.origin} by {second.router}",
                               second.router, "", _Origin(second.router, "", 0, second.first_seen), "T1557")

    def _odd(self) -> Iterable[dict[str, object]]:
        for (src, router), origin in self.last_number.items():
            yield _finding("high", "OSPF link state with the last number",
                           f"{src} sent a link state of {router} with the last sequence number there is, which no router reaches: "
                           "its owner can't replace it", src, self._name("OSPF", router), origin, "T1557")
        for (protocol, src), (count, origin, sport) in self.wrong_port.items():
            yield _finding("warning", "Routes announced from a wrong port", f"{src} sent {plural(count, f'{protocol} response')} from port {sport}: "
                           "a router sends them from its own", src, origin.dst, origin, "T1557")
        for (protocol, src), (hosts, origin, sport) in self.asked.items():
            if sport not in (520, 521):
                yield _finding("low", "Routing table asked for",
                               f"{src} asked {plural(len(hosts), 'host')} by {protocol} from port {sport}, as programs do that are no router", src,
                               next(iter(hosts)) if len(hosts) == 1 else "", origin, "T1016")

    def _open_to_all(self) -> Iterable[dict[str, object]]:
        """Without a signature, whoever reaches the network can join in."""
        bare: dict[str, list[Router]] = defaultdict(list)
        for row in self.routers.values():
            if row.protocol in _CAN_SIGN and row.protection == "none":
                bare[row.protocol].append(row)
        for protocol, rows in bare.items():
            places = sorted({row.area for row in rows if row.area})
            who = some([row.address for row in rows], 3) + (f" ({some(places, 2)})" if places else "")
            yield _finding("low", f"{protocol} without authentication", f"{who}: whoever sends to them can announce routes", rows[0].address, "",
                           _Origin(rows[0].address, "", 0, rows[0].first_seen))

    def _logons(self) -> list[dict[str, object]]:
        """Passwords in clear, judged as ``--creds`` does, which tells of them."""
        from .cred_sources import routing_hit
        from .creds import judged_elsewhere

        return judged_elsewhere(map(routing_hit, self.passwords.values()))


def _finding(severity: str, title: str, details: str, src: str, dst: str, origin: _Origin, attack: str = "") -> dict[str, object]:
    out: dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": origin.ts}
    if origin.packet:
        out["packet"] = origin.packet
    if attack:
        out["attack"] = attack
    return out


def _is_signed(pkt: Any) -> bool:
    """Whether TCP's option for BGP (RFC 2385), or its successor, signs a segment."""
    from scapy.layers.inet import TCP

    layer = (pkt.materialize() if type(pkt) is LitePacket else pkt).getlayer(TCP)
    return layer is not None and any(option[0] in (19, 29, "MD5", "AO") for option in getattr(layer, "options", ()))


def _may_route(pkt: object) -> bool:
    """Whether a lite packet can hold one of these protocols: cheap, for every packet of a capture asks it."""
    if type(pkt) is not LitePacket:
        return True
    ports = pkt.lite_ports()
    if ports is not None and ports is not UNSUPPORTED:
        return _BGP in (ports[1], ports[2]) if ports[0] else ports[2] in _BY_PORT or ports[1] in (520, 521) or ports[2] in (4789, 8472)
    l3 = pkt.headers()[1]
    if l3 is None:
        return pkt.linktype == 1  # IS-IS under an EtherType of its own
    return l3 is UNSUPPORTED or l3[0] != 1


@memoize_analysis
def analyze_routing(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> RoutingSummary:
    """The routing protocols and those of shared gateways, in tunnels too."""
    read = _Reader()
    streams = Directions(lambda: Messages(wire.bgp_size))
    signed: dict[tuple, bool] = {}
    total = 0
    errors: list[str] = []

    def told(pieces: Iterable[Piece]) -> None:
        for piece in pieces:
            said = wire.bgp(piece.data, piece.key[0]) if piece.whole and piece.data else None
            if said is not None:
                read.bgp(said, piece.origin, signed.get(piece.key, False))

    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if not _may_route(pkt):
                continue
            data, linktype = frame_bytes(pkt)
            number, ts = frame_number(pkt, total), safe_float(getattr(pkt, "time", None))
            mac, body = wire.isis_of(data, linktype)
            if body:
                said = wire.isis(body)
                if said is not None:
                    read.router("IS-IS", said, _Origin(mac, "", number, ts))
                continue
            found = wire.innermost(data, linktype)
            if found is None:
                continue
            origin = _Origin(found.src, found.dst, number, ts)
            if found.protocol in (6, 17):
                _over_ports(pkt, found, origin, read, streams, signed, told)
            elif found.protocol == wire.VRRP:
                shared = wire.vrrp(found.data, found.ttl, ":" in found.src)
                if shared is not None:
                    read.share(*shared, origin)
            elif found.protocol == wire.IGMP:
                member = wire.igmp(found.data)
                if member is not None:
                    read.membership(*member, origin)
            elif found.protocol in wire.BY_IP:
                protocol, reader = _READERS[found.protocol]
                said = reader(found.data, found.src)
                if said is not None:
                    read.router(protocol, said, origin)
        told(streams.finish())
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    detections = read.finish()
    if read.full:
        errors.append(f"More than {MAX_ROWS:,} routers, networks or changes: only the first are listed (PCAPPER_MAX_ROUTING_ROWS).")
    return RoutingSummary(
        path=path, total_packets=total, message_count=sum(read.protocols.values()), protocols=read.protocols, routers=read.routers,
        gateways=read.gateways, sessions=read.sessions, changes=read.changes, networks=read.networks, groups=read.groups, queriers=read.queriers,
        detections=detections,
        errors=errors, first_seen=read.first, last_seen=read.last, cleartext_auth=list(read.passwords.values()),
        duration_seconds=read.last - read.first if read.first is not None and read.last is not None else None,
    )


def _over_ports(pkt: Any, found: wire.IpPacket, origin: _Origin, read: _Reader, streams: Directions, signed: dict, told: Any) -> None:
    data = found.data
    if len(data) < 8:
        return
    sport, dport = data[0] << 8 | data[1], data[2] << 8 | data[3]
    if found.protocol == 17:
        protocol = _BY_PORT.get(dport) or ({520: "RIP", 521: "RIPng"}.get(sport) if sport in (520, 521) else None)
        body = data[8:]
        if protocol in ("RIP", "RIPng"):
            said = (wire.rip if protocol == "RIP" else wire.ripng)(body, found.src)
            if said is not None:
                read.rip(protocol, said, sport, origin)
        elif protocol == "BFD":
            said = wire.bfd(body)
            if said is not None:
                read.router("BFD", said, origin)
        elif protocol is not None:
            share = wire.hsrp(body) if protocol == "HSRP" else wire.glbp(body)
            if share is not None:
                read.share(protocol, share, origin)
        return
    if _BGP not in (sport, dport):
        return
    segment = transport_of(pkt)
    if segment is None or not segment[0]:
        return
    _tcp, src, dst, sport, dport, seq, flags, body, lost = segment
    key = (src, dst, sport, dport)
    if key not in signed and len(signed) < MAX_ROWS:
        signed[key] = _is_signed(pkt)
    if flags & 0x02:
        if streams.opens(key, seq):
            told(streams.restart(key))
            streams.begins(key, (seq + 1) % SEQ)
        return
    ack = tcp_ack_of(pkt) if streams.waiting else None
    if ack is not None:
        told(streams.acknowledged((dst, src, dport, sport), ack))
    if body:
        told(streams.feed(key, seq, body, lost, origin))
    if flags & 0x05:
        told(streams.restart(key))
        if flags & 0x04:
            read.cut_off(origin)
