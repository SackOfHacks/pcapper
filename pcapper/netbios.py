"""NetBIOS over TCP/IP: the names that Windows hosts go by and what they say of
themselves, who keeps the browse list of a workgroup, which names were looked
up and who answered -- and a host that answers for the names of others."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import netbios_wire as wire
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .utils import env_int, is_outside, is_unicast_host_ip, memoize_analysis, plural, some, time_of, transport_of

MAX_HOSTS = env_int("PCAPPER_MAX_NETBIOS_HOSTS", 20_000, minimum=100)
MAX_NAMES = env_int("PCAPPER_MAX_NETBIOS_NAMES", 50_000, minimum=100)
_LONGEST_TABLE = 255  # names of a host, which counts them in one byte
_OPEN = 10_000  # questions and requests whose answers are waited for
_NAMES, _DATAGRAMS, _SESSIONS = 137, 138, 139
_MACHINE = frozenset({0x00, 0x20})  # the suffixes under which a host's own name is asked for
_ELECTED = frozenset({0x1B, 0x1C, 0x1D, 0x1E})  # those of a workgroup's name, which hosts take over from each other
_BAIT = frozenset({"WPAD", "ISATAP", "PROXYSRV"})  # that no honest host answers for without having the name
_VOWELS = frozenset("AEIOU")

# What the last byte of a name says (Microsoft's list of NetBIOS suffixes).
_OF_HOST = {
    0x00: "computer", 0x01: "messenger", 0x03: "messenger", 0x06: "dial-in server", 0x1B: "domain master browser", 0x1D: "master browser",
    0x1F: "NetDDE",
    0x20: "shares files", 0x21: "dial-in client", 0xBE: "network monitor agent", 0xBF: "network monitor",
}
_OF_GROUP = {0x00: "workgroup or domain", 0x01: "master browsers", 0x1C: "domain controllers", 0x1E: "browser elections"}

_ROLES = {(0x1C, True): "domain controller", (0x1B, False): "domain master browser", (0x1D, False): "master browser"}

# What a host says it is (the SV_TYPE bits of MS-BRWS 2.2.1): what tells it apart from any other Windows PC.
_KINDS = (
    (0x00000008, "domain controller"), (0x00000010, "backup domain controller"), (0x00000004, "SQL server"), (0x02000000, "terminal server"),
    (0x00000200, "print server"), (0x00000400, "dial-in server"), (0x01000000, "cluster"), (0x00000040, "Apple file server"),
    (0x00000080, "Novell server"), (0x00080000, "domain master browser"), (0x00040000, "master browser"),
)
_CONTROLLER, _NT, _NT_SERVER, _WINDOWS_9X, _UNIX, _PRINTS = 0x18, 0x1000, 0x8000, 0x400000, 0x800, 0x200
_SYSTEMS = {
    (3, 51): ("Windows NT 3.51",) * 2, (4, 0): ("Windows NT 4.0",) * 2, (5, 0): ("Windows 2000", "Windows 2000 Server"), (5, 1): ("Windows XP",) * 2,
    (5, 2): ("Windows XP x64", "Windows Server 2003"), (6, 0): ("Windows Vista", "Windows Server 2008"),
    (6, 1): ("Windows 7", "Windows Server 2008 R2"), (6, 2): ("Windows 8", "Windows Server 2012"), (6, 3): ("Windows 8.1", "Windows Server 2012 R2"),
    (10, 0): ("Windows 10 or 11", "Windows Server 2016 or later"),
}


def suffix_text(suffix: int, group: bool = False) -> str:
    """What a host with a name of this suffix offers, or what the group is."""
    return (_OF_GROUP if group else _OF_HOST).get(suffix, "")


def _system(version: tuple[int, int], kind: int) -> str:
    if kind & _UNIX:  # Samba sets this bit; the version it gives is made up
        return "Samba"
    if kind & _WINDOWS_9X:
        return "" if kind & _PRINTS else "Windows 95, 98 or ME"  # as which printers present themselves
    named = _SYSTEMS.get(version)
    if named is None:
        return f"version {version[0]}.{version[1]}" if any(version) else ""
    return named[1 if kind & (_NT_SERVER | _CONTROLLER) else 0]


def _kinds(kind: int) -> list[str]:
    said = [word for bit, word in _KINDS if kind & bit]
    if not kind & _CONTROLLER and (kind & _NT or not kind & _PRINTS):
        said.insert(0, "server" if kind & _NT_SERVER or not kind & (_NT | _WINDOWS_9X) else "workstation")
    return said


@dataclass
class NetbiosName:
    name: str
    suffix: int
    group: bool = False
    known_by: str = ""  # registered, listed (its answer to who asked for all its names), answered, used (as sender)

    @property
    def meaning(self) -> str:
        return suffix_text(self.suffix, self.group)

    @property
    def is_computer(self) -> bool:
        """The host's own name, not that of its workgroup or its user."""
        return not self.group and self.suffix in _MACHINE


@dataclass
class NetbiosHost:
    address: str
    hostname: str = ""
    workgroup: str = ""
    roles: list[str] = field(default_factory=list)  # by its announcements, and by the names it has
    os: str = ""
    comment: str = ""
    mac: str = ""
    also: list[str] = field(default_factory=list)  # its other addresses, by its own answers
    names: list[NetbiosName] = field(default_factory=list)
    announcement_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def is_domain_controller(self) -> bool:
        return "domain controller" in self.roles or "backup domain controller" in self.roles

    @property
    def is_master_browser(self) -> bool:
        return "master browser" in self.roles or "domain master browser" in self.roles


@dataclass
class Workgroup:
    name: str
    is_domain: bool = False  # a domain controller speaks for it
    masters: Counter[str] = field(default_factory=Counter)  # who announced itself as its master browser
    controllers: set[str] = field(default_factory=set)
    members: set[str] = field(default_factory=set)
    election_count: int = 0  # bids


@dataclass
class NameLookup:
    name: str
    suffix: int
    query_count: int = 0
    askers: Counter[str] = field(default_factory=Counter)
    answers: Counter[str] = field(default_factory=Counter)  # the addresses it was said to have
    answered_by: Counter[str] = field(default_factory=Counter)
    denied_count: int = 0  # a name server knows no such name
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NameTable:
    """A host asked for all its names (node status, what nbtstat -A does)."""

    client: str
    host: str
    query_count: int = 0
    answer_count: int = 0
    names: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NetbiosSession:
    """Sessions that a client asked for on TCP port 139, by the names in the request."""

    client: str
    caller: str
    server: str
    called: str
    request_count: int = 0
    outcomes: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class LogonQuestion:
    """A computer that looks for a domain controller by datagram."""

    client: str
    computer: str
    domain: str
    account: str = ""
    query_count: int = 0
    answered_by: Counter[str] = field(default_factory=Counter)  # the controllers' addresses
    answers: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NetbiosSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    name_message_count: int = 0
    browser_message_count: int = 0
    session_message_count: int = 0
    hosts: dict[str, NetbiosHost] = field(default_factory=dict)
    workgroups: list[Workgroup] = field(default_factory=list)
    lookups: list[NameLookup] = field(default_factory=list)
    tables: list[NameTable] = field(default_factory=list)
    sessions: list[NetbiosSession] = field(default_factory=list)
    logons: list[LogonQuestion] = field(default_factory=list)
    name_servers: Counter[str] = field(default_factory=Counter)  # WINS: asked by name instead of by broadcast
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def chromium_probe_names(names: Iterable[object]) -> list[str]:
    """The random names that Chromium looks up, three of 7 to 15 letters at each
    start, to learn whether the network answers for names that do not exist:
    letters only, few vowels. Fewer than three such names are left alone (a real
    name can look random)."""
    found = []
    for name in names:
        base = str(name).strip().upper()
        if 7 <= len(base) <= 15 and base.isalpha() and sum(char in _VOWELS for char in base) / len(base) <= 0.3:
            found.append(str(name))
    return found if len(found) >= 3 else []


def browser_role(roles: Iterable[object]) -> str:
    """What a host is, of all that it says it is: a workgroup elects any of its
    PCs master browser, and a PC with a shared printer is no print server."""
    said = {str(role) for role in roles}
    if "backup domain controller" in said:
        return "domain controller"
    known = ("domain controller", "SQL server", "terminal server", "workstation", "print server", "server")
    return next((role for role in known if role in said), "")


def collect_netbios_host_intel(analysis: NetbiosSummary) -> dict[str, dict[str, object]]:
    """What every host says of itself, by address, for the reports about hosts."""
    return {
        address: {
            "hostname": host.hostname, "os": host.os, "roles": list(host.roles), "domain": host.workgroup, "comment": host.comment,
            "is_dc": host.is_domain_controller, "is_master_browser": host.is_master_browser,
        }
        for address, host in analysis.hosts.items() if host.hostname or host.roles
    }


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)


@dataclass
class _Said:
    """Where a packet comes from."""

    src: str
    dst: str
    packet: int
    ts: Optional[float]
    mac: str  # of its sender, when it cannot have come through a router


class _Reader:
    def __init__(self) -> None:
        self.hosts: dict[str, NetbiosHost] = {}
        self.workgroups: dict[str, Workgroup] = {}
        self.lookups: dict[tuple[str, int], NameLookup] = {}
        self.tables: dict[tuple[str, str], NameTable] = {}
        self.sessions: dict[tuple[str, str, str, str], NetbiosSession] = {}
        self.logons: dict[tuple[str, str, str], LogonQuestion] = {}
        self.name_servers: Counter[str] = Counter()
        self.counts: Counter[object] = Counter()  # messages, by port
        self.opening: dict[tuple[str, int, str], NetbiosSession] = {}  # (client, its port, server)
        self.posing: dict[str, dict[str, tuple[_Said, Counter[str]]]] = defaultdict(dict)  # host -> name that it says is its own -> to whom
        self.answers: dict[tuple[str, int, str, int], tuple[set[str], _Said]] = {}  # the first to a question
        self.differing: dict[tuple[str, str, str], tuple[set[str], _Said, set[str], _Said]] = {}  # (name, who answered first, who else)
        self.elsewhere: dict[tuple[str, str], None] = {}  # (host, another address of it)
        self.given: dict[tuple[str, str, int, bool, str], _Said] = {}  # (address, name, suffix, group, who says so)
        self.conflicts: dict[tuple[str, str, str, int], list] = {}  # (name, newcomer, owner, code) -> [refusals, the first]
        self.outside: dict[tuple[str, str], list] = {}  # (public asker, host that answers it) -> [answers, the first]
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.full: set[str] = set()
        self.known: set[tuple[str, str, int, bool]] = set()  # (host, name, suffix, group) that are listed

    def _count(self, port: int, ts: Optional[float]) -> None:
        self.counts[port] += 1
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)

    def _host(self, address: str, ts: Optional[float]) -> NetbiosHost:
        row = self.hosts.get(address)
        if row is None:
            row = NetbiosHost(address)
            if len(self.hosts) < MAX_HOSTS:
                self.hosts[address] = row
            else:
                self.full.add("hosts")
        _seen(row, ts)
        return row

    def _row(self, rows: dict, key: Any, kind: type, *start: Any) -> Any:
        row = rows.get(key)
        if row is None:
            row = kind(*start)
            if len(rows) < MAX_NAMES:
                rows[key] = row
            else:
                self.full.add("names")
        return row

    def _has(self, host: NetbiosHost, name: NetbiosName) -> None:
        known = (host.address, name.name, name.suffix, name.group)
        if not name.name or name.name == "*" or known in self.known:
            return
        self.known.add(known)
        host.names.append(name)
        if name.name.upper() == "INET~SERVICES":  # which IIS registers as if it were a domain
            host.roles.append("web server (IIS)")
            return
        if not name.group and name.suffix in _MACHINE and not host.hostname:
            host.hostname = name.name
        if name.group and name.suffix == 0x00:
            self._joins(host, name.name)
        role = _ROLES.get((name.suffix, name.group))
        if role and role not in host.roles:
            host.roles.append(role)
        if role:
            self._joins(host, name.name)

    def _joins(self, host: NetbiosHost, workgroup: str) -> Workgroup:
        group = self._row(self.workgroups, workgroup, Workgroup, workgroup)
        group.members.add(host.address)
        host.workgroup = host.workgroup or workgroup
        return group

    # --- the name service, UDP port 137

    def name_service(self, data: bytes, said: _Said) -> None:
        message = wire.name_message(data)
        if message is None:
            return
        self._count(_NAMES, said.ts)
        if message.operation == wire.QUERY and message.kind == wire.STATUS:
            self._table(message, said)
        elif message.operation == wire.QUERY and message.answers:
            self._answered(message, said)
        elif message.operation == wire.QUERY:
            row = self._row(self.lookups, (message.name, message.suffix), NameLookup, message.name, message.suffix)
            _seen(row, said.ts)
            row.query_count += 1
            row.askers[said.src] += 1
        elif not message.answers and message.operation in wire.CLAIMS:
            address = message.addresses[0][0] if message.addresses and is_unicast_host_ip(message.addresses[0][0]) else said.src
            host = self._host(address, said.ts)
            host.mac = host.mac or (said.mac if address == said.src else "")
            self._has(host, NetbiosName(message.name, message.suffix, bool(message.addresses and message.addresses[0][1]), "registered"))
        elif message.answers and message.code in (wire.OWNED_BY_ANOTHER, wire.IN_CONFLICT):
            self._refused(message, said)
        if not message.answers and not message.broadcast and message.kind == wire.NAME and is_unicast_host_ip(said.dst):
            self.name_servers[said.dst] += 1

    def _table(self, message: wire.NameMessage, said: _Said) -> None:
        client, host = (said.dst, said.src) if message.answers else (said.src, said.dst)
        if not is_unicast_host_ip(host):
            return
        row = self._row(self.tables, (client, host), NameTable, client, host)
        _seen(row, said.ts)
        if not message.answers:
            row.query_count += 1
            return
        row.answer_count += 1
        self._reached(client, host, said)
        owner = self._host(host, said.ts)
        owner.mac = owner.mac or message.mac
        for entry in message.status:
            self._has(owner, NetbiosName(entry.name, entry.suffix, entry.group, "listed"))
            shown = f"{entry.name}<{entry.suffix:02X}>"
            if shown not in row.names and len(row.names) < _LONGEST_TABLE:
                row.names.append(shown)

    def _answered(self, message: wire.NameMessage, said: _Said) -> None:
        row = self._row(self.lookups, (message.name, message.suffix), NameLookup, message.name, message.suffix)
        _seen(row, said.ts)
        self._reached(said.dst, said.src, said)
        if message.code or not message.addresses:
            row.denied_count += 1
            return
        row.askers.setdefault(said.dst, 0)
        row.answered_by[said.src] += 1
        told = list(dict.fromkeys(address for address, _group in message.addresses))
        is_group = any(group for _address, group in message.addresses)
        if said.src in told and not is_group:  # the host itself, which may have several addresses
            told.remove(said.src)
            for address in told:
                self._first(self.elsewhere, (said.src, address), None)
            self._first(self.given, (said.src, message.name, message.suffix, False, said.src), said)
            told.insert(0, said.src)
        else:
            for address in told:
                self._first(self.given, (address, message.name, message.suffix, is_group, said.src), said)
        row.answers.update(told)
        if is_group or message.suffix not in _MACHINE:
            return
        if told[0] == said.src:
            self._poses(message.name, said)
        question = (said.dst, message.number, message.name, message.suffix)
        if len(self.answers) >= _OPEN and question not in self.answers:
            del self.answers[next(iter(self.answers))]
        before, by = self.answers.setdefault(question, (set(told), said))
        if not before & set(told) and by.src != said.src:
            self._first(self.differing, (message.name, by.src, said.src), (before, by, set(told), said))

    def _first(self, rows: dict, key: tuple, value: Any) -> None:
        if key in rows or len(rows) < MAX_NAMES:
            rows.setdefault(key, value)
        else:
            self.full.add("names")

    def _poses(self, name: str, said: _Said) -> None:
        self.posing[said.src].setdefault(name.upper(), (said, Counter()))[1][said.dst] += 1

    def _refused(self, message: wire.NameMessage, said: _Said) -> None:
        if message.suffix in _ELECTED or message.name == "__MSBROWSE__":
            return  # who keeps the browse list is settled this way
        owner = message.addresses[0][0] if message.addresses and is_unicast_host_ip(message.addresses[0][0]) else said.src
        self._first(self.conflicts, (message.name, said.dst, owner, message.code), [0, said])
        if (message.name, said.dst, owner, message.code) in self.conflicts:
            self.conflicts[(message.name, said.dst, owner, message.code)][0] += 1
        if message.code == wire.OWNED_BY_ANOTHER and owner == said.src and message.suffix in _MACHINE:
            self._poses(message.name, said)

    def _reached(self, client: str, server: str, said: _Said) -> None:
        if is_outside(client, server) and not is_outside(server, client):
            self._first(self.outside, (client, server), [0, said])
            if (client, server) in self.outside:
                self.outside[(client, server)][0] += 1

    # --- the datagram service, UDP port 138

    def datagram(self, data: bytes, said: _Said) -> None:
        message = wire.datagram(data)
        if message is None:
            return
        self._count(_DATAGRAMS, said.ts)
        host = self._host(said.src, said.ts)
        host.mac = host.mac or said.mac
        if message.sender_suffix in _MACHINE:
            self._has(host, NetbiosName(message.sender, message.sender_suffix, False, "used"))
        if message.mailslot == "\\MAILSLOT\\BROWSE":
            told = wire.announcement(message.data)
            if told is not None:
                self.counts["browser"] += 1
                self._browser(message, told, host)
        elif message.mailslot.startswith("\\MAILSLOT\\NET"):
            asked = wire.logon_message(message.data)
            if asked is not None:
                self._logon(message, asked, said)

    def _browser(self, message: wire.Datagram, told: wire.Announcement, host: NetbiosHost) -> None:
        if told.command == wire.DOMAIN_ANNOUNCEMENT:  # by the master browser of the workgroup it names
            group = self._row(self.workgroups, told.name, Workgroup, told.name)
            group.masters[host.address] += 1
            group.is_domain = group.is_domain or bool(told.kind & _CONTROLLER)
            return
        if message.target_suffix not in (0x00, 0x1D, 0x1E):
            return
        group = self._joins(host, message.target)
        if told.command == wire.ELECTION:
            group.election_count += 1
        elif told.command in (wire.HOST_ANNOUNCEMENT, wire.MASTER_ANNOUNCEMENT):
            host.announcement_count += 1
            if not told.kind:
                return  # it goes, or shows nothing
            host.hostname = told.name or host.hostname
            host.os = _system(told.version, told.kind) or host.os
            host.comment = told.comment or host.comment
            named = [role for role in host.roles if role in ("domain controller", "domain master browser")]
            host.roles = list(dict.fromkeys(_kinds(told.kind) + named))
            if told.command == wire.MASTER_ANNOUNCEMENT:
                group.masters[host.address] += 1

    def _logon(self, message: wire.Datagram, asked: wire.LogonMessage, said: _Said) -> None:
        if asked.code in wire.LOGON_QUESTIONS:
            row = self._row(self.logons, (said.src, message.target, asked.user), LogonQuestion, said.src, asked.computer, message.target, asked.user)
            row.query_count += 1
            _seen(row, said.ts)
            return
        for (client, _domain, _user), row in self.logons.items():
            if client == said.dst:
                row.answered_by[said.src] += 1
                row.answers[wire.LOGON_ANSWERS[asked.code]] += 1
                return

    # --- the session service, TCP port 139

    def session(self, data: bytes, sport: int, dport: int, said: _Said) -> None:
        if dport == _SESSIONS:
            names = wire.session_request(data)
            if names is None:
                return
            called, caller = names
            row = self._row(self.sessions, (said.src, caller, said.dst, called), NetbiosSession, said.src, caller, said.dst, called)
            _seen(row, said.ts)
            row.request_count += 1
            if len(self.opening) >= _OPEN:
                self.opening.clear()
            self.opening[(said.src, sport, said.dst)] = row
            self._count(_SESSIONS, said.ts)
        elif data[:1] in (b"\x82", b"\x83") and len(data) <= 5:
            row = self.opening.pop((said.dst, dport, said.src), None)
            if row is None:
                return
            self._count(_SESSIONS, said.ts)
            if data[0] == wire.ANSWER:
                row.outcomes["accepted"] += 1
                self._reached(said.dst, said.src, said)
            else:
                row.outcomes[f"refused: {wire.SESSION_REFUSALS.get(data[4] if len(data) == 5 else 0, 'no reason given')}"] += 1

    # --- the end

    def _own_names(self, address: str) -> set[str]:
        host = self.hosts.get(address)
        return {name.name.upper() for name in host.names if not name.group} | {host.hostname.upper()} if host else set()

    def finish(self) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        impostors = set()
        for address, names in self.posing.items():
            others = {name: claim for name, claim in names.items() if name not in self._own_names(address)}
            if len(others) < 2 and not _BAIT & set(others):
                continue
            impostors.add(address)
            victims: Counter[str] = Counter()
            for _said, asked_by in others.values():
                victims.update(asked_by)
            first = min((said for said, _asked_by in others.values()), key=lambda said: said.packet)
            out.append({
                "severity": "high", "summary": "Host poses as any name over NetBIOS", "src": address, "dst": victims.most_common(1)[0][0],
                "ts": first.ts,
                "details": f"{address} answers for {some(sorted(others, key=lambda name: (name != 'WPAD', name)), 4)}, asked by "
                           f"{plural(len(victims), 'host')}: who believes it sends it a logon",
                "packet": first.packet, "attack": "T1557.001", "top_destinations": victims.most_common(10),
                "evidence": [f"{name}: packet {said.packet:,}" for name, (said, _asked_by) in list(others.items())[:20]],
            })
        for (address, name, suffix, group, by_whom), said in self.given.items():
            if by_whom not in impostors:
                self._has(self._host(address, said.ts), NetbiosName(name, suffix, group, "answered"))
        for address, other in self.elsewhere:
            if address not in impostors:
                self._host(address, None).also.append(other)
        for (name, *both), (first, by, other, by_other) in self.differing.items():
            if impostors & set(both):
                continue
            out.append({
                "severity": "warning", "summary": "Two hosts answer to one name", "src": by_other.src, "dst": by_other.dst, "ts": by_other.ts,
                "details": f"{name} is {some(sorted(first), 2)} by {by.src} and {some(sorted(other), 2)} by {by_other.src}: "
                           "two hosts of one name, or one that poses as the other",
                "packet": by_other.packet, "attack": "T1557.001", "evidence": [f"packets {by.packet:,} and {by_other.packet:,}"],
            })
        by_name: dict[tuple[str, str, str], list] = {}
        for (name, newcomer, owner, code), (count, said) in self.conflicts.items():
            if owner in impostors:
                continue
            row = by_name.setdefault((name, newcomer, owner), [0, said, code])
            row[0] += count
        for (name, newcomer, owner), (count, said, code) in by_name.items():
            told = f"{said.src} tells it to give the name up: another host has it, too"
            if code == wire.OWNED_BY_ANOTHER:
                told = f"{owner} says that the name is its own"
            out.append({
                "severity": "low", "summary": "Computer name already in use", "src": newcomer, "dst": owner, "ts": said.ts,
                "details": f"{newcomer} wants to be {name}, {told}" + (f" ({count:,} times)" if count > 1 else ""), "packet": said.packet,
            })
        for (client, server), (count, said) in self.outside.items():
            out.append({
                "severity": "warning", "summary": "NetBIOS answers the internet", "src": client, "dst": server, "ts": said.ts,
                "details": f"{server} answered {plural(count, 'request')} of {client}: anyone can learn its names, and try to log on",
                "packet": said.packet,
            })
        for host in self.hosts.values():
            if host.is_domain_controller and host.workgroup in self.workgroups:
                group = self.workgroups[host.workgroup]
                group.is_domain = True
                group.controllers.add(host.address)
        return out


def _mac_of(pkt: object, dst: str) -> str:
    """The sender's own address: what goes to everybody on the wire has not come through a router."""
    if is_unicast_host_ip(dst):
        return ""
    if type(pkt) is LitePacket:
        ether = pkt.lite_first_ether()
        return ether[1] if ether is not None and ether is not UNSUPPORTED else ""
    return str(getattr(pkt, "src", "") or "") if type(pkt).__name__ == "Ether" else ""


@memoize_analysis
def analyze_netbios(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> NetbiosSummary:
    """Names, announcements and session requests of NetBIOS over TCP/IP."""
    read = _Reader()
    total = 0
    errors: list[str] = []
    ports = {_NAMES, _DATAGRAMS, _SESSIONS}
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or l4 is not UNSUPPORTED and l4[1] not in ports and l4[2] not in ports:
                    continue
            found = transport_of(pkt)
            if found is None:
                continue
            is_tcp, src, dst, sport, dport, _seq, _flags, data, _lost = found
            if not data or is_tcp != (_SESSIONS in (sport, dport)):
                continue
            said = _Said(src, dst, frame_number(pkt, total), time_of(pkt), "" if is_tcp else _mac_of(pkt, dst))
            if is_tcp:
                read.session(data, sport, dport, said)
            elif _NAMES in (sport, dport):
                read.name_service(data, said)
            elif _DATAGRAMS in (sport, dport):
                read.datagram(data, said)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    detections = read.finish()
    if "hosts" in read.full:
        errors.append(f"More than {MAX_HOSTS:,} hosts with NetBIOS names: only the first are listed (PCAPPER_MAX_NETBIOS_HOSTS).")
    if "names" in read.full:
        errors.append(f"More than {MAX_NAMES:,} names of one sort: only the first are listed (PCAPPER_MAX_NETBIOS_NAMES).")
    return NetbiosSummary(
        path=path, total_packets=total, message_count=sum(read.counts[port] for port in ports), name_message_count=read.counts[_NAMES],
        browser_message_count=read.counts["browser"], session_message_count=read.counts[_SESSIONS], hosts=read.hosts,
        workgroups=sorted(read.workgroups.values(), key=lambda row: (-len(row.members), row.name)),
        lookups=sorted(read.lookups.values(), key=lambda row: (not row.answers, -row.query_count, row.name, row.suffix)),
        tables=list(read.tables.values()), sessions=list(read.sessions.values()), logons=list(read.logons.values()), name_servers=read.name_servers,
        detections=detections, errors=errors, first_seen=read.first, last_seen=read.last,
        duration_seconds=read.last - read.first if read.first is not None and read.last is not None else None,
    )
