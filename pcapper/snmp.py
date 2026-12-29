"""SNMP: the agents and what they say of themselves, who read what from them, what
was set to which value and with which answer, their traps, the users of version
3 -- and what of it changes a device or gives it away."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from . import snmp_wire as wire
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .snmp_names import (
    SECRET, STANDARD_TRAPS, TRAPS_V1, area_of, named_trap, object_name, object_of, trap_name, value_text, vendor_by_number, vendor_of,
)
from .utils import env_int, format_duration, is_outside, is_valid_ip, memoize_analysis, plural, safe_float, some, text_of, transport_of

MAX_ROWS = env_int("PCAPPER_MAX_SNMP_ROWS", 20_000, minimum=100)
_WAITING = 50_000  # requests whose answers have not come
_AGENT, _RECEIVER = 161, 162
_WALKED_AREAS, _WALKED_HOSTS = 4, 5  # parts of the tree that make it a dump, hosts that make it a collection
_GUESSES = 10  # wrong keys, as for the passwords of other protocols
_SYSTEM = "1.3.6.1.2.1.1."
_TRAP_OID, _UPTIME, _AUTH_ADDRESS = "1.3.6.1.6.3.1.1.4.1.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.4.1.9.2.1.5"
_ACCOUNTS = "1.3.6.1.4.1.77.1.2.25.1.1."
_REPORTS = {  # what an agent answers to a message of version 3 that it does not take
    "usmStatsUnsupportedSecLevels": "protection not supported", "usmStatsUnknownUserNames": "unknown user", "usmStatsWrongDigests": "wrong key",
    "usmStatsDecryptionErrors": "wrong privacy key",
}  # not here: an unknown engine and a clock out of step, by which every client begins
_LOWER = {"high": "warning", "warning": "low", "low": "low"}


@dataclass
class SnmpAgent:
    address: str
    name: str = ""
    descr: str = ""
    location: str = ""
    contact: str = ""
    vendor: str = ""
    uptime: str = ""
    identity: str = ""  # what its version 3 identity holds: a MAC address, an address, a name
    versions: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SnmpTalk:
    """What one manager asked of one agent."""

    manager: str
    agent: str
    versions: Counter[str] = field(default_factory=Counter)
    request_count: int = 0
    answer_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    sealed_count: int = 0  # requests that only the two can read
    set_count: int = 0
    refusals: Counter[str] = field(default_factory=Counter)
    read: Counter[str] = field(default_factory=Counter)  # part of the tree -> values that came
    walked: set[str] = field(default_factory=set)  # the parts that were read one value after the other
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SnmpChange:
    ts: Optional[float]
    packet: int
    manager: str
    agent: str
    name: str  # of the object, its number where it has none
    oid: str
    value: str
    before: str = ""  # by an earlier answer in the capture
    outcome: str = "no answer captured"


@dataclass
class SnmpTrap:
    sender: str
    receiver: str
    name: str
    oid: str
    says: str = ""  # the values of the first one
    device: str = ""  # that it is about, where that is not the sender
    trap_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SnmpUser:
    """A user of version 3, whose name is sent in clear with every message."""

    name: str
    level: str
    manager: str
    agent: str
    message_count: int = 0
    refusals: Counter[str] = field(default_factory=Counter)
    packet_min: int = 0  # of its first message
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SnmpObject:
    name: str
    oid: str
    area: str
    value_count: int = 0
    agents: set[str] = field(default_factory=set)
    example: str = ""


@dataclass
class SnmpSummary:
    path: Path
    total_packets: int = 0
    message_count: int = 0
    request_count: int = 0
    unanswered_count: int = 0
    trap_count: int = 0
    versions: Counter[str] = field(default_factory=Counter)
    agents: dict[str, SnmpAgent] = field(default_factory=dict)  # by address
    talks: list[SnmpTalk] = field(default_factory=list)
    changes: list[SnmpChange] = field(default_factory=list)
    traps: list[SnmpTrap] = field(default_factory=list)
    users: list[SnmpUser] = field(default_factory=list)
    objects: dict[str, SnmpObject] = field(default_factory=dict)  # by number
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)


def shown(bind: wire.Varbind) -> str:
    """A value as its object means it; that of a secret is not told."""
    name = object_of(bind.oid)[0]
    if name in SECRET:
        return "(hidden)"
    if bind.missing or bind.kind == wire.NULL:
        return bind.missing
    if bind.kind == wire.TICKS:
        return format_duration((bind.number or 0) / 100)
    if bind.number is not None:
        return value_text(name, bind.number) or (f"{bind.number:,}" if bind.kind != wire.INTEGER else str(bind.number))
    if bind.kind == wire.ADDRESS and len(bind.value) == 4:
        return ".".join(map(str, bind.value))
    if bind.kind == wire.OID:
        return object_name(wire.oid_text(bind.value))
    if name.endswith(("PhysAddress", "FdbAddress", "BridgeAddress")) and len(bind.value) == 6:
        return ":".join(f"{byte:02x}" for byte in bind.value)
    text = text_of(bind.value).rstrip("\0")
    if text.replace("\r", "").replace("\n", "").replace("\t", "").isprintable():
        return " ".join(text.split())[:200]
    return "0x" + bind.value[:16].hex() + (f"… ({len(bind.value)} bytes)" if len(bind.value) > 16 else "")


@dataclass
class _Origin:
    packet: int
    ts: Optional[float]


class _Reader:
    def __init__(self) -> None:
        self.agents: dict[str, SnmpAgent] = {}
        self.talks: dict[tuple[str, str], SnmpTalk] = {}
        self.changes: list[SnmpChange] = []
        self.traps: dict[tuple[str, str, str, str], SnmpTrap] = {}
        self.users: dict[tuple[str, str, str, str], SnmpUser] = {}
        self.objects: dict[str, SnmpObject] = {}
        self.open: dict[tuple, tuple[SnmpTalk, int, list[SnmpChange], str]] = {}
        self.communities: dict[tuple[str, str, str], list] = {}  # (manager, agent, community) -> [port, its first message, answered]
        self.values: dict[tuple[str, str], str] = {}  # (agent, object) -> what it last said
        self.accounts: dict[tuple[str, str], tuple[set[str], _Origin]] = {}
        self.wrong_community: dict[tuple[str, str], list] = {}  # (agent, who tried) -> [traps, the first]
        self.outside: dict[tuple[str, str], list] = {}
        self.versions: Counter[str] = Counter()
        self.messages = self.asked = self.told = 0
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

    def message(self, data: bytes, src: str, dst: str, sport: int, dport: int, origin: _Origin) -> None:
        said = wire.read(data)
        if said is None:
            return
        self.messages += 1
        self.versions[wire.VERSIONS[said.version]] += 1
        if origin.ts is not None:
            self.first = origin.ts if self.first is None else min(self.first, origin.ts)
            self.last = origin.ts if self.last is None else max(self.last, origin.ts)
        from_agent = said.pdu in (wire.RESPONSE, wire.REPORT)
        if said.pdu in wire.NOTICES or said.pdu == wire.SEALED and dport == _RECEIVER:
            self._trap(said, src, dst, origin)
            return
        if said.pdu == wire.SEALED:
            from_agent = sport == _AGENT or dport != _AGENT and src in self.agents
        if said.pdu == wire.RESPONSE and sport == _RECEIVER:
            return  # it confirms an inform
        manager, agent = (dst, src) if from_agent else (src, dst)
        talk = self._row(self.talks, (manager, agent), SnmpTalk, manager, agent)
        _seen(talk, origin.ts)
        ends = (manager, dport if from_agent else sport, agent, sport if from_agent else dport, said.number)
        if from_agent:
            self._answer(said, talk, ends, origin)
        else:
            self._request(said, talk, ends, origin)
        if said.version == 3 and said.user:
            user = self._row(self.users, (said.user, manager, agent, wire.LEVELS.get(said.level, "unknown")), SnmpUser, said.user,
                             wire.LEVELS.get(said.level, "unknown"), manager, agent)
            user.message_count += 1
            user.packet_min = user.packet_min or origin.packet
            _seen(user, origin.ts)

    def _request(self, said: wire.SnmpMessage, talk: SnmpTalk, ends: tuple, origin: _Origin) -> None:
        self.asked += 1
        talk.request_count += 1
        talk.versions[wire.VERSIONS[said.version]] += 1
        talk.sealed_count += said.pdu == wire.SEALED
        changes: list[SnmpChange] = []
        if said.pdu == wire.SET:
            talk.set_count += 1
            for bind in said.varbinds:
                change = SnmpChange(origin.ts, origin.packet, talk.manager, talk.agent, object_name(bind.oid), bind.oid, shown(bind),
                                    self.values.get((talk.agent, bind.oid), ""))
                if len(self.changes) < MAX_ROWS:
                    self.changes.append(change)
                else:
                    self.full = True
                changes.append(change)
        if said.version < 3:
            community = text_of(said.community)
            key = (talk.manager, talk.agent, community)
            if key not in self.communities and len(self.communities) < MAX_ROWS:
                self.communities[key] = [ends[3], origin, False]
        if len(self.open) >= _WAITING:
            del self.open[next(iter(self.open))]
        self.open[ends] = (talk, said.pdu, changes, said.user)

    def _answer(self, said: wire.SnmpMessage, talk: SnmpTalk, ends: tuple, origin: _Origin) -> None:
        asked = self.open.pop(ends, None)
        if said.pdu == wire.REPORT:
            self._report(said, talk, asked)
            return
        talk.answer_count += 1
        agent = self._row(self.agents, talk.agent, SnmpAgent, talk.agent)
        _seen(agent, origin.ts)
        agent.versions[wire.VERSIONS[said.version]] += 1
        self._identity(agent, said)
        if said.version < 3 and (key := (talk.manager, talk.agent, text_of(said.community))) in self.communities:
            self.communities[key][2] = True
        if is_outside(talk.manager, talk.agent) and not is_outside(talk.agent, talk.manager):
            self.outside.setdefault((talk.manager, talk.agent), [0, origin])[0] += 1
        refusal = wire.ERRORS.get(said.error, f"error {said.error}") if said.error else ""
        if refusal:
            talk.refused_count += 1
            talk.refusals[refusal] += 1
        for change in asked[2] if asked else ():
            change.outcome = f"refused: {refusal}" if refusal else "accepted"
        if refusal:
            return
        for bind in said.varbinds:
            self._value(bind, talk, agent, asked[1] if asked else 0, origin)

    def _value(self, bind: wire.Varbind, talk: SnmpTalk, agent: SnmpAgent, asked: int, origin: _Origin) -> None:
        if bind.missing or not bind.oid:
            return
        area = area_of(bind.oid)
        text = shown(bind)
        if asked != wire.SET:
            talk.read[area] += 1
        if asked in (wire.GET_NEXT, wire.GET_BULK):
            talk.walked.add(area)
        if len(self.values) < 10 * MAX_ROWS:
            self.values[(agent.address, bind.oid)] = text
        name, index = object_of(bind.oid)
        number = bind.oid[: -len(index) - 1] if name and index else bind.oid
        row = self._row(self.objects, number, SnmpObject, name or object_name(bind.oid), number, area)
        row.value_count += 1
        row.agents.add(agent.address)
        row.example = row.example or text
        self._system(agent, bind, text)
        if bind.oid.startswith(_ACCOUNTS):
            self.accounts.setdefault((talk.manager, talk.agent), (set(), origin))[0].add(text)

    def _system(self, agent: SnmpAgent, bind: wire.Varbind, text: str) -> None:
        if not bind.oid.startswith(_SYSTEM):
            return
        name = object_of(bind.oid)[0]
        if name == "sysObjectID":
            agent.vendor = vendor_of(wire.oid_text(bind.value)) or agent.vendor
        elif name == "sysUpTime":
            agent.uptime = text
        elif name in ("sysName", "sysDescr", "sysLocation", "sysContact") and text:
            setattr(agent, name[3:].lower(), text)

    def _identity(self, agent: SnmpAgent, said: wire.SnmpMessage) -> None:
        if said.version == 3 and said.engine and not agent.identity:
            vendor, agent.identity = wire.of_engine(said.engine)
            agent.vendor = agent.vendor or vendor_by_number(vendor)

    def _report(self, said: wire.SnmpMessage, talk: SnmpTalk, asked: Optional[tuple]) -> None:
        reason = next((_REPORTS[name] for bind in said.varbinds if (name := object_of(bind.oid)[0]) in _REPORTS), "")
        if not reason:
            if asked:
                talk.answer_count += 1  # the usual way to begin: the client learns the agent's identity and clock
            return
        talk.refused_count += 1
        talk.refusals[reason] += 1
        name = said.user or (asked[3] if asked else "")
        for (user, manager, agent, _level), row in self.users.items():
            if (user, manager, agent) == (name, talk.manager, talk.agent):
                row.refusals[reason] += 1
                break

    def _trap(self, said: wire.SnmpMessage, src: str, dst: str, origin: _Origin) -> None:
        self.told += 1
        agent = self._row(self.agents, src, SnmpAgent, src)
        _seen(agent, origin.ts)
        agent.versions[wire.VERSIONS[said.version]] += 1
        self._identity(agent, said)
        values = {bind.oid: shown(bind) for bind in said.varbinds}
        if said.pdu == wire.TRAP_V1:
            name, oid = trap_name(said.enterprise, said.generic, said.specific)
            agent.vendor = agent.vendor or vendor_of(said.enterprise)
            agent.uptime = format_duration((said.ticks or 0) / 100)
        elif said.pdu == wire.SEALED:
            name, oid = "encrypted", ""
        else:
            number = next((wire.oid_text(bind.value) for bind in said.varbinds if bind.oid == _TRAP_OID and bind.kind == wire.OID), "")
            name, oid = named_trap(number) if number else ("without a name", "")
            agent.uptime = values.get(_UPTIME, agent.uptime)
        about = said.agent if said.agent not in ("", "0.0.0.0", src) else ""
        row = self._row(self.traps, (src, dst, oid or name, about), SnmpTrap, src, dst, name, oid)
        row.device = about
        told = [f"{object_name(number)} {text}" for number, text in values.items() if number not in (_TRAP_OID, _UPTIME)]
        row.says = row.says or ", ".join(told)[:300]
        row.trap_count += 1
        _seen(row, origin.ts)
        if oid == f"{STANDARD_TRAPS}{TRAPS_V1.index('authenticationFailure') + 1}":
            who = next((text for number, text in values.items() if number.startswith(_AUTH_ADDRESS)), "")
            self.wrong_community.setdefault((about or src, who), [0, origin])[0] += 1

    # --- what of it is a finding

    def finish(self) -> list[dict[str, object]]:
        for talk, _pdu, _changes, _user in self.open.values():
            talk.unanswered_count += 1
        out = [*self._written(), *self._collected(), *self._version_3(), *self._logons()]
        for (manager, agent), (names, origin) in self.accounts.items():
            out.append(_finding("warning", "Accounts listed over SNMP", f"{agent} named {plural(len(names), 'account')} of its own",
                                manager, agent, origin, "T1087.001", sorted(names)[:20]))
        for (agent, who), (count, origin) in self.wrong_community.items():
            many = count >= _GUESSES
            out.append(_finding(
                "warning" if many else "low", "Agent reports a wrong community",
                f"{agent} was asked with a community that it does not know, by its {plural(count, 'trap')}" + (f": {who}" if who else ""),
                who, agent, origin, "T1110.001" if many else ""))
        for (manager, agent), (count, origin) in self.outside.items():
            out.append(_finding("warning", "SNMP answers the internet", f"{agent} answered {plural(count, 'request')} of {manager}",
                                manager, agent, origin))
        return out

    def _written(self) -> Iterable[dict[str, object]]:
        copies: dict[tuple, list[SnmpChange]] = defaultdict(list)
        groups: dict[tuple, list[SnmpChange]] = defaultdict(list)
        for change in self.changes:
            name, index = object_of(change.oid)
            if name.startswith("ccCopy"):
                copies[(change.manager, change.agent, index)].append(change)  # one row of the table is one order
                continue
            groups[(*_act(name, change.value), change.manager, change.agent, change.outcome)].append(change)
        for (_manager, _agent, _index), changes in copies.items():
            yield _written(*_copy(changes), changes)
        for (title, severity, attack, _manager, _agent, _outcome), changes in groups.items():
            parts = [f"{change.name} = {change.value or '(empty)'}" + (f" (was {change.before})" if change.before not in ("", change.value) else "")
                     for change in sorted(changes, key=_tells_least)]
            yield _written(title, severity, attack, some(dict.fromkeys(parts), 3), changes)

    def _collected(self) -> Iterable[dict[str, object]]:
        by_manager: dict[str, list[SnmpTalk]] = defaultdict(list)
        for talk in self.talks.values():
            if len(talk.walked) >= _WALKED_AREAS:
                by_manager[talk.manager].append(talk)
        for manager, talks in by_manager.items():
            if len(talks) < _WALKED_HOSTS:
                continue
            areas: Counter[str] = Counter()
            for talk in talks:
                areas.update(talk.read)
            yield {
                **_finding("warning", "Whole SNMP tree read from many hosts",
                           f"{plural(sum(areas.values()), 'value')} of {plural(len(talks), 'host')}, as an inventory or an intruder does: "
                           f"{some([area for area, _count in areas.most_common(4)], 4)}", manager, "", _Origin(0, talks[0].first_seen), "T1602.001"),
                "top_destinations": [(talk.agent, sum(talk.read.values())) for talk in talks[:10]],
            }

    def _version_3(self) -> Iterable[dict[str, object]]:
        guessed: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
        for user in self.users.values():
            for reason, count in user.refusals.items():
                guessed[(user.manager, user.agent)][reason] += count
            talk = self.talks.get((user.manager, user.agent))
            if user.level == "no key" and not user.refusals and talk is not None and talk.read:
                yield _finding("low", "SNMPv3 user without a key", f"{user.name} reads {user.agent} without a key: whoever knows the name can",
                               user.manager, user.agent, _Origin(user.packet_min, user.first_seen))
        for (manager, agent), reasons in guessed.items():
            names = {user.name for user in self.users.values() if (user.manager, user.agent) == (manager, agent) and user.refusals}
            count = sum(reasons.values())
            many = reasons["wrong key"] >= _GUESSES or len(names) >= _GUESSES
            first = min((user for user in self.users.values() if (user.manager, user.agent) == (manager, agent)), key=lambda user: user.packet_min)
            yield _finding("high" if many else "low", "SNMPv3 logons guessed" if many else "SNMPv3 logon refused",
                           f"{agent} refused {plural(count, 'message')} for {some(sorted(names), 3)}: {', '.join(reasons)}", manager, agent,
                           _Origin(first.packet_min, first.first_seen), "T1110.001" if many else "")

    def _logons(self) -> list[dict[str, object]]:
        """The communities, judged as ``--creds`` does, which tells of them. That
        many devices share one is what communities are for."""
        from .cred_sources import SourcedHit
        from .creds import judged_elsewhere

        found = judged_elsewhere(
            SourcedHit("SNMP", "SNMP Community String", None, community, "SNMP community", manager, agent, None, port, origin.packet, origin.ts,
                       "ok" if answered else "") for (manager, agent, community), (port, origin, answered) in self.communities.items())
        return [row for row in found if str(row["summary"]).startswith("SNMP")]


def _finding(severity: str, title: str, details: str, src: str, dst: str, origin: _Origin, attack: str = "",
             evidence: Iterable[str] = ()) -> dict[str, object]:
    out: dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": origin.ts}
    if origin.packet:
        out["packet"] = origin.packet
    if attack:
        out["attack"] = attack
    if evidence:
        out["evidence"] = list(evidence)
    return out


def _act(name: str, value: str) -> tuple[str, str, str]:
    """(title, severity, technique) of a setting that was written."""
    if name == "writeNet":
        return "Configuration copied out over SNMP", "high", "T1602.002"
    if name in ("netConfigSet", "hostConfigSet"):
        return "Configuration replaced over SNMP", "high", "T1565.001"
    if name.startswith("nsExtend"):
        return "Command stored in an agent over SNMP", "high", "T1059"
    if name.startswith(("usmUser", "vacm", "snmpCommunity", "snmpTargetAddr")):
        return "Access to an agent changed over SNMP", "high", "T1098"
    if name in ("upsShutdownAfterDelay", "upsRebootWithDuration"):
        return "UPS told to switch off over SNMP", "high", "T1529"
    if (name, value) == ("ifAdminStatus", "down"):
        return "Interface switched off over SNMP", "warning", "T1489"
    if (name, value) == ("hrSWRunStatus", "invalid"):
        return "Program stopped over SNMP", "warning", "T1489"
    return "Settings changed over SNMP", "warning", "T1565.001"


def _tells_least(change: SnmpChange) -> tuple[bool, bool]:
    """What to name first of many settings: a known object, then an address."""
    return not object_of(change.oid)[0], not is_valid_ip(change.value)


def _copy(changes: list[SnmpChange]) -> tuple[str, str, str, str]:
    """(title, severity, technique, details) of an order in Cisco's table for copying configurations."""
    told = {object_of(change.oid)[0]: change.value for change in changes}
    source, target = told.get("ccCopySourceFileType", ""), told.get("ccCopyDestFileType", "")
    server = told.get("ccCopyServerAddress") or told.get("ccCopyServerAddressRev1") or ""
    name = told.get("ccCopyFileName", "")
    text = f"{source or 'something'} to {target or 'somewhere'}" + (f", server {server}" if server else "") + (f", {name[:70]}" if name else "")
    if told.get("ccCopyProtocol"):
        text += f" by {told['ccCopyProtocol']}"
    if target.endswith("configuration") and source.startswith("file"):
        return "Configuration replaced over SNMP", "high", "T1565.001", text
    if source.endswith("configuration") and target.startswith("file"):
        return "Configuration copied out over SNMP", "high", "T1602.002", text
    return "Configuration copy ordered over SNMP", "warning", "T1602.002", text


def _written(title: str, severity: str, attack: str, text: str, changes: list[SnmpChange]) -> dict[str, object]:
    first = changes[0]
    outcomes = Counter(change.outcome for change in changes)
    outcome = min(outcomes, key=lambda said: (not said.startswith("refused"), said == "accepted"))
    if outcome != "accepted":
        severity = _LOWER[severity]
        title += " refused" if outcome.startswith("refused") else ""
    each = [f"packet {change.packet:,}: {change.name} = {change.value}: {change.outcome}" for change in changes[:20]]
    return _finding(severity, title, f"{text}: {outcome}", first.manager, first.agent, _Origin(first.packet, first.ts), attack,
                    each if len(each) > 1 else ())


@memoize_analysis
def analyze_snmp(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SnmpSummary:
    """Every SNMP message over UDP, on any port, and over TCP on SNMP's own."""
    read = _Reader()
    total = 0
    errors: list[str] = []
    own = {_AGENT, _RECEIVER}
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None:
                    continue
                if l4 is not UNSUPPORTED and (pkt.original[l4[7] : l4[7] + 1] != b"\x30" or l4[0] and not own & {l4[1], l4[2]}):
                    continue
            found = transport_of(pkt)
            if found is None:
                continue
            is_tcp, src, dst, sport, dport, _seq, _flags, data, _lost = found
            if data[:1] != b"\x30" or is_tcp and not own & {sport, dport}:
                continue
            origin = _Origin(frame_number(pkt, total), safe_float(getattr(pkt, "time", None)))
            read.message(data, src, dst, sport, dport, origin)
            while is_tcp and 0 < (size := wire.whole_size(data)) < len(data):
                data = data[size:]
                read.message(data, src, dst, sport, dport, origin)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    detections = read.finish()
    if read.full:
        errors.append(f"More than {MAX_ROWS:,} hosts, objects, settings or traps: only the first are listed (PCAPPER_MAX_SNMP_ROWS).")
    return SnmpSummary(
        path=path, total_packets=total, message_count=read.messages, request_count=read.asked, unanswered_count=len(read.open), trap_count=read.told,
        versions=read.versions, agents=read.agents,
        talks=sorted(read.talks.values(), key=lambda row: (-row.request_count, row.manager, row.agent)), changes=read.changes,
        traps=sorted(read.traps.values(), key=lambda row: (-row.trap_count, row.sender, row.name)), users=list(read.users.values()),
        objects=read.objects, detections=detections, errors=errors,
        first_seen=read.first, last_seen=read.last,
        duration_seconds=read.last - read.first if read.first is not None and read.last is not None else None,
    )
