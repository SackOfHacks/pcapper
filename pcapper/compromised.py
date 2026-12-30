"""Which hosts look compromised: what the findings of all reports say about
each of them, in order of time.

* Only what somebody did counts: a finding with an ATT&CK technique, of MEDIUM
  or worse. A password that others could read, or a device that the internet
  can reach, is an opening; its own report tells of it.
* Whom a finding accuses follows from the technique, and from who is outside
  the network. A host that calls a server on a schedule is infected; one that
  scans or guesses passwords attacks; one that a tool was copied to, or whose
  logon was guessed, was attacked.
* One finding of HIGH or worse names a host, or two different ones of MEDIUM.
* What was done to controllers says nothing about the host that did it: that is
  an engineer's work as well. It stands in the story of a host that other
  findings name, and counts by itself only when it is CRITICAL or came from
  outside the network.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable, Optional

from .attack import tactics, technique
from .coloring import severity_rank
from .creds import analyze_creds, logins_of
from .findings import host_of
from .implants import SHELL
from .ips import analyze_ips
from .kerberos import analyze_kerberos
from .meterpreter import SESSION
from .pcap_cache import PcapMeta
from .progress import run_with_busy_status
from .rollup import rollup_path
from .socks import WORM
from .threats import analyze_threats, sources
from .utils import fan_out, is_outside, is_public_ip, is_unicast_host_ip, memoize_analysis, safe_float
from .verdict_summary import OPENINGS

INFECTED, ATTACKER, ATTACKED = "infected", "attacker", "attacked"
_MEDIUM, _HIGH, _CRITICAL = 2, 3, 4
_CALLS_OUT = frozenset({"TA0011", "TA0010"})  # command and control, exfiltration
# The one who sends does something to the one who receives; with every other
# technique the finding is about the sender alone.
_DONE_TO = frozenset({"TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0008", "TA0112"})
_BREAKS_IN = frozenset({"TA0001", "TA0004", "TA0008"})  # of these; the others bring something that runs there
# What leaves something running there; the rest changes the host, or takes something from it.
_RUNS_THERE = frozenset({"T1105", "T1027", "T1036", "T1037", "T1053", "T1140", "T1218", "T1505", "T1543", "T1546", "T1547"})
_ASKS_ITSELF = frozenset({"T1189", "T1016"})  # the victim calls the server: a drive-by, a program that asks for its own address
FETCHES = ("T1059", "T1105", "T1197")  # techniques of a program that gets something, where the HTTP report names it
_BY_NAME = ("T1071.004", "T1568")  # through lookups of names
_CREDENTIAL_ACCESS = "TA0006"
_SHA256_RE = re.compile(r"\b(decoded )?sha256 ([0-9a-f]{64})\b")  # behind a file's name and a colon


@dataclass(frozen=True)
class Sign:
    """What one finding says about a host."""

    ts: Optional[float]
    severity: str
    title: str
    detail: str
    role: str  # what it makes of the host; "" where it only adds to its story
    tactic: str
    attack: str
    peers: tuple[str, ...]  # at the other end
    source: str  # the report that tells of it
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class CompromisedHost:
    ip: str
    hostname: str
    severity: str
    signs: tuple[Sign, ...]  # in order of time
    is_domain_controller: bool = False

    @property
    def accusing(self) -> list[Sign]:
        return [sign for sign in self.signs if sign.role]

    @property
    def is_convincing(self) -> bool:
        """One finding of HIGH or worse, or two different ones of MEDIUM."""
        return severity_rank(self.severity) >= _HIGH or len({sign.title for sign in self.accusing}) > 1

    @property
    def roles(self) -> list[str]:
        found = {sign.role for sign in self.accusing}
        return [role for role in (INFECTED, ATTACKED, ATTACKER) if role in found]

    @property
    def first_seen(self) -> Optional[float]:
        return min((sign.ts for sign in self.accusing if sign.ts), default=None)

    @property
    def last_seen(self) -> Optional[float]:
        return max((sign.ts for sign in self.accusing if sign.ts), default=None)


# Somebody stood in between, under the address of a host that is innocent.
DOER_UNKNOWN = frozenset({"Forged segment in a connection", "Two different answers to one lookup", "SSH host key changed"})


# The first host serves the second one, which gives the orders.
OBEYS = frozenset({SESSION, SHELL, WORM, "Reverse SOCKS proxy", "Reverse HTTP proxy"})


@dataclass(frozen=True)
class OutsideHost:
    """A public host at the other end of the signs."""

    ip: str
    hostname: str
    tactics: tuple[str, ...]
    hosts: tuple[str, ...]  # of the network, that had to do with it
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class SuspectFile:
    name: str
    sha256: str  # of the program itself where it came encoded
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class UsedAccount:
    """An account that somebody logged on with from a host listed here."""

    account: str
    host: str
    protocols: tuple[str, ...]
    servers: tuple[str, ...]


@dataclass(frozen=True)
class CompromiseSummary:
    path: Path
    host_count: int = 0  # of the network, that were looked at
    compromised_hosts: list[CompromisedHost] = field(default_factory=list)
    single_signs: list[CompromisedHost] = field(default_factory=list)  # hosts that a lone finding of MEDIUM accuses
    outside_hosts: list[OutsideHost] = field(default_factory=list)
    files: list[SuspectFile] = field(default_factory=list)
    accounts: list[UsedAccount] = field(default_factory=list)
    device_changers: dict[str, list[str]] = field(default_factory=dict)  # who changed which OT devices
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    # The addresses behind host_count and all names, for merging captures.
    assessed_hosts: frozenset[str] = field(default_factory=frozenset, repr=False, compare=False, metadata={"export": False})
    names: dict[str, str] = field(default_factory=dict, repr=False, compare=False, metadata={"export": False})


@lru_cache(maxsize=1)
def _ot_reports() -> frozenset[str]:
    return frozenset({source.name for source in sources() if source.protocol} | {"Control loop"})


def _ends(row: dict[str, object], one: str, many: str) -> list[str]:
    hosts = [row.get(one), *(host for host, _count in row.get(many) or ())]  # type: ignore[attr-defined]
    return [host for host in dict.fromkeys(host_of(str(host)) for host in hosts if host) if is_unicast_host_ip(host)]


def _accused(
    tid: str, tactic: str, rank: int, in_plant: bool, senders: list[str], receivers: list[str], refused: bool = False, source: str = "",
) -> dict[str, str]:
    """What a finding makes of the hosts that it names: {address: role}."""
    outside = {host for host in senders if (all(is_outside(host, other) for other in receivers) if receivers else is_public_ip(host))}
    beyond = {host for host in receivers if (all(is_outside(host, other) for other in senders) if senders else is_public_ip(host))}
    # PowerShell or certutil that asks a web server fetches something for the host that it runs on.
    fetches = tid.startswith(FETCHES) and source == "HTTP"
    asks_itself = tid.split(".")[0] in _ASKS_ITSELF or fetches
    if in_plant and rank < _CRITICAL and not (outside and set(receivers) - beyond):
        return {host: "" for host in senders if host not in outside}
    done_to = in_plant or not asks_itself and (tid == "T1105" or tactic in _DONE_TO)
    if outside and beyond:  # two networks in public numbers: the capture was taken at the one who is hit
        (beyond if done_to else outside).clear()
    calls_out = tactic in _CALLS_OUT or asks_itself
    roles: dict[str, str] = {}
    for host in receivers:
        if host in beyond or refused:
            continue
        if done_to:
            runs = tactic == "TA0002" or tid.split(".")[0] in _RUNS_THERE
            roles[host] = INFECTED if runs and not in_plant and tactic not in _BREAKS_IN else ATTACKED
        elif calls_out:  # told by what came back; inside the network either end may be the one that obeys
            if not (tid.startswith(_BY_NAME) and set(senders) - outside):  # but a resolver only answers
                roles[host] = INFECTED
        elif tactic == _CREDENTIAL_ACCESS and rank >= _CRITICAL:  # a logon was accepted in the end
            roles[host] = ATTACKED
    for host in senders:
        if host not in outside:
            roles[host] = INFECTED if calls_out and not done_to or tid.startswith("T1566") else ATTACKER
    return roles


def _signs(rows: Iterable[dict[str, object]]) -> dict[str, list[Sign]]:
    """The findings by the hosts that they say something about."""
    names = {**tactics("ics"), **tactics("enterprise")}
    found: dict[str, list[Sign]] = defaultdict(list)
    rows = list(rows)
    errands = {(row["proxy"], row["summary"]) for row in rows if row.get("proxy")}
    for row in rows:
        rank, tag = severity_rank(row.get("severity")), str(row.get("attack") or "")
        known = technique(tag.split()[0].strip(";,")) if tag else None
        if known is None or known.id in OPENINGS or rank < _MEDIUM or row["summary"] in DOER_UNKNOWN:
            continue
        # A proxy passes on what others ask it for: that speaks neither against it nor for it, also where its own side of it is seen.
        senders, receivers = ([host for host in hosts if host != row.get("proxy") and (host, row["summary"]) not in errands] for hosts in (
            _ends(row, "src", "top_sources"), _ends(row, "dst", "top_destinations")))
        tactic, source = known.tactic_ids[0], str(row.get("source", ""))
        in_plant = known.framework == "ics" or source in _ot_reports()
        refused = str(row["summary"]).endswith("refused")
        roles = _accused(known.id, tactic, rank, in_plant, senders, receivers, refused, source)
        if row["summary"] in OBEYS:
            roles = {host: INFECTED if host in senders else ATTACKER for host in [*senders, *receivers] if host in senders or host in roles}
        for host, role in roles.items():
            peers = [other for other in (receivers if host in senders else senders) if other != host]
            found[host].append(Sign(
                ts=safe_float(row.get("ts")) or None, severity=str(row["severity"]), title=str(row["summary"]), detail=str(row.get("details") or ""),
                role=role, tactic=names.get(tactic, ""), attack=known.id, peers=tuple(peers), source=source,
                evidence=tuple(map(str, row.get("evidence") or ()))))  # type: ignore[call-overload]
    return found


def _assess(signs: dict[str, list[Sign]], names: dict[str, str], controllers: Iterable[str]) -> tuple[list[CompromisedHost], list[CompromisedHost]]:
    """The hosts that enough speaks against, the worst first, and those that a
    lone sign does."""
    important = set(controllers)
    listed, single = [], []
    for ip, found in signs.items():
        accusing = [sign for sign in found if sign.role]
        if not accusing:
            continue
        worst = max(accusing, key=lambda sign: severity_rank(sign.severity))
        host = CompromisedHost(
            ip, names.get(ip, ""), worst.severity, tuple(sorted(found, key=lambda sign: (sign.ts is None, sign.ts or 0.0, sign.title))), ip in important)
        (listed if host.is_convincing else single).append(host)
    for hosts in (listed, single):
        hosts.sort(key=lambda host: (
            is_public_ip(host.ip), -severity_rank(host.severity), not host.is_domain_controller, -len({sign.title for sign in host.accusing}),
            host.first_seen or float("inf"), host.ip))
    return listed, single


def judged_hosts(
    rows: Iterable[dict[str, object]], names: dict[str, str], controllers: Iterable[str],
) -> tuple[list[CompromisedHost], list[CompromisedHost]]:
    """The hosts that the findings of --threats make look infected, attacked or
    attacking, and those that a lone sign speaks against."""
    return _assess(_signs(rows), names, controllers)


def judge(rows: Iterable[dict[str, object]], ip: str, name: str = "") -> Optional[CompromisedHost]:
    """What the findings of --threats say about one host; None when none of
    them accuses it."""
    listed, single = _assess({ip: _signs(rows).get(ip, [])}, {ip: name}, [])
    return next(iter(listed + single), None)


def joined_judgement(hosts: Iterable[Optional[CompromisedHost]]) -> Optional[CompromisedHost]:
    """One host as several captures show it."""
    found = [host for host in hosts if host is not None]
    if not found:
        return None
    signs = list(dict.fromkeys(sign for host in found for sign in host.signs))
    listed, single = _assess({found[0].ip: signs}, {found[0].ip: next((host.hostname for host in found if host.hostname), "")}, [])
    return next(iter(listed + single), None)


def _outside_hosts(hosts: Iterable[CompromisedHost], names: dict[str, str]) -> list[OutsideHost]:
    rows: dict[str, tuple[dict[str, None], dict[str, None], list[float]]] = {}
    for host in hosts:
        for sign in host.accusing:
            for peer in sign.peers:
                if is_outside(peer, host.ip):
                    uses, users, times = rows.setdefault(peer, ({}, {}, []))
                    uses[sign.tactic] = users[host.ip] = None
                    times += [sign.ts] if sign.ts else []
    found = [OutsideHost(ip, names.get(ip, ""), tuple(uses), tuple(users), min(times, default=None), max(times, default=None))
             for ip, (uses, users, times) in rows.items()]
    return sorted(found, key=lambda row: (-len(row.hosts), row.first_seen or float("inf"), row.ip))


def _files(hosts: Iterable[CompromisedHost]) -> list[SuspectFile]:
    """What the findings on files name by a hash."""
    rows: dict[str, tuple[dict[str, None], dict[str, None]]] = {}
    for host in hosts:
        for sign in host.accusing:
            for text in sign.evidence:
                name, _colon, rest = text.partition(": ")
                hashes = _SHA256_RE.findall(rest) if name else []
                if not hashes:
                    continue
                names, users = rows.setdefault(next((digest for decoded, digest in hashes if decoded), hashes[0][1]), ({}, {}))
                names[name] = users[host.ip] = None
    return [SuspectFile(next(iter(names)) + (f" +{len(names) - 1}" if len(names) > 1 else ""), digest, tuple(users))
            for digest, (names, users) in rows.items()]


def _accounts(hits: Iterable[object], hosts: Iterable[CompromisedHost], tickets: Iterable[tuple] = ()) -> list[UsedAccount]:
    """Who logged on from these hosts, with a password or with ``tickets`` of
    Kerberos: a logon that was refused gives nothing away, and a guesser's are
    mostly such."""
    listed = {host.ip for host in hosts}
    rows: dict[tuple[str, str], tuple[dict[str, None], dict[str, None]]] = {}
    for login in logins_of(hits):  # type: ignore[arg-type]
        if login.client in listed and login.account and login.account.lower() != "anonymous" and not login.refused:
            protocols, servers = rows.setdefault((login.account, login.client), ({}, {}))
            protocols[login.protocol] = servers[login.server] = None
    for account, client, server, _ts in tickets:
        if client in listed:
            protocols, servers = rows.setdefault((account, client), ({}, {}))
            protocols["Kerberos"] = servers[server] = None
    return [UsedAccount(account, client, tuple(protocols), tuple(servers)) for (account, client), (protocols, servers) in sorted(rows.items())]


def _changers(rows: Iterable[dict[str, object]]) -> dict[str, list[str]]:
    """Who changed which OT devices, as far as findings tell of it."""
    found: dict[str, dict[str, None]] = {}
    for row in rows:
        known = technique(str(row.get("attack") or "").split(" ")[0])
        if known is not None and known.framework == "ics" and known.id not in OPENINGS and known.tactic_ids[0] != "TA0102" \
                and severity_rank(row.get("severity")) >= _MEDIUM:
            for client in _ends(row, "src", "top_sources"):
                found.setdefault(client, {}).update(dict.fromkeys(_ends(row, "dst", "top_destinations")))
    return {client: list(devices) for client, devices in found.items() if devices}


@fan_out
@memoize_analysis
def analyze_compromised(
    path: Path,
    show_status: bool = True,
    vt_lookup: bool = False,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> CompromiseSummary:
    if show_status:
        return run_with_busy_status(
            path, True, "Compromise", analyze_compromised, path, show_status=False, vt_lookup=vt_lookup, packets=packets, meta=meta)

    threats = analyze_threats(path, show_status=False, vt_lookup=vt_lookup, packets=packets, meta=meta)
    creds = analyze_creds(path, show_status=False, packets=packets, meta=meta)
    hosts = analyze_ips(path, show_status=False, packets=packets, meta=meta)
    kerberos = analyze_kerberos(path, show_status=False, packets=packets, meta=meta)

    there = [row.ip for row in hosts.endpoints if row.packets_sent and is_unicast_host_ip(row.ip)]
    inside = frozenset(ip for ip in there if not is_public_ip(ip)) or frozenset(there)
    names = {ip: found[0] for ip, found in hosts.ip_hostnames.items() if found}
    names.update({ip: name for ip, name in threats.domain_controllers.items() if name and ip not in names})
    listed, single = judged_hosts(threats.detections, names, threats.domain_controllers)
    return CompromiseSummary(
        path=path,
        host_count=len(inside),
        compromised_hosts=listed,
        single_signs=single,
        outside_hosts=_outside_hosts(listed, names),
        files=_files(listed),
        accounts=_accounts(creds.hits, listed, kerberos.accounts()),
        device_changers=_changers(threats.detections),
        errors=list(dict.fromkeys(error for part in (threats, creds, hosts) for error in part.errors)),
        first_seen=threats.first_seen,
        last_seen=threats.last_seen,
        assessed_hosts=inside,
        names=names,
    )


def merge_compromised_summaries(summaries: Iterable[CompromiseSummary]) -> CompromiseSummary:
    """Several captures as one: signs of a host in different captures add up."""
    items = list(summaries)
    signs: dict[str, list[Sign]] = defaultdict(list)
    names: dict[str, str] = {}
    controllers: set[str] = set()
    accounts: dict[tuple[str, str], tuple[dict[str, None], dict[str, None]]] = {}
    changers: dict[str, dict[str, None]] = {}
    for item in items:
        for ip, name in item.names.items():
            names.setdefault(ip, name)
        for host in [*item.compromised_hosts, *item.single_signs]:
            signs[host.ip] += [sign for sign in host.signs if sign not in signs[host.ip]]
            names[host.ip] = names.get(host.ip) or host.hostname
            controllers |= {host.ip} if host.is_domain_controller else set()
        for row in item.accounts:
            protocols, servers = accounts.setdefault((row.account, row.host), ({}, {}))
            protocols.update(dict.fromkeys(row.protocols))
            servers.update(dict.fromkeys(row.servers))
        for client, devices in item.device_changers.items():
            changers.setdefault(client, {}).update(dict.fromkeys(devices))
    listed, single = _assess(signs, names, controllers)
    assessed = frozenset().union(*(item.assessed_hosts for item in items))
    return CompromiseSummary(
        path=rollup_path(len(items)),
        host_count=len(assessed) or max((item.host_count for item in items), default=0),
        compromised_hosts=listed,
        single_signs=single,
        outside_hosts=_outside_hosts(listed, names),
        files=_files(listed),
        accounts=[UsedAccount(account, client, tuple(protocols), tuple(servers)) for (account, client), (protocols, servers) in sorted(accounts.items())],
        device_changers={client: list(devices) for client, devices in changers.items()},
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        first_seen=min((item.first_seen for item in items if item.first_seen is not None), default=None),
        last_seen=max((item.last_seen for item in items if item.last_seen is not None), default=None),
        assessed_hosts=assessed,
        names=names,
    )
