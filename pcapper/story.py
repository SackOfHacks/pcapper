"""What happened in a capture, in the order it happened (``--overview``).

* Who is there, and where most of the data went.
* The steps: findings that somebody did something (with an ATT&CK technique, of
  MEDIUM or worse), by time, in the words of the report that proved them. What
  one host did to another in a row is one step. The verb says who did it to whom
  and what kind of act it was, and claims no more than the finding does: an
  administrator "runs something on" a computer as an intruder does.
  A password that crossed the wire for everybody to read is told as a step, too.
* What it makes of the hosts, by the rules of ``--compromised``.
* What remains open: what else is worth a look, and what can't be read because
  it is encrypted."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from typing import Any, Optional

from .attack import technique
from .coloring import severity_rank
from .compromised import ATTACKED, ATTACKER, DOER_UNKNOWN, FETCHES, INFECTED, OBEYS, CompromisedHost, judged_hosts
from .findings import host_of, read
from .ips import IpSummary
from .protocols import Conversation, ProtocolSummary
from .services import is_service_port
from .utils import format_bytes_as_mb, is_public_ip, is_unicast_host_ip, plural, some
from .vendor_hosts import is_cdn_domain, is_vendor_domain
from .verdict_summary import OPENINGS

_MEDIUM, _HIGH = 2, 3
_NAMED = 40  # characters of a host's name
_FEW = 3  # hosts that are called by their names
_BURST = 300.0  # seconds: what follows within them belongs to one step
_NOT_THAT = re.compile(r"Something other than .+ on port (\d+)")

# How a step reads: {a} did it, {b} is whom it was done to.
_BY_TACTIC = {
    "TA0043": "{a} looked around at {b}", "TA0042": "{a} looked around at {b}", "TA0001": "{a} came in at {b}",
    "TA0002": "{a} ran something on {b}", "TA0003": "{a} left something on {b}", "TA0004": "{a} took rights at {b}",
    "TA0005": "{a} disguised something for {b}", "TA0006": "{a} went for logons at {b}", "TA0007": "{a} looked around at {b}",
    "TA0008": "{a} went into {b}", "TA0009": "{a} read data from {b}", "TA0010": "{a} sent data out to {b}", "TA0011": "{a} called {b}",
    "TA0040": "{a} did harm to {b}", "TA0112": "{a} weakened {b}",
    # of plants
    "TA0100": "{a} read data from {b}", "TA0101": "{a} called {b}", "TA0102": "{a} looked around at {b}", "TA0103": "{a} gave orders to {b}",
    "TA0104": "{a} ran something on {b}", "TA0105": "{a} did harm to {b}", "TA0106": "{a} changed {b}", "TA0107": "{a} changed {b}",
    "TA0108": "{a} came in at {b}", "TA0109": "{a} put something on {b}", "TA0110": "{a} changed the program of {b}",
    "TA0111": "{a} took rights at {b}",
}
_GOT_A_FILE, _BETWEEN, _GUESSED, _STOPPED, _FLOODED = (
    "{b} got a file from {a}", "{a} put itself between {b} and others", "{a} guessed passwords at {b}", "{a} stopped something on {b}",
    "{a} flooded {b}")
_BY_TECHNIQUE = {
    "T1105": _GOT_A_FILE, "T1027.013": _GOT_A_FILE, "T1036": _GOT_A_FILE, "T1189": "{a} was led to {b}", "T1566": "{a} sent mail through {b}",
    "T1684.002": "{a} sent mail through {b}", "T1190": "{a} attacked {b}", "T1210": "{a} attacked {b}", "T1203": "{a} attacked {b}",
    "T1570": _GOT_A_FILE, "T1218.007": "{a} ran something on {b}", "T1027.011": "{a} left something on {b}", "T1534": "{a} sent mail through {b}",
    "T1110": _GUESSED, "T1110.002": "{a} collected hashes at {b}", "T1187": "{a} had {b} log on elsewhere",
    "T1040": "{a} sent {b} a secret that others could read",
    "T1071.004": "{a} asked {b}", "T1557": _BETWEEN, "T0830": _BETWEEN,
    "T1558.001": "{a} used a forged ticket at {b}", "T1558": "{a} asked {b} for tickets to crack", "T1606": "{a} used a forged logon at {b}",
    "T1550": "{a} used another's logon at {b}", "T1016": "{a} asked {b} for its own address", "T1590.002": "{a} copied the names of {b}",
    "T1207": "{a} posed as a domain controller to {b}", "T1685.005": "{a} cleared the log of {b}", "T1486": "{a} rewrote files of {b}",
    "T1205": "{a} knocked at {b}", "T1489": _STOPPED, "T1529": "{a} shut down {b}", "T1490": "{a} sabotaged the recovery of {b}", "T1498": _FLOODED, "T1499": _FLOODED,
    "T1499.004": "{a} attacked {b}", "T1531": "{a} deleted an account at {b}", "T1565.001": "{a} changed {b}", "T1496": "{a} used {b} for itself",
    "T0843": "{a} loaded a program into {b}", "T0845": "{a} read the program of {b}", "T0858": "{a} switched the mode of {b}",
    "T0816": "{a} restarted {b}", "T0881": _STOPPED, "T0814": "{a} silenced {b}", "T0809": "{a} deleted something at {b}",
    "T0867": "{a} put a file on {b}", "T0849": "{a} put a file on {b}", "T0859": "{a} logged on to {b}",
    "T0872": "{a} cleared traces at {b}", "T0882": "{a} read data from {b}",
    "T0892": "{a} changed a password at {b}", "T0848": "{a} took the master's place at {b}", "T0886": "{a} went into {b}",
    "T1692.002": "{a} sent reports to {b}", "T1693": "{a} loaded firmware into {b}",
}
_OF_WLAN = {"T1110.002": "{a} went for the key of {b}"}
_FETCHED = "{a} fetched something from {b}"  # what HTTP says of a program that asks by its name
_BY_SOURCE = {"Commands": "{a} sent {b} a command", "DNS": "{a} asked {b}"}  # reports whose hosts are only the two ends of a message
_SAID_BY_THE_VERB = frozenset({"Host asks a web service for its public address"})
_TRIED = re.compile(r"\b(?:refused|failed|tried|in vain|attempt)\b", re.IGNORECASE)
_NO_ANSWER = re.compile(r"\bno answer captured\b|\b\d+ unanswered\b")
_DONE = re.compile(r"\baccepted\b|\bstarted as\b|\bdone\b|\banswered\b")
_PROPER = frozenset("Defender Heartbleed Kerberos Meterpreter Modbus Niagara Sampled Sliver Telnet Tor Windows Zerologon".split())  # that begin a title
# Of these a listener learns who, when and how much, not what.
_SEALED = frozenset({
    "HTTPS", "HTTPS-Alt", "TLS", "QUIC", "SSH", "DoT", "DoQ", "LDAPS", "SMTPS", "IMAPS", "POP3S", "WinRM-HTTPS", "MQTT-TLS", "SIP-TLS", "OpenVPN",
    "WireGuard", "ESP", "IPsec NAT-T"})
_MUCH_SEALED = 0.5
_WORTH_NAMING = 0.005  # of all data
_CARRIED_BY = {"CIP": "EtherNet/IP", "PCCC": "EtherNet/IP", "Modicon UMAS": "Modbus", "ICCP/TASE.2": "MMS"}  # protocols within another
Spoken = dict[tuple[frozenset[str], str], str]  # two hosts, and TCP or UDP -> the protocol
_ALSO_CALLED = {"C37.118": "Synchrophasor", "Sampled Values": "SV", "ICCP/TASE.2": "S7/MMS/ICCP"}  # by --protocols


@dataclass(frozen=True)
class Step:
    """What one host did to others in a row."""

    text: str  # who did what kind of thing to whom
    what: tuple[str, ...]  # the findings, by title, the gravest first; none where the text says it all
    detail: str = ""  # of the first one
    severity: str = "warning"
    attack: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    ts: Optional[float] = None
    last_ts: Optional[float] = None  # when the last of the findings begins


@dataclass(frozen=True)
class Story:
    setting: tuple[str, ...] = ()
    steps: tuple[Step, ...] = ()
    ending: tuple[str, ...] = ()


@dataclass
class _Act:
    form: str
    actor: str
    targets: dict[str, None]  # in order
    rows: list[dict[str, Any]]
    titles: set[str]
    last: float  # when the last of them began

    def adds(self, other: "_Act") -> None:
        self.rows += other.rows
        self.titles |= other.titles
        self.last = max(self.last, other.last)
        self.targets.update(other.targets)


def _form(row: dict[str, Any], actor: str, receivers: list[str]) -> str:
    title, tag = str(row["summary"]), str(row.get("attack") or "").split(" ")[0]
    known = technique(tag)
    if title in DOER_UNKNOWN:
        return "Somebody stood between {a} and {b}"
    if title in OBEYS:
        return "{a} took orders from {b}"
    if _TRIED.search(title):
        return "{a} tried at {b}"
    if tag.startswith(FETCHES) and row.get("source") == "HTTP":
        return _FETCHED
    if (form := _BY_SOURCE.get(str(row.get("source")))) and not tag.startswith(("T1210", "T1557", "T1590")):
        return form
    if row.get("source") == "WLAN" and tag in _OF_WLAN:
        return _OF_WLAN[tag]
    return _BY_TECHNIQUE.get(tag) or _BY_TECHNIQUE.get(tag.partition(".")[0]) or _BY_TACTIC.get(known.tactic_ids[0] if known else "", "{a} and {b}")


def _is_act(row: dict[str, Any]) -> bool:
    """Whether a finding tells that somebody did something."""
    known, rank = technique(str(row.get("attack") or "").split(" ")[0]) if row.get("attack") else None, severity_rank(row.get("severity"))
    if known is None or known.id in OPENINGS:
        return known is not None and row.get("source") == "Credentials" and rank >= _HIGH  # a logon took place, and gave the password away
    return rank >= _MEDIUM


def _ends(row: dict[str, Any]) -> tuple[list[str], list[str]]:
    found = read(row)
    senders = list(dict.fromkeys(host_of(host) for host in (found.src, *(host for host, _n in found.sources)) if host))
    receivers = list(dict.fromkeys(host_of(host) for host in (found.dst, *(host for host, _n in found.destinations)) if host))
    return senders, [host for host in receivers if host not in senders] or (["itself"] if receivers and receivers == senders else [])


def _acts(rows: Iterable[dict[str, Any]]) -> list[_Act]:
    """The findings in order of time. What one host does to another within a
    few minutes is one act, and so are the same findings about several hosts:
    whatever stands in an act was done to every host that it names."""
    ordered = sorted(filter(_is_act, rows), key=lambda row: (
        row.get("ts") is None, row.get("ts") or 0.0, -severity_rank(row["severity"]), str(row["summary"])))
    by_target: list[_Act] = []
    latest: dict[tuple, _Act] = {}  # of those alike; what isn't soon after the latest isn't soon after an earlier one
    for row in ordered:
        senders, receivers = _ends(row)
        actor = senders[0] if len(senders) == 1 else f"{len(senders):,} hosts" if senders else ""
        act = _Act(_form(row, actor, receivers), actor, dict.fromkeys(receivers), [row], {str(row["summary"])}, row.get("ts") or 0.0)
        _joined_to(latest, (act.form, actor, *receivers), act, by_target)
    acts: list[_Act] = []
    latest = {}
    for act in by_target:
        if act.targets:
            _joined_to(latest, (act.form, act.actor, frozenset(act.titles)), act, acts)
        else:
            acts.append(act)
    return acts


def _joined_to(latest: dict[tuple, _Act], key: tuple, act: _Act, acts: list[_Act]) -> None:
    """Make an act a part of the one before that is like it, if it follows
    within a few minutes, else one more of ``acts``."""
    before = latest.get(key)
    if before is not None and (act.rows[0].get("ts") or 0.0) - before.last <= _BURST:
        before.adds(act)
    else:
        latest[key] = act
        acts.append(act)


def _inside(title: str) -> str:
    """A title within a sentence."""
    first = title.partition(" ")[0]
    keeps = first in _PROPER or title.startswith("Remote Desktop") or not first[1:].islower()
    return title if keeps else title[:1].lower() + title[1:]


class _Teller:
    """Calls a host by its name as well, the first time."""

    def __init__(self, names: dict[str, list[str]], systems: dict[str, str]) -> None:
        self.names, self.systems = names, systems
        self._told: set[str] = set()

    def host(self, address: str) -> str:
        name = next(iter(self.names.get(address, [])), "")
        about = ", ".join(text for text in (name if len(name) <= _NAMED else name[: _NAMED - 1] + "…", self.systems.get(address, "")) if text)
        if not about or address in self._told:
            return address
        self._told.add(address)
        return f"{address} ({about})"

    def hosts(self, addresses: Collection[str]) -> str:
        if len(addresses) <= 2:
            return " and ".join(self.host(one) for one in addresses)
        return f"{len(addresses):,} hosts"

    def step(self, act: _Act) -> Step:
        act.rows.sort(key=lambda row: -severity_rank(row["severity"]))
        told = [row for row in act.rows if row["summary"] not in _SAID_BY_THE_VERB]
        titles = list(dict.fromkeys(str(row["summary"]) for row in told))
        text = self.host(act.actor) or self.hosts(act.targets)
        if act.actor and act.targets:
            text = act.form.replace("{a}", text).replace("{b}", self.hosts(act.targets))
        details = [str(row.get("details") or "") for row in act.rows]
        unanswered = all(_NO_ANSWER.search(detail) and not _DONE.search(_NO_ANSWER.sub("", detail)) for detail in details)
        times = [float(row["ts"]) for row in act.rows if row.get("ts")]
        return Step(
            text=text,
            what=tuple(_inside(title) for title in titles) + (("no answer captured",) if unanswered else ()),
            detail=re.split(r"; |,? ?\bno answer captured", str(told[0].get("details") or ""))[0] if told else "",
            severity=max((str(row["severity"]) for row in act.rows), key=severity_rank),
            attack=tuple(dict.fromkeys(str(row["attack"]).split(" ")[0] for row in act.rows)),
            hosts=tuple(dict.fromkeys(host for row in act.rows for side in _ends(row) for host in side)),
            ts=min(times, default=None), last_ts=max(times, default=None))


# ---- who is there -------------------------------------------------------------------


class _Lines:
    """What a conversation is spoken in. ``no_such``: ports whose protocol two
    hosts don't speak there, by the findings; ``spoken``: what other reports
    know of a conversation whose ports say nothing."""

    def __init__(self, ips: IpSummary, no_such: dict[frozenset[str], int], spoken: Spoken) -> None:
        self.ips, self.no_such, self.spoken = ips, no_such, spoken

    def over(self, talk: Conversation) -> str:
        """The protocol, or the server's port where none is known."""
        ends = frozenset((talk.src, talk.dst))
        port = self.no_such.get(ends)
        if port in talk.ports:
            return f"port {port}, by another protocol than its own"
        if talk.protocol not in ("TCP", "UDP") or (ends, talk.protocol) in self.spoken:
            return self.spoken.get((ends, talk.protocol), talk.protocol)
        served = self.ips.confirmed_tcp_service_ports if talk.protocol == "TCP" else self.ips.confirmed_udp_service_ports
        ports = sorted(talk.ports & {port for host in ends for port in served.get(host, ())}) or sorted(filter(is_service_port, talk.ports))
        return f"{talk.protocol}/{ports[0]}, by a protocol not known here" if ports else f"{talk.protocol}, by a protocol not known here"


def _went(talk: Conversation, over: str, teller: _Teller) -> str:
    """``771 KB from a to b over HTTPS``, or between them."""
    if talk.src == talk.dst:
        return f"{format_bytes_as_mb(talk.bytes)} within {teller.host(talk.src)} over {over}"
    most, least = max(talk.src_bytes, talk.dst_bytes), min(talk.src_bytes, talk.dst_bytes)
    source, target = (talk.src, talk.dst) if talk.src_bytes >= talk.dst_bytes else (talk.dst, talk.src)
    if most > 4 * least:
        return f"{format_bytes_as_mb(most)} from {teller.host(source)} to {teller.host(target)} over {over}"
    return f"{format_bytes_as_mb(talk.bytes)} between {teller.host(source)} and {teller.host(target)} over {over}"


def _in_a_row(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _who(ips: IpSummary, teller: _Teller) -> str:
    """The hosts that said something: by name where few of the network did."""
    ends = sorted((one for one in ips.endpoints if one.packets_sent and is_unicast_host_ip(one.ip)), key=lambda one: (-one.bytes_total, one.ip))
    inside = [one for one in ends if not is_public_ip(one.ip)]
    outside = len(ends) - len(inside)
    if not inside:
        return f"Hosts: {some([one.ip for one in ends], 4)}, all with public addresses." if ends else ""
    everything = sum(one.bytes_total for one in inside) or 1
    busy = [one for one in inside if one.bytes_total >= 0.01 * everything]
    public = [plural(outside, "public one")] if outside else []
    if len(busy) > _FEW:
        return f"Hosts: {len(inside):,} of the network, the busiest {teller.host(inside[0].ip)}" + (f", and {public[0]}." if public else ".")
    rest = len(inside) - len(busy)
    others = [f"{plural(rest, 'other')} of the network that hardly {'speaks' if rest == 1 else 'speak'}"] if rest else []
    return f"Hosts: {_in_a_row([teller.host(one.ip) for one in busy] + others + public)}."


def _plant(plant: dict[str, int], ips: IpSummary, protocols: ProtocolSummary) -> str:
    """Who speaks which protocol of the plant with which devices."""
    said = []
    outer = {name: count for name, count in plant.items() if _CARRIED_BY.get(name) not in plant}
    for name, count in list(outer.items())[:_FEW]:
        carried = [inner for inner in plant if _CARRIED_BY.get(inner) == name]
        pairs = set()
        for talk in protocols.conversations:
            if _same_protocol(name, talk.protocol) and is_unicast_host_ip(talk.src) and is_unicast_host_ip(talk.dst):
                serves = [bool(talk.ports & {*ips.confirmed_tcp_service_ports.get(host, ()), *ips.confirmed_udp_service_ports.get(host, ())})
                          for host in (talk.src, talk.dst)]
                pairs.add((talk.dst, talk.src) if serves[0] and not serves[1] else (talk.src, talk.dst))
        clients, devices = {client for client, _device in pairs}, {device for _client, device in pairs}
        who = "" if not pairs else " with ".join(next(iter(hosts)) if len(hosts) == 1 else f"{len(hosts):,} {word}" for hosts, word in (
            (clients, "hosts"), (devices, "devices")))
        about = ", ".join(text for text in (who, plural(count, "packet")) if text)
        said.append(f"{name}{f' with {_in_a_row(carried)}' if carried else ''} ({about})")
    return "Of the plant: " + "; ".join(said) + (f"; {plural(len(outer) - _FEW, 'more protocol')}" if len(outer) > _FEW else "") + "."


def _same_protocol(name: str, spoken: str) -> bool:
    """Whether --protocols' name for a talk is that of an OT report: "S7" and
    "S7/MMS/ICCP", "Modbus" and "Modbus/TCP"."""
    name = _ALSO_CALLED.get(name, name)
    return name.lower() in re.split(r"[/ ]", spoken.lower()) or spoken.lower().startswith(name.lower()) or name.lower().startswith(spoken.lower())


def _setting(
    ips: IpSummary, protocols: ProtocolSummary, plant: dict[str, int], rows: list[dict[str, Any]], quiet: bool, teller: _Teller, spoken: Spoken,
) -> list[str]:
    who = _who(ips, teller)
    if not who:
        names = [name for name, _count in protocols.port_protocols or protocols.ethertype_protocols]
        return [f"No host with an IP address{f'; it holds {some(names, 4)}' if names else ''}."]
    lines = [who]
    talks = sorted((talk for talk in protocols.conversations if is_unicast_host_ip(talk.src) and is_unicast_host_ip(talk.dst)),
                   key=lambda talk: (-talk.bytes, talk.src, talk.dst, talk.protocol))
    ways = _Lines(ips, {frozenset((one, other)): int(found[1]) for row in rows if (found := _NOT_THAT.match(str(row["summary"])))
                        for senders, receivers in [_ends(row)] for one in senders for other in receivers}, spoken)
    total = sum(talk.bytes for talk in talks)
    if talks:
        part = "Most of the data" if talks[0].bytes >= total / 2 else "The largest part of the data"
        lines.append(f"{part}: {_went(talks[0], ways.over(talks[0]), teller)}.")
    if plant:
        lines.append(_plant(plant, ips, protocols))
    if quiet:
        # What a reader looks at next where no report has a finding: the traffic with somebody less known.
        unknown = next((talk for talk in talks for host in (talk.src, talk.dst)
                        if is_public_ip(host) and _is_strange(ips.ip_hostnames.get(host, []))), None)
        if unknown is not None and unknown is not talks[0] and unknown.bytes >= _WORTH_NAMING * total:
            lines.append(f"Beyond the big vendors the largest part: {_went(unknown, ways.over(unknown), teller)}.")
    return lines


def _is_strange(names: list[str]) -> bool:
    return bool(names) and not any(is_vendor_domain(name) or is_cdn_domain(name) for name in names)


# ---- what it comes to -----------------------------------------------------------------


def _looks(host: CompromisedHost, many: bool) -> str:
    """What a host looks like, by the roles that --compromised gives it and
    how grave the findings are."""
    attacked, infected, attacks = (role in host.roles for role in (ATTACKED, INFECTED, ATTACKER))
    if severity_rank(host.severity) >= _HIGH:
        looks = "look" if many else "looks"
        said = [f"{'were' if many else 'was'} attacked"] * attacked + [f"{looks} infected"] * infected
        if attacks:
            said.append(f"{'go' if many else 'goes'} after others" if said else f"{looks} like {'attackers' if many else 'the attacker'}")
    else:
        said = ["may have been attacked"] * attacked + ["infected" if attacked else "may be infected"] * infected
        if attacks:
            said.append("go after others" if said else f"may be {'attackers' if many else 'the attacker'}")
    return _in_a_row(said)


def _share(part: int, total: int) -> str:
    """Whole percents, but never all where something is left."""
    return "all" if part >= total else f"{min(99, round(100 * part / total))}%"


def _ending(
    rows: list[dict[str, Any]], names: dict[str, str], controllers: Iterable[str], protocols: ProtocolSummary, unread: dict[str, tuple[int, int]],
) -> list[str]:
    listed, single = judged_hosts(rows, names, controllers)
    acts = [row for row in rows if _is_act(row)]
    lines = []
    alike: dict[str, list[CompromisedHost]] = {}
    for host in listed:
        alike.setdefault(_looks(host, False), []).append(host)
    for hosts in alike.values():
        lines.append(f"{some([host.ip for host in hosts], 6)} {_looks(hosts[0], len(hosts) > 1)}.")
    if any(row["summary"] in DOER_UNKNOWN for row in acts):
        lines.append("Who stood in between doesn't show: the forged packets carry the addresses of others.")
    engineers = sorted({
        host for row in acts if (known := technique(str(row["attack"]).split(" ")[0])) and known.framework == "ics" and known.id not in OPENINGS
        for host in _ends(row)[0]} - {host.ip for host in listed})
    if engineers:
        lines.append(f"An engineer does the same to devices; whether {some(engineers, 3)} {'is' if len(engineers) == 1 else 'are'} an engineer's "
                     "doesn't show.")
    if single and not listed:
        against = some([host.ip for host in single], 4)
        lines.append(f"Only one finding of medium severity speaks against {against if len(single) == 1 else f'each of {against}'}.")
    elif not acts:
        lines.append("No finding shows an attack, which doesn't prove that there was none.")
    rest = Counter(_inside(str(row["summary"])) for row in rows if severity_rank(row.get("severity")) >= _MEDIUM and not _is_act(row))
    if rest:
        shown = [title for title, _n in rest.most_common(_FEW)]
        lines.append(f"Worth a look{' as well' if acts else ''}: {'; '.join(shown)}{f' +{len(rest) - _FEW}' if len(rest) > _FEW else ''}.")
    sizes: Counter[str] = Counter()
    for talk in protocols.conversations:
        sizes[talk.protocol] += talk.bytes
    total, sealed = sum(sizes.values()), sum(size for name, size in sizes.items() if name in _SEALED)
    closed = [f"{_share(sealed, total)} of the data ({some([name for name, _size in sizes.most_common() if name in _SEALED], 3)})"] if (
        total and sealed >= _MUCH_SEALED * total) else []
    closed += [f"{_share(part, whole)} of the {what}" for what, (part, whole) in unread.items() if whole and part >= _MUCH_SEALED * whole]
    if closed:
        lines.append(f"Encrypted: {' and '.join(closed)}. Only who, when and how much can be seen of it.")
    return lines


def tell(
    rows: list[dict[str, Any]], controllers: Iterable[str], plant: dict[str, int], ips: IpSummary, protocols: ProtocolSummary,
    unread: dict[str, tuple[int, int]], spoken: Optional[Spoken] = None,
) -> Story:
    """The story of a capture. ``rows`` are the findings of --threats, ``plant``
    has the packets of its OT protocols, ``unread`` how many messages of a kind
    are sealed, and of how many; for ``spoken`` see :class:`_Lines`."""
    teller = _Teller(ips.ip_hostnames, {host: system for host, system in ips.ip_os.items() if not is_public_ip(host)})
    acts = _acts(rows)
    setting = _setting(ips, protocols, plant, rows, not acts, teller, spoken or {})
    steps = [teller.step(act) for act in acts]
    names = {ip: found[0] for ip, found in ips.ip_hostnames.items() if found}
    return Story(tuple(setting), tuple(steps), tuple(_ending(rows, names, controllers, protocols, unread)))
