"""NTLM: who logged on to which server with it, inside which protocol, and
whether the server let him in; what the servers say about themselves; and what
proves an attack: a logon passed on to another server, a server that hands out
the same challenge each time, computers made to log on.

What an NTLM logon gives away to those who listen is told by :mod:`.creds`."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .logon_tokens import Logon, analyze_logon_tokens
from .logon_tries import Try, guessing_findings
from .ntlm_wire import NOT_THE_ACCOUNT
from .pcap_cache import PcapMeta
from .utils import format_duration, ip_object, is_unicast_host_ip, memoize_analysis, plural, some

# What Metasploit's and Responder's servers hand out unless told otherwise.
_TOOLS_CHALLENGE = bytes.fromhex("1122334455667788")
_RETURNS_WITHIN = 30.0  # seconds from a client's logon until the server logs on to him
_THEIR_OWN = {"SMB": "SMB", "LDAP": "LDAP"}  # carriers whose reports tell of refused logons themselves


@dataclass
class NtlmLogon:
    account: str  # "" for an anonymous one
    client: str
    server: str
    port: int
    carrier: str
    workstation: str  # as the client calls itself
    scheme: str  # "NTLMv2", "NTLMv1" ...
    system: str  # the client's Windows, by its own words
    accepted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class NtlmServer:
    """What a server says about itself in its challenge, before any logon."""

    address: str
    name: str
    domain: str  # "" when it belongs to none
    system: str
    carriers: Counter[str] = field(default_factory=Counter)
    challenge_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class NtlmHandshake:
    """One logon, or one that got no further than the challenge."""

    packet: int
    ts: Optional[float]
    client: str
    client_port: int
    server: str
    port: int
    carrier: str
    account: str
    workstation: str
    scheme: str
    meant_for: str  # the service that the client believes to talk to
    outcome: str


@dataclass
class NtlmAnalysis:
    path: Path
    total_packets: int = 0
    message_counts: Counter[str] = field(default_factory=Counter)
    logons: List[NtlmLogon] = field(default_factory=list)
    servers: List[NtlmServer] = field(default_factory=list)
    handshakes: List[NtlmHandshake] = field(default_factory=list)
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _span(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


def _finding(severity: str, title: str, src: str, dst: str, first: Logon, details: str, attack: str, evidence: Iterable[str]) -> Dict[str, object]:
    return {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": first.ts, "packet": first.packet,
            "attack": attack, "evidence": list(evidence)}


def _outcome(logon: Logon) -> str:
    if logon.proof is None:
        return "asked for the challenge only"
    if logon.accepted is None:
        return f"no answer captured{f' ({logon.reason})' if logon.reason else ''}"
    return "let in" if logon.accepted else f"refused: {logon.reason}"


def _who(logon: Logon) -> str:
    return (logon.proof.account or "an anonymous logon") if logon.proof else "a logon"


def _relayed(logons: List[Logon]) -> Iterable[Dict[str, object]]:
    """A challenge is made up anew for each logon. The same one on two
    connections, of which one ends where the other begins: the host in the
    middle passes on the logon of its client to another server."""
    by_challenge: Dict[bytes, List[Logon]] = defaultdict(list)
    for logon in logons:
        if logon.challenge is not None:
            by_challenge[logon.challenge.challenge].append(logon)
    told = set()
    for legs in by_challenge.values():
        for inward in legs:
            onward = next((leg for leg in legs if leg is not inward and leg.client == inward.server and leg.server != inward.client), None)
            if onward is None or inward.by_proxy and inward.carrier == onward.carrier == "HTTP":  # the client asked for that
                continue
            told.add((onward.client, onward.server))
            named = inward if inward.proof else onward
            way = f"{inward.carrier} to {onward.carrier}" if inward.carrier != onward.carrier else inward.carrier
            # As a proxy or a load balancer does.
            passing = inward.carrier == onward.carrier and inward.port == onward.port and inward.carrier != "SMB"
            severity = "warning" if passing else "critical" if onward.accepted else "high"
            text = f"{_who(named)} of {inward.client} ({way}): {inward.server} handed it the challenge of {onward.server}" + (
                ", which let it in" if onward.accepted else f", which refused it: {onward.reason}" if onward.accepted is False else "")
            yield _finding(severity, "NTLM logon passed on to another server", onward.client, onward.server, onward,
                           text + ("; a proxy does this, too" if passing else ""), "T1557.001",
                           [f"{leg.client}:{leg.client_port} -> {leg.server}:{leg.port}, packet {leg.packet:,}" for leg in (inward, onward)])
    for logon in logons:
        # The client writes into its answer whom it believes to talk to, and nobody can change that on the way.
        host = logon.proof.meant_for.partition("/")[2].partition(":")[0] if logon.proof else ""
        if host and host == logon.client != logon.server and is_unicast_host_ip(host) and (logon.client, logon.server) not in told:
            told.add((logon.client, logon.server))
            yield _finding("critical" if logon.accepted else "high", "NTLM logon passed on to another server", logon.client, logon.server, logon,
                           f"{_who(logon)}: the answer was made for {logon.proof.meant_for if logon.proof else ''}, the host that sends it"
                           + ("; accepted" if logon.accepted else ""), "T1557.001", [f"packet {logon.packet:,}"])


def _same_challenge(logons: List[Logon]) -> Iterable[Dict[str, object]]:
    by_server: Dict[Tuple[str, bytes], List[Logon]] = defaultdict(list)
    for logon in logons:
        if logon.challenge is not None:
            by_server[(logon.server, logon.challenge.challenge)].append(logon)
    for (server, challenge), found in by_server.items():
        # One logon captured before and after an address translation has the same answer on both sides.
        answers = {(logon.proof.nt_response, logon.proof.lm_response) for logon in found if logon.proof and not logon.proof.anonymous}
        links = {logon.ends for logon in found}
        if challenge != _TOOLS_CHALLENGE and (len(links) < 2 or len(answers) < 2):
            continue
        clients = Counter(logon.client for logon in found)
        accounts = list(dict.fromkeys(logon.proof.account for logon in found if logon.proof and logon.proof.account))
        text = f"the same for {plural(len(links), 'connection')}, while servers make up a new one each time"
        if challenge == _TOOLS_CHALLENGE:
            text = "the one that the tools Responder and Metasploit use"
        item = _finding("high", "Server collects NTLM logons", server, next(iter(clients)), found[0],
                        (f"{some(accounts, 3)} answered its challenge; it is " if accounts else "its challenge is ") + text, "T1557.001",
                        [f"{logon.client}:{logon.client_port} as {_who(logon)}, packet {logon.packet:,}" for logon in found[:12]])
        if len(clients) > 1:
            item["top_destinations"] = clients.most_common(5)
        yield item


def _made_to_log_on(logons: List[Logon]) -> Iterable[Dict[str, object]]:
    """A server that logs on, with its computer's account, to the host that
    logged on to it just before: calls of RPC make it do so, and the logon
    can be passed on. Print servers do it to tell their clients of changes."""
    calls: Dict[Tuple[str, str], List[float]] = defaultdict(list)
    done = set()
    for logon in sorted(logons, key=lambda logon: logon.ts or 0.0):
        if logon.ts is None or logon.carrier not in ("SMB", "RPC", "HTTP") or not (logon.proof or logon.ticket):
            continue
        account = logon.proof.user if logon.proof else ""
        before = [ts for ts in calls.get((logon.server, logon.client), ()) if 0 <= logon.ts - ts <= _RETURNS_WITHIN]
        if account.endswith("$") and before and (logon.client, logon.server) not in done:
            done.add((logon.client, logon.server))
            yield _finding("warning", "Computer logs on to its caller", logon.server, logon.client, logon,
                           f"{_who(logon)} by {logon.carrier}, {format_duration(logon.ts - before[-1])} after {logon.server} had logged on to "
                           f"{logon.client}: as after PetitPotam or the printer bug, but print servers do so, too", "T1187",
                           [f"packet {logon.packet:,}"])
        calls[(logon.client, logon.server)].append(logon.ts)


def _given_away(logons: List[Logon]) -> List[Dict[str, object]]:
    """What ``--creds`` makes of the logons, told here under its name; not
    that any of them can be guessed offline."""
    from .cred_sources import ntlm_hit
    from .creds import judged_elsewhere

    told = judged_elsewhere(ntlm_hit(logon) for logon in logons if logon.proof is not None and logon.proof.user)
    return [item for item in told if item["severity"] != "low" and "guess" not in str(item["summary"])]


def _guessed(logons: List[Logon]) -> List[Dict[str, object]]:
    tries: Dict[str, List[Try]] = defaultdict(list)
    written: Dict[str, str] = {}  # account in small letters -> as it was written first
    for logon in logons:
        if logon.proof is not None and logon.proof.account:
            own, account = _THEIR_OWN.get(logon.carrier, ""), written.setdefault(logon.proof.account.lower(), logon.proof.account)
            if logon.accepted is not None and logon.reason not in NOT_THE_ACCOUNT:
                tries[own].append(Try(logon.client, logon.server, logon.accepted, account, None, logon.packet, logon.ts))
    out = []
    for owner, listed in tries.items():
        for item in guessing_findings(owner or "NTLM", listed):
            text, found, won = str(item["details"]).partition("; let in as ")
            out.append({**item, "details": f"let in as {won}; {text}" if found else text, **({"from": owner} if owner else {})})
    return out


@memoize_analysis
def analyze_ntlm(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> NtlmAnalysis:
    reading = analyze_logon_tokens(path, show_status=show_status, packets=packets, meta=meta)
    offers, challenges, answers, old = reading.message_counts
    summary = NtlmAnalysis(path, reading.total_packets, errors=list(reading.errors))
    summary.message_counts.update({name: count for name, count in (
        ("negotiate", offers), ("challenge", challenges), ("authenticate", answers), ("answer in old SMB, without NTLMSSP", old)) if count})
    own = [logon for logon in reading.logons if logon.ticket is None]
    rows: Dict[tuple, NtlmLogon] = {}
    servers: Dict[tuple, NtlmServer] = {}
    counted: Set[tuple] = set()
    for logon in own:
        proof, challenge = logon.proof, logon.challenge
        _span(summary, logon.ts)
        who = (proof.account or "(anonymous)", proof.workstation, proof.scheme, proof.meant_for) if proof else ("", "", "", "")
        summary.handshakes.append(NtlmHandshake(logon.packet, logon.ts, *logon.ends, logon.carrier, *who, _outcome(logon)))
        if proof is not None:
            system = str(proof.version) if proof.version else ""
            ends = (logon.client, logon.server, logon.port, logon.carrier)
            row = rows.setdefault((proof.account.lower(), *ends, proof.workstation.lower(), proof.scheme),
                                  NtlmLogon(proof.account, *ends, proof.workstation, proof.scheme, system))
            _span(row, logon.ts)
            if logon.accepted:
                row.accepted_count += 1
            elif logon.accepted is None:
                row.unanswered_count += 1
            else:
                row.refused_count += 1
                row.reasons[logon.reason] += 1
        if challenge is not None:
            said = (challenge.server_name, challenge.server_domain, str(challenge.version) if challenge.version else "")
            server = servers.setdefault((logon.server, *said), NtlmServer(logon.server, *said))
            if (logon.ends, challenge.challenge) not in counted:  # old SMB has one for all logons of a connection
                counted.add((logon.ends, challenge.challenge))
                server.challenge_count += 1
            server.carriers[logon.carrier] += 1
            _span(server, logon.ts)
    summary.logons = sorted(rows.values(), key=lambda row: (
        not row.account, row.account.endswith("$"), -(row.accepted_count + row.refused_count), row.first_seen or 0.0))
    summary.servers = sorted(servers.values(), key=lambda row: (-row.challenge_count, ip_object(row.address) is None, row.address))
    summary.detections = [*_relayed(own), *_same_challenge(own), *_guessed(own), *_made_to_log_on(reading.logons), *_given_away(own)]
    return summary
