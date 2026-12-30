"""What one host did and what was done to it, in time order: its address, the
connections it opened and took, what it looked up and asked for, the files and
command lines that came and went, its logons, what was asked of and done to
devices -- with the findings of every report that name the host.

Each event is told by the analysis that also makes its own report, so the
timeline and that report agree."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from .coloring import severity_rank
from .command_lines import analyze_command_lines
from .creds import analyze_creds, logins_of
from .dhcp import analyze_dhcp
from .dnsqueries import analyze_dns_queries
from .email import analyze_email
from .file_types import EXECUTABLE_FILE_TYPES
from .files import analyze_files
from .findings import SEVERITIES, host_of
from .ftp import analyze_ftp
from .host_context import peer_name_map
from .icmp import analyze_icmp
from .ips import analyze_ips
from .kerberos import analyze_kerberos
from .ldap import analyze_ldap
from .pcap_cache import PcapMeta, iter_packets
from .progress import run_with_busy_status
from .rdp import analyze_rdp
from .rpc import analyze_rpc
from .remote_access import analyze_remote_access
from .services import port_name
from .smb import analyze_smb
from .snmp import analyze_snmp
from .ssh import analyze_ssh
from .tcp import analyze_tcp
from .telnet import analyze_telnet
from .threats import Source, analyze_threats, hosts_of, sources
from .tls import analyze_tls
from .transport import Exchange, exchanges, searchers
from .udp import analyze_udp
from .utils import (
    call_with_packet_view,
    extract_packet_endpoints,
    fan_out,
    format_bytes_as_mb,
    format_duration,
    gateway_macs,
    is_public_ip,
    is_unicast_host_ip,
    memoize_analysis,
    packet_length,
    plural,
    safe_float,
    some,
    time_of,
)
from .vendor_hosts import is_cdn_domain, is_vendor_domain
from .voip import analyze_voip
from .webrequests import analyze_webrequests
from .winrm import analyze_winrm, shortened
from .wmi import analyze_wmi

_FOLD = 8  # more ports of one peer, or peers on one port, that went the same way are one event
_BARS = 100_000  # spans of time counted before they are made twice as long
_NAMES_TOLD_ELSEWHERE = {53, 67, 68, 546, 547, 5353, 5355}  # UDP: the lookups and leases tell these
_CHATTER = {123, 137, 138, 1900, 3702}  # UDP: clocks, and Windows and UPnP looking for each other
_PIPES = re.compile(r"\\(IPC\$)$", re.IGNORECASE)
_PARTS_OF_A_PAGE = (".css", ".js", ".png", ".gif", ".jpg", ".jpeg", ".ico", ".svg", ".webp", ".woff", ".woff2", ".ttf")

EVENT_CATEGORIES = ("Commands", "Connection", "Credentials", "DHCP", "DNS", "File Transfer", "HTTP", "ICMP", "Remote access", "SMB")
# Names that the option -categories took before, and what they are now.
_FORMER = {
    "ms domain": ("Kerberos", "LDAP", "NTLM", "RPC"), "recon": ("Scan",), "remote in": ("Remote access",), "mdns": ("DNS",), "wmic": ("WMI",),
    "enip": ("EtherNet/IP", "CIP"), "synchrophasor": ("C37.118",), "mqtt-tls": ("MQTT",), "umas": ("Modicon UMAS",),
}


def timeline_categories() -> tuple[str, ...]:
    """What ``-categories`` takes: the kinds of events, and the reports whose
    findings and requests stand on a timeline."""
    return tuple(sorted({*EVENT_CATEGORIES, *(source.name for source in sources())}, key=str.casefold))


def categories_named(word: str) -> tuple[str, ...]:
    """The categories that a word of the user's means: a name, a word of one
    ("SRTP" of "GE SRTP"), or a name of older versions."""
    word = " ".join(word.casefold().split())
    names = timeline_categories()
    whole = tuple(name for name in names if name.casefold() == word)
    return whole or tuple(name for name in _FORMER.get(word, ()) if name in names) or tuple(
        name for name in names if word and word in re.split(r"[\s/-]+", name.casefold()))


@dataclass(frozen=True)
class TimelineEvent:
    ts: Optional[float]
    category: str
    what: str  # "File received"
    peer: str = ""  # with the port of its service, where the host went there
    inbound: bool = False  # the peer did it, or it came from there
    detail: str = ""
    count: int = 1
    last: Optional[float] = None  # when there are several
    packet: int = 0
    weight: int = 3  # 0 says most
    finding: str = ""  # the grade of a HIGH or CRITICAL finding that names this host and the peer


@dataclass(frozen=True)
class TimelineSummary:
    path: Path
    target_ip: str
    total_packets: int = 0  # from or to the host
    total_bytes: int = 0
    events: list[TimelineEvent] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)  # that name the host, in time order
    peers: Counter[str] = field(default_factory=Counter)  # packets
    peer_names: dict[str, list[str]] = field(default_factory=dict)
    names: list[str] = field(default_factory=list)
    macs: list[str] = field(default_factory=list)
    activity: Counter[int] = field(default_factory=Counter)  # packets by span of time
    span: float = 1.0  # seconds
    bins: int = 24
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    kinds: str = ""  # the categories chosen: "only DNS", "without DNS"

    @property
    def category_counts(self) -> Counter[str]:
        return Counter(event.category for event in self.events)

    @property
    def duration(self) -> Optional[float]:
        return None if self.first_seen is None or self.last_seen is None else self.last_seen - self.first_seen


def _add(counter: Counter[int], span: float, ts: float) -> tuple[Counter[int], float]:
    counter[int(ts // span)] += 1
    if len(counter) <= _BARS:
        return counter, span
    wider: Counter[int] = Counter()
    for number, packets in counter.items():
        wider[number // 2] += packets
    return wider, span * 2


def _spans(first: Optional[float], last: Optional[float]) -> Optional[float]:
    return last if first is not None and last is not None and last > first else None


def _amount(sent: int, received: int) -> str:
    return ", ".join(text for text in (f"{format_bytes_as_mb(sent)} sent" if sent else "", f"{format_bytes_as_mb(received)} received" if received else "") if text)


# ---- what the analyses tell ----


def _leases(summary: Any, host: str) -> Iterator[TimelineEvent]:
    for row in summary.clients:
        if host not in (row.client_ip, row.server):
            continue
        serves = row.server == host
        for_whom = f"{row.client_ip or row.wanted}" + (f", {row.hostname}" if row.hostname else "") + (
            f", for {format_duration(row.lease_seconds)}" if row.lease_seconds else "")
        what = "Address assigned" if row.result == "leased" else "Address asked for" if not row.result else f"Address request: {row.result}"
        yield TimelineEvent(row.first_seen, "DHCP", what, (row.client_ip or row.client_mac) if serves else row.server, not serves, for_whom,
                            weight=4 if serves else 1)


def _services(summary: Any, tcp: bool, host: str) -> dict[tuple[bool, str, int], list[Exchange]]:
    """The host's exchanges by direction, peer and port of the service."""
    groups: dict[tuple[bool, str, int], list[Exchange]] = defaultdict(list)
    for item in exchanges(summary.conversations, searchers(summary.detections)):
        if host in (item.client, item.server) and (tcp or item.server_port not in _NAMES_TOLD_ELSEWHERE):
            inbound = item.client != host
            groups[inbound, item.client if inbound else item.server, item.server_port].append(item)
    return groups


def _went(group: list[Exchange], tcp: bool) -> str:
    outcomes = {item.outcome for item in group}
    if not tcp:
        return "Datagrams exchanged" if any(item.sent and item.received for item in group) else "Datagrams sent"
    if outcomes & {"answered", "open before"}:
        return "Connected"
    return "Connection refused" if "refused" in outcomes else "Connection without answer" if "silent" in outcomes else "Connection, one side captured"


def _connections(summary: Any, tcp: bool, host: str, remote: dict[tuple[str, str, int], str]) -> Iterator[TimelineEvent]:
    rows: list[tuple[str, bool, str, int, list[Exchange]]] = [
        (_went(group, tcp), inbound, peer, port, group) for (inbound, peer, port), group in _services(summary, tcp, host).items()]
    by_peer = Counter((what, inbound, peer) for what, inbound, peer, _port, _group in rows)
    by_port = Counter((what, inbound, port) for what, inbound, _peer, port, _group in rows)
    folded: dict[tuple, list[tuple[str, int, list[Exchange]]]] = defaultdict(list)
    for what, inbound, peer, port, group in rows:
        ports, peers = by_peer[what, inbound, peer] > _FOLD, by_port[what, inbound, port] > _FOLD
        # Many ports of one peer, then many peers on one port; a server's own clients and a client's own servers stay apart.
        key = (what, inbound, peer, -1) if ports else (what, inbound, "", port) if peers and what not in ("Connected", "Datagrams exchanged") else (what, inbound, peer, port)
        folded[key].append((peer, port, group))
    for (what, inbound, peer, port), members in folded.items():
        items = [item for _peer, _port, group in members for item in group]
        times = [item.first_seen for item in items if item.first_seen is not None]
        first, last = min(times, default=None), max((item.last_seen for item in items if item.last_seen is not None), default=None)
        sent, received = sum(item.sent for item in items), sum(item.received for item in items)
        names = [port_name(number, tcp) or f"{'TCP' if tcp else 'UDP'}/{number}" for number in sorted({number for _peer, number, _group in members})]
        label = some(names, 3)
        if not peer:
            hosts = sorted({member for member, _port, _group in members})
            shown, label = plural(len(hosts), "host"), f"{label}: {some(hosts, 2)}"
        else:
            shown = f"{peer}:{port}" if port >= 0 and not inbound else peer
        session = remote.get((peer, host, port) if inbound else (host, peer, port), "") if tcp else ""
        public, group_address = is_public_ip(peer), bool(peer) and not is_unicast_host_ip(peer)
        weight = 1 if session and what == "Connected" else 5 if group_address or not tcp and port in _CHATTER else 3 if public else 4
        yield TimelineEvent(
            first, "Remote access" if session else "Connection", "Remote session" if session and what == "Connected" else what, shown, inbound,
            ", ".join(text for text in ((f"port {port}, " if inbound and port >= 0 and not label.endswith(f"/{port}") else "") + (session or label),
                                        _amount(received, sent) if inbound else _amount(sent, received)) if text),
            len(items), _spans(first, last), weight=weight)


def _lookups(summary: Any, host: str) -> Iterator[TimelineEvent]:
    """Each name the host looked up, once; those of others that it answered, once for each client."""
    names: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    served: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in summary.queries:
        if row["client"] == host:
            names[row["name"], row["server"]].append(row)
        elif row["server"] == host and is_unicast_host_ip(str(row["client"])):
            served[row["client"]].append(row)
    for (name, server), rows in names.items():
        answers = list(dict.fromkeys(str(answer) for row in rows for answer in row.get("answers") or ()))
        failed = next((str(row["rcode"]) for row in rows if row.get("rcode") and str(row["rcode"]).upper() not in ("NOERROR", "0")), "")
        times = [row["ts"] for row in rows if row["ts"] is not None]
        yield TimelineEvent(min(times, default=None), "DNS", "Name looked up", str(server), False,
                            f"{name}: " + (some(answers, 2) or failed or "no answer"), len(rows), _spans(min(times, default=None), max(times, default=None)),
                            int(rows[0].get("packet") or 0), 5)
    for client, rows in served.items():
        times = [row["ts"] for row in rows if row["ts"] is not None]
        yield TimelineEvent(min(times, default=None), "DNS", "Lookups answered", client, True,
                            f"{plural(len({row['name'] for row in rows}), 'name')}", len(rows), _spans(min(times, default=None), max(times, default=None)),
                            int(rows[0].get("packet") or 0), 5)


def _requests(summary: Any, host: str, files: Any = None) -> Iterator[TimelineEvent]:
    """HTTP requests; the ones for the same page with the same answer are one.
    Where the file that came back is an event of its own, it says more."""
    told = {(row.src_ip, row.dst_ip, row.filename) for row in getattr(files, "artifacts", None) or []}
    groups: dict[tuple, list[Any]] = defaultdict(list)
    for row in summary.requests:
        if host in (row.src_ip, row.dst_ip):
            page, mark, _query = row.uri.partition("?")
            groups[row.src_ip != host, row.dst_ip if row.src_ip == host else row.src_ip, row.host, row.method, page + ("?…" if mark else ""),
                   row.response_code].append(row)
    for (inbound, peer, name, method, page, code), rows in groups.items():
        times = [row.ts for row in rows if row.ts is not None]
        where = page if page.lower().startswith(("http://", "https://")) else f"{name}{page}" if name and method != "CONNECT" else page
        ends = (host, peer) if inbound else (peer, host)
        yield TimelineEvent(min(times, default=None), "HTTP", "Web request", peer, inbound, f"{method} {where} -> {code or 'no answer captured'}", len(rows),
                            _spans(min(times, default=None), max(times, default=None)), min(row.packet_number for row in rows),
                            4 if (*ends, page.rstrip("?…").rpartition("/")[2]) in told or page.lower().rstrip("?…").endswith(_PARTS_OF_A_PAGE)
                            or name.startswith(("ocsp.", "crl.")) else 2)


def _transfers(summary: Any, host: str) -> Iterator[TimelineEvent]:
    groups: dict[tuple, list[Any]] = defaultdict(list)
    for row in summary.artifacts:
        if host in (row.src_ip, row.dst_ip):
            groups[row.dst_ip == host, row.src_ip if row.dst_ip == host else row.dst_ip, row.filename, row.file_type, row.protocol].append(row)
    for (inbound, peer, name, kind, protocol), rows in groups.items():
        times = [row.ts for row in rows if row.ts is not None]
        sizes = sorted({row.size_bytes for row in rows if row.size_bytes is not None})
        size = "" if not sizes else format_bytes_as_mb(sizes[0]) + (f" to {format_bytes_as_mb(sizes[-1])}" if len(sizes) > 1 else "")
        runs = kind in EXECUTABLE_FILE_TYPES or "script" in kind.lower()
        yield TimelineEvent(min(times, default=None), "File Transfer", "File received" if inbound else "File sent", peer, inbound,
                            ", ".join(text for text in (name, "" if kind in ("BINARY", "UNKNOWN") else kind, size, protocol) if text), len(rows),
                            _spans(min(times, default=None), max(times, default=None)), min(row.packet_index for row in rows), 0 if runs else 2)


def _sessions(host: str, access: Any, ssh: Any, rdp: Any, winrm: Any) -> dict[tuple[str, str, int], str]:
    """Remote sessions from or into the host, by client, server and port: over
    what, and how their logons went where the report on it can tell."""
    found = {(row.client_ip, row.server_ip, row.port): row.proto for row in getattr(access, "sessions", None) or [] if host in (row.client_ip, row.server_ip)}
    logons: dict[tuple[str, str, int], tuple[str, Counter[str]]] = {}
    for protocol, rows in (("SSH", getattr(ssh, "connections", None)), ("RDP", getattr(rdp, "connections", None))):
        for row in rows or []:
            if host in (row.client, row.server):
                told = logons.setdefault((row.client, row.server, row.server_port), (protocol, Counter()))[1]
                account = f" as {row.account}" if getattr(row, "account", "") else ""
                if row.logon.startswith("accepted"):
                    told[f"logon accepted{row.logon.removeprefix('accepted').replace(',', '')}{account}"] += 1
                if refused := getattr(row, "refused_count", 0) or row.logon == "refused":
                    told[f"logon refused{account}"] += int(refused)
    for row in getattr(winrm, "sessions", None) or []:
        if host in (row.client, row.server):
            told = logons.setdefault((row.client, row.server, row.port), ("WinRM", Counter()))[1]
            account = f" as {row.account}" if row.account else ""
            told[f"logon accepted{account}"] += row.accepted_count
            told[f"logon refused{account}"] += row.refused_count
    for key, (protocol, told) in logons.items():
        found[key] = ", ".join([protocol, *(text if count == 1 else f"{text} ({count:,} times)" for text, count in told.items() if count)])
    return found


def _logon(accepted: object, refused: object) -> str:
    return "Logon accepted" if accepted else "Logon refused" if refused else "Logon"


def _tickets(summary: Any, host: str, told: set[tuple[str, str]]) -> Iterator[TimelineEvent]:
    """Logons at a domain controller that --creds doesn't tell, and where
    tickets were used, by account and protocol."""
    for row in summary.logons:
        if host in (row.client, row.kdc) and (row.client, row.account.casefold()) not in told:
            inbound = row.client != host
            why = f": {some(row.reasons, 1)}" if row.reasons and not row.granted_count else ""
            yield TimelineEvent(row.first_seen, "Kerberos", _logon(row.granted_count, row.refused_count), row.client if inbound else row.kdc, inbound,
                                f"Kerberos, {row.account}{why}", max(1, row.granted_count or row.refused_count),
                                _spans(row.first_seen, row.last_seen), weight=4 if row.account.partition("@")[0].endswith("$") else 1)
    groups: dict[tuple[bool, str, str, str], list[Any]] = defaultdict(list)
    for row in summary.uses:
        if row.account and host in (row.client, row.server):
            inbound = row.client != host
            groups[inbound, row.client if inbound else row.server, row.account, row.carrier].append(row)
    for (inbound, peer, account, carrier), rows in groups.items():
        times = [ts for row in rows for ts in (row.first_seen, row.last_seen) if ts is not None]
        accepted, refused = sum(row.accepted_count for row in rows), sum(row.refused_count for row in rows)
        yield TimelineEvent(min(times, default=None), "Kerberos", "Ticket refused" if refused and not accepted else "Ticket used", peer, inbound,
                            f"{carrier}, {account}", max(1, accepted or refused),
                            _spans(min(times, default=None), max(times, default=None)), weight=5 if account.partition("@")[0].endswith("$") else 3)


def _deeds(summary: Any, host: str, category: str, rows: Callable[[Any], Iterable[tuple]]) -> Iterator[TimelineEvent]:
    """What somebody did to a server, or had it do: (time, packet, client,
    server, what, detail, outcome) of each; the same thing done again is one."""
    groups: dict[tuple, list[tuple[Optional[float], int]]] = defaultdict(list)
    for ts, packet, client, server, what, detail, outcome in rows(summary):
        if host in (client, server):
            inbound = client != host
            groups[inbound, client if inbound else server, what, "; ".join(text for text in (detail, outcome) if text)].append((ts, packet))
    for (inbound, peer, what, detail), times in groups.items():
        known = [ts for ts, _packet in times if ts is not None]
        yield TimelineEvent(min(known, default=None), category, what, peer, inbound, detail, len(times), _spans(min(known, default=None), max(known, default=None)),
                            min(packet for _ts, packet in times), 1)


def _ftp_changes(summary: Any) -> Iterator[tuple]:  # files that moved are told as files
    return ((row.ts, row.packet, row.client, row.server, row.action, row.detail, row.outcome) for row in summary.changes)


def _ldap_changes(summary: Any) -> Iterator[tuple]:
    return ((row.ts, row.packet, row.client, row.server, row.what, ", ".join(text for text in (row.target, row.detail) if text), row.outcome) for row in summary.changes)


def _rpc_acts(summary: Any) -> Iterator[tuple]:
    return ((row.ts, row.packet, row.client, row.server, row.what, row.detail, row.outcome) for row in summary.acts)


def _wmi_acts(summary: Any) -> Iterator[tuple]:
    return ((act.ts, act.packet, act.client, act.server, f"{act.what}, sealed" if act.sealed else act.what, shortened(act.text), act.outcome)
            for act in summary.acts if not act.asks)


def _snmp_changes(summary: Any) -> Iterator[tuple]:
    return ((row.ts, row.packet, row.manager, row.agent, "Setting changed", f"{row.name} = {row.value}" + (f" (was {row.before})" if row.before else ""), row.outcome)
            for row in summary.changes)


def _mails(summary: Any, host: str) -> Iterator[TimelineEvent]:
    for row in summary.messages:
        if host in (row.client, row.server):
            inbound = row.client != host
            files = [item.name for item in row.attachments]
            yield TimelineEvent(
                row.ts, "Email", "Mail fetched" if row.fetched else "Mail sent", row.client if inbound else f"{row.server}:{row.port}", inbound,
                f"{row.sender or row.envelope_from or 'unknown sender'} to {some(row.recipients or row.refused or [row.to or 'unknown'], 2)}"
                + (f', "{row.subject}"' if row.subject else "") + (f", with {some(files, 2)}" if files else "") + ("" if row.fetched else f": {row.outcome}"),
                packet=row.packet, weight=0 if row.problems else 2)


def _calls(summary: Any, host: str) -> Iterator[TimelineEvent]:
    for row in summary.calls:
        if host in (row.caller, row.callee):
            inbound = row.caller != host
            yield TimelineEvent(row.first_seen, "VoIP", "Call", row.caller if inbound else row.callee, inbound,
                                f"{row.from_user or 'unknown'} to {row.to_user or 'unknown'}: {row.result}"
                                + (f", {format_duration(row.talk_seconds)}" if row.talk_seconds else ""), packet=row.packet, weight=2)


def _typed(summary: Any, host: str, told: set[int]) -> Iterator[TimelineEvent]:
    """Commands typed over Telnet, but for those that are told as commands."""
    groups: dict[tuple[bool, str, str], list[Any]] = defaultdict(list)
    for row in summary.commands:
        if host in (row.client, row.server) and row.packet not in told:
            inbound = row.client != host
            groups[inbound, row.client if inbound else row.server, " ".join(row.command.split())].append(row)
    for (inbound, peer, text), rows in groups.items():
        times = [row.ts for row in rows if row.ts is not None]
        yield TimelineEvent(min(times, default=None), "Commands", "Typed over Telnet", peer, inbound, text if len(text) <= 70 else text[:69] + "…", len(rows),
                            _spans(min(times, default=None), max(times, default=None)), rows[0].packet, 2)


def _logons(summary: Any, host: str) -> Iterator[TimelineEvent]:
    """Each account at each server, once for each answer; never the secret."""
    groups: dict[tuple[bool, str, str, str], list[Any]] = defaultdict(list)
    for row in logins_of(summary.hits):
        if host in (row.client, row.server):
            inbound = row.client != host
            other = next((f"answered {outcome}" for outcome in row.outcomes if outcome not in ("", "ok", "failed")), "")
            groups[inbound, row.client if inbound else row.server, f"{row.protocol}, {row.account}" if row.account else row.kind,
                   "accepted" if row.accepted else "refused" if row.refused else other].append(row)
    for (inbound, peer, who, outcome), rows in groups.items():
        times = [row.first for row in rows if row.first is not None]
        yield TimelineEvent(
            min(times, default=None), "Credentials", _logon(outcome == "accepted", outcome == "refused") if rows[0].account else "Credential sent", peer, inbound,
            who + (f": {outcome}" if outcome and (outcome.startswith("answered") or not rows[0].account) else ""),
            sum(max(row.count, 1) for row in rows), _spans(min(times, default=None), max(times, default=None)),
            min((number for row in rows for number in row.packets), default=0), 1)


def _shares(summary: Any, host: str) -> Iterator[TimelineEvent]:
    """What was done on a share, by share and kind of access."""
    groups: dict[tuple[bool, str, str], dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
    for row in summary.files:
        if host in (row.client_ip, row.server_ip):
            inbound = row.client_ip != host
            groups[inbound, str((row.client_ip if inbound else row.server_ip) or ""), row.share or ""][row.action].append(row)
    for (inbound, peer, share), actions in groups.items():
        pipes = bool(_PIPES.search(share))
        for action, rows in actions.items():
            names = list(dict.fromkeys(row.path or row.filename for row in rows))
            if action in ("Open", "Create"):  # what was then read or written is told as that
                used = {row.path or row.filename for name, others in actions.items() if name not in ("Open", action) for row in others}
                names = [name for name in names if name not in used]
            if not names or pipes and action not in ("Open", "Write"):
                continue
            times = [ts for row in rows for ts in (row.ts, row.last_ts or row.ts) if ts is not None]
            what = "Named pipe used" if pipes else {"Open": "File opened on a share", "Read": "File read from a share", "Write": "File written to a share"}.get(
                action, f"{action} on a share")
            yield TimelineEvent(min(times, default=None), "SMB", what, peer, inbound, f"{some(names, 3)}" + ("" if pipes or not share else f" on {share}"),
                                len(names), _spans(min(times, default=None), max(times, default=None)), weight=4 if pipes or action in ("Open", "Read") else 1)


def _commands(summary: Any, host: str) -> Iterator[TimelineEvent]:
    for row in summary.commands:
        if host in (row.src, row.dst):
            inbound = row.dst == host
            yield TimelineEvent(row.ts, "Commands", row.what, row.src if inbound else row.dst, inbound, " ".join(row.text.split()), max(row.times, 1),
                                packet=row.packet, weight=0)


def _pings(summary: Any, host: str) -> Iterator[TimelineEvent]:
    for row in summary.conversations:
        if host in (row["src"], row["dst"]):
            inbound = row["src"] != host
            yield TimelineEvent(row["first_seen"], "ICMP", "ICMP received" if inbound else "ICMP sent", row["src"] if inbound else row["dst"], inbound,
                                format_bytes_as_mb(int(row["bytes"])), int(row["packets"]), _spans(row["first_seen"], row["last_seen"]), weight=4)


def _device_events(source: Source, summary: Any, host: str) -> Iterator[TimelineEvent]:
    """What the host asked of devices, or was asked as one: every change, and
    each other request once."""
    changed: set[tuple[str, str]] = set()
    for act in getattr(summary, "actions", None) or []:
        if host in (act.src, act.dst):
            changed.add((act.src, act.dst))
            inbound = act.src != host
            yield TimelineEvent(act.ts, source.name, act.action, act.src if inbound else act.dst, inbound,
                                "; ".join(text for text in (act.detail, act.outcome) if text), packet=act.packet, weight=0)
    for row in getattr(summary, "operations", None) or []:
        if row.told_by:  # another protocol's messages, only counted here
            continue
        changes = row.kind in ("control", "write")
        for flow, window in row.windows.items():
            client, _, device = flow.partition(" -> ")
            if host not in (client, device) or changes and (client, device) in changed:
                continue
            inbound = client != host
            yield TimelineEvent(window["first_seen"], source.name, row.name, client if inbound else device, inbound, "", int(row.flows.get(flow, 1)),
                                _spans(window["first_seen"], window["last_seen"]), weight=1 if changes else 3)


# ---- together ----


def _with_findings(events: Iterable[TimelineEvent], detections: Iterable[dict[str, object]], host: str) -> list[TimelineEvent]:
    """Events with a peer that a grave finding names beside the host say so,
    and weigh more."""
    grades: dict[str, int] = {}
    for row in detections:
        rank = severity_rank(row.get("severity"))
        if rank >= 3:
            for other in hosts_of(row) - {host}:
                grades[other] = max(rank, grades.get(other, 0))
    out = []
    for event in events:
        rank = grades.get(host_of(event.peer), 0)
        out.append(replace(event, finding=SEVERITIES[rank], weight=max(0, event.weight - 2)) if rank else event)
    return sorted(out, key=lambda event: (event.ts is None, event.ts or 0.0, event.packet, event.what, event.peer))


def _everyday(event: TimelineEvent, names: dict[str, list[str]]) -> TimelineEvent:
    """Connections with the servers of a software maker or a content network
    say less than others."""
    known = names.get(host_of(event.peer)) or [] if event.category == "Connection" and not event.inbound and not event.finding else []
    return replace(event, weight=event.weight + 1) if known and all(is_vendor_domain(name) or is_cdn_domain(name) for name in known) else event


@fan_out
@memoize_analysis
def analyze_timeline(
    path: Path,
    target_ip: str,
    show_status: bool = True,
    timeline_bins: int = 24,
    categories: set[str] | None = None,
    invert_categories: bool = False,
    vt_lookup: bool = False,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> TimelineSummary:
    if show_status:
        return run_with_busy_status(
            path, True, "Timeline", analyze_timeline, path, target_ip, show_status=False, timeline_bins=timeline_bins, categories=categories,
            invert_categories=invert_categories, vt_lookup=vt_lookup, packets=packets, meta=meta)

    errors: list[str] = []
    host = target_ip

    # The host's own packets, first: in a shared pass this loop reads along
    # with the analyses below instead of after them.
    total = total_bytes = 0
    peers: Counter[str] = Counter()
    activity: Counter[int] = Counter()
    span = 1.0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=False, lite=True):
        src, dst = extract_packet_endpoints(pkt)
        if host not in (src, dst):
            src, dst = extract_packet_endpoints(pkt, outermost=True)  # one end of a tunnel
        if host not in (src, dst):
            continue
        total += 1
        total_bytes += packet_length(pkt)
        other = dst if src == host else src
        if other and other != host:
            peers[other] += 1
        ts = time_of(pkt)
        if ts is not None:
            first_seen = ts if first_seen is None else min(first_seen, ts)
            last_seen = ts if last_seen is None else max(last_seen, ts)
            activity, span = _add(activity, span, ts)

    def ask(name: str, analyze: Callable[..., Any], *args: object, **kwargs: object) -> Any:
        """One analysis; None when it fails, which must not cost the others."""
        try:
            summary = call_with_packet_view(analyze, path, *args, packets=packets, meta=meta, show_status=False, **kwargs)
        except Exception as exc:  # noqa: BLE001 - reported
            errors.append(f"{name}: stopped by an error ({type(exc).__name__}: {exc})")
            return None
        for text in getattr(summary, "errors", None) or []:
            line = text if str(text).lower().startswith(name.lower()) else f"{name}: {text}"
            if text not in said:
                said.add(text)
                errors.append(line)
        return summary

    said: set[str] = set()
    threats = ask("Threats", analyze_threats, vt_lookup=vt_lookup)
    remote = _sessions(host, ask("Remote access", analyze_remote_access), ask("SSH", analyze_ssh), ask("RDP", analyze_rdp), ask("WinRM", analyze_winrm))
    files, credentials, commands = ask("Files", analyze_files), ask("Credentials", analyze_creds), ask("Commands", analyze_command_lines)
    accounts = {(row.client, row.account.casefold()) for row in logins_of(credentials.hits)} if credentials is not None else set()
    judged = {row.packet for row in commands.commands} if commands is not None else set()
    told: list[tuple[str, Any, Callable[..., Iterator[TimelineEvent]], tuple[object, ...]]] = [
        ("DHCP", ask("DHCP", analyze_dhcp), _leases, ()),
        ("TCP", ask("TCP", analyze_tcp), _connections, (True, host, remote)),
        ("UDP", ask("UDP", analyze_udp), _connections, (False, host, remote)),
        ("DNS", ask("DNS", analyze_dns_queries), _lookups, ()),
        ("HTTP", ask("HTTP", analyze_webrequests, target_ip=host), _requests, (host, files)),
        ("Files", files, _transfers, ()),
        ("Credentials", credentials, _logons, ()),
        ("Kerberos", ask("Kerberos", analyze_kerberos), _tickets, (host, accounts)),
        ("SMB", ask("SMB", analyze_smb), _shares, ()),
        ("Commands", commands, _commands, ()),
        ("Telnet", ask("Telnet", analyze_telnet), _typed, (host, judged)),
        ("FTP", ask("FTP", analyze_ftp), _deeds, (host, "FTP", _ftp_changes)),
        ("LDAP", ask("LDAP", analyze_ldap), _deeds, (host, "LDAP", _ldap_changes)),
        ("RPC", ask("RPC", analyze_rpc), _deeds, (host, "RPC", _rpc_acts)),
        ("WMI", ask("WMI", analyze_wmi), _deeds, (host, "WMI", _wmi_acts)),
        ("SNMP", ask("SNMP", analyze_snmp), _deeds, (host, "SNMP", _snmp_changes)),
        ("Email", ask("Email", analyze_email), _mails, ()),
        ("VoIP", ask("VoIP", analyze_voip), _calls, ()),
        ("ICMP", ask("ICMP", analyze_icmp), _pings, ()),
    ]
    events: list[TimelineEvent] = []
    for name, summary, read, args in told:
        if summary is None:
            continue
        try:
            events += read(summary, *(args or (host,)))
        except Exception as exc:  # noqa: BLE001 - one kind of events must not cost the others
            errors.append(f"{name}: its events could not be read ({type(exc).__name__}: {exc})")
    for source in sources():
        if source.protocol:
            summary = ask(source.name, source.analyze)
            if summary is not None:
                events += _device_events(source, summary, host)

    detections = [row for row in getattr(threats, "detections", None) or [] if host in hosts_of(row)]
    detections.sort(key=lambda row: (safe_float(row.get("ts")) is None, safe_float(row.get("ts")) or 0.0, -severity_rank(row.get("severity"))))
    events = _with_findings(events, detections, host)
    kinds = ""
    if categories:
        events = [event for event in events if (event.category in categories) != invert_categories]
        detections = [row for row in detections if (row.get("source") in categories) != invert_categories]
        kinds = f"{'without' if invert_categories else 'only'} {', '.join(sorted(categories, key=str.casefold))}"
    addresses, handshakes = ask("IP addresses", analyze_ips), ask("TLS", analyze_tls)
    names = peer_name_map([host, *peers], addresses, handshakes, host)
    events = [_everyday(event, names) for event in events]
    cards = getattr(addresses, "ip_mac_counts", None) or {}
    routers = gateway_macs(cards)
    return TimelineSummary(
        path=path, target_ip=host, total_packets=total, total_bytes=total_bytes, events=events, detections=detections, peers=peers,
        peer_names={peer: found for peer, found in names.items() if peer != host}, names=names.get(host, []),
        macs=[mac for mac, _count in (cards.get(host) or Counter()).most_common(3) if mac not in routers], activity=activity, span=span,
        bins=max(1, int(timeline_bins)), errors=errors, first_seen=first_seen, last_seen=last_seen, kinds=kinds,
    )


def merge_timeline_summaries(summaries: Iterable[TimelineSummary]) -> TimelineSummary:
    """One host's timeline across several captures."""
    items = list(summaries)
    if len(items) == 1:
        return items[0]
    if not items:
        return TimelineSummary(path=Path("ALL_PCAPS"), target_ip="")
    span = max(item.span for item in items)
    activity: Counter[int] = Counter()
    for item in items:
        for number, count in item.activity.items():
            activity[int(number * item.span // span)] += count
    names: dict[str, dict[str, None]] = defaultdict(dict)
    for item in items:
        for peer, found in item.peer_names.items():
            names[peer].update(dict.fromkeys(found))
    firsts = [item.first_seen for item in items if item.first_seen is not None]
    lasts = [item.last_seen for item in items if item.last_seen is not None]
    return TimelineSummary(
        path=Path("ALL_PCAPS"), target_ip=items[0].target_ip, total_packets=sum(item.total_packets for item in items),
        total_bytes=sum(item.total_bytes for item in items),
        events=sorted((event for item in items for event in item.events), key=lambda event: (event.ts is None, event.ts or 0.0)),
        detections=sorted((row for item in items for row in item.detections), key=lambda row: (safe_float(row.get("ts")) is None, safe_float(row.get("ts")) or 0.0)),
        peers=sum((item.peers for item in items), Counter()), peer_names={peer: list(found) for peer, found in names.items()},
        names=list(dict.fromkeys(name for item in items for name in item.names)), macs=list(dict.fromkeys(mac for item in items for mac in item.macs)),
        activity=activity, span=span, bins=items[0].bins, kinds=items[0].kinds, errors=list(dict.fromkeys(text for item in items for text in item.errors)),
        first_seen=min(firsts, default=None), last_seen=max(lasts, default=None),
    )
