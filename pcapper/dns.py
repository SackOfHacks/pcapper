"""DNS, mDNS and LLMNR: who asks whom for which names and what comes back, and
what does not belong there. Data carried in names and records, domains that a
program makes up, names that lead into a botnet or into Tor, lookups past the
network's own name server, forged answers, zones handed out, and what isn't DNS
though it uses its port.

:mod:`dns_lookups` pairs the messages, --dnsqueries lists them one by one;
schedules are the beacon analysis's, passed on here as its own."""

from __future__ import annotations

import base64
import hashlib
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from . import dns_wire as wire
from .dns_lookups import GROUPS, IODINE_RAW, Elsewhere, Lookups, Said
from .dns_tunnels import CAV3RN, IODINE, OPENED, REFUSED, Tunnel, Tunnels
from .file_types import NO_SIGNATURE, SCRIPT_FILE_TYPES, decode_program, detect_file_type_bytes, is_text, script_type
from .lookups import api_request, read_json, vt_attributes
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tls_wire import spoken_by
from .utils import (
    env_int,
    format_duration,
    is_outside,
    is_public_ip,
    memoize_analysis,
    network_egress_allowed,
    plausible_domain,
    plural,
    some,
    vt_api_key,
)
from .utils import format_bytes_as_mb as size_of
from .vendor_hosts import (PUBLIC_RESOLVERS, TUNNEL_ASKED, dynamic_dns_provider, is_cdn_domain, is_vendor_domain, registered_domain,
                           tor_gateway, tunnel_service)

MAX_LOOKUPS = env_int("PCAPPER_MAX_DNS_QUERY_RECORDS", 200_000, minimum=1)  # that --dnsqueries lists
MAX_NAMES = env_int("PCAPPER_MAX_DNS_UNIQUE", 200_000, minimum=1)  # and domains, that are kept
MAX_VT_CACHE = env_int("PCAPPER_VT_CACHE_SIZE", 2048, minimum=1)
MAX_VT_LOOKUPS = env_int("PCAPPER_VT_MAX_LOOKUPS", 500, minimum=1)
VT_TIMEOUT = float(env_int("PCAPPER_VT_TIMEOUT", 8, minimum=1))
# Wall-clock budget for the whole VirusTotal pass. 500 lookups at an 8 s
# timeout each is over an hour with nothing to show for it; when the budget
# is spent the remaining names are reported as not looked up.
VT_BUDGET_SECONDS = float(env_int("PCAPPER_VT_BUDGET_SECONDS", 120, minimum=1))


_VT_CACHE: "OrderedDict[str, dict[str, object]]" = OrderedDict()

# A name that may be sent to a third-party reputation service: a syntactically
# valid public hostname. Anything else — internal TLDs, reverse-lookup zones,
# mDNS/LLMNR names, single labels, IP literals — stays on the box, because
# every name sent to VirusTotal is a disclosure of the investigated network.
_PUBLIC_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_NON_PUBLIC_SUFFIXES = (
    ".local", ".lan", ".localdomain", ".home", ".corp", ".internal", ".intranet",
    ".arpa", ".localhost", ".test", ".example", ".invalid", ".onion", ".home.arpa",
)


def vt_lookup_candidate(name: str) -> bool:
    """True when ``name`` is a public hostname safe to submit for reputation."""
    text = str(name or "").strip().strip(".").lower()
    if not text or not _PUBLIC_HOSTNAME_RE.match(text):
        return False
    return not any(text.endswith(suffix) or text == suffix[1:] for suffix in _NON_PUBLIC_SUFFIXES)


def _vt_rating(stats: dict[str, object]) -> str:
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    if malicious > 0:
        return "malicious"
    if suspicious > 0:
        return "suspicious"
    if harmless > 0:
        return "clean"
    return "unknown"


def _vt_lookup_domain(
    domain: str, api_key: str
) -> tuple[Optional[dict[str, object]], Optional[str]]:
    if not network_egress_allowed():
        return None, f"VT lookup skipped for {domain}: network egress is disabled."
    # The name came off the wire; percent-encode it so a "/" or "?" in a
    # hostile qname cannot rewrite the request path or query.
    url = "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain, safe="")
    req = api_request(url, secrets={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            if resp.status != 200:
                return None, f"VT lookup failed for {domain}: HTTP {resp.status}"
            payload = read_json(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, f"VT lookup failed for {domain}: HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, f"VT lookup failed for {domain}: {exc.reason}"
    except Exception as exc:
        return None, f"VT lookup failed for {domain}: {type(exc).__name__}: {exc}"

    attrs = vt_attributes(payload)
    stats = attrs.get("last_analysis_stats", {}) or {}
    result = {
        "domain": domain,
        "malicious": int(stats.get("malicious", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "harmless": int(stats.get("harmless", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "reputation": attrs.get("reputation", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "report_url": f"https://www.virustotal.com/gui/domain/{domain}",
    }
    result["score"] = int(result["malicious"]) + int(result["suspicious"])
    result["rating"] = _vt_rating(stats)
    return result, None


def _vt_lookup_domains(
    domains: list[str],
    api_key: str,
    progress_cb: Callable[[int, int, str], None] | None = None,
    *,
    lookup: Callable[[str, str], tuple[Optional[dict[str, object]], Optional[str]]] | None = None,
    budget_seconds: float | None = None,
) -> tuple[dict[str, dict[str, object]], list[str]]:
    """Look up ``domains`` in order until the count cap or the time budget.

    Only names that pass :func:`vt_lookup_candidate` are sent; the rest are
    counted and reported, never transmitted. ``lookup`` and ``budget_seconds``
    are injectable for tests.
    """
    results: dict[str, dict[str, object]] = {}
    errors: list[str] = []
    if not domains:
        return results, errors
    if not network_egress_allowed():
        return results, ["VT lookup skipped: network egress is disabled."]
    lookup = lookup or _vt_lookup_domain
    budget = VT_BUDGET_SECONDS if budget_seconds is None else budget_seconds

    max_lookups = MAX_VT_LOOKUPS
    if max_lookups <= 0:
        max_lookups = len(domains)

    ordered_domains: list[str] = []
    seen_domains: set[str] = set()
    withheld = 0
    for domain in domains:
        domain_text = str(domain or "").strip().lower()
        if not domain_text or domain_text in seen_domains:
            continue
        seen_domains.add(domain_text)
        if not vt_lookup_candidate(domain_text):
            withheld += 1
            continue
        ordered_domains.append(domain_text)
    if withheld:
        errors.append(
            f"VT: {plural(withheld, 'internal/non-public name')} withheld from lookup "
            "(local TLDs, reverse zones, mDNS/LLMNR names are never sent)."
        )

    if len(ordered_domains) > max_lookups:
        errors.append(
            f"VT lookups capped at {plural(max_lookups, 'domain')} (set PCAPPER_VT_MAX_LOOKUPS to raise)."
        )
        ordered_domains = ordered_domains[:max_lookups]

    total = len(ordered_domains)
    if total == 0:
        return results, errors

    started = time.monotonic()
    for idx, domain in enumerate(ordered_domains, start=1):
        cached = _VT_CACHE.get(domain)
        if cached is not None:
            _VT_CACHE.move_to_end(domain)
            results[domain] = cached
        else:
            if time.monotonic() - started > budget:
                errors.append(
                    f"VT time budget of {budget:.0f}s spent after {idx - 1}/{total} "
                    "lookups; remaining names not looked up "
                    "(PCAPPER_VT_BUDGET_SECONDS)."
                )
                break
            vt_result, err = lookup(domain, api_key)
            if vt_result:
                results[domain] = vt_result
                _VT_CACHE[domain] = vt_result
                if len(_VT_CACHE) > MAX_VT_CACHE:
                    _VT_CACHE.popitem(last=False)
            if err:
                errors.append(err)
            if idx < total:
                time.sleep(0.05)
        if progress_cb is not None:
            try:
                progress_cb(idx, total, domain)
            except Exception:
                pass
    return results, errors


# ---- what the lookups are ------------------------------------------------


@dataclass
class NameServer:
    address: str
    owner: str = ""  # who runs it, for a resolver that anybody may use
    query_count: int = 0
    answered_count: int = 0
    missing_count: int = 0  # answered: there is no such name
    refused_count: int = 0  # refused, or the server failed
    clients: Counter[str] = field(default_factory=Counter)
    results: Counter[str] = field(default_factory=Counter)
    waits: dict[str, float] = field(default_factory=dict)  # for an answer, in ms: min, max, p50, count
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DnsClient:
    address: str
    query_count: int = 0
    answered_count: int = 0
    missing_count: int = 0
    refused_count: int = 0
    name_count: int = 0
    servers: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class DnsDomain:
    """The names under one registered domain."""

    domain: str
    query_count: int = 0
    missing_count: int = 0
    names: Counter[str] = field(default_factory=Counter)
    clients: Counter[str] = field(default_factory=Counter)
    addresses: Counter[str] = field(default_factory=Counter)  # that its names lead to
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class LocalName:
    """A name asked of everybody on the network."""

    name: str
    protocol: str  # LLMNR or mDNS
    query_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)
    responders: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ZoneWork:
    """A zone copied or changed."""

    ts: Optional[float]
    packet: int
    client: str
    server: str
    zone: str
    what: str
    outcome: str


@dataclass
class DnsSummary:
    path: Path
    total_packets: int = 0  # in the capture
    message_count: int = 0
    query_count: int = 0
    response_count: int = 0
    message_bytes: int = 0
    lookup_count: int = 0  # questions; those that nobody answered:
    unanswered_count: int = 0
    protocol_counts: Counter[str] = field(default_factory=Counter)  # messages of DNS, mDNS, LLMNR; "over TCP"
    type_counts: Counter[str] = field(default_factory=Counter)
    result_counts: Counter[str] = field(default_factory=Counter)
    operation_counts: Counter[str] = field(default_factory=Counter)
    qname_counts: Counter[str] = field(default_factory=Counter)
    answers_by_qname: dict[str, set[str]] = field(default_factory=dict)  # name: the addresses that it has
    servers: list[NameServer] = field(default_factory=list)
    clients: list[DnsClient] = field(default_factory=list)
    domains: list[DnsDomain] = field(default_factory=list)
    local_names: list[LocalName] = field(default_factory=list)
    zones: list[ZoneWork] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    vt_results: dict[str, dict[str, object]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


@dataclass
class DnsReading:
    """The lookups of a capture and all that was counted on the way."""

    total_packets: int
    rows: list[dict[str, Any]]
    unlisted: int
    errors: list[str]
    summary: DnsSummary
    tunnels: frozenset[tuple[str, str]] = frozenset()  # (client, domain)
    elsewhere: dict[tuple[str, int], int] = field(default_factory=dict)  # name servers on ports of their own, with the number of their clients


# The letter pairs that words are made of; 83 of the 676 there are, so that
# letters picked at random hit one in eight, and names made of words every
# other one.
_USUAL = frozenset(
    "th he in er an re nd at on nt ha es st en ed to it ou ea hi is or ti as te et ng of al de se le sa si ar ve ra ld ur ro ic ne me li ri io "
    "co ta la ma el us om ch ll ec ce ho ct sh be ca di ot ss ac il ee ni ge em so ol ai ie po no lo un ad am tr pe".split())
_CODED = re.compile(rb"[@#$!]?([A-Za-z0-9+/_-]{8,}={0,2})[@#$!]?")  # some put a sign around it
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.local")
_BLOCKLIST = re.compile(r"((?:\d{1,3}\.){4})(?!in-addr\.arpa)([a-z0-9-]+\.[a-z0-9.-]*[a-z])")
_ROOMY = frozenset({wire.TXT, wire.NULL, wire.SPF, 25, 65399})  # answers that hold anything; 25 is KEY, 65399 one that iodine asks for
# Namecoin, Emercoin and I2P: only their own servers know these names.
_OUTSIDE = {"bit": "Namecoin", "bazar": "Emercoin", "emc": "Emercoin", "coin": "Emercoin", "lib": "Emercoin", "i2p": "I2P"}
# What security products ask of their makers, coded into a name.
_REPUTATION = frozenset({
    "sophosxl.net", "mcafee.com", "trendmicro.com", "kaspersky-labs.com", "kaspersky.com", "e5.sk", "spamhaus.org", "spamhaus.net",
    "cymru.com", "surbl.org", "uribl.com", "sorbs.net", "spamcop.net", "barracudacentral.org", "abuseat.org", "uceprotect.net",
    "senderbase.org", "dnswl.org", "bitdefender.net", "symantec.com", "webrootcloudav.com",
})
_FLUX_NETWORKS = 8
_MANY_DOMAINS, _FEW_DOMAINS = 5, 3  # of random letters that don't exist
_RANDOM = 0.25  # at most this share of usual letter pairs
_MOST_PIECES = 1 << 20  # bytes of TXT answers that are put together for one domain


def _usual(labels: Iterable[str]) -> tuple[int, int]:
    """How many letter pairs some labels have that words are made of, and how
    many in all."""
    pairs = [run[at : at + 2] for label in labels for run in re.findall("[a-z]{2,}", label) for at in range(len(run) - 1)]
    return sum(pair in _USUAL for pair in pairs), len(pairs)


def _random(labels: Sequence[str]) -> bool:
    usual, pairs = _usual(labels)
    return pairs >= 18 and usual <= _RANDOM * pairs


def _reads_random(label: str) -> bool:
    """Whether a single name looks like those: long, no usual pairs, and
    consonants in a row that nobody can say."""
    usual, pairs = _usual([label])
    return len(label) >= 9 and pairs >= 5 and usual <= _RANDOM * pairs and re.search("[bcdfghjklmnpqrstvwxz]{4}", label) is not None


def is_coded(head: str) -> bool:
    """Whether the part of a name in front of its domain holds data: letters
    and digits without words, or bytes that are no text at all."""
    if len(head) < 12 or head.startswith("_") or "._" in head:
        return False
    if any(ord(letter) > 126 or ord(letter) < 33 for letter in head):
        return True
    usual, pairs = _usual([head])
    digits = sum(letter.isdigit() for letter in head)
    return digits >= len(head) // 2 or pairs >= 6 and usual <= 0.3 * pairs


@dataclass
class _Talk:
    """What one client asked under one domain."""

    client: str
    domain: str
    ts: Optional[float]
    packet: int
    names: dict[str, None] = field(default_factory=dict)  # in the order they were asked for
    coded: int = 0  # of these names
    letters: int = 0  # that they have in front of the domain
    kinds: Counter[str] = field(default_factory=Counter)
    servers: Counter[str] = field(default_factory=Counter)
    pieces: dict[str, bytes] = field(default_factory=dict)  # name: the text or data of its answer
    received: int = 0  # bytes in such answers


@dataclass
class _Name:
    """A name that says something by itself."""

    name: str
    ts: Optional[float]
    packet: int
    servers: Counter[str] = field(default_factory=Counter)
    addresses: dict[str, None] = field(default_factory=dict)
    missing: bool = False


@dataclass
class _Stranger:
    """Something on port 53 that isn't DNS."""

    ts: Optional[float]
    packet: int
    opening: bytes
    sent: int = 0
    received: int = 0
    messages: int = 0


def _seen(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
        row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


class _Traffic(Lookups):
    """Counts while it reads, so that no lookup has to be kept for it."""

    def __init__(self) -> None:
        super().__init__(MAX_LOOKUPS)
        self.tunnels: set[tuple[str, str]] = set()  # (client, domain)
        self.known = Tunnels()  # by the tools' own protocols
        self.sum = DnsSummary(Path())
        self.servers: dict[str, NameServer] = {}
        self.clients: dict[str, DnsClient] = {}
        self.domains: dict[str, DnsDomain] = {}
        self.local: dict[tuple[str, str], LocalName] = {}
        self.waits: dict[str, list[float]] = defaultdict(list)
        self.names_of: dict[str, set[str]] = defaultdict(set)  # by client
        self.full = False
        self.talks: dict[tuple[str, str], _Talk] = {}
        self.missing: dict[str, dict[str, _Name]] = defaultdict(dict)  # client: registered domains that don't exist
        self.existing: dict[str, dict[str, str]] = defaultdict(dict)  # client: domains that do, with an address
        self.telling: dict[tuple[str, str, str], _Name] = {}  # (why, client, name)
        self.listed: dict[tuple[str, str], tuple[set[str], _Name]] = {}  # (client, address): the blocklists asked about it
        self.scripts: dict[tuple[str, str, str], tuple[str, int, Said]] = {}
        self.flux: dict[tuple[str, str], tuple[set[str], int, Said]] = {}
        self.outside: dict[tuple[str, str], _Talk] = {}  # (client, public server)
        self.answering: set[str] = set()  # hosts that answer lookups themselves
        self.posing: dict[tuple[str, str], tuple[dict[str, set[str]], Counter[str], Said]] = {}  # (protocol, host)
        self.differing: list[tuple[dict[str, Any], Said, Said]] = []
        self.copies: dict[tuple, tuple[ZoneWork, list[int]]] = {}  # of zones: [records, bytes, messages, closing records]
        self.changes: dict[tuple, ZoneWork] = {}
        self.overlong: dict[tuple[str, str], tuple[str, int, Said]] = {}
        self.strangers: dict[tuple[str, str, bool], _Stranger] = {}
        self.dns_between: set[tuple[str, str, bool]] = set()

    # ---- messages

    def heard(self, said: Said) -> None:
        total, message, protocol = self.sum, said.message, said.protocol
        total.message_count += 1
        total.message_bytes += said.size
        total.protocol_counts[protocol] += 1
        total.protocol_counts["over TCP"] += said.tcp
        _seen(total, said.ts)
        if message.answers:
            total.response_count += 1
            total.result_counts[wire.result_name(message.result)] += 1
            if protocol == "DNS":
                self.answering.add(said.src)
            elif message.records:
                self._local_answer(said, protocol)
        else:
            total.query_count += 1
            total.type_counts.update(wire.type_name(kind) for _name, kind in message.questions)
        total.operation_counts[wire.operation_name(message.operation)] += 1
        if protocol == "DNS":
            self.dns_between.add((said.client, said.server, said.tcp))
            if message.operation == wire.UPDATE:
                self._update(said)

    def _local_answer(self, said: Said, protocol: str) -> None:
        """Who answers for which names: for more than its own, it poses."""
        for record in said.message.records:
            if record.section == 1 and record.kind in (wire.A, wire.AAAA) and record.value and not _UUID.fullmatch(record.name):
                names, asked_by, _first = self.posing.setdefault((protocol, said.src), ({}, Counter(), said))
                if len(names) < 256 or record.name in names:
                    names.setdefault(record.name, set()).add(record.value)
                asked_by[said.dst] += 1

    def _update(self, said: Said) -> None:
        message = said.message
        key = (said.client, said.server, message.number)
        if message.answers:
            done = self.changes.get(key)
            if done:
                done.outcome = "accepted" if message.result == wire.NO_ERROR else f"refused ({wire.result_name(message.result)})"
            return
        changed = [record for record in message.records if record.section == 2]
        if not changed or not message.questions:
            return
        to = some(dict.fromkeys(record.value for record in changed if record.value), 2)
        work = ZoneWork(said.ts, said.packet, said.client, said.server, message.questions[0][0], f"{changed[0].name} set to {to}" if to else
                        f"{changed[0].name} removed", "no answer captured")
        if len(self.sum.zones) < MAX_NAMES:
            self.changes[key] = work
            self.sum.zones.append(work)

    def stranger(self, data: bytes, src: str, dst: str, sport: int, dport: int, tcp: bool, packet: int, ts: Optional[float]) -> None:
        moved = (dst, dport) in self.elsewhere or (src, sport) in self.elsewhere
        if 53 not in (sport, dport) and not moved:
            return
        client, server = (src, dst) if dport == 53 or (dst, dport) in self.elsewhere else (dst, src)
        if data[:3] == IODINE_RAW and not tcp:
            self.known.raw(client, server, data, src == client, ts, packet)
            return
        if moved:
            return
        other = self.strangers.get((client, server, tcp))
        if other is None:
            if len(self.strangers) >= MAX_NAMES:
                return
            other = self.strangers[client, server, tcp] = _Stranger(ts, packet, data[:64])
        other.messages += 1
        if src == client:
            other.sent += len(data)
        else:
            other.received += len(data)

    # ---- lookups

    def done(self, row: dict[str, Any], said: Optional[Said]) -> None:
        name, client, ts, protocol = row["name"], row["client"], row["ts"], row["protocol"]
        total = self.sum
        total.lookup_count += 1
        total.unanswered_count += said is None
        if name in total.qname_counts or len(total.qname_counts) < MAX_NAMES:
            total.qname_counts[name] += 1
        else:
            self.full = True
        if protocol != "DNS":
            local = self.local.setdefault((protocol, name), LocalName(name, protocol))
            local.query_count += 1
            local.clients[client] += 1
            if said:
                local.responders[said.src] += 1
            _seen(local, ts)
            return
        self.known.lookup(row, said)
        message = said.message if said else None
        missing = message is not None and message.result == wire.NO_SUCH_NAME
        refused = message is not None and message.result not in (wire.NO_ERROR, wire.NO_SUCH_NAME)
        addresses = [record.value for record in message.records if record.section == 1 and record.kind in (wire.A, wire.AAAA) and record.value] \
            if message else []
        asker = self.clients.setdefault(client, DnsClient(client))
        server = self.servers.setdefault(row["server"], NameServer(row["server"], PUBLIC_RESOLVERS.get(row["server"], "")))
        for one in (asker, server):
            one.query_count += 1
            one.answered_count += said is not None
            one.missing_count += missing
            one.refused_count += refused
            _seen(one, ts)
        asker.servers[row["server"]] += 1
        server.clients[client] += 1
        if message:
            server.results[row["rcode"]] += 1
            if row["rtt_ms"] is not None and len(self.waits[row["server"]]) < 10_000:
                self.waits[row["server"]].append(row["rtt_ms"])
        if row["qtype"] in ("AXFR", "IXFR"):
            self._copy(row, said)
            return
        if name == ".":
            self.names_of[client].add(name)
        else:
            self._name(row, said, missing, addresses)
        if message:
            self._records(row, said, addresses)

    def _name(self, row: dict[str, Any], said: Optional[Said], missing: bool, addresses: list[str]) -> None:
        name, client, ts = row["name"], row["client"], row["ts"]
        held = registered_domain(name)
        domain = self.domains.get(held)
        if domain is None:
            if len(self.domains) >= MAX_NAMES:
                self.full = True
                return
            domain = self.domains[held] = DnsDomain(held)
        domain.query_count += 1
        domain.missing_count += missing
        domain.clients[client] += 1
        if name in domain.names or len(domain.names) < MAX_NAMES:
            domain.names[name] += 1
            self.names_of[client].add(name)
        _seen(domain, ts)
        if addresses:
            known = self.sum.answers_by_qname.setdefault(name, set())
            for address in addresses:
                if len(domain.addresses) < 64 or address in domain.addresses:
                    domain.addresses[address] += 1
                if len(known) < 512:
                    known.add(address)
        if name.endswith((".arpa", ".local", ".localdomain", ".lan", ".home")) or "." not in name:
            return
        self._talk(self.talks, client, held, row, name[: -len(held) - 1])
        if is_public_ip(row["server"]) and not is_public_ip(client):
            self._talk(self.outside, client, row["server"], row, "")
        if missing and plausible_domain(name) and (held in self.missing[client] or len(self.missing[client]) < MAX_NAMES):
            self.missing[client].setdefault(held, _Name(held, ts, row["packet"])).servers[row["server"]] += 1
        elif addresses:
            self.existing[client].setdefault(held, addresses[0])
        last = name.rsplit(".", 1)[-1]
        why = "onion" if last == "onion" else "gateway" if tor_gateway(name) else "outside" if last in _OUTSIDE else \
            "dynamic" if dynamic_dns_provider(name) else "tunnel" if tunnel_service(name) else ""
        if why:
            hit = self.telling.setdefault((why, client, name), _Name(name, ts, row["packet"]))
            hit.servers[row["server"]] += 1
            hit.addresses.update(dict.fromkeys(addresses))
            hit.missing = missing
        elif name[0].isdigit() and (listed := _BLOCKLIST.fullmatch(name)):
            about = ".".join(reversed(listed[1].strip(".").split(".")))
            lists, first = self.listed.setdefault((client, about), (set(), _Name(about, ts, row["packet"])))
            lists.add(listed[2])
            first.servers[row["server"]] += 1

    def _talk(self, talks: dict[tuple[str, str], _Talk], client: str, other: str, row: dict[str, Any], head: str) -> None:
        talk = talks.get((client, other))
        if talk is None:
            talk = talks[client, other] = _Talk(client, other, row["ts"], row["packet"])
        talk.kinds[row["qtype"]] += 1
        talk.servers[row["server"]] += 1
        if row["name"] not in talk.names and len(talk.names) < MAX_NAMES:
            talk.names[row["name"]] = None
            talk.letters += len(head)
            talk.coded += is_coded(head)

    def _records(self, row: dict[str, Any], said: Said, addresses: list[str]) -> None:
        name, client = row["name"], row["client"]
        answers = [record for record in said.message.records if record.section == 1]
        for record in answers:
            if record.kind == wire.SIG and len(record.data) > 1 << 15:
                self.overlong.setdefault((said.src, client), (name, len(record.data), said))
            if record.kind not in _ROOMY:
                continue
            data = b"".join(wire.texts(record.data)) if record.kind in (wire.TXT, wire.SPF) else record.data
            talk = self.talks.get((client, registered_domain(name)))
            if talk is not None and talk.received < _MOST_PIECES:
                talk.received += len(data)
                talk.pieces.setdefault(name, data)
            kind = script_type(data.lstrip(b"@")) if len(data) > 32 else ""
            if kind:
                self.scripts.setdefault((client, name, kind), (kind, len(data), said))
        first_octets = {address.split(".")[0] for address in addresses if ":" not in address}
        if len(first_octets) >= _FLUX_NETWORKS and (client, name) not in self.flux:
            fresh = min(record.ttl for record in answers if record.kind == wire.A)
            other = name.startswith("irc.") or name.endswith("pool.ntp.org") or fresh > 1800
            if not other and not any(is_cdn_domain(one) for one in (name, *(record.value for record in answers if record.kind == wire.CNAME))):
                self.flux[client, name] = (set(addresses), fresh, said)

    def again(self, row: dict[str, Any], first: Said, said: Said, unasked: bool) -> None:
        if row["qtype"] in ("AXFR", "IXFR"):
            self._copy(row, said)
        elif unasked and row["protocol"] == "DNS" and not said.tcp and len(self.differing) < 1000:
            self.differing.append((row, first, said))

    def _copy(self, row: dict[str, Any], said: Optional[Said]) -> None:
        key = (row["client"], row["server"], row["packet"])
        if key not in self.copies:
            work = ZoneWork(row["ts"], row["packet"], row["client"], row["server"], row["name"], "copy asked for", "no answer captured")
            self.copies[key] = (work, [0, 0, 0, 0])
            self.sum.zones.append(work)
        if said is None:
            return
        work, tally = self.copies[key]
        records = [record for record in said.message.records if record.section == 1]
        for at, count in enumerate((len(records), said.size, 1, sum(record.kind == wire.SOA for record in records))):
            tally[at] += count
        if said.message.result != wire.NO_ERROR:
            work.outcome = f"refused ({wire.result_name(said.message.result)})"
        elif not tally[0]:
            work.outcome = "refused (an empty answer)"
        else:
            work.outcome = f"{plural(tally[0], 'record')}, {size_of(tally[1])}" + ("" if tally[3] > 1 or row["qtype"] == "IXFR" else ", not to its end")

    # ---- the end

    def result(self, total_packets: int) -> DnsSummary:
        total = self.sum
        total.total_packets = total_packets
        for server in self.servers.values():
            waits = sorted(self.waits.get(server.address, ()))
            if waits:
                server.waits = {"min": waits[0], "max": waits[-1], "p50": waits[len(waits) // 2], "count": len(waits)}
        for address, names in self.names_of.items():
            self.clients[address].name_count = len(names)
        total.servers = sorted(self.servers.values(), key=lambda row: (-row.query_count, row.address))
        total.clients = sorted(self.clients.values(), key=lambda row: (-row.query_count, row.address))
        total.domains = sorted(self.domains.values(), key=lambda row: (-row.query_count, row.domain))
        total.local_names = sorted(self.local.values(), key=lambda row: (-row.query_count, row.protocol, row.name))
        total.zones.sort(key=lambda row: (row.ts or 0.0, row.packet))
        total.protocol_counts += Counter()  # without the zeros
        if total.first_seen is not None and total.last_seen is not None:
            total.duration_seconds = total.last_seen - total.first_seen
        total.detections = _findings(self)
        return total


# ---- findings ------------------------------------------------------------


def _finding(severity: str, title: str, details: str, src: str, dst: str, ts: Optional[float], packet: int, attack: str = "",
             evidence: Sequence[str] = (), others: Optional[Counter[str]] = None) -> dict[str, object]:
    out: dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": ts, "packet": packet}
    if attack:
        out["attack"] = attack
    if evidence:
        out["evidence"] = list(evidence)
    if others and len(others) > 1:
        out["top_destinations"] = others.most_common(10)
    return out


def _put_together(pieces: Sequence[bytes]) -> tuple[bytes, bool]:
    """What the answers hold one after another, out of Base64 where all of
    them are that: each for itself, or cut out of one long text."""
    texts = [found[1].translate(None, b"=") if (found := _CODED.fullmatch(piece)) else b"" for piece in pieces]
    if not all(texts) or any(b"-" in text or b"_" in text for text in texts):
        return b"".join(pieces), False
    if any(len(text) % 4 == 1 for text in texts):  # no whole number of bytes: cut anywhere
        texts = [b"".join(texts)]
    return b"".join(base64.b64decode(text + b"=" * (-len(text) % 4)) for text in texts if len(text) % 4 != 1), True


def _what_it_is(data: bytes) -> str:
    program, kind = decode_program(data), script_type(data) or detect_file_type_bytes(data)
    if program:
        return f"a Windows program under {program[0]}"
    return "data of no known type" if kind in NO_SIGNATURE else f"a {kind}" + ("" if kind in SCRIPT_FILE_TYPES else " file")


def _short(name: str) -> str:
    return name if len(name) <= 60 else f"{name[:28]}…{name[-28:]}"


def _asked_for_nothing_else(read: _Traffic, talk: _Talk) -> bool:
    """Whether the servers of a talk are on the internet and were asked for
    that one domain alone: no resolver, but whoever poses as the domain's."""
    return all((other := read.outside.get((talk.client, server))) and all(registered_domain(name) == talk.domain for name in other.names)
               for server in talk.servers)


def _told_of(tunnel: Tunnel) -> tuple[str, str, str]:
    """(severity, title, text) of a tunnel whose tool is known."""
    moved = f"({size_of(tunnel.up)} out, {size_of(tunnel.down)} in)"
    names = f"{plural(tunnel.lookups, 'lookup')} ({' and '.join(kind for kind, _n in tunnel.kinds.most_common(2))}) under {tunnel.domain}"
    names += f" on port {tunnel.port}" if tunnel.port != 53 else ""
    if tunnel.tool == CAV3RN:
        way = Tunnels.channel(tunnel.asked.get("m", ""))
        wants = some([what for which, what in (
            ("m", "which way its orders come" + (f" ({tunnel.asked.get('m')}: through {way})" if way else "")),
            ("q", "whether its Apps Script is still in use"), ("p", "for the number of the new one")) if which in tunnel.asked], 3)
        text = f"client {tunnel.called} asks {tunnel.domain} {wants}" + ("" if tunnel.state == OPENED else "; no answer")
        return "high" if tunnel.state == OPENED else "warning", "CAV3RN malware asks for its channel", text
    if tunnel.tool == IODINE:
        given = f"; the server {tunnel.addresses[0]} gave the client the address {tunnel.addresses[1]}" if tunnel.addresses[0] else ""
        past = f"{plural(tunnel.raw_packets, 'message')} straight to port {tunnel.port}, not as DNS" if tunnel.raw_packets else ""
        if tunnel.state == REFUSED:
            return "warning", "DNS tunnel refused (iodine)", f"{names}: its server refuses the client, {tunnel.why}"
        if tunnel.up or tunnel.down:
            by = f"{names}, then {past}" if past and tunnel.domain else past or names
            return "high", "Data tunnelled through DNS (iodine)", f"IP packets {moved} by {by}{given}"
        if tunnel.state == OPENED:
            return "warning", "DNS tunnel opened (iodine)", f"{names}{given}; no packet went through"
        return "warning", "DNS tunnel tried (iodine)", f"{names}: no server of iodine answered"
    session = f"{'an encrypted session' if tunnel.is_encrypted else 'a session'}" if tunnel.sessions == 1 else f"{tunnel.sessions:,} sessions"
    called = f' called "{tunnel.called}"' if tunnel.called else ""
    if tunnel.state != OPENED:
        return "warning", "DNS tunnel tried (dnscat2)", f"{names}: no answer belongs to the session of the client"
    where = names if tunnel.domain else f"{plural(tunnel.lookups, 'lookup')} without a domain"
    return "high", "Data tunnelled through DNS (dnscat2)", f"{session}{called} {moved} in {where}"


def _by_known_tools(read: _Traffic) -> Iterable[tuple[Tunnel, dict[str, object]]]:
    for tunnel in read.known.found():
        severity, title, text = _told_of(tunnel)
        server = tunnel.servers.most_common(1)[0][0] if tunnel.servers else ""
        evidence = [f"such as {tunnel.sample[:200]}"] if tunnel.sample else []
        yield tunnel, _finding(severity, title, text, tunnel.client, server, tunnel.ts, tunnel.packet, "T1071.004", evidence, tunnel.servers)


def _tunnels(read: _Traffic) -> tuple[list[dict[str, object]], set[tuple[str, str]]]:
    """Domains whose names or answers carry data; and which servers of which
    clients that explains."""
    out, told = [], set()
    for tunnel, finding in _by_known_tools(read):
        out.append(finding)
        read.tunnels.add((tunnel.client, registered_domain(tunnel.domain)))
        told.update((tunnel.client, one) for one in tunnel.servers)
    known = set(read.tunnels)
    for (client, domain), talk in read.talks.items():
        if (client, domain) in known or domain in _REPUTATION or is_cdn_domain(domain) and not _asked_for_nothing_else(read, talk):
            continue
        names = len(talk.names)
        pieces = [piece for piece in talk.pieces.values() if piece]
        coded = [piece for piece in pieces if _CODED.fullmatch(piece) or not is_text(piece)]
        # Of what is asked for, nothing but tunnels wants NULL records, or the type without a name that iodine takes.
        up = names >= 10 and talk.coded >= 0.8 * names and talk.letters >= 250 or talk.kinds["NULL"] + talk.kinds["TYPE65399"] >= 10
        down = len(coded) >= 5 and len(coded) >= 0.8 * len(pieces) and sum(map(len, coded)) >= 1000
        if not (up or down):
            continue
        server = talk.servers.most_common(1)[0][0]
        read.tunnels.add((client, domain))
        told.update((client, one) for one in talk.servers)
        kinds = " and ".join(kind for kind, _n in talk.kinds.most_common(2))
        text = f"{names:,} names under {domain} asked for ({kinds}): {size_of(talk.letters)} sent in the names, {size_of(talk.received)} received in the answers"
        evidence = [f"such as {max(talk.names, key=len)[:200]}"]
        if down:
            data, decoded = _put_together(coded)
            text += f"; put together they are {_what_it_is(data)}" + (" in Base64" if decoded else "")
            evidence.append(f"{plural(len(data), 'byte')} put together from {plural(len(coded), 'answer')}, sha256 {hashlib.sha256(data).hexdigest()}")
        out.append(_finding("high", "Data tunnelled through DNS", text, client, server, talk.ts, talk.packet, "T1071.004", evidence, talk.servers))
    return out, told


def _scripts(read: _Traffic) -> list[dict[str, object]]:
    return [
        _finding("high", "Script code in a TXT record", f"{name} answers with a {kind}, {plural(size, 'byte')}", client, said.src, said.ts, said.packet,
                 "T1071.004")
        for (client, name, _kind), (kind, size, said) in read.scripts.items()
    ]


def _made_up(read: _Traffic) -> tuple[list[dict[str, object]], set[str]]:
    """Domains of random letters that don't exist: a program tries one after
    the other for the one that its master has registered."""
    out, told = [], set()
    for client, missing in read.missing.items():
        # The odd name made of words is somebody's mistake, not the program's.
        names = {held: hit for held, hit in missing.items() if held not in read.existing[client]
                 and 2 * _usual([held.split(".")[0]])[0] < max(1, _usual([held.split(".")[0]])[1])}
        labels = [held.split(".")[0] for held in names]
        if len(labels) < _FEW_DOMAINS or not _random(labels):
            continue
        first = min(names.values(), key=lambda hit: hit.packet)
        servers = sum((hit.servers for hit in names.values()), Counter())
        usual, pairs = _usual(labels)
        alike = [f"{held} ({address})" for held, address in read.existing[client].items()
                 if _reads_random(held.split(".")[0]) and not is_vendor_domain(held) and not is_cdn_domain(held)]
        sample = sorted(names, key=lambda held: not _reads_random(held.split(".")[0]))[:2]
        text = f"{len(names):,} domains tried that don't exist, " + (
            f"and {some(alike, 2)}, which {'does' if len(alike) == 1 else 'do'}" if alike else f"such as {' and '.join(sample)}")
        text += f": {usual / pairs:.0%} of their letter pairs are common ones, in names made of words half of them are"
        told.update(names)
        out.append(_finding("high" if len(names) >= _MANY_DOMAINS else "warning", "Domains made up by an algorithm", text, client,
                            servers.most_common(1)[0][0], first.ts, first.packet, "T1568.002", [", ".join(list(names)[:40])], servers))
    return out, told


def _fluxes(read: _Traffic) -> list[dict[str, object]]:
    out = []
    for client in dict.fromkeys(client for client, _name in read.flux):
        found = {name: row for (one, name), row in read.flux.items() if one == client and (client, registered_domain(name)) not in read.tunnels}
        if not found:
            continue
        name, (addresses, fresh, said) = max(found.items(), key=lambda item: len(item[1][0]))
        networks = len({address.split(".")[0] for address in addresses})
        text = f"{name} leads to {len(addresses)} addresses in {networks} networks far apart, valid for {format_duration(fresh)}"
        if len(found) > 1:
            text += f"; {some([other for other in found if other != name], 3)}, too"
        first = min(found.values(), key=lambda row: row[2].packet)[2]
        out.append(_finding("high", "Fast flux domain looked up", text, client, said.src, first.ts, first.packet, "T1568.001",
                            [f"{name}: {', '.join(sorted(row[0]))}" for name, row in found.items()]))
    return out


def _telling_names(read: _Traffic, made_up: set[str]) -> list[dict[str, object]]:
    kinds = {
        "onion": ("Tor hidden service looked up", "T1090.003", "only the Tor network knows where that is"),
        "gateway": ("Tor gateway looked up", "T1090.003", "a website that leads to a Tor hidden service"),
        "outside": ("Name outside the public DNS looked up", "T1568", ""),
        "dynamic": ("Dynamic DNS name looked up", "T1568", "a provider where anybody gets a name for any address"),
        "tunnel": (TUNNEL_ASKED, "T1572", ""),
    }
    out = []
    for why, (title, attack, meaning) in kinds.items():
        by_client: dict[str, list[_Name]] = defaultdict(list)
        for (kind, client, _name), hit in read.telling.items():
            if kind == why and registered_domain(hit.name) not in made_up:
                by_client[client].append(hit)
        for client, hits in by_client.items():
            servers = sum((hit.servers for hit in hits), Counter())
            if why == "outside":
                meaning = f"only servers of {' and '.join(sorted({_OUTSIDE[hit.name.rsplit('.', 1)[-1]] for hit in hits}))} know such names"
            elif why == "tunnel":
                services = sorted({tunnel_service(hit.name) for hit in hits})
                meaning = f"{some(services)} {'gives' if len(services) == 1 else 'give'} a host behind a firewall a name on the internet"
            text = f"{some([_short(hit.name) + (f' ({next(iter(hit.addresses))})' if hit.addresses else '') for hit in hits], 3)}: {meaning}"
            if not any(hit.addresses for hit in hits):
                text += "; it doesn't exist" if all(hit.missing for hit in hits) else "; no address came back"
            out.append(_finding("warning", title, text, client, servers.most_common(1)[0][0], hits[0].ts, hits[0].packet, attack,
                                [f"{hit.name}: {', '.join(hit.addresses) or 'no address'}, packet {hit.packet:,}" for hit in hits[:20]], servers))
    return out


def _blocklists(read: _Traffic) -> list[dict[str, object]]:
    """A mail server asks about everybody who sends; a program that asks many
    lists about one address wants to know whether it can send itself."""
    out = []
    for (client, about), (lists, first) in read.listed.items():
        if len(lists) >= 3 and sum(one == client for one, _about in read.listed) <= 2:
            out.append(_finding("warning", "Spam blocklists asked about one address",
                                f"{len(lists)} lists asked whether {about} is on them ({some(sorted(lists), 3)}): spambots check their own address so", client,
                                first.servers.most_common(1)[0][0], first.ts, first.packet, "T1016"))
    return out


def _past_the_resolver(read: _Traffic, told: set[tuple[str, str]]) -> list[dict[str, object]]:
    """Hosts that use the network's name server, and for some names one on the
    internet that isn't a resolver for everybody."""
    out = []
    own = {client: next((server for server, _n in row.servers.most_common()
                         if not is_public_ip(server) and read.servers[server].answered_count), "") for client, row in read.clients.items()}
    for client in dict.fromkeys(client for client, _server in read.outside):
        if not own.get(client) or client in read.answering:
            continue
        asked = [talk for (one, server), talk in read.outside.items() if one == client and server not in PUBLIC_RESOLVERS and (one, server) not in told]
        names = {name: None for talk in asked for name in talk.names if name.rsplit(".", 1)[-1] not in _OUTSIDE}
        if not names:
            continue
        servers = Counter({talk.domain: sum(talk.kinds.values()) for talk in asked})
        answered = any(read.servers[server].answered_count for server in servers)
        first = min(asked, key=lambda talk: talk.packet)
        text = (f"{some([server for server, _n in servers.most_common()], 2)} asked for {some(map(_short, names), 3)}, though {own[client]} is the host's "
                "name server"
                + ("" if answered else "; no answer"))
        out.append(_finding("warning" if answered else "low", "Lookups sent past the network's name server", text, client,
                            servers.most_common(1)[0][0], first.ts, first.packet, "T1071.004", [], servers))
    return out


def _forged(read: _Traffic) -> list[dict[str, object]]:
    """Two answers to one question that lead to different places."""
    out = []
    for row, first, second in read.differing:
        led = [{record.value for record in said.message.records if record.section == 1 and record.kind in (wire.A, wire.AAAA)} for said in (first, second)]
        aliases = [record.value for said in (first, second) for record in said.message.records if record.kind == wire.CNAME]
        if not all(led) or led[0] & led[1] or any(is_cdn_domain(name) for name in (row["name"], *aliases)):
            continue
        inside = [{is_public_ip(address) for address in addresses} for addresses in led]
        near = {address.rsplit(".", 2)[0] for address in led[0]} & {address.rsplit(".", 2)[0] for address in led[1]}
        if near:
            continue
        out.append(_finding(
            "high" if inside[0] != inside[1] else "warning", "Two different answers to one lookup",
            f"{row['name']} is {some(sorted(led[0]), 2)} by the first and {some(sorted(led[1]), 2)} by the second answer, "
            f"{format_duration((second.ts or 0) - (first.ts or 0))} later: one of them is forged", row["server"], row["client"], first.ts, first.packet,
            "T1557", [f"packets {first.packet:,} and {second.packet:,}, both for the query in packet {row['packet']:,}"]))
    return out


def _impostors(read: _Traffic) -> list[dict[str, object]]:
    out = []
    for (protocol, host), (names, asked_by, first) in read.posing.items():
        own = dict.fromkeys(name.split(".")[0] for name in names)
        if len(own) < (2 if protocol == "LLMNR" else 4) and not own.keys() & {"wpad", "isatap", "proxysrv"}:
            continue
        victims = Counter({address: n for address, n in asked_by.items() if address not in GROUPS})
        out.append({
            **_finding("high", f"Host poses as any name over {protocol}",
                       f"{host} answers for {some(sorted(own, key=lambda name: name != 'wpad'), 4)}"
                       + (f", asked by {plural(len(victims), 'host')}" if victims else "")
                       + ": who believes it sends it a logon", host, victims.most_common(1)[0][0] if victims else "", first.ts, first.packet, "T1557.001",
                       [f"{name}: {', '.join(sorted(addresses))}" for name, addresses in list(names.items())[:20]], victims),
        })
    return out


def _zones(read: _Traffic) -> list[dict[str, object]]:
    out = []
    for work, tally in read.copies.values():
        if work.client in read.answering:
            continue  # a name server that keeps a copy
        outside = is_outside(work.client, work.server)
        if work.outcome.startswith("no answer"):
            severity, title, text = "low", "Zone transfer asked for", f"{work.zone}, no answer captured"
        elif work.outcome.startswith("refused"):
            severity, title, text = "low", "Zone transfer refused", f"{work.zone}, {work.outcome.removeprefix('refused ').strip('()')}"
        else:
            severity, title = "high" if outside else "warning", "Zone transferred"
            text = f"{work.zone}: {work.outcome}, that is all of its names and addresses"
        out.append(_finding(severity, title, text, work.client, work.server, work.ts, work.packet, "T1590.002" if tally[0] else ""))
    return out


def _elsewhere(read: _Traffic, told: set[tuple[str, str]]) -> list[dict[str, object]]:
    """Name servers on ports of their own, unless a tunnel through them is
    told; those that the same host asks together."""
    asked: dict[tuple[str, bool], list[tuple[Elsewhere, str, int, int]]] = {}
    for (server, port), place in read.elsewhere.items():
        left = [client for client, _n in place.clients.most_common() if (client, server) not in told]
        if left:
            asked.setdefault((left[0], is_outside(server, left[0])), []).append((place, server, port, len(left)))
    out = []
    for (client, outside), places in asked.items():
        first, server, port, clients = min(places, key=lambda one: one[0].packet)
        ports = some([str(one) for one in dict.fromkeys(there[2] for there in places)], 3)
        text = f"UDP port {ports}" + (f", {plural(clients, 'client')}" if clients > 1 and len(places) == 1 else "")
        text += f", {plural(len(places), 'server')}" if len(places) > 1 else ""
        others = Counter({there[1]: sum(there[0].clients.values()) for there in places})
        out.append(_finding("warning" if outside else "low", "DNS on an unusual port", text + (": lookups go past the rules for port 53" if outside else ""),
                            client, server, first.ts, first.packet, "T1571" if outside else "", others=others))
    return out


def _strange(read: _Traffic) -> list[dict[str, object]]:
    out = []
    for (client, server, tcp), other in read.strangers.items():
        spoken = spoken_by(other.opening)
        if (client, server, tcp) in read.dns_between or is_public_ip(server) == is_public_ip(client) or spoken == "TLS":
            continue
        what = f"{spoken} on" if spoken not in ("unknown", "a text protocol") else "no protocol known here on"
        text = f"{what} {'TCP' if tcp else 'UDP'} port 53, {size_of(other.sent)} out, " + (f"{size_of(other.received)} in" if other.received else "no answer")
        out.append(_finding("warning" if other.received and other.sent else "low", "Something other than DNS on port 53", text, client, server, other.ts,
                            other.packet, "T1571", [f"begins with {other.opening[:16].hex(' ')}"]))
    # The same program that tries one server after the other is one finding.
    alike: dict[tuple, dict[str, object]] = {}
    for item in out:
        key = (item["src"], item["severity"], str(item["details"]).split(",")[0])
        first = alike.setdefault(key, item)
        if first is not item:
            first.setdefault("top_destinations", [(first["dst"], 1)]).append((item["dst"], 1))  # type: ignore[attr-defined]
    for item in alike.values():
        if item.get("top_destinations"):
            item["details"] = f"{item['details']}; {len(item['top_destinations'])} servers in all"  # type: ignore[arg-type]
    return list(alike.values())


def _overlong(read: _Traffic) -> list[dict[str, object]]:
    return [
        _finding("high", "SIGRed exploit sent to a DNS server", f"{name} is answered with a SIG record of {plural(size, 'byte')}, which overflows the "
                 "cache of an unpatched Windows DNS server (CVE-2020-1350)", src, client, said.ts, said.packet, "T1210")
        for (src, client), (name, size, said) in read.overlong.items()
    ]


def _findings(read: _Traffic) -> list[dict[str, object]]:
    tunnels, explained = _tunnels(read)
    generated, made_up = _made_up(read)
    return [
        *tunnels, *_scripts(read), *generated, *_fluxes(read), *_impostors(read), *_forged(read), *_overlong(read), *_zones(read),
        *_past_the_resolver(read, explained), *_strange(read), *_elsewhere(read, explained), *_telling_names(read, made_up), *_blocklists(read),
    ]


# ---- the capture ---------------------------------------------------------


@memoize_analysis
def analyze_dns_traffic(path: Path, show_status: bool = True, packets: Optional[list[object]] = None, meta: Optional[PcapMeta] = None) -> DnsReading:
    """The messages of DNS, mDNS and LLMNR, read once for --dns and --dnsqueries."""
    traffic = _Traffic()
    total = skipped = 0
    first_error = ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        try:
            traffic.feed(pkt, frame_number(pkt, total))
        except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    traffic.finish()
    errors = []
    if skipped:
        errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds.")
    if traffic.full:
        errors.append(f"More than {MAX_NAMES:,} different names or domains: the others are counted, but not listed or judged (PCAPPER_MAX_DNS_UNIQUE).")
    summary = traffic.result(total)
    summary.path, summary.errors = path, errors
    return DnsReading(total, traffic.rows, traffic.unlisted, errors, summary, frozenset(traffic.tunnels),
                      {place: len(row.clients) for place, row in traffic.elsewhere.items()})


def _reputation(summary: DnsSummary) -> list[dict[str, object]]:
    """What VirusTotal says of the names that were asked for."""
    if not network_egress_allowed():
        summary.errors.append("VirusTotal lookups skipped: network egress is disabled.")
        return []
    key = vt_api_key()
    if not key:
        summary.errors.append("VT_API_KEY is not set; skipping VirusTotal lookups.")
        return []
    counts: Counter[str] = Counter()
    for row in summary.domains:
        counts[row.domain] += row.query_count
        counts.update({name: n for name, n in row.names.items() if name != row.domain})
    summary.vt_results, errors = _vt_lookup_domains([name for name, _n in counts.most_common()], key)
    summary.errors += errors
    out = []
    for name, info in summary.vt_results.items():
        bad, doubtful = (int(str(info.get(kind) or 0)) for kind in ("malicious", "suspicious"))
        row = next((row for row in summary.domains if name == row.domain or name in row.names), None)
        if row is None or not (bad or doubtful) or name != row.domain and int(str((summary.vt_results.get(row.domain) or {}).get("malicious") or 0)):
            continue
        item = _finding("high" if bad else "warning", "Domain known to VirusTotal", f"{name}: {plural(bad, 'engine')} call it malicious, {doubtful:,} suspicious",
                        row.clients.most_common(1)[0][0], next(iter(row.addresses), ""), row.first_seen, 0,
                        evidence=[str(info["report_url"])] if info.get("report_url") else [])
        item.pop("packet")
        if len(row.clients) > 1:
            item["top_sources"] = row.clients.most_common(10)
        out.append(item)
    return out


@memoize_analysis
def analyze_dns(
    path: Path,
    show_status: bool = True,
    packets: Optional[list[object]] = None,
    meta: Optional[PcapMeta] = None,
    vt_lookup: bool = False,
) -> DnsSummary:
    from .beacon import beacons_over

    reading = analyze_dns_traffic(path, show_status=show_status, packets=packets, meta=meta)
    regular, beacon_errors = beacons_over("DNS", path, packets, meta)
    summary = replace(reading.summary, errors=[*reading.errors, *beacon_errors])
    summary.detections = [*reading.summary.detections, *(_reputation(summary) if vt_lookup else []), *regular]
    return summary
