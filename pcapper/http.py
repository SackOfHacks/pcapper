"""HTTP/1 requests with the answers they got.

The messages are read by :class:`pcapper.webrequests.WebReader`, the reader
``--webrequests`` uses: a request sent again is one request, one spread over
several segments is whole, and each has its own answer, so that an attack can
be graded by what the server said to it.
"""

from __future__ import annotations

import base64
import binascii
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote, urlparse

from .dns import vt_lookup_candidate
from .file_types import disguise
from .files import _safe_decompress
from .lookups import api_request, read_json, vt_attributes
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .vendor_hosts import anybodys_site, is_vendor_domain, registered_domain, tunnel_finding, tunnel_service
from .utils import (
    limit_note,
    counter_inc,
    env_int,
    form_fields,
    is_outside,
    is_public_ip,
    is_public_name,
    memoize_analysis,
    network_egress_allowed,
    packet_length,
    plural,
    some,
    text_of,
    vt_api_key,
)
from .web_attacks import asks_own_address, attacks_in, client_of, opens_shares, scanner_of
from .webrequests import MAX_REQUEST_BODY, Response, WebReader, _Answer, _Connection, _Request

try:
    from scapy.layers.inet import TCP  # type: ignore
except Exception:  # pragma: no cover
    TCP = None  # type: ignore

_WINDOWS_NT_RE = re.compile(r"Windows NT (\d+\.\d+)")
_WINDOWS = {
    "5.0": "Windows 2000", "5.1": "Windows XP", "5.2": "Windows Server 2003", "6.0": "Windows Vista", "6.1": "Windows 7",
    "6.2": "Windows 8", "6.3": "Windows 8.1", "10.0": "Windows 10 or 11",
}
_TOKEN_RE = re.compile(r"(?i)(session|sessid|jsessionid|phpsessid|token|auth|sid)=([A-Za-z0-9._-]{6,})")
_SESSION_COOKIE_RE = re.compile(r"(?i)sess|sid$|token|auth|ticket|remember|jwt")
_UNIQUE_RE = re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{16,}")  # a value nobody else gets, not "s_cc=true; s_sq=;"
_FILENAME_DISPOSITION_RE = re.compile(r"filename=\"?([^\";]+)", re.IGNORECASE)
_EXTENSIONLESS_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{16,}")
_IP_ALONE_RE = re.compile(r"\s*\"?(\d{1,3}(?:\.\d{1,3}){3})\"?\s*")
_PASSWORD_FIELD_RE = re.compile(r"(?i)pass|pwd")
_USER_FIELD_RE = re.compile(r"(?i)user|login|e?mail|^uname$|^log$|^account$|^name$")
# A file that the web server would run if somebody asked for it.
_SERVER_SCRIPT = r"\.(?:php\d?|phtml|jspx?|aspx?|ashx|asmx|cfm|war|cgi|pl)"
_SCRIPT_UPLOAD_RE = re.compile(rf"filename=\"([^\"\r\n]{{1,200}}{_SERVER_SCRIPT}(?:[;.][^\"\r\n]{{0,20}})?)\"", re.IGNORECASE)
_SCRIPT_NAME_RE = re.compile(rf"/([^/]+{_SERVER_SCRIPT})/?$", re.IGNORECASE)
_WEB_PORTS = frozenset({"80", "443", "563", "8080", "8443"})
# Bounded per-entity sample lists; see the DNS analyzer for the same pattern.
_MAX_POST_PAYLOADS = 2000
_MAX_PAGES = 5000
_MAX_AGENTS = 50
_MAX_COOKIES = 50000
# Pages that are not there: a scan asks for many, a broken site for a few.
_SCAN_PAGES = 20
_GUESSES = 10
_SPRAYED_USERS = 5

MAX_HTTP_UNIQUE = env_int("PCAPPER_MAX_HTTP_UNIQUE", 50000, minimum=1)
MAX_HTTP_CONVERSATIONS = env_int("PCAPPER_MAX_HTTP_CONVERSATIONS", 50000, minimum=1)
MAX_VT_CACHE = env_int("PCAPPER_VT_CACHE_SIZE", 2048, minimum=1)
MAX_VT_LOOKUPS = env_int("PCAPPER_VT_MAX_LOOKUPS", 500, minimum=1)
VT_TIMEOUT = float(env_int("PCAPPER_VT_TIMEOUT", 8, minimum=1))
VT_BUDGET_SECONDS = float(env_int("PCAPPER_VT_BUDGET_SECONDS", 120, minimum=1))

_VT_CACHE: "OrderedDict[str, dict[str, object]]" = OrderedDict()


@dataclass
class HttpConversation:
    """What one client asked of one server; the bytes are those of the
    connections that carried it, headers and bodies."""

    client_ip: str
    server_ip: str
    requests: int = 0
    responses: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    methods: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class HttpHost:
    """A web host: the name requests put in their Host header, or the address
    of a server that was asked without one."""

    host: str
    requests: int = 0
    addresses: Counter[str] = field(default_factory=Counter)
    clients: Counter[str] = field(default_factory=Counter)
    methods: Counter[str] = field(default_factory=Counter)
    statuses: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class HttpAgent:
    """A User-Agent, who sent it and which hosts it was sent to."""

    user_agent: str
    requests: int = 0
    clients: Counter[str] = field(default_factory=Counter)
    hosts: Counter[str] = field(default_factory=Counter)


@dataclass(frozen=True)
class HttpSummary:
    path: Path
    total_packets: int
    total_bytes: int
    total_requests: int
    total_responses: int
    unique_clients: int
    unique_servers: int
    method_counts: Counter[str]
    status_counts: Counter[str]
    version_counts: Counter[str]
    hosts: list[HttpHost]
    host_counts: Counter[str]
    host_ip_counts: dict[str, Counter[str]]
    url_counts: Counter[str]
    referrer_counts: Counter[str]
    referrer_request_host_counts: dict[str, Counter[str]]
    agents: list[HttpAgent]
    user_agents: Counter[str]
    server_headers: Counter[str]
    content_types: Counter[str]
    file_artifacts: Counter[str]
    session_tokens: Counter[str]
    client_counts: Counter[str]
    server_counts: Counter[str]
    server_host_counts: dict[str, Counter[str]]
    post_payloads: list[dict[str, object]]
    downloads: list[dict[str, object]]
    conversations: list[HttpConversation]
    detections: list[dict[str, object]]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]

    def to_dict(self) -> dict[str, object]:
        def plain(value: object) -> object:
            if isinstance(value, dict):
                return {key: plain(item) for key, item in value.items()}
            return [plain(item) for item in value] if isinstance(value, list) else value

        rows = ("hosts", "agents", "conversations")
        out = {name: plain(value) for name, value in vars(self).items() if name not in rows}
        out.update({name: [{key: plain(value) for key, value in vars(row).items()} for row in getattr(self, name)] for name in rows})
        out["path"] = str(self.path)
        return out


def _extract_url(host: str, uri: str) -> str:
    """The URL of a request: absolute as a proxy is asked, "OPTIONS *", or a path."""
    if uri.startswith(("http://", "https://")):
        return uri
    return f"http://{host}" + (uri if uri.startswith("/") else "" if uri == "*" else f"/{uri}")


def _safe_urlparse(url: str):
    """urlparse() that never raises. Python's urlsplit rejects malformed
    netlocs (e.g. an unbalanced IPv6 bracket -> "Invalid IPv6 URL"), which would
    otherwise crash the whole HTTP analysis on a single bad request URL."""
    try:
        return urlparse(url)
    except ValueError:
        return urlparse("")


def _normalize_host(host: str) -> str:
    value = host.strip().lower()
    parsed = _safe_urlparse(f"//{value}")
    return parsed.hostname or value.split(":", 1)[0]


def _extract_filename(headers: dict[str, str], uri: str) -> Optional[str]:
    match = _FILENAME_DISPOSITION_RE.search(headers.get("content-disposition", ""))
    if match:
        return match.group(1)
    if "/" in uri:
        name = uri.split("?")[0].rsplit("/", 1)[-1]
        if "." in name:
            return name
        # Malware delivery paths are sometimes extensionless random-like tokens.
        # Keep strict bounds to avoid normal endpoint path noise.
        if len(name) >= 24 and _EXTENSIONLESS_TOKEN_RE.fullmatch(name):
            return name
    return None


def _extract_tokens(text: str) -> list[str]:
    return [match.group(0) for match in _TOKEN_RE.finditer(text)]


def _vt_url_id(url: str) -> str:
    return (
        base64.urlsafe_b64encode(url.encode("utf-8", errors="ignore"))
        .decode("ascii")
        .rstrip("=")
    )


def _vt_lookup_domain(
    domain: str, api_key: str
) -> tuple[Optional[dict[str, object]], Optional[str]]:
    if not network_egress_allowed():
        return None, f"VT lookup skipped for {domain}: network egress is disabled."
    # Wire-derived name: percent-encode so it cannot rewrite the request path.
    vt_url = "https://www.virustotal.com/api/v3/domains/" + urllib.parse.quote(domain, safe="")
    req = api_request(vt_url, secrets={"x-apikey": api_key})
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
        "target": domain,
        "type": "domain",
        "harmless": int(stats.get("harmless", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "malicious": int(stats.get("malicious", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "reputation": attrs.get("reputation", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "report_url": f"https://www.virustotal.com/gui/domain/{domain}",
    }
    return result, None


def _vt_lookup_url(
    url: str, api_key: str
) -> tuple[Optional[dict[str, object]], Optional[str]]:
    if not network_egress_allowed():
        return None, f"VT lookup skipped for {url}: network egress is disabled."
    url_id = _vt_url_id(url)
    vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    req = api_request(vt_url, secrets={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=VT_TIMEOUT) as resp:
            if resp.status != 200:
                return None, f"VT lookup failed for {url}: HTTP {resp.status}"
            payload = read_json(resp)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None, None
        return None, f"VT lookup failed for {url}: HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, f"VT lookup failed for {url}: {exc.reason}"
    except Exception as exc:
        return None, f"VT lookup failed for {url}: {type(exc).__name__}: {exc}"

    attrs = vt_attributes(payload)
    stats = attrs.get("last_analysis_stats", {}) or {}
    result = {
        "target": url,
        "type": "url",
        "harmless": int(stats.get("harmless", 0) or 0),
        "suspicious": int(stats.get("suspicious", 0) or 0),
        "malicious": int(stats.get("malicious", 0) or 0),
        "undetected": int(stats.get("undetected", 0) or 0),
        "timeout": int(stats.get("timeout", 0) or 0),
        "reputation": attrs.get("reputation", 0),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "report_url": f"https://www.virustotal.com/gui/url/{url_id}",
    }
    return result, None


def _vt_target_allowed(kind: str, target: str) -> bool:
    """Only public hostnames — and URLs on public hostnames — leave the box."""
    if kind == "url":
        host = (_safe_urlparse(target).hostname or "").lower()
        return bool(host) and vt_lookup_candidate(host)
    return vt_lookup_candidate(target)


def _vt_lookup_targets(
    targets: list[tuple[str, str]],
    api_key: str,
    *,
    lookup_domain=None,
    lookup_url=None,
    budget_seconds: float | None = None,
) -> tuple[list[dict[str, object]], list[str]]:
    """Look up ``(kind, target)`` pairs until the count cap or the time budget.

    Internal / non-public targets are withheld and counted, never sent.
    ``lookup_domain``/``lookup_url``/``budget_seconds`` are injectable for tests.
    """
    results: list[dict[str, object]] = []
    errors: list[str] = []
    if not targets:
        return results, errors
    lookup_domain = lookup_domain or _vt_lookup_domain
    lookup_url = lookup_url or _vt_lookup_url
    budget = VT_BUDGET_SECONDS if budget_seconds is None else budget_seconds

    max_lookups = MAX_VT_LOOKUPS
    if max_lookups <= 0:
        max_lookups = len(targets)

    allowed = [(kind, target) for kind, target in targets if _vt_target_allowed(kind, target)]
    withheld = len(targets) - len(allowed)
    if withheld:
        errors.append(
            f"VT: {plural(withheld, 'internal/non-public target')} withheld from lookup "
            "(local TLDs, IP-literal and single-label hosts are never sent)."
        )
    if len(allowed) > max_lookups:
        errors.append(
            f"VT lookups capped at {plural(max_lookups, 'target')} (set PCAPPER_VT_MAX_LOOKUPS to raise)."
        )
        allowed = allowed[:max_lookups]

    started = time.monotonic()
    for idx, (kind, target) in enumerate(allowed):
        key = f"{kind}:{target}"
        cached = _VT_CACHE.get(key)
        if cached is not None:
            _VT_CACHE.move_to_end(key)
            results.append(cached)
            continue
        if time.monotonic() - started > budget:
            errors.append(
                f"VT time budget of {budget:.0f}s spent after {idx}/{len(allowed)} "
                "lookups; remaining targets not looked up (PCAPPER_VT_BUDGET_SECONDS)."
            )
            break
        if kind == "url":
            vt_result, err = lookup_url(target, api_key)
        else:
            vt_result, err = lookup_domain(target, api_key)
        if vt_result:
            results.append(vt_result)
            _VT_CACHE[key] = vt_result
            if len(_VT_CACHE) > MAX_VT_CACHE:
                _VT_CACHE.popitem(last=False)
        if err:
            errors.append(err)
        if idx + 1 < len(allowed):
            time.sleep(0.05)
    return results, errors


class _Quote:
    """A request as a finding quotes it."""

    __slots__ = ("packet", "ts", "method", "host", "uri", "code", "server")

    def __init__(self, packet: int, ts: Optional[float], method: str, host: str, uri: str, code: Optional[int], server: str) -> None:
        self.packet, self.ts, self.method, self.host, self.uri, self.code, self.server = packet, ts, method, host, uri, code, server

    def __str__(self) -> str:
        uri = self.uri if len(self.uri) <= 90 else self.uri[:89] + "…"
        target = uri if "://" in uri[:9] or self.method == "CONNECT" else f"{self.host}{uri}"
        return f"packet {self.packet:,}: {self.method} {target}, {f'answered {self.code}' if self.code else 'no answer seen'}"

    @property
    def accepted(self) -> bool:
        return self.code is not None and 200 <= self.code < 300


class _Kind:
    """The requests of one kind that one client sent to one server."""

    __slots__ = ("codes", "first", "worked")

    def __init__(self) -> None:
        self.codes: Counter[Optional[int]] = Counter()
        self.first: list[tuple[_Quote, str]] = []
        self.worked: Optional[tuple[_Quote, str]] = None

    def note(self, quote: _Quote, text: str) -> None:
        entry = (quote, text)
        self.codes[quote.code] += 1
        if len(self.first) < 4:
            self.first.append(entry)
        if self.worked is None and quote.accepted:
            self.worked = entry

    @property
    def count(self) -> int:
        return sum(self.codes.values())

    @property
    def shown(self) -> list[tuple[_Quote, str]]:
        """What to quote: a request the server went along with before others."""
        return ([self.worked] if self.worked else []) + [entry for entry in self.first if entry is not self.worked]


def _outcome(codes: Counter[Optional[int]]) -> str:
    said = [f"{n:,} answered {code}" for code, n in codes.most_common(4) if code is not None]
    return ", ".join(said + ([f"{codes[None]:,} without an answer in the capture"] if codes[None] else []))


def _ending(kinds: Iterable[_Kind]) -> str:
    """What to add to a title when the server did not go along."""
    kinds = list(kinds)
    if any(kind.worked for kind in kinds):
        return ""
    return ", refused" if any(code for kind in kinds for code in kind.codes) else ", no answer seen"


class _Logons:
    """Logons of one client: HTTP's own at one server, or those at one form."""

    __slots__ = ("tries", "refused", "users", "secrets", "ways", "first", "known", "won")

    def __init__(self) -> None:
        self.tries = self.refused = 0
        self.users: Counter[str] = Counter()  # of refused logons, or of all at a form
        self.secrets: set[int] = set()
        self.ways: dict[str, list[object]] = {}  # how a form answered -> count, first logon, its user
        self.first: list[_Quote] = []
        self.known: set[tuple[str, int]] = set()
        self.won: Optional[tuple[str, _Quote]] = None  # accepted after refusals

    def note(self, user: str, secret: str, quote: _Quote) -> None:
        self.tries += 1
        key = (user, hash(secret))
        if quote.code in (401, 407):
            self.refused += 1
            counter_inc(self.users, user)
            if len(self.secrets) < _MAX_PAGES:
                self.secrets.add(key[1])
            if len(self.first) < 3:
                self.first.append(quote)
        elif quote.code is not None:
            if self.refused and self.won is None and key not in self.known:
                self.won = (user, quote)
            if len(self.known) < _MAX_PAGES:
                self.known.add(key)

    def note_form(self, user: str, secret: str, how: str, quote: _Quote) -> None:
        self.tries += 1
        counter_inc(self.users, user)
        if len(self.secrets) < _MAX_PAGES:
            self.secrets.add(hash((user, secret)))
        if len(self.first) < 2:
            self.first.append(quote)
        if how in self.ways or len(self.ways) < 50:
            way = self.ways.setdefault(how, [0, quote, user])
            way[0] = int(way[0]) + 1  # type: ignore[call-overload]


class _Asked:
    """What one client asked of one server, as far as a finding needs it."""

    __slots__ = ("requests", "host", "pages", "missing", "first_missing", "attacks", "proof", "scanners", "logons", "forms", "uploads", "scripts",
                 "ordered")

    def __init__(self, host: str) -> None:
        self.requests = 0
        self.host = host
        self.pages: set[str] = set()
        self.missing: set[str] = set()
        self.first_missing: Optional[_Quote] = None
        self.attacks: dict[str, _Kind] = defaultdict(_Kind)
        self.proof = ""
        self.scanners: dict[str, _Quote] = {}
        self.logons = _Logons()
        self.forms: dict[str, _Logons] = {}
        self.uploads = _Kind()
        self.scripts: set[str] = set()  # names of uploaded scripts
        self.ordered: dict[str, tuple[int, _Quote]] = {}  # sites asked for over a connection that the "server" opened, and the port it called


def _finding(severity: str, summary: str, details: str, *, kind: str, src: str, dst: str = "", quotes: Iterable[_Quote] = (),
             attack: str = "", **extra: object) -> dict[str, object]:
    quotes = list(quotes)
    item: dict[str, object] = {"severity": severity, "summary": summary, "details": details, "type": kind, "src": src, **extra}
    if dst:
        item["dst"] = dst
    if quotes:
        item["ts"] = min((quote.ts for quote in quotes if quote.ts is not None), default=None)
        item["evidence"] = [str(quote) for quote in quotes[:8]]
    if attack and severity not in ("info", "low"):
        item["attack"] = attack
    if dst and quotes and not is_public_ip(dst) and all(quote.uri[:7].lower() == "http://" or quote.method == "CONNECT" for quote in quotes):
        item["proxy"] = dst  # it only passed on what it was asked for
    return item


# They turn on whoever reads the page or on another server, not on this one.
_INDIRECT = frozenset({"Cross-site scripting", "Request forgery (SSRF)"})


def _attack_findings(client: str, server: str, asked: _Asked) -> Iterator[dict[str, object]]:
    attacks = dict(asked.attacks)
    tool = f"; sent by {next(iter(asked.scanners))}" if asked.scanners else ""
    commands = attacks.pop("Web shell command", None)
    if commands:
        ending = _ending([commands])
        yield _finding(
            "warning" if ending else "high", f"Command sent to a web shell{ending}",
            f"{', '.join(dict.fromkeys(text for _quote, text in commands.shown[:3]))} to {asked.host}: {_outcome(commands.codes)}{tool}",
            kind="web_shell", src=client, dst=server, quotes=[quote for quote, _text in commands.shown], attack="T1505.003",
            count=commands.count)
    if not attacks:
        return
    direct = [what for what in attacks if what not in _INDIRECT]
    ranked = sorted(attacks, key=lambda what: (what in _INDIRECT, not attacks[what].worked, -attacks[what].count))
    if any(attacks[what].worked for what in direct):
        severity = "high"
    else:
        severity = "warning" if direct or any(kind.worked for kind in attacks.values()) else "low"
    title = f"{ranked[0]} in a web request" if len(ranked) == 1 else "Several kinds of web attack on one server"
    quote, text = attacks[ranked[0]].shown[0]
    if len(ranked) == 1:
        told = f"{asked.proof}{text!r} in {quote}"
        if attacks[ranked[0]].count > 1:
            told += f"; {plural(attacks[ranked[0]].count, 'request')}, {_outcome(attacks[ranked[0]].codes)}"
    else:
        kinds = ", ".join(f"{what} ({attacks[what].count:,})" for what in ranked)
        told = f"{asked.proof}{kinds}, such as {text!r} in {quote}"
    yield _finding(
        severity, title + _ending(attacks.values()), told + tool, kind="web_attack", src=client, dst=server,
        quotes=[quote for what in ranked for quote, _text in attacks[what].shown[:3]],
        attack="T1190" if is_public_ip(client) or is_public_ip(server) else "T1210", count=sum(kind.count for kind in attacks.values()))


def _scan_findings(client: str, server: str, asked: _Asked) -> Iterator[dict[str, object]]:
    if asked.attacks:
        return  # the same probing, told with its worst part
    more = "+" if len(asked.pages) >= _MAX_PAGES else ""
    pages = (f"{plural(asked.requests, 'request')} for {len(asked.pages):,}{more} {'page' if len(asked.pages) == 1 else 'pages'}, "
             f"{len(asked.missing) or 'none'} of them missing")
    if asked.scanners:
        # The internet asks every public server for its front page all day.
        passing = is_public_ip(client) and len(asked.pages) < _SCAN_PAGES
        yield _finding("low" if passing else "warning", f"Web server probed with {next(iter(asked.scanners))}",
                       f"{pages}; {next(iter(asked.scanners.values()))}", kind="web_scan", src=client, dst=server,
                       quotes=asked.scanners.values(), attack="T1595.002")
    elif len(asked.missing) >= _SCAN_PAGES and 2 * len(asked.missing) >= len(asked.pages) and asked.first_missing:
        yield _finding("warning", "Web server searched for pages", f"{pages}, such as {', '.join(sorted(asked.missing)[:4])}",
                       kind="web_scan", src=client, dst=server, quotes=[asked.first_missing], attack="T1595.003")


def _accounts(users: Counter[str]) -> str:
    return ", ".join(user or "(no name)" for user, _n in users.most_common(5)) + (" …" if len(users) > 5 else "")


def _logon_findings(client: str, server: str, asked: _Asked) -> Iterator[dict[str, object]]:
    """Refused logons on the scale of the other protocols: five accounts is
    spraying, ten passwords for one is guessing, fewer is a typo."""
    own = asked.logons
    if own.refused:
        text = f"{plural(own.refused, 'refused logon')} to {asked.host} as {_accounts(own.users)}"
        spray = len(own.users) >= _SPRAYED_USERS
        quotes = own.first + ([own.won[1]] if own.won else [])
        if spray or len(own.secrets) >= _GUESSES:
            title = "HTTP password spraying" if spray else "HTTP password guessing"
            if own.won:
                title += ", one accepted"
                text += f"; then accepted as {own.won[0]} (packet {own.won[1].packet:,})"
            yield _finding("critical" if own.won else "high", title, text, kind="logon", src=client, dst=server, quotes=quotes,
                           attack="T1110.003" if spray else "T1110.001", count=own.refused)
        elif not own.won:
            yield _finding("low", "HTTP logon refused", text, kind="logon", src=client, dst=server, quotes=quotes, count=own.refused)
    for page, tries in asked.forms.items():
        if len(tries.secrets) < _GUESSES:
            continue
        spray = len(tries.users) >= _SPRAYED_USERS
        text = f"{plural(tries.tries, 'logon')} at {asked.host}{page} as {_accounts(tries.users)}"
        ways = sorted(tries.ways.items(), key=lambda way: -int(way[1][0]))  # type: ignore[call-overload]
        quotes = list(tries.first)
        if len(ways) == 2 and int(ways[1][1][0]) <= max(1, tries.tries // 10):  # type: ignore[call-overload]
            how, (_n, quote, user) = ways[1]
            text += f"; {user or 'one'} was answered {how} (packet {quote.packet:,}), the others {ways[0][0]}"  # type: ignore[attr-defined]
            quotes.append(quote)  # type: ignore[arg-type]
        yield _finding("high", "Web form password spraying" if spray else "Web form password guessing", text, kind="logon", src=client,
                       dst=server, quotes=quotes, attack="T1110.003" if spray else "T1110.001", count=tries.tries)


def _upload_findings(client: str, server: str, asked: _Asked, pages: Counter[tuple[str, str]]) -> Iterator[dict[str, object]]:
    if not asked.scripts:
        return
    refused = all(code is None or code >= 400 for code in asked.uploads.codes)
    ending = "" if not refused else ", refused" if any(asked.uploads.codes) else ", no answer seen"
    called = sum(n for (host, page), n in pages.items() if host == server and page in asked.scripts)
    yield _finding(
        "warning" if ending else "high", f"Server-side script uploaded to a web server{ending}",
        f"{', '.join(sorted(asked.scripts)[:4])} to {asked.host}: {_outcome(asked.uploads.codes)}"
        + (f"; asked for {plural(called, 'time')}" if called else ""),
        kind="web_shell", src=client, dst=server, quotes=[quote for quote, _text in asked.uploads.shown], attack="T1505.003")


class _Browser:
    """What a client's requests say about the program that sent them."""

    __slots__ = ("versions", "typed", "system", "bare", "clients", "lookups")

    def __init__(self) -> None:
        self.versions: dict[str, dict[str, _Quote]] = {}  # Windows version -> host -> request
        self.typed: Counter[str] = Counter()  # Windows version -> requests with a language, as a browser sends them
        self.system = ""  # the version that Windows itself names when it checks a certificate
        self.bare: dict[str, _Quote] = {}  # hosts asked as a browser without a browser's headers
        self.clients: dict[str, dict[str, _Quote]] = {}  # command-line client -> host -> request
        self.lookups: dict[str, tuple[_Quote, bool]] = {}  # services asked for the own address, by a browser or not

    def forget(self, sites: set[str]) -> None:
        """Leave out what the host asked for somebody else, as a proxy."""
        for hosts in (*self.versions.values(), self.bare, *self.clients.values(), self.lookups):
            for site in sites & hosts.keys():
                del hosts[site]  # type: ignore[attr-defined]
        self.versions = {version: hosts for version, hosts in self.versions.items() if hosts}
        self.clients = {program: hosts for program, hosts in self.clients.items() if hosts}

    def own(self) -> tuple[str, str]:
        """The host's own Windows version, and how it is known."""
        if self.system:
            return self.system, f"runs {_windows(self.system)}, as its certificate checks say"
        version = max(self.versions, key=lambda name: (self.typed[name], len(self.versions[name])), default="")
        return version, f"{_windows(version)} to {plural(len(self.versions.get(version, ())), 'other host')}"


def _windows(version: str) -> str:
    return _WINDOWS.get(version, f"Windows NT {version}")


# An old program is told by Windows 8.1 and later that it runs on Windows 8.
_SAME_WINDOWS = ({"6.2", "6.3"}, {"6.2", "10.0"})
_CRYPTO_API_RE = re.compile(r"Microsoft-CryptoAPI/(\d+\.\d+)(?:\.(\d+))?")
_CRYPTO_API_BUILDS = {"2195": "5.0", "2600": "5.1", "3790": "5.2"}  # Windows 2000, XP and 2003 say 5.131.<build>


def _named(hosts: Iterable[str], limit: int = 5) -> str:
    listed = list(hosts)
    return ", ".join(listed[:limit]) + (f" and {plural(len(listed) - limit, 'other host')}" if len(listed) > limit else "")


def _proxy_findings(client: str, server: str, asked: _Asked, hosts: dict[str, HttpHost]) -> Iterator[dict[str, object]]:
    """An infected host as the way out for others (Bunitu and its like): it
    calls somebody outside, gets web requests back over that connection and
    makes them itself."""
    sites = {site: quote for site, (_port, quote) in asked.ordered.items() if site in hosts and server in hosts[site].clients}
    if not sites:
        return
    port = next(iter(asked.ordered.values()))[0]
    went_to = {site: [address for address in hosts[site].addresses if address != server] for site in sites}
    inner = [site for site, addresses in went_to.items() if any(not is_outside(address, server) for address in addresses)]
    yield {**_finding(
        "high", "Reverse HTTP proxy", f"called {client}:{port} and serves as its proxy; {plural(asked.requests, 'request')}: {_named(sites, 3)}"
        + (f"; of this network: {_named(inner, 3)}" if inner else ""), kind="proxy", src=server, dst=client, quotes=sites.values(), attack="T1090"),
        "evidence": [f"{quote}; {server} asked {some(went_to[site], 2) or 'it'} for the site itself" for site, quote in list(sites.items())[:8]]}


_SHARE = "WebDAV"


def _program_findings(client: str, seen: _Browser) -> Iterator[dict[str, object]]:
    said: list[str] = []
    quotes: dict[str, _Quote] = {}
    own, known_by = seen.own()
    for version, hosts in seen.versions.items():
        if version == own or {version, own} in _SAME_WINDOWS:
            continue
        said.append(f"names {_windows(version)} to {_named(hosts)}, but {known_by}")
        quotes.update(hosts)
    bare = [host for host in seen.bare if host not in quotes]
    if bare:
        said.append(f"claims to be a browser to {_named(bare)} without the Accept headers that every browser sends")
        quotes.update({host: seen.bare[host] for host in bare})
    if said:
        first = min(quotes.values(), key=lambda quote: quote.packet)
        yield _finding(
            "warning", "Program poses as a browser", f"{client} {'; it '.join(said)}", kind="user_agent", src=client,
            dst=first.server, quotes=sorted(quotes.values(), key=lambda quote: quote.packet), attack="T1071.001",
            top_destinations=[(server, 1) for server in dict.fromkeys(quote.server for quote in quotes.values())][:5])
    if _SHARE in seen.clients:
        first = next(iter(seen.clients[_SHARE].values()))
        yield _finding("warning", "Share on a public web server opened", f"Windows asked {_named(seen.clients[_SHARE])} as for a file share, by WebDAV: "
                       f"what opens a path like \\\\{first.host}\\… or a shortcut to it does so; {first}",
                       kind="user_agent", src=client, dst=first.server, quotes=seen.clients[_SHARE].values(), attack="T1105")
    techniques = {"PowerShell": "T1059.001", "certutil": "T1105", "BITS": "T1197"}
    for program, hosts in seen.clients.items():
        if program in techniques:
            first = next(iter(hosts.values()))
            # Many updaters fetch with BITS: from a named host that is routine.
            routine = program == "BITS" and not any(is_public_ip(_normalize_host(host)) for host in hosts)
            yield _finding("low" if routine else "warning", f"{program} fetched from a public host", f"{program} asked {_named(hosts)}; {first}",
                           kind="user_agent", src=client, dst=first.server, quotes=hosts.values(), attack=techniques[program])
    for by_browser in (False, True):
        asked = [quote for quote, browser in seen.lookups.values() if browser == by_browser]
        if asked:
            yield _finding(
                "info" if by_browser else "warning", "Host asks a web service for its public address",
                f"{'a browser' if by_browser else 'a program'} on {client} asked {_named(dict.fromkeys(q.host for q in asked))}",
                kind="own_address", src=client, dst=asked[0].server, quotes=asked, attack="T1016")


def _cookie_findings(
    cookies: dict[tuple[str, str], dict[str, tuple[str, _Quote]]], pairs: Iterable[tuple[str, str]], names: dict[str, set[str]],
) -> Iterator[dict[str, object]]:
    """One session cookie sent by two hosts: the session was taken over, unless
    one of them passes the other's requests on (a proxy, an address
    translation), or they are one computer that got another address."""
    talked = set(pairs)
    shared: dict[tuple[str, str, str], list[tuple[str, _Quote, _Quote, str]]] = {}
    for (host, cookie), senders in cookies.items():
        ordered = sorted(senders.items(), key=lambda item: item[1][1].packet)
        for index, (second, (server, quote)) in enumerate(ordered[1:], start=1):
            first, (_server, before) = ordered[index - 1]
            relayed = before.uri == quote.uri and abs((quote.ts or 0.0) - (before.ts or 0.0)) < 2.0
            if relayed or (first, second) in talked or (second, first) in talked:
                continue
            shared.setdefault((first, second, host), []).append((cookie, before, quote, server))
    for (first, second, host), found in shared.items():
        if names.get(first, set()) & names.get(second, set()):
            continue
        cookie, before, quote, server = found[0]
        told = _finding(
            "warning", "One session cookie used by two hosts",
            f"{second} sends {host} a cookie that {first} was using"
            + (f" (and {plural(len(found) - 1, 'more')})" if len(found) > 1 else "") + f": {cookie[:40]}{'…' if len(cookie) > 40 else ''}",
            kind="cookie", src=second, dst=server, quotes=[before, quote], attack="T1550.004")
        yield {**told, "ts": quote.ts}  # when the second host sends it, not when the first one did


# A name as Windows keeps it: up to 15 characters, all of them large.
_COMPUTER_NAME_RE = re.compile(r"(?<![A-Za-z0-9-])(?=[0-9-]*[A-Z])[A-Z0-9][A-Z0-9-]{4,14}(?![A-Za-z0-9-])")
_SYSTEM_LISTING_RE = re.compile(r"Host Name {0,40}[:-][ \t][^\r\n]{1,80}[\r\n]{1,4}OS Name {0,40}[:-][ \t]")  # what systeminfo prints
_ALIKE = 16  # characters, from which on the same data is no coincidence
_MOST_SITES = 200  # that are kept for what a client tells
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")  # in no text, and a ninth of encrypted data
_HEX_FIELD_RE = re.compile(r"([A-Za-z_]\w{0,15})=([0-9A-F]{65,}|[0-9a-f]{65,})")
_TOKEN_RE = re.compile(r"(?i)token|csrf|xsrf|sess|sid|hash|nonce|key|sign")  # what a page puts into a form of its own


def _odd_form(body: str, headers: dict[str, str]) -> Optional[tuple[str, str]]:
    """What no browser sends, as a title and in short: raw bytes, which it
    escapes in a form and has a type for elsewhere, or one field with nothing
    but hex digits. Malware packs what it encrypted that way (Zeus, Asprox,
    SmokeLoader; CryptoWall and TeslaCrypt), so does a careless program."""
    kind, sample = headers.get("content-type", ""), body[:2048]
    if len(body) < 2 * _ALIKE or "content-encoding" in headers or kind and "urlencoded" not in kind:
        return None
    if len(_CONTROL_RE.findall(sample)) >= 0.05 * len(sample) and sample[:2] not in ("\xff\xfe", "\xfe\xff"):  # UTF-16
        return ("Binary data posted as a web form" if kind else "Binary data posted without a content type"), f"{len(body):,} B"
    field = _HEX_FIELD_RE.fullmatch(body.strip()) if kind else None
    if field and not _TOKEN_RE.search(field[1]) and len(field[2]) not in (96, 128):  # as long as a hash
        return "Web form that holds nothing but hex data", f"{field[1]}= with {len(field[2]):,} hex digits"
    return None


# What malware calls itself in the User-Agent, exactly so, in nothing else
# (dslua.org on RedFlick's DNSObserver and WindowsUpdatesMonitor, 2026).
_MALWARE_AGENTS = {"DNSObserver": "RedFlick", "WindowsUpdatesMonitor": "RedFlick"}
_CODED_RE = re.compile(r"(?<=[=/])[A-Za-z0-9+/_-]{12,344}(?:=|%3[Dd]){0,2}(?=[&/?#.]|$)")
# DOMAIN\COMPUTER\user or COMPUTER\user, as Windows writes them.
_IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,62}\\[\w.$-][\w .$-]{0,62}(?:\\[\w.$-][\w .$-]{0,62})?")


def _identity_in(coded: str) -> str:
    """Who works at a computer, where Base64 text in an address says so."""
    plain = unquote(coded).rstrip("=").replace("-", "+").replace("_", "/")
    try:
        data = base64.b64decode(plain + "=" * (-len(plain) % 4), validate=True)
    except (binascii.Error, ValueError):
        return ""
    if b"\\" not in data:
        return ""
    if data[1:2] == b"\x00":  # as PowerShell keeps text
        data = data.decode("utf-16-le", "replace").encode()
    text = text_of(data).strip("\x00\r\n ")
    return text if _IDENTITY_RE.fullmatch(text) else ""


class _Told:
    """What clients tell web servers outside about themselves, whether they
    tell several the same, and what they tell in an odd form."""

    def __init__(self) -> None:
        self.words: dict[tuple[str, str], dict[str, _Quote]] = {}  # client and what may be its name -> site -> request
        self.listings: dict[str, dict[str, _Quote]] = {}  # client -> site -> request with the output of systeminfo
        self.posted: dict[tuple[str, int, int], dict[str, _Quote]] = {}  # client and the data -> site -> request
        self.odd: dict[tuple[str, str], dict[str, _Quote]] = {}  # client and title -> site -> request
        self.tunnels: dict[tuple[str, str], dict[str, _Quote]] = {}  # client and service -> site -> request
        self.identities: dict[tuple[str, str], dict[str, _Quote]] = {}  # client and who works there -> site -> request
        self.malware: dict[tuple[str, str], dict[str, _Quote]] = {}  # client and what malware calls itself -> site -> request
        self.said: dict[tuple[str, str], str] = {}  # client and title -> what the first of them is

    @staticmethod
    def _keep(kept: dict, key: object, site: str, quote: _Quote) -> None:
        sites = kept.get(key)
        if sites is None:
            if len(kept) >= MAX_HTTP_UNIQUE:
                return
            sites = kept[key] = {}
        if len(sites) < _MOST_SITES:
            sites.setdefault(site, quote)

    def note(self, client: str, site: str, quote: _Quote, headers: dict[str, str], body: str) -> None:
        text = f"{quote.uri}\n{headers.get('user-agent', '')}\n{body[:8192]}"
        for word in _COMPUTER_NAME_RE.findall(unquote(text) if "%" in text else text):
            self._keep(self.words, (client, word), site, quote)
        if _SYSTEM_LISTING_RE.search(text):
            self._keep(self.listings, client, site, quote)
        if service := tunnel_service(quote.host):
            self._keep(self.tunnels, (client, service), quote.host, quote)
        if (agent := headers.get("user-agent", "")) in _MALWARE_AGENTS:
            self._keep(self.malware, (client, agent), site, quote)
        for coded in _CODED_RE.findall(f"{quote.uri}&{body[:2048]}"):
            if identity := _identity_in(coded):
                self._keep(self.identities, (client, identity), site, quote)
        if quote.method != "POST" or len(body) < _ALIKE:
            return
        if "ocsp" not in headers.get("content-type", ""):
            self._keep(self.posted, (client, len(body), hash(body)), site, quote)
        if odd := _odd_form(body, headers):
            self._keep(self.odd, (client, odd[0]), site, quote)
            self.said.setdefault((client, odd[0]), odd[1])

    def findings(self, names: dict[str, set[str]]) -> Iterator[dict[str, object]]:
        for client, sites in self.listings.items():
            yield self._finding("high", "System details sent to a public web server", "the output of systeminfo", client, sites, "T1048.003")
        for (client, word), sites in self.words.items():
            listed = {quote.packet for quote in self.listings.get(client, {}).values()}
            left = {site: quote for site, quote in sites.items() if quote.packet not in listed}
            if left and word.lower() in names.get(client, ()) and (len(word) > 5 or not word.isalpha()):
                yield self._finding("warning", "Computer name sent to a public web server", word, client, left, "T1071.001")
        for (client, _service), sites in self.tunnels.items():
            severity, title, text = tunnel_finding(sites, True, str(next(iter(sites.values()))))
            yield _finding(severity, title, text, kind="told", src=client, dst=next(iter(sites.values())).server, quotes=sites.values(), attack="T1572")
        by_malware: dict[str, set[str]] = {}
        for (client, agent), sites in self.malware.items():
            known = [identity for (who, identity), seen in self.identities.items() if who == client and seen.keys() & sites.keys()]
            by_malware.setdefault(client, set()).update(known)
            quotes = list(sites.values())
            yield _finding("critical", f"{_MALWARE_AGENTS[agent]} malware asks for orders", f"it calls itself {agent}"
                           + (f' and tells who it is, "{known[0]}" in Base64' if known else "") + f"; {_named(sites, 3)}: {quotes[0]}",
                           kind="told", src=client, dst=quotes[0].server, quotes=quotes, attack="T1071.001")
        for (client, identity), sites in self.identities.items():
            if identity not in by_malware.get(client, ()):
                yield self._finding("high", "Computer and user name sent in Base64", f'"{identity}"', client, sites, "T1132.001")
        alike: dict[str, dict[str, _Quote]] = {}
        messages: Counter[str] = Counter()
        sizes: dict[str, int] = {}
        for (client, size, _hash), sites in self.posted.items():
            if len(sites) > 1:
                messages[client] += 1
                sizes.setdefault(client, size)
                for site, quote in sites.items():
                    alike.setdefault(client, {}).setdefault(site, quote)
        for client, sites in alike.items():
            more = f"; so were {plural(messages[client] - 1, 'other message')}" if messages[client] > 1 else ""
            yield self._finding("high" if len(sites) > 2 or more else "warning", "Same data posted to several websites",
                                f"the same {sizes[client]:,} B", client, sites, "T1071.001", f", as malware tries its servers in turn{more}")
        for (client, title), sites in self.odd.items():
            left = {site: quote for site, quote in sites.items() if site not in alike.get(client, {})}
            if left:
                yield self._finding("warning", title, self.said[client, title], client, left, "T1071.001")

    @staticmethod
    def _finding(severity: str, title: str, what: str, client: str, sites: dict[str, _Quote], attack: str, remark: str = "") -> dict[str, object]:
        quotes = sorted(sites.values(), key=lambda quote: quote.packet)
        servers = Counter(quote.server for quote in quotes)
        ends: dict[str, object] = {"dst": quotes[0].server} if len(servers) == 1 else {"top_destinations": servers.most_common(10)}
        return _finding(severity, title, f"{what} to {_named(dict.fromkeys(quote.host for quote in quotes), 3)}{remark}; {quotes[0]}", kind="told",
                        src=client, quotes=quotes, attack=attack, **ends)


@memoize_analysis
def analyze_http(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    vt_lookup: bool = False,
    target_ip: str | None = None,
    hostname_query: str | None = None,
    port_filter: int | None = None,
    search_query: str | None = None,
    discover_files: bool = True,
) -> HttpSummary:
    """``discover_files=False`` skips the file and beacon analyses behind the
    downloads and their findings: for callers that read only the requests."""
    errors: list[str] = []
    if TCP is None:
        errors.append("Scapy IP layers unavailable; install scapy for HTTP analysis.")
        packets = []
    total_packets = total_bytes = total_requests = total_responses = 0
    method_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    version_counts: Counter[str] = Counter()
    host_counts: Counter[str] = Counter()
    host_ip_counts: dict[str, Counter[str]] = defaultdict(Counter)
    url_counts: Counter[str] = Counter()
    referrer_counts: Counter[str] = Counter()
    referrer_request_host_counts: dict[str, Counter[str]] = defaultdict(Counter)
    server_headers: Counter[str] = Counter()
    content_types: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    session_tokens: Counter[str] = Counter()
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    # The Host header names the server: never the client that sent it.
    server_host_counts: dict[str, Counter[str]] = defaultdict(Counter)
    post_payloads: list[dict[str, object]] = []
    downloads: list[dict[str, object]] = []
    hosts: dict[str, HttpHost] = {}
    agents: dict[str, HttpAgent] = {}
    conversations: dict[tuple[str, str], HttpConversation] = {}
    pairs: dict[tuple[str, str], _Asked] = {}
    browsers: dict[str, _Browser] = defaultdict(_Browser)
    cookies: dict[tuple[str, str], dict[str, tuple[str, _Quote]]] = {}
    tunnels: list[tuple[str, str, _Quote]] = []
    pages_asked: Counter[tuple[str, str]] = Counter()  # (server, name of the page)
    told = _Told()
    server_of: dict[str, str] = {}  # host -> the address that was asked for it
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    skipped_conversations = 0

    only_ip = str(target_ip or "").strip()
    only_name = str(hostname_query or "").strip().lower()
    only_text = str(search_query or "").strip().lower()
    only_port = int(port_filter) if isinstance(port_filter, int) and port_filter > 0 else 0

    def _wanted(ends: tuple[tuple[str, int], tuple[str, int]], names: str, text: str) -> bool:
        if only_port and only_port not in (ends[0][1], ends[1][1]):
            return False
        address = f"{ends[0][0]} {ends[0][1]} {ends[1][0]} {ends[1][1]}".lower()
        if only_name and only_name not in names.lower() and only_name not in address:
            return False
        return not only_text or only_text in text.lower() or only_text in address

    def _request_wanted(request: _Request) -> bool:
        if not (only_port or only_name or only_text):
            return True
        message, headers = request.message, request.message["headers"]
        names = f"{message['host']}{message['uri']} {headers.get('referer', '')}"  # type: ignore[attr-defined]
        text = "\n".join([str(message["request_line"]), *(f"{k}: {v}" for k, v in headers.items()), "".join(request.body)[:8192]])  # type: ignore[attr-defined]
        return _wanted((request.source, request.target), names, text)

    def _conversation(client: str, server: str, ts: Optional[float]) -> Optional[HttpConversation]:
        nonlocal first_seen, last_seen, skipped_conversations
        if ts is not None:
            first_seen = ts if first_seen is None else min(first_seen, ts)
            last_seen = ts if last_seen is None else max(last_seen, ts)
        row = conversations.get((client, server))
        if row is None:
            if len(conversations) >= MAX_HTTP_CONVERSATIONS:
                skipped_conversations += 1
                return None
            row = conversations[(client, server)] = HttpConversation(client, server)
        _widen(row, ts)
        return row

    def _heard(response: Response) -> None:
        nonlocal total_responses
        request = response.asked
        text = "\n".join(f"{k}: {v}" for k, v in response.headers.items())
        if not (_request_wanted(request) if request is not None else _wanted((response.source, response.target), "", text)):
            return
        server, client = response.source[0], response.target[0]
        total_responses += 1
        code = str(response.code)
        counter_inc(status_counts, code)
        counter_inc(version_counts, response.version)
        counter_inc(server_counts, server)
        counter_inc(client_counts, client, 0)
        row = _conversation(client, server, response.stamp[1])
        if row is not None:
            row.responses += 1
            counter_inc(row.statuses, code)
        if response.headers.get("server"):
            counter_inc(server_headers, response.headers["server"])
        if response.headers.get("content-type"):
            counter_inc(content_types, response.headers["content-type"])
        name = _extract_filename(response.headers, "")
        if name:
            counter_inc(file_artifacts, name)
        for token in _extract_tokens(response.headers.get("set-cookie", "")):
            counter_inc(session_tokens, token)

    def _asked(request: _Request) -> None:
        nonlocal total_requests
        if not _request_wanted(request):
            return
        message = request.message
        headers: dict[str, str] = message["headers"]  # type: ignore[assignment]
        params: list[tuple[str, str]] = message["params"]  # type: ignore[assignment]
        method, uri, host = str(message["method"]), str(message["uri"]), str(message["host"])
        (client, sport), (server, dport) = request.source, request.target
        packet, ts = request.stamp
        answer = request.answer
        code = answer.code if answer is not None else None
        name = _normalize_host(host) if host else server
        body = "".join(request.body)
        quote = _Quote(packet, ts, method, host or server, uri, code, server)
        total_requests += 1
        counter_inc(method_counts, method)
        if message["http_version"]:
            counter_inc(version_counts, f"HTTP/{message['http_version']}")
        counter_inc(client_counts, client)
        counter_inc(server_counts, server, 0)
        if host:
            counter_inc(host_counts, host)
            counter_inc(host_ip_counts[name], server)
            counter_inc(server_host_counts[server], name)
        url = uri if method == "CONNECT" else _extract_url(host or (f"[{server}]" if ":" in server else server), uri)
        counter_inc(url_counts, url)
        if len(server_of) < MAX_HTTP_UNIQUE:
            server_of.setdefault(host or server, server)
        conversation = _conversation(client, server, ts)
        if conversation is not None:
            conversation.requests += 1
            counter_inc(conversation.methods, method)
        if (host or server) in hosts or len(hosts) < MAX_HTTP_UNIQUE:
            row = hosts.setdefault(host or server, HttpHost(host or server))
            row.requests += 1
            counter_inc(row.addresses, server)
            counter_inc(row.clients, client)
            counter_inc(row.methods, method)
            counter_inc(row.statuses, str(code) if code else "no answer")
            _widen(row, ts)
        referrer = headers.get("referer", "")
        if referrer:
            counter_inc(referrer_counts, referrer)
            counter_inc(referrer_request_host_counts[referrer], name)
        for token in _extract_tokens(uri):
            counter_inc(session_tokens, token)
        file_name = _extract_filename(headers, uri)
        if file_name:
            counter_inc(file_artifacts, file_name)
        page = uri.split("?", 1)[0]
        counter_inc(pages_asked, (server, page.rsplit("/", 1)[-1]))

        # -- what a finding needs ---------------------------------------
        if (client, server) not in pairs:
            if len(pairs) >= MAX_HTTP_CONVERSATIONS:
                return
            pairs[(client, server)] = _Asked(host or server)
        asked = pairs[(client, server)]
        asked.requests += 1
        if sport < 1024 <= dport and name != server and len(asked.ordered) < _MAX_PAGES and is_outside(client, server):
            asked.ordered.setdefault(host, (sport, quote))
        if len(asked.pages) < _MAX_PAGES:
            asked.pages.add(page)
            if code in (404, 410):
                asked.missing.add(page)
                asked.first_missing = asked.first_missing or quote
        for attack in attacks_in(method, uri, headers, params, body):
            asked.attacks[attack.what].note(quote, attack.text)
            if answer is not None and not asked.proof and "root:x:0:0:" in _answer_text(answer):
                asked.proof = "the answer holds the server's /etc/passwd; "
        agent = headers.get("user-agent", "")
        public = is_public_ip(server) or uri[:7].lower() == "http://" and is_public_name(name) or bool(anybodys_site(name))
        visitor = is_public_ip(client) and not is_public_ip(server)  # there may be many computers behind that address
        if agent:
            if agent in agents or len(agents) < MAX_HTTP_UNIQUE:
                sender = agents.setdefault(agent, HttpAgent(agent))
                sender.requests += 1
                counter_inc(sender.clients, client)
                counter_inc(sender.hosts, host or server)
            tool, program = scanner_of(agent), client_of(agent)
            browser = browsers[client]
            if tool:
                asked.scanners.setdefault(tool, quote)
            elif visitor:
                pass
            elif program or opens_shares(agent):
                program = program or _SHARE
                if public and not is_vendor_domain(name):
                    browser.clients.setdefault(program, {}).setdefault(host or server, quote)
            elif system := _CRYPTO_API_RE.match(agent):
                browser.system = _CRYPTO_API_BUILDS.get(system.group(2) or "", system.group(1))
            elif agent.startswith("Mozilla/"):
                version = _WINDOWS_NT_RE.search(agent)
                if version and len(browser.versions) < _MAX_AGENTS:
                    browser.versions.setdefault(version.group(1), {}).setdefault(host or server, quote)
                    browser.typed[version.group(1)] += "accept-language" in headers
                if public and "accept" not in headers and "accept-language" not in headers and not is_vendor_domain(name):
                    browser.bare.setdefault(host or server, quote)
        if public and not visitor:
            alone = _IP_ALONE_RE.fullmatch(_answer_text(answer)) if answer is not None and code == 200 and len(answer.start) < 100 else None
            if asks_own_address(name) or (alone and is_public_ip(alone.group(1))):
                browsers[client].lookups.setdefault(host or server, (quote, "accept-language" in headers))
            if not is_vendor_domain(name) or agent in _MALWARE_AGENTS:
                told.note(client, name if is_public_ip(name) else registered_domain(name), quote, headers, body)
        elif agent in _MALWARE_AGENTS:  # it calls a relay or a stand-in of this network
            told.note(client, name or server, quote, headers, body)
        for part in headers.get("cookie", "").split(";"):
            key, _, value = part.strip().partition("=")
            if _SESSION_COOKIE_RE.search(key) and _UNIQUE_RE.search(unquote(value)) and ((name, part.strip()) in cookies or len(cookies) < _MAX_COOKIES):
                cookies.setdefault((name, part.strip()), {}).setdefault(client, (server, quote))
        if method == "CONNECT" and quote.accepted and uri.rpartition(":")[2] not in _WEB_PORTS:
            tunnels.append((client, server, quote))
        _note_logon(asked, headers, body, page, answer.location if answer is not None else "", quote)
        size = MAX_REQUEST_BODY - request.room
        scripts: list[str] = []
        if method == "PUT" and size and _SCRIPT_NAME_RE.search(page):
            scripts = [page.rstrip("/").rsplit("/", 1)[-1]]
        elif method == "POST" and "multipart" in headers.get("content-type", ""):
            scripts = [re.split(r"[\\/]", found)[-1] for found in _SCRIPT_UPLOAD_RE.findall(body)]
        if scripts:
            asked.uploads.note(quote, scripts[0])
            asked.scripts.update(scripts[:100])
        if method == "POST" and size and len(post_payloads) < _MAX_POST_PAYLOADS:
            post_payloads.append({
                "src": client, "dst": server, "host": host, "uri": uri, "packet": packet, "ts": ts, "bytes": size,
                "content_type": headers.get("content-type", ""), "sample": " ".join(body[:160].split()),
            })

    def _closed(connection: _Connection) -> None:
        first, second = connection.ends
        row = conversations.get((first[0], second[0]))
        sent, received = connection.sent
        side = connection.sides[1]
        if row is None or (side is not None and side.asks and (second[0], first[0]) in conversations):
            row = conversations.get((second[0], first[0]))
            sent, received = received, sent
        if row is not None and (not only_port or only_port in (first[1], second[1])):
            row.sent_bytes += sent
            row.received_bytes += received

    reader = WebReader(_asked, _heard, _closed)
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        total_bytes += packet_length(pkt)
        reader.feed(pkt, frame_number(pkt, total_packets), only_ip)
    reader.close()
    errors.extend(reader.errors)
    if skipped_conversations:
        errors.append(limit_note(MAX_HTTP_CONVERSATIONS, "pairs of hosts", "PCAPPER_MAX_HTTP_CONVERSATIONS",
                                 f"{plural(skipped_conversations, 'message')} of later ones counted, but not listed or judged"))
    if max(len(hosts), len(agents)) >= MAX_HTTP_UNIQUE:
        errors.append(limit_note(MAX_HTTP_UNIQUE, "sites or client programs", "PCAPPER_MAX_HTTP_UNIQUE"))

    # The files that were carried, and what is wrong with them, are the file
    # analysis's to say; --threats has its findings from there.
    detections: list[dict[str, object]] = []
    own_names: dict[str, set[str]] = defaultdict(set)  # what the hosts call themselves
    if discover_files:
        try:
            from .files import analyze_files

            files = analyze_files(path, show_status=False, packets=packets, meta=meta)
        except Exception as exc:
            errors.append(f"HTTP file discovery failed: {type(exc).__name__}: {exc}")
        else:
            file_artifacts = Counter()
            for art in files.artifacts:
                if art.protocol != "HTTP":
                    continue
                file_artifacts[art.filename] += 1
                if art.to_server:
                    continue
                downloads.append({
                    "src": art.src_ip,
                    "dst": art.dst_ip,
                    "filename": art.filename,
                    "detected_type": art.file_type,
                    "disguise": art.encoding or disguise(art.filename, art.file_type, art.content_type or "") or "",
                    "bytes": int(art.size_bytes or 0),
                    "content_type": art.content_type or "",
                    "packet": art.packet_index,
                })
            detections = [{**item, "from": "Files"} for item in files.detections if item.get("protocol") == "HTTP"]
            errors.extend(files.errors)
        from .beacon import beacons_over

        check_ins, beacon_errors = beacons_over("HTTP", path, packets, meta, only_ip)
        detections += check_ins
        errors.extend(beacon_errors)
        from .hostname import analyze_hostname

        for name_row in analyze_hostname(path, None, show_status=False, packets=packets, meta=meta).findings:
            if name_row.basis == "itself":
                own_names[name_row.mapped_ip].add(name_row.hostname.lower().partition(".")[0])

    for (client, server), asked in pairs.items():
        detections += _attack_findings(client, server, asked)
        detections += _scan_findings(client, server, asked)
        detections += _logon_findings(client, server, asked)
        detections += _upload_findings(client, server, asked, pages_asked)
        proxied = list(_proxy_findings(client, server, asked, hosts))
        if proxied and server in browsers:
            browsers[server].forget(set(asked.ordered))
        detections += proxied
    for client, seen in browsers.items():
        detections += _program_findings(client, seen)

    detections += _cookie_findings(cookies, pairs, own_names)
    detections += told.findings(own_names)
    for client, server, quote in tunnels:
        detections.append(_finding(
            "warning", f"Proxy opened a connection to port {quote.uri.rpartition(':')[2]}",
            f"{client} had the proxy {server} connect it to {quote.uri}; {quote}", kind="tunnel", src=client, dst=server, quotes=[quote],
            attack="T1090"))
    if vt_lookup:
        found, vt_errors = _reputation(host_counts, url_counts, server_of)
        detections += found
        errors.extend(vt_errors)

    return HttpSummary(
        path=path,
        total_packets=total_packets,
        total_bytes=total_bytes,
        total_requests=total_requests,
        total_responses=total_responses,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        method_counts=method_counts,
        status_counts=status_counts,
        version_counts=version_counts,
        hosts=sorted(hosts.values(), key=lambda row: (-row.requests, row.host)),
        host_counts=host_counts,
        host_ip_counts=dict(host_ip_counts),
        url_counts=url_counts,
        referrer_counts=referrer_counts,
        referrer_request_host_counts=dict(referrer_request_host_counts),
        agents=sorted(agents.values(), key=lambda row: (-row.requests, row.user_agent)),
        user_agents=Counter({agent: row.requests for agent, row in agents.items()}),
        server_headers=server_headers,
        content_types=content_types,
        file_artifacts=file_artifacts,
        session_tokens=session_tokens,
        client_counts=client_counts,
        server_counts=server_counts,
        server_host_counts=dict(server_host_counts),
        post_payloads=post_payloads,
        downloads=downloads,
        conversations=list(conversations.values()),
        detections=detections,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=None if first_seen is None or last_seen is None else max(0.0, last_seen - first_seen),
    )


def _answer_text(answer: _Answer) -> str:
    """How the body of an answer starts, without its compression."""
    encoding = answer.headers.get("content-encoding", "").strip().lower()
    return _safe_decompress(answer.start.encode("latin-1", "replace"), encoding, 4096).decode("latin-1") if encoding else answer.start


def _widen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen = ts if first is None else min(first, ts)  # type: ignore[attr-defined]
        row.last_seen = ts if last is None else max(last, ts)  # type: ignore[attr-defined]


def _note_logon(asked: _Asked, headers: dict[str, str], body: str, page: str, location: str, quote: _Quote) -> None:
    """Take down a logon: HTTP's own, or a form with a password field."""
    scheme, _, value = (headers.get("authorization") or headers.get("proxy-authorization", "")).partition(" ")
    if scheme.lower() == "basic":
        try:
            user, _, secret = text_of(base64.b64decode(value.strip() + "=" * (-len(value.strip()) % 4))).partition(":")
        except (binascii.Error, ValueError):
            return
        asked.logons.note(user, secret, quote)
    elif scheme.lower() == "digest":
        user_match, response = re.search(r'username="([^"]*)"', value), re.search(r'response="([^"]*)"', value)
        if user_match and response:
            # The answer to one challenge: a new one each time, right or wrong.
            asked.logons.note(user_match.group(1), response.group(1), quote)
    if quote.method == "POST" and body and "urlencoded" in headers.get("content-type", "").lower() and _PASSWORD_FIELD_RE.search(body):
        fields = form_fields(body[:8192], most=200)
        secret = next((v for k, v in fields if _PASSWORD_FIELD_RE.search(k)), "")
        if secret and (page in asked.forms or len(asked.forms) < 100):
            user = next((v for k, v in fields if _USER_FIELD_RE.search(k) and not _PASSWORD_FIELD_RE.search(k)), "")
            how = (str(quote.code) if quote.code else "nothing") + (f" to {location[:60]}" if location else "")
            asked.forms.setdefault(page, _Logons()).note_form(user, secret, how, quote)


def _reputation(
    host_counts: Counter[str], url_counts: Counter[str], servers: dict[str, str]
) -> tuple[list[dict[str, object]], list[str]]:
    """What VirusTotal says about the public hosts and URLs that were asked."""
    api_key = vt_api_key()
    if not api_key:
        return [], ["VT_API_KEY is not set; skipping VirusTotal lookups."]
    # Non-public hosts (local TLDs, IP literals, single labels) are dropped
    # here silently; _vt_lookup_targets re-checks and reports.
    counts: Counter[tuple[str, str]] = Counter()
    addresses: dict[str, str] = {}
    for host, count in host_counts.items():
        name = host.lower().split(":", 1)[0]
        if vt_lookup_candidate(name):
            counts[("domain", name)] += count
            addresses.setdefault(name, servers.get(host, ""))
    for url, count in url_counts.items():
        if url and _vt_target_allowed("url", url):
            counts[("url", url)] += count
    found, errors = _vt_lookup_targets([target for target, _count in counts.most_common()], api_key)
    found.sort(key=lambda item: tuple(-int(item.get(key, 0) or 0) for key in ("malicious", "suspicious", "harmless")))
    bad = [item for item in found if item.get("malicious")] or [item for item in found if item.get("suspicious")]
    if not found:
        return [], errors
    word = "malicious" if bad and bad[0].get("malicious") else "suspicious"
    item: dict[str, object] = {
        "severity": ("high" if word == "malicious" else "warning") if bad else "info",
        "summary": f"VirusTotal calls a host or URL {word}" if bad else "VirusTotal knows nothing bad of these hosts",
        "details": f"{_named(str(entry.get('target', '-')) for entry in bad)}" if bad else plural(len(found), "host or URL looked up", "hosts and URLs looked up"),
        "type": "reputation",
        "vt_findings": found,
    }
    if bad:
        where = [addresses.get(_normalize_host(str(entry.get("target", "")).split("://")[-1].split("/")[0]), "") for entry in bad]
        item["top_destinations"] = [(address, 1) for address in dict.fromkeys(where) if address][:5]
    return [item], errors
