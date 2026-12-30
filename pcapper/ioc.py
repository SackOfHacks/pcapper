"""The user's own list of indicators held against a capture: addresses, networks,
domains with their subdomains, links, hashes of carried files, mail addresses and
fingerprints of TLS clients (JA3, JA4). What was seen is told with who had to do
with it, when, how, how often and whether anything came back, and what the list
holds that no capture can show."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional
from urllib.parse import urlsplit

from .attack import technique
from .certificates import read_certificate
from .files import analyze_files
from .icmp import icmp_message
from .lite import LitePacket
from .pcap_cache import PcapMeta
from .payloads import QUOTING, Line, Payloads, TextLines
from .quic import analyze_quic
from .tls_wire import analyze_tls_sessions
from .utils import (
    display_safe,
    env_int,
    extract_packet_endpoints,
    fan_out,
    is_valid_ip,
    memoize_analysis,
    plural,
    safe_read_text,
    site_answered,
    some,
    time_of,
    transport_of,
)
from .webrequests import WebReader, _Request

ADDRESS, NETWORK, DOMAIN, LINK, HASH, MAIL, FINGERPRINT = KINDS = (
    "address", "network", "domain", "link", "file hash", "mail address", "TLS fingerprint")
MAX_SIGHTINGS = env_int("PCAPPER_MAX_IOC_SIGHTINGS", 50_000, minimum=1)

_DOTS_RE = re.compile(r"\\?\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})")
_FILE_ENDINGS = frozenset(
    "exe dll sys scr bat cmd ps1 vbs vbe js jse hta lnk msi jar doc docx docm xls xlsx xlsm "
    "ppt pptx pdf rtf rar iso img txt php asp aspx jsp html htm png jpg "
    "jpeg gif tmp dat bin ini cfg log json xml csv yar yara".split())
_JA4_RE = re.compile(r"[tqd]\d[0-9a-z][di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}")
_MAIL_RE = re.compile(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})")
_STIX_RE = re.compile(r"(?:ipv[46]-addr:value|domain-name:value|url:value|email-addr:value|hashes\.(?:'[^']*'|[\w-]+))\s*=\s*'([^']+)'")
_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
# In the text of a capture, which is in small letters by then.
_NAMES_RE = re.compile(r"(?<![a-z0-9_.-])(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}(?![a-z0-9_-])")
_LINKS_RE = re.compile(r"https?://[^\s\"'<>\\^`{|}]{4,}")
_DNS_PORTS = frozenset({53, 5353, 5355})


@dataclass
class Indicator:
    value: str
    kind: str
    port: int = 0
    source: str = ""
    confidence: Optional[float] = None  # percent
    tags: list[str] = field(default_factory=list)
    attack: str = ""  # the techniques that the list names


@dataclass
class Sighting:
    """An indicator with one host, seen in one way."""

    indicator: str
    kind: str
    how: str  # "contacted", "came in", "looked up", "in a DNS answer", "opened", "host contacted", "carried", "shown", "used", "in a text"
    host: str = ""  # that had to do with it
    peer: str = ""  # the other end: the indicator itself, or the server that was asked
    port: int = 0
    seen_as: str = ""  # the name, link or file that matched, where it isn't the indicator itself
    count: int = 0
    unit: str = "packet"  # what is counted
    answered: Optional[bool] = None  # whether anything came back; None: it doesn't apply
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class IocSummary:
    path: Path
    total_packets: int = 0
    indicators: list[Indicator] = field(default_factory=list)  # that a capture can show
    sightings: list[Sighting] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def seen(self) -> set[str]:
        return {row.indicator for row in self.sightings}


# --- The list ---------------------------------------------------------------


def _refanged(text: str) -> str:
    """The indicator without what makes it harmless to click on."""
    text = text.strip().strip("\"'<>,;").strip()
    text = _DOTS_RE.sub(".", text).replace("[:]", ":").replace("[://]", "://").replace("[@]", "@").replace("[at]", "@")
    return re.sub(r"(?i)^h(?:xx|\*\*|tt|XX)p(s?)(?=:)", r"http\1", text).strip()


def indicator_of(text: str, hint: str = "") -> Optional[Indicator]:
    """What a text of the list stands for, None when it is no indicator that a
    capture can show."""
    value = _refanged(text)
    lower = value.lower().rstrip(".")
    if is_valid_ip(lower):
        return Indicator(str(ipaddress.ip_address(lower)), ADDRESS)
    with_port = re.fullmatch(r"(?:\[([0-9a-f:.]+)\]|(\d+\.\d+\.\d+\.\d+)):(\d{1,5})", lower)
    if with_port and is_valid_ip(with_port[1] or with_port[2]):
        return Indicator(str(ipaddress.ip_address(with_port[1] or with_port[2])), ADDRESS, port=int(with_port[3]))
    if re.fullmatch(r"[0-9a-f:.]+/\d{1,3}", lower):
        try:
            network = ipaddress.ip_network(lower, strict=False)
        except ValueError:
            return None
        one = network.num_addresses == 1
        return Indicator(str(network.network_address) if one else str(network), ADDRESS if one else NETWORK)
    if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", lower):
        return Indicator(lower, FINGERPRINT if "ja3" in hint.lower() else HASH)
    if _JA4_RE.fullmatch(lower):
        return Indicator(lower, FINGERPRINT)
    if _MAIL_RE.fullmatch(lower):
        return Indicator(lower, MAIL)
    if "://" in lower or "/" in lower:
        try:
            parts = urlsplit(value if "://" in value else f"http://{value}")
            host = (parts.hostname or "").rstrip(".")
        except ValueError:
            return None
        return Indicator(value, LINK) if parts.scheme and (is_valid_ip(host) or _DOMAIN_RE.fullmatch(host)) else None
    name = lower[2:] if lower.startswith("*.") else lower.lstrip(".")
    named_port = re.fullmatch(r"(.+):(\d{1,5})", name)
    if named_port:
        name = named_port[1]
    if not _DOMAIN_RE.fullmatch(name) or name.rpartition(".")[2] in _FILE_ENDINGS:
        return None
    return Indicator(name, DOMAIN, port=int(named_port[2]) if named_port else 0)


def _entries(node: Any) -> Iterator[tuple[str, dict[str, Any]]]:
    """(value, what is said about it) in a list of JSON: pcapper's own form, plain
    strings, STIX patterns, and whatever else calls it "value"."""
    if isinstance(node, str):
        yield node, {}
    elif isinstance(node, list):
        for item in node:
            yield from _entries(item)
    elif isinstance(node, dict):
        if isinstance(node.get("value"), (str, int)):
            yield str(node["value"]), node
        elif isinstance(node.get("pattern"), str):
            for value in _STIX_RE.findall(node["pattern"]):
                yield value, {"source": node.get("name"), **node}
        else:
            for item in node.values():
                if isinstance(item, (list, dict)):
                    yield from _entries(item)


def _texts(value: object) -> list[str]:
    parts = value if isinstance(value, list) else str(value or "").split(",")
    return [str(part).strip() for part in parts if str(part).strip()]


def _described(found: Indicator, said: dict[str, Any]) -> Indicator:
    found.source = str(said.get("source") or "").strip()[:80]
    try:
        sure = float(said["confidence"])
        found.confidence = min(100.0, sure * 100 if sure <= 1 else sure)
    except (KeyError, TypeError, ValueError):
        pass
    found.tags = _texts(said.get("tags"))[:12]
    named = _ID_RE.findall(" ".join(_texts(said.get("mitre") or said.get("mitre_attack"))).upper())
    found.attack = "; ".join(dict.fromkeys(known.id for known in map(technique, named) if known is not None))
    return found


def read_list(path: Path, errors: list[str]) -> list[Indicator]:
    """The indicators of a file: JSON, CSV or one a line; what is none is told in
    ``errors``."""
    raw = safe_read_text(path, error_list=errors, context="Indicator list")
    found: dict[tuple[str, str, int], Indicator] = {}
    unknown: list[str] = []

    def add(value: str, said: dict[str, Any], fields: Iterable[str] = ()) -> None:
        for text in (value, *fields):
            item = indicator_of(text, str(said.get("type") or said.get("kind") or ""))
            if item is not None:
                found.setdefault((item.kind, item.value, item.port), _described(item, said))
                return
        unknown.append(value)

    if raw.lstrip()[:1] in ("{", "["):
        try:
            for value, said in _entries(json.loads(raw)):
                add(value, said)
        except (ValueError, RecursionError) as exc:
            errors.append(f"The indicator list is no valid JSON: {exc}")
    else:
        for line in raw.splitlines():
            text = re.split(r"(?:^|\s)(?:#|//)", line, maxsplit=1)[0].strip()
            if text:
                cells = next(csv.reader([text.replace("\t", ",").replace(";", ",").replace("|", ",")]), [])
                add(text, {}, [*cells, *text.split()])
    if unknown:
        errors.append(f"{plural(len(unknown), 'entry', 'entries')} of the list not understood, no indicator that a capture can show: "
                      f"{some((display_safe(text[:60]) for text in unknown), 4)}.")
    elif raw and not found and not errors:
        errors.append("The list holds no indicator.")
    return list(found.values())


# --- Matching ---------------------------------------------------------------


class _Lines(TextLines):
    names = True


class _Watch:
    def __init__(self, listed: list[Indicator]) -> None:
        self.rows: dict[tuple, Sighting] = {}
        self.full = False
        self.addresses: dict[str, list[Indicator]] = {}
        self.networks = [(ipaddress.ip_network(item.value), item) for item in listed if item.kind == NETWORK]
        self.domains: dict[str, Indicator] = {}
        self.links: dict[str, list[tuple[str, Indicator]]] = {}
        self.hashes: dict[str, Indicator] = {}
        self.mails: dict[str, Indicator] = {}
        for item in listed:
            if item.kind == ADDRESS:
                self.addresses.setdefault(item.value, []).append(item)
            elif item.kind == DOMAIN:
                self.domains[item.value] = item
            elif item.kind == LINK:
                parts = urlsplit(item.value if "://" in item.value else f"http://{item.value}")
                self.links.setdefault((parts.hostname or "").rstrip("."), []).append((_path(parts.path, parts.query).lower(), item))
            elif item.kind == MAIL:
                self.mails[item.value] = item
            else:
                self.hashes[item.value] = item
        self._known: dict[str, list[Indicator]] = {}

    def add(self, item: Indicator, how: str, host: str, peer: str, port: int, packet: int, ts: Optional[float], unit: str = "time", *,
            seen_as: str = "", answered: Optional[bool] = None, count: int = 1) -> None:
        key = (item.value, item.kind, item.port, how, host, peer, seen_as, unit)
        row = self.rows.get(key)
        if row is None:
            if len(self.rows) >= MAX_SIGHTINGS:
                self.full = True
                return
            row = self.rows[key] = Sighting(item.value, item.kind, how, host, peer, port, seen_as, 0, unit, answered, packet, ts, ts)
        row.count += count
        row.answered = answered if row.answered is None else row.answered or bool(answered)
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    # -- addresses -----------------------------------------------------------

    def of_address(self, address: str) -> list[Indicator]:
        known = self._known.get(address)
        if known is None:
            known = list(self.addresses.get(address, ()))
            if self.networks and is_valid_ip(address):
                one = ipaddress.ip_address(address)
                known += [item for network, item in self.networks if one.version == network.version and one in network]
            if len(self._known) < 1_000_000:
                self._known[address] = known
        return known

    def packet(self, pkt: object, number: int) -> None:
        src, dst = extract_packet_endpoints(pkt, include_arp=False, outermost=True)
        if not src or not dst:
            return
        listed = bool(self.of_address(src) or self.of_address(dst))
        if not listed and type(pkt) is LitePacket and type(pkt.lite_ports()) is tuple:
            return
        inside = extract_packet_endpoints(pkt, include_arp=False)
        if inside == (src, dst):
            if listed:
                self._between(src, dst, transport_of(pkt), pkt, number)
            return
        if listed:  # the ends of a tunnel, whose ports are none of theirs
            self._between(src, dst, None, pkt, number)
        if inside[0] and inside[1] and (self.of_address(inside[0]) or self.of_address(inside[1])):
            self._between(*inside, transport_of(pkt), pkt, number)

    def _between(self, src: str, dst: str, found: Optional[tuple], pkt: object, number: int) -> None:
        sport = dport = 0
        speaks = True  # what came is an answer, not a refusal
        syn = False
        if found is not None:
            sport, dport = found[3], found[4]
            syn, speaks = found[0] and found[6] & 0x12 == 0x02, not (found[0] and found[6] & 0x04)
        else:
            message = icmp_message(pkt)
            speaks = message is None or (message.version, message.type) not in QUOTING
        ts = time_of(pkt)
        for ours, theirs, our_port, their_port, sent in ((src, dst, sport, dport, True), (dst, src, dport, sport, False)):
            for item in self.of_address(theirs):
                if not item.port or item.port == their_port:
                    self._contact(item, (ours, our_port), (theirs, their_port), sent, syn, speaks, number, ts)

    def _contact(self, item: Indicator, host: tuple[str, int], listed: tuple[str, int], sent: bool, syn: bool, speaks: bool, number: int,
                 ts: Optional[float]) -> None:
        """A packet between a host and a listed address; a connection that the
        listed one opened is another thing than one that it was asked for."""
        named = "" if item.kind == ADDRESS else listed[0]
        out, came = ((item.value, item.kind, item.port, how, host[0], listed[0], named, "packet") in self.rows for how in ("contacted", "came in"))
        inbound = not sent if syn else came and not out or not (out or came) and not sent and host[1] < listed[1]
        self.add(item, "came in" if inbound else "contacted", host[0], listed[0], host[1] if inbound else listed[1], number, ts, "packet",
                 seen_as=named,
                 answered=speaks and sent == inbound)

    # -- names, links, mail addresses ----------------------------------------

    def of_name(self, name: str) -> Optional[Indicator]:
        while name:
            item = self.domains.get(name)
            if item is not None:
                return item
            name = name.partition(".")[2]
        return None

    def of_link(self, host: str, path: str) -> list[Indicator]:
        path = path.lower()
        return [item for wanted, item in self.links.get(host, ()) if wanted in (path, "/", path.partition("?")[0])]

    def line(self, line: Line, from_server: Optional[bool]) -> None:
        text = line.text.lower()
        src, sport, dst, dport, _protocol = line.ends
        dns = (sport in _DNS_PORTS or dport in _DNS_PORTS) and " " not in text
        if dns and is_valid_ip(text):
            for item in self.of_address(text):
                self.add(item, "in a DNS answer", dst, src, sport, line.packet, line.ts, "answer", seen_as="" if item.kind == ADDRESS else text)
            return
        if self.domains and "." in text:
            if dns:
                item = self.of_name(text.rstrip("."))
                if item is not None:
                    answers = sport in _DNS_PORTS and (dport not in _DNS_PORTS or bool(from_server))
                    asker, server, port = (dst, src, sport) if answers else (src, dst, dport)
                    before = (item.value, item.kind, item.port, "looked up", asker, server, "" if text == item.value else text, "query") in self.rows
                    self.add(item, "looked up", asker, server, port, line.packet, line.ts, "query", seen_as="" if text == item.value else text,
                             answered=answers, count=0 if answers and before else 1)
                return
            if not text.startswith("host:"):  # which the request tells
                for name in dict.fromkeys(_NAMES_RE.findall(text)):
                    item = self.of_name(name)
                    if item is not None:
                        self.add(item, "in a text", dst, src, sport if from_server else dport, line.packet, line.ts, seen_as="" if name == item.value
                                 else name)
        if self.links and "://" in text:
            for link in dict.fromkeys(_LINKS_RE.findall(text)):
                try:
                    parts = urlsplit(link.rstrip(".,;)"))
                    named = self.of_link(parts.hostname or "", _path(parts.path, parts.query))
                except ValueError:
                    continue
                for item in named:
                    self.add(item, "in a text", dst, src, sport if from_server else dport, line.packet, line.ts)
        if self.mails and "@" in text:
            for found in _MAIL_RE.finditer(text):
                item = self.mails.get(found.group())
                if item is not None:
                    self.add(item, "shown", src, dst, dport, line.packet, line.ts)

    def request(self, request: _Request) -> None:
        """A web request: the name it was sent to, and its link."""
        host = str(request.message["host"] or request.target[0]).lower()
        host = (host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]).rstrip(".")
        uri = str(request.message["uri"])
        path = urlsplit(uri) if "://" in uri[:10] else None
        answered = request.answer is not None
        packet, ts = request.stamp
        connects = request.message["method"] == "CONNECT"
        if path or connects:  # a proxy goes there
            answered = answered and site_answered(connects, request.answer.code or 0)  # type: ignore[union-attr]
            for item in self.of_address(host) if is_valid_ip(host) and host != request.target[0] else ():
                self.add(item, "contacted", request.source[0], request.target[0], request.target[1], packet, ts, "request",
                         seen_as="" if item.kind == ADDRESS else host, answered=answered)
        item = self.of_name(host)
        if item is not None:
            self.add(item, "contacted", request.source[0], request.target[0], request.target[1], packet, ts, "request",
                     seen_as="" if host == item.value else host,
                     answered=answered)
        for item in self.of_link(host, _path(path.path, path.query) if path else uri.partition("#")[0]):
            self.add(item, "opened", request.source[0], request.target[0], request.target[1], packet, ts, "request", answered=answered)

    def encrypted(self, unit: str, client: str, server: str, port: int, name: str, prints: Iterable[str], answered: bool, packet: int,
                  ts: Optional[float]) -> None:
        """A TLS or QUIC connection: the name asked for, and the client's print."""
        name = name.lower().rstrip(".")
        item = self.of_name(name)
        if item is not None:
            self.add(item, "contacted", client, server, port, packet, ts, unit, seen_as="" if name == item.value else name, answered=answered)
        for _path_wanted, item in self.links.get(name, ()):
            self.add(item, "host contacted", client, server, port, packet, ts, unit, answered=answered)
        for text in prints:
            item = self.hashes.get(text)
            if item is not None:
                self.add(item, "used", client, server, port, packet, ts, unit, seen_as=name, answered=answered)


def _path(path: str, query: str) -> str:
    return (path or "/") + (f"?{query}" if query else "")


# --- Findings ---------------------------------------------------------------

# How it was seen: (title, grade with an answer, grade without or where none is due)
_JUDGED = {
    ("contacted", ADDRESS): ("Listed address contacted", "high", "warning"), ("came in", ADDRESS): ("Connection from a listed address", "high",
                                                                                                    "warning"),
    ("contacted", DOMAIN): ("Listed domain contacted", "high", "warning"), ("looked up", DOMAIN): ("Listed domain looked up", "warning", "warning"),
    ("in a text", DOMAIN): ("Listed domain in a text", "low", "low"), ("opened", LINK): ("Listed link opened", "high", "warning"),
    ("host contacted", LINK): ("Host of a listed link contacted", "warning", "low"), ("in a text", LINK): ("Listed link in a text", "low", "low"),
    ("in a DNS answer", ADDRESS): ("Listed address in a DNS answer", "warning", "warning"),
    ("carried", HASH): ("Listed file carried", "high", "high"), ("shown", MAIL): ("Listed mail address seen", "warning", "warning"),
    ("used", FINGERPRINT): ("Listed TLS client seen", "warning", "warning"),
}


def _says(item: Indicator) -> str:
    """What the list says about an indicator."""
    parts = [f"source {item.source}" if item.source else "", f"{item.confidence:.0f}% sure" if item.confidence is not None else "",
             ", ".join(item.tags[:4])]
    return "; ".join(part for part in parts if part)


def _findings(rows: list[Sighting], listed: list[Indicator]) -> list[dict[str, object]]:
    about = {(item.value, item.kind): item for item in listed}
    reached = {(row.indicator, row.host) for row in rows if row.how == "contacted" and row.kind == DOMAIN}
    groups: dict[tuple, list[Sighting]] = {}
    for row in rows:
        if row.how in ("looked up", "in a text") and (row.indicator, row.host) in reached:
            continue  # it went on to contact it
        kind = {NETWORK: ADDRESS}.get(row.kind, row.kind)
        groups.setdefault((row.how, kind, row.indicator, row.host, row.peer if row.how != "looked up" else ""), []).append(row)
    out: list[dict[str, object]] = []
    for (how, kind, value, host, peer), seen in groups.items():
        judged = _JUDGED.get((how, FINGERPRINT if how == "used" else kind))
        if judged is None:
            continue
        title, with_answer, without = judged
        answered = any(row.answered for row in seen)
        due = how in ("contacted", "opened", "came in", "host contacted")
        names = [row.seen_as for row in seen if row.seen_as]
        counts: Counter[str] = Counter()
        for row in seen:
            counts[row.unit] += row.count
        amount = ", ".join(plural(count, unit, "queries" if unit == "query" else None) for unit, count in counts.items())
        item = about.get((value, seen[0].kind))
        says = _says(item) if item else ""
        first = min(seen, key=lambda row: (row.first_seen or 0.0, row.packet))
        out.append({
            "severity": with_answer if answered or not due else without, "summary": title + ("" if answered or not due else ", no answer"),
            "src": peer if how == "came in" else host, "dst": host if how == "came in" else peer or first.peer, "ts": first.first_seen,
            "packet": first.packet,
            "details": value + (f" ({some(dict.fromkeys(names), 2)})" if names else "") + f": {amount}"
            + (f" on port {first.port}" if first.port and first.unit == "packet" else "") + (f"; the list says: {says}" if says else ""),
            **({"attack": item.attack} if item and item.attack else {}),
        })
    order = {"high": 0, "warning": 1, "low": 2}
    return sorted(out, key=lambda row: (order[str(row["severity"])], row["ts"] or 0.0, str(row["details"])))


@fan_out
@memoize_analysis
def analyze_iocs(path: Path, ioc_path: Path, show_status: bool = True, packets: list[object] | None = None,
                 meta: PcapMeta | None = None) -> IocSummary:
    errors: list[str] = []
    listed = read_list(ioc_path, errors)
    watch = _Watch(listed)
    payloads = Payloads(path, _Lines, packets=packets, meta=meta, show_status=show_status)
    web = WebReader(watch.request)

    def also(pkt: object, number: int) -> None:
        if watch.addresses or watch.networks:
            watch.packet(pkt, number)
        web.feed(pkt, number)

    payloads.also = also
    try:
        for line in payloads:
            watch.line(line, payloads.from_server(line.ends))
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    web.close()
    view: dict[str, Any] = {"show_status": False, "packets": packets, "meta": meta}
    for session in analyze_tls_sessions(path, **view).sessions:
        hello = session.hello
        if hello is not None:
            watch.encrypted("TLS connection", session.client, session.server, session.server_port, hello.name, (hello.ja3, hello.ja4),
                            session.established,
                            session.packet, session.first)
        shown = read_certificate(session.chain[0]) if session.chain and watch.domains else None
        for name in shown.names if shown else ():
            item = watch.of_name(name.lower().removeprefix("*."))
            if item is not None and not (hello and watch.of_name(hello.name.lower()) is item):
                watch.add(item, "contacted", session.client, session.server, session.server_port, session.chain_packet or session.packet,
                          session.chain_ts,
                          "TLS connection", seen_as=f"certificate for {name}", answered=True)
    for row in analyze_quic(path, **view).connections:
        watch.encrypted("QUIC connection", row["client"], row["server"], row["server_port"], row["sni"], (row["ja4"],), row["outcome"] != "no answer",
                        row["packet"], row["first_seen"])
    old_style = any(len(value) == 40 for value in watch.hashes)
    for artifact in analyze_files(path, **view, **({"hash_name": "."} if old_style else {})).artifacts:
        prints = [str(artifact.sha256 or "").lower(), str(artifact.md5 or "").lower()]
        if old_style and artifact.payload:
            prints.append(hashlib.sha1(artifact.payload, usedforsecurity=False).hexdigest())
        for value in prints:
            item = watch.hashes.get(value)
            if item is not None:
                watch.add(item, "carried", artifact.dst_ip, artifact.src_ip, artifact.src_port or 0, artifact.packet_index, artifact.ts, "transfer",
                          seen_as=artifact.filename)
    if watch.full:
        errors.append(f"More than {MAX_SIGHTINGS:,} different sightings: only the first are listed (PCAPPER_MAX_IOC_SIGHTINGS).")
    rows = sorted(watch.rows.values(), key=lambda row: (KINDS.index(row.kind), row.indicator, row.first_seen or 0.0, row.host, row.how))
    return IocSummary(
        path=path, total_packets=payloads.packets, indicators=listed, sightings=rows, detections=_findings(rows, listed),
        errors=errors + payloads.errors,
        first_seen=payloads.first_seen, last_seen=payloads.last_seen,
    )
