"""The readable text in a capture, whatever protocol carried it: links, paths,
mail addresses, host names and what else somebody wrote, each with how often it
was sent, by whom to whom and in which packet first; and which conversations are
in clear text at all. A tool to look with: it finds nothing by itself. What
random bytes happen to spell is left out, markup and protocol headers come last,
and encrypted connections are passed over."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional
from urllib.parse import urlsplit

from .pcap_cache import PcapMeta
from .payloads import Line, Payloads, TextLines
from .rollup import rollup_path
from .services import port_name
from .utils import KNOWN_TLDS, env_int, is_unicast_host_ip, is_valid_ip, memoize_analysis, plausible_domain

MAX_STRINGS = env_int("PCAPPER_MAX_STRINGS", 200_000, minimum=100)
MAX_TEXT_FLOWS = 50_000
_LONGEST = 500  # characters kept of one text
_PAIRS = 50  # of hosts, remembered for one text
_SAMPLES = 3

TEXT, PATH, LINK, MAIL, HOST = KINDS = ("text", "path", "link", "mail", "host")
WRITTEN, MARKUP, CODED = range(3)  # how much a text tells: words, markup and headers, names that are no words

_HUMP_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_VOWEL_RE = re.compile(r"[aeiouAEIOU]")
_NO_CONSONANT_RE = re.compile(r"[aeiouyAEIOUY]")
_REQUEST_RE = re.compile(r"[A-Z][A-Z-]{2,15} \S+ (?:HTTP|SIP|RTSP)/\d", re.ASCII)
_OTHER_LETTERS_RE = re.compile(r"[^\W\d_a-zA-Z]")
_MARKUP_RE = re.compile(
    r"</|/>|<!|<[A-Za-z]{1,12}[ >]|&[a-z]{2,6};|^\s*(?:[<{}\[\]*]|//|/\*)|[;{,]\s*$|\)\s*\{|\{\w[\w-]*:|\);|=>|&&|\|\||[!=]=="
    r"|\b(?:if|for|while|switch|catch|function) ?\(|\bfunction\b|\b(?:var|let|const) \w+ *=|\d(?:px|em|pt)\b|^[a-z-]{4,24}: ?[\w#. -]{1,30}$"
)
# Text in Base64 that is padded, and the sections of a program.
_CODED_RE = re.compile(r"(?:[A-Za-z0-9+/]{4})*[A-Za-z0-9+/]{2,3}={1,2}"
                       r"|[@`]?\.(?:text|[ripe]?data|reloc|rsrc|bss|tls|CRT|didat|ndata|sdata|gfids|debug\w*)")
_HEADER_RE = re.compile(
    r"(?i)(?:accept(?:-\w+)*|age|allow|alt-svc|authorization|cache-control|connection|content-[\w-]+|cookie|date|dnt|etag|expect|expires|host"
    r"|if-[\w-]+|keep-alive|last-modified|location|mime-version|origin|p3p|pragma|proxy-[\w-]+|range|referer|sec-[\w-]+|server|set-cookie"
    r"|strict-transport-security|te|timing-allow-origin|trailer|transfer-encoding|upgrade(?:-insecure-requests)?|user-agent|vary|via|www-authenticate"
    r"|x-[\w-]+|access-control-[\w-]+|received|return-path|message-id|references|in-reply-to|dkim-signature|call-id|cseq|contact|max-forwards"
    r"|cf-[\w-]+|report-to|nel|server-timing|accept-ranges|nt|nts|usn|st|man|mx|soapaction) ?:"
    r"|(?:HTTP|SIP)/\d(?:\.\d)? \d{3}"
)
_SCHEMES = ("https?|wss?|ftps?|sftp|tftp|ldaps?|smb|cifs|nfs|file|rtsp|rtmp|sips?|ssh|telnet|git|svn|ircs?|mqtts?|amqps?|redis"
            "|mongodb(?:\\+srv)?|postgres(?:ql)?"
            "|mysql|jdbc:\\w+|tcp|udp|opc\\.tcp|coaps?|vnc|rdp|gopher|s3|gs|socks[45]?|stratum(?:\\+\\w+)?"
            "|vbscript|ms-[a-z]+|market|intent|android-app|chrome-extension")
_LINK_RE = re.compile(rf"(?ai)(?:{_SCHEMES})://[\x21\x23-\x26\x28-\x3b\x3d\x3f-\x5b\x5d\x5f\x61-\x7a\x7e]{{3,}}")
_MAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})(?![\w-]|\.\w)")
_HOST_RE = re.compile(r"(?<![\w@./\\:%=-])(?:[A-Za-z0-9_-]{1,63}\.){1,10}[A-Za-z]{2,24}(?![\w\\(@=-]|\.\w)")
_COMMAND_RE = re.compile(r"^[A-Z]{3,4} ")  # to a file server
_REPLY_RE = re.compile(r"^\d{3}-")  # of a mail or file server
_SALT_RE = re.compile(r"(?i)\.[a-z]{2,8}host[\w-]+\.")  # realm and name of a machine in one, as Kerberos salts its key
_NAME = r"[^\\/:*?\"<>|\t\r\n]"
_PATH_RE = re.compile(
    rf"(?<![A-Za-z0-9])[A-Za-z]:\\(?:{_NAME}{{1,120}}\\)*{_NAME}{{1,120}}"
    rf"|(?<!\\)\\\\[\w.$-]{{1,63}}\\{_NAME}{{1,120}}(?:\\{_NAME}{{1,120}})*"
    rf"|\b(?:HKEY_[A-Z_]{{5,24}}|HK(?:LM|CU|CR|CC|U))\\{_NAME}{{1,120}}(?:\\{_NAME}{{1,120}})*"
    rf"|%[A-Za-z]{{3,20}}(?:\(x86\))?%\\{_NAME}{{1,120}}(?:\\{_NAME}{{1,120}})*"
)
_UNIX_PATH_RE = re.compile(
    r"(?<![\w/.:~%=-])/(?:etc|usr|var|home|root|tmp|opt|bin|sbin|dev|proc|sys|mnt|srv|lib|lib64|boot|Users|Applications|Library|Volumes|sdcard)"
    r"(?:/[\w.@+,~-]+)+/?"
)
# Not the control words of rich text ("\pard\sl100\ql").
_RELATIVE_RE = re.compile(r"(?!\\(?:pard?|rtf|[bfi]\d*|sb|sa|fs|cf|ltr\w*|li|fi|q[cjl])[\d\\])\\?(?:[\w .$()&,-]{1,80}\\)+[\w .$()&,-]{1,80}")
_FILE_RE = re.compile(
    r"(?i)(?<![\w.\\/-])(?:^[\w()-]+(?: [\w()-]+){1,5}|[\w()-][\w.()-]{0,60}[\w)]|\w)\.(?:exe|dll|sys|scr|ps1|bat|cmd|vbs|vbe|jse|hta|lnk|jar|msi"
    r"|docm?|docx|xlsm?|xlsx|pptx?|pdf|rtf|zip|rar|7z|iso"
    r"|txt|csv|log|cfg|conf|ini|sql|bak|pem|pfx|p12|kdbx|ovpn|rdp|pcap|apk|elf|bin|hex|l5x|acd|ap1[1-9]|s7p|project)(?![\w.])"
)
# What is in the traffic of every network: the mailslots and pipes of Windows,
# the libraries that a program loads, the lists of a certification authority.
_COMMON_RE = re.compile(
    r"(?i)\\(?:mailslot|pipe)\\.*|[\w-]+\.(?:dll|drv)"
    r"|https?://(?:(?:crl\d*|ocsp|cacerts?|aia|pki|certs?)\.[^/]+(?:/.*)?|.*(?:/pki(?:ops)?/.*|/cps/?|\.(?:crl|crt|cer|p7c)|/repository/?.*))"
)
_ENDING_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{1,4}$")
_ENDS_AT_RE = re.compile(r"\.[A-Za-z][A-Za-z0-9]{1,4}(?=[ ,;)\]]|$)|  ")  # a name's ending, or a column's
# The next element of a certificate behind a link in it: its tag, 0x30, reads as
# "0", and its length may read as a character ("http://ocsp.example.com0C").
_DER_TAIL_RE = re.compile(r"(?<=[A-Za-z])0[^A-Za-z0-9/]?[^/]?$")
# XML vocabularies are named by addresses that nobody opens.
_VOCABULARIES = ("www.w3.org", "schemas.", "ns.adobe.com", "purl.org", "docs.oasis-open.org", "xmlns.", "iptc.org", "www.aiim.org", "ogp.me",
                 "xml.org")
# Country codes that are endings of files, too: a name of two parts says too little.
_LIKE_FILES = frozenset({"md", "sh", "rs", "so", "py", "pl", "cc", "ml", "mk", "pm", "ps", "app", "la", "ac", "am", "in", "id", "name", "top", "do",
                         "is",
                         "to", "me", "run", "media", "bar", "link", "click", "code", "help", "how", "map", "zip", "mov"})


@dataclass
class FoundString:
    value: str
    kind: str
    rank: int = WRITTEN
    count: int = 0
    src: str = ""
    src_port: int = 0
    dst: str = ""
    dst_port: int = 0
    protocol: str = ""
    from_server: Optional[bool] = None
    packet: int = 0  # 0 in a merged report
    first_seen: Optional[float] = None
    pairs: set[tuple[str, str]] = field(default_factory=set)  # of hosts between which it went

    @property
    def ends(self) -> tuple:
        return self.src, self.src_port, self.dst, self.dst_port, self.protocol


@dataclass
class TextFlow:
    """What a client and a server's port told each other in clear."""

    client: str
    server: str
    port: int
    protocol: str
    service: str = ""
    string_count: int = 0
    text_bytes: int = 0
    payload_bytes: int = 0
    first_seen: Optional[float] = None
    samples: list[str] = field(default_factory=list)  # the rarest of its texts


@dataclass(frozen=True)
class StringsSummary:
    path: Path
    total_packets: int = 0
    payload_packets: int = 0
    strings_found: int = 0
    unique_strings: int = 0
    strings: list[FoundString] = field(default_factory=list)  # the rarest first, by kind
    flows: list[TextFlow] = field(default_factory=list)
    sealed: Counter[str] = field(default_factory=Counter)  # what is encrypted, and so passed over
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    def of(self, kind: str) -> list[FoundString]:
        return [row for row in self.strings if row.kind == kind]


def _is_word(text: str) -> bool:
    """Three letters and more that can be spoken."""
    if not 3 <= len(text) <= 20 or not _VOWEL_RE.search(text):
        return False
    return max(map(len, _NO_CONSONANT_RE.split(text))) <= (3 if len(text) < 6 else 4 if len(text) < 10 else 6)


def words_in(text: str) -> list[str]:
    """The words of a text, those of a name in CamelCase too."""
    return [word for word in _HUMP_RE.findall(text) if _is_word(word)]


def reads(text: str) -> bool:
    """Whether somebody wrote it: words make up half of it. Random bytes spell
    three letters often, but hardly five with a vowel, or two such words."""
    shown = len(text) - text.count(" ") - text.count("\t")
    words = words_in(text)
    foreign = len(_OTHER_LETTERS_RE.findall(text))
    letters = sum(map(len, words)) + foreign
    return letters * 2 >= shown and (len(words) >= 2 and letters >= 7 or any(len(word) >= 5 for word in words) or foreign >= 4
                                     and foreign * 2 >= shown)


def _rank(text: str) -> int:
    if _REQUEST_RE.match(text):
        return WRITTEN
    if not reads(text) or _CODED_RE.fullmatch(text):
        return CODED
    return MARKUP if _MARKUP_RE.search(text) or _HEADER_RE.match(text) else WRITTEN


def _names_something(text: str) -> bool:
    """A name that is no word ("PLC_S71200"), if it is sent more than once."""
    known = sum(char.isalnum() for char in text)
    return len(text) >= 5 and known * 5 >= len(text) * 4 and len(set(text)) >= 4 and any(char.isalpha() for char in text)


def clean_link(link: str) -> str:
    """The link without what stood behind it; "" for a piece of one, and for the
    name of an XML vocabulary."""
    link = _DER_TAIL_RE.sub("", link.rstrip(".,;:!?*'"))
    while link.endswith((")", "]")) and link.count(link[-1]) > link.count("(" if link[-1] == ")" else "["):
        link = link[:-1]
    try:
        host = urlsplit(link).hostname or ""
    except ValueError:
        return ""
    if host.startswith(_VOCABULARIES):
        return ""
    whole = is_valid_ip(host) or "." not in host or host.rpartition(".")[2] in KNOWN_TLDS
    return link if host and whole and not host.startswith("ww.") else ""


def _host_names(text: str) -> Iterator[str]:
    for found in _HOST_RE.finditer(text):
        name = _REPLY_RE.sub("", found.group())
        labels = name.lower().split(".")
        if plausible_domain(name) and not (len(labels) == 2 and (labels[-1] in _LIKE_FILES or len(labels[0]) < 2)) and not (
                labels[0] in ("com", "org", "net", "io") or labels[-1] == "net" and name[-3:] != "net") and not _SALT_RE.search(name):
            yield name.lower()


def _paths(text: str, rank: int) -> Iterator[str]:
    found = _PATH_RE.search(text)
    while found:
        path = found.group()
        end = _ENDS_AT_RE.search(path)
        path = (path[: end.end() if end.group().strip() else end.start()] if end else path).rstrip(" .,;'")
        yield path
        found = _PATH_RE.search(text, found.start() + max(len(path), 1))
    if rank == WRITTEN:
        for found in _UNIX_PATH_RE.finditer(text):
            yield found.group().rstrip(".,")
        if "\\" in text and _RELATIVE_RE.fullmatch(text) and (text[0] == "\\" or text.count("\\") > 1 or _ENDING_RE.search(text)):
            yield text.strip()
        elif "\\" not in text and "/" not in text:
            for named in _FILE_RE.finditer(_COMMAND_RE.sub("", text)):
                yield named.group()


def _parts(text: str, rank: int) -> Iterator[tuple[str, str]]:
    """What a line names, by kind."""
    if "://" in text:
        for found in _LINK_RE.finditer(text):
            link = clean_link(found.group())
            if link:
                yield LINK, link
        text = _LINK_RE.sub(" ", text)
    if "@" in text and not text[:12].lower().startswith(("message-id", "references", "in-reply-to")):
        for found in _MAIL_RE.finditer(text):
            if plausible_domain(found[1].lower()):
                yield MAIL, found.group()
        text = _MAIL_RE.sub(" ", text)
    if "." in text and (rank == WRITTEN or text[:5].lower() == "host:"):
        for name in _host_names(text):
            yield HOST, name
    if "\\" in text or rank == WRITTEN and ("/" in text or "." in text):
        for path in _paths(text, rank):
            yield PATH, path


class _Reader:
    def __init__(self, from_server: Callable[[tuple], Optional[bool]]) -> None:
        self.from_server = from_server
        self.lines: dict[str, FoundString] = {}
        self.flows: dict[tuple, TextFlow] = {}
        self.found = 0
        self.passed = 0  # strings beyond the limit
        self.full = False

    def line(self, line: Line) -> None:
        text = line.text.strip()
        if len(text) < 4:
            return
        row = self.lines.get(text)
        if row is None:
            if len(self.lines) >= MAX_STRINGS and not (self.passed or self._forget()):
                self.passed = 1
            elif self.passed:
                self.passed += 1
            rank = _rank(text)
            row = FoundString(text, TEXT, rank, 0, *line.ends, self.from_server(line.ends), line.packet, line.ts)
            if not self.passed:
                self.lines[text] = row
        self.found += 1
        row.count += 1
        if len(row.pairs) < _PAIRS:
            row.pairs.add((min(line.ends[0], line.ends[2]), max(line.ends[0], line.ends[2])))
        if row.rank != CODED:
            self._flow(line, len(text))

    def _forget(self) -> bool:
        """Make room: what is no word and came only once."""
        once = [text for text, row in self.lines.items() if row.rank == CODED and row.count == 1]
        for text in once:
            del self.lines[text]
        return len(once) * 10 >= MAX_STRINGS

    def _flow(self, line: Line, size: int) -> None:
        row = self.flow_of(line.ends)
        if row is None:
            if len(self.flows) >= MAX_TEXT_FLOWS:
                self.full = True
                return
            src, sport, dst, dport, protocol = line.ends
            serves = self.from_server(line.ends)
            if serves and not is_unicast_host_ip(dst):  # a device that answers everybody
                key = (src, dst, sport, protocol)
            else:
                key = (dst, src, sport, protocol) if serves else (src, dst, dport, protocol)
            row = self.flows[key] = TextFlow(*key, first_seen=line.ts)
        row.string_count += 1
        row.text_bytes += size

    def flow_of(self, ends: tuple) -> Optional[TextFlow]:
        src, sport, dst, dport, protocol = ends
        return self.flows.get((src, dst, dport, protocol)) or self.flows.get((dst, src, sport, protocol)) or self.flows.get((src, dst, sport,
            protocol))

    def rows(self) -> list[FoundString]:
        """What was read, sorted by kind, each once."""
        found: dict[tuple[str, str], FoundString] = {}
        for text, row in self.lines.items():
            if row.rank == CODED and (row.count < 2 or not _names_something(text)):
                continue
            whole = False
            for kind, value in _parts(text, row.rank) if row.rank != CODED else ():
                whole = whole or len(value) >= len(text) - 2
                known = found.get((kind, value))
                if known is None:
                    level = MARKUP if _COMMON_RE.fullmatch(value) else WRITTEN
                    found[kind, value] = replace(row, value=value[:_LONGEST], kind=kind, rank=level, pairs=set(row.pairs))
                else:
                    _join(known, row)
            if not whole:
                found[TEXT, text] = replace(row, value=text if len(text) <= _LONGEST else f"{text[:_LONGEST]}… ({len(text):,} characters)")
        rows = ranked(found.values(), self.flow_of)
        for row in sorted((row for row in rows if row.rank == WRITTEN), key=lambda row: (len(row.pairs), " " not in row.value, row.count,
                                                                                         row.first_seen or 0.0, row.packet)):
            flow = self.flow_of(row.ends)
            if flow is not None and len(flow.samples) < _SAMPLES and not any(row.value in text for text in flow.samples):
                flow.samples.append(row.value)
        return rows


def _join(row: FoundString, other: FoundString) -> None:
    row.count += other.count
    row.pairs.update(other.pairs)
    if (other.first_seen or 0.0) < (row.first_seen or 0.0):
        row.src, row.src_port, row.dst, row.dst_port, row.protocol = other.ends
        row.from_server = other.from_server
        row.packet, row.first_seen = other.packet, other.first_seen


def ranked(rows: Iterable[FoundString], flow_of: Callable[[tuple], Optional[TextFlow]]) -> list[FoundString]:
    """The rarest first: what the fewest pairs of hosts told each other, and of
    that what comes from the conversations with the least to read."""

    def talk(row: FoundString) -> int:
        flow = flow_of(row.ends)
        return flow.string_count if flow else 0

    return sorted(rows, key=lambda row: (KINDS.index(row.kind), row.rank, len(row.pairs), talk(row), row.count, row.first_seen or 0.0, row.packet,
                                         row.value))


@memoize_analysis
def analyze_strings(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> StringsSummary:
    payloads = Payloads(path, TextLines, packets=packets, meta=meta, show_status=show_status)
    read, errors = _Reader(payloads.from_server), []
    try:
        for line in payloads:
            read.line(line)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    errors += payloads.errors
    if read.passed:
        errors.append(f"More than {MAX_STRINGS:,} different strings: {read.passed:,} later ones are counted, not listed (PCAPPER_MAX_STRINGS).")
    if read.full:
        errors.append(f"More than {MAX_TEXT_FLOWS:,} conversations with text: only the first are listed.")
    strings = read.rows()
    for ends, size in payloads.sizes.items():
        flow = read.flow_of(ends)
        if flow is not None:
            flow.payload_bytes += size
    for flow in read.flows.values():
        flow.service = port_name(flow.port, flow.protocol == "TCP") or "" if flow.port else flow.protocol
    return StringsSummary(
        path=path, total_packets=payloads.packets, payload_packets=payloads.payloads, strings_found=read.found,
        unique_strings=sum(row.kind == TEXT for row in strings), strings=strings,
        flows=sorted(read.flows.values(), key=lambda row: (-row.text_bytes, row.client, row.server, row.port)),
        sealed=payloads.passed_over, errors=errors, first_seen=payloads.first_seen, last_seen=payloads.last_seen,
    )


def merge_strings_summaries(summaries: Iterable[StringsSummary]) -> StringsSummary:
    items = list(summaries)
    strings: dict[tuple[str, str], FoundString] = {}
    flows: dict[tuple, TextFlow] = {}
    for item in items:
        for row in item.strings:
            known = strings.get((row.kind, row.value))
            if known is None:
                strings[row.kind, row.value] = replace(row, packet=0, pairs=set(row.pairs))
            else:
                _join(known, row)
                known.packet = 0
        for flow in item.flows:
            key = (flow.client, flow.server, flow.port, flow.protocol)
            if key not in flows:
                flows[key] = replace(flow)
                continue
            same = flows[key]
            same.string_count += flow.string_count
            same.text_bytes += flow.text_bytes
            same.payload_bytes += flow.payload_bytes
            same.samples = list(dict.fromkeys(same.samples + flow.samples))[:_SAMPLES]
            same.first_seen = min((ts for ts in (same.first_seen, flow.first_seen) if ts is not None), default=None)
    rows = ranked(strings.values(), lambda ends: flows.get((ends[0], ends[2], ends[3], ends[4])) or flows.get((ends[2], ends[0], ends[1], ends[4])))
    return StringsSummary(
        path=rollup_path(len(items)), total_packets=sum(item.total_packets for item in items),
        payload_packets=sum(item.payload_packets for item in items),
        strings_found=sum(item.strings_found for item in items), unique_strings=sum(row.kind == TEXT for row in rows), strings=rows,
        flows=sorted(flows.values(), key=lambda row: (-row.text_bytes, row.client, row.server, row.port)),
        sealed=sum((item.sealed for item in items), Counter()),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        first_seen=min((item.first_seen for item in items if item.first_seen is not None), default=None),
        last_seen=max((item.last_seen for item in items if item.last_seen is not None), default=None),
    )
