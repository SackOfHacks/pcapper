"""What hides: programs, scripts, documents and commands behind an encoding in
the texts that were transferred, and connections to servers outside that open
with something else than what their port is for.

Whole programs under an encoding are told by --files, tunnels by --dns and
--icmp, other protocols on port 443 by --tls and on port 53 by --dns."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .data_flows import DataTalk, analyze_data_flows, is_unknown, service_of
from .file_types import is_text
from .files import analyze_files
from .pcap_cache import PcapMeta
from .utils import fan_out, is_outside, memoize_analysis, plural, some
from .utils import format_bytes_as_mb as size_of

_MOST_ROWS = 1000  # that a summary keeps of each kind
# Ports of protocols whose clients begin with a line of text. 443 and 53 have
# reports of their own, and so have the remote logons.
_TEXT_PORTS = {21: "FTP", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 587: "SMTP", 8080: "HTTP"}
_HTTP_LINE = re.compile(rb"\s*(?:[A-Z]{3,16} (?:/|\*|https?:)|<policy-file-request)", re.IGNORECASE)
_KINDS = ("Executable", "Script", "Command", "File", "Page code")  # the gravest first


@dataclass
class HiddenCode:
    """Something behind an encoding in a text that ``src`` sent to ``dst``."""

    packet: int
    ts: Optional[float]
    src: str
    dst: str
    host: str  # the sender's name, where the request says it
    filename: str
    kind: str
    what: str
    runs: bool
    encoding: str
    size_bytes: int
    sha256: str
    address: str = ""  # the first in it
    proxy: str = ""  # which of the two only passed it on


@dataclass
class OddTraffic:
    """Connections of a client to one port of a server outside that open with
    nothing known, or with something else than the port is for."""

    client: str
    server: str
    server_port: int
    expected: str  # what the port is for, "" for one without a protocol
    spoken: str  # "" when nothing is known of it
    begins: str  # how the first of them begins
    connection_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ObfuscationSummary:
    path: Path
    total_packets: int = 0
    file_count: int = 0  # that were looked into
    connection_count: int = 0  # to servers outside, whose beginning was looked at
    hidden: list[HiddenCode] = field(default_factory=list)
    odd: list[OddTraffic] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _short(name: str) -> str:
    """A file's name; the long made-up ones of exploit kits lose their middle."""
    return name if len(name) <= 32 else f"{name[:16]}…{name[-10:]}"


def _shown(opening: bytes) -> str:
    """The first bytes, as text where they are text."""
    text = opening[:24]
    if is_text(text):
        return '"' + text.decode("utf-8", "replace").replace("\r", "\\r").replace("\n", "\\n") + '"'
    return opening[:12].hex(" ")


def _expected(talk: DataTalk) -> Optional[str]:
    """What the port of a connection is for when it opens with something else:
    a protocol, "" for a port without one; None when there is nothing to say."""
    if not (talk.tcp and len(talk.opening) > 1):
        return None
    usual = _TEXT_PORTS.get(talk.port)
    if usual == "HTTP":
        return usual if talk.says == "a text protocol" or talk.says == "unknown" and not _HTTP_LINE.match(talk.opening) else None
    if usual:
        return usual if talk.says == "HTTP" or talk.says == "unknown" and not is_text(talk.opening) else None
    return "" if talk.says == "unknown" and talk.port not in (53, 443) and is_unknown(service_of(talk)) else None


def _widen(row: OddTraffic, talk: DataTalk) -> None:
    row.connection_count += 1
    row.client_bytes += talk.sent
    row.server_bytes += talk.received
    if talk.first is not None and talk.last is not None:
        row.first_seen = talk.first if row.first_seen is None else min(row.first_seen, talk.first)
        row.last_seen = talk.last if row.last_seen is None else max(row.last_seen, talk.last)


def _hidden_findings(rows: list[HiddenCode]) -> list[dict[str, object]]:
    """One for each pair of hosts, and each site behind a proxy: the gravest
    thing names it."""
    groups: dict[tuple[str, str, str], list[HiddenCode]] = defaultdict(list)
    for row in rows:
        groups[row.src, row.dst, row.host if row.proxy else ""].append(row)
    out: list[dict[str, object]] = []
    for (src, dst, _site), group in groups.items():
        first = min(group, key=lambda row: (not row.runs, _KINDS.index(row.kind), row.packet))
        pieces = list(dict.fromkeys(f"{row.what} as {row.encoding}" for row in [first, *group] if row.filename == first.filename))
        files = len({row.filename for row in group})
        details = f"{some(pieces, 2)} in {_short(first.filename)}" + (f" of {first.host}" if first.host and first.host != src else "")
        if first.address:
            details += f", with {first.address[:80]}"
        if files > 1:
            details += f"; {plural(files - 1, 'more file')} like it"
        out.append({
            "severity": "high" if first.runs else "warning", "summary": f"{first.kind} hidden by encoding", "details": details, "src": src, "dst": dst,
            "ts": first.ts, "packet": first.packet, "attack": "T1027.013",
            "evidence": [f"{row.filename}, packet {row.packet:,}: {row.what}, {size_of(row.size_bytes)} as {row.encoding}, sha256 {row.sha256}"
                         + (f", {row.address[:100]}" if row.address else "") for row in group[:20]],
            **({"proxy": first.proxy} if first.proxy else {}),
        })
    return out


def _odd_findings(groups: dict[tuple[str, str, int, str], list[DataTalk]]) -> list[dict[str, object]]:
    """One for each client and port that has a protocol: a firewall lets it
    through for that."""
    out: list[dict[str, object]] = []
    for (client, expected, port, spoken), talks in groups.items():
        if not expected:
            continue
        answered = [talk for talk in talks if talk.received]
        first = min(answered or talks, key=lambda talk: talk.packet)
        servers = Counter(talk.server for talk in talks)
        item: dict[str, object] = {
            "severity": "warning" if answered else "low", "summary": f"Something other than {expected} on port {port}",
            "details": f"{spoken or 'no protocol known here'}; {plural(len(talks), 'connection')}"
                       + (f" to {len(servers):,} servers" if len(servers) > 1 else "")
                       + f", {size_of(sum(talk.sent for talk in talks))} out, {size_of(sum(talk.received for talk in talks))} in",
            "src": client, "ts": first.first, "packet": first.packet,
            "evidence": [f"packet {first.packet:,}, from port {first.client_port}", f"begins with {_shown(first.opening)}"]
                        + ([f"the answer with {_shown(first.reply)}"] if first.reply else []),
        }
        if len(servers) > 1:
            item["top_destinations"] = servers.most_common(10)
        else:
            item["dst"] = first.server
        if answered:
            item["attack"] = "T1571"
        out.append(item)
    return out


@fan_out
@memoize_analysis
def analyze_obfuscation(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ObfuscationSummary:
    flows = analyze_data_flows(path, show_status=show_status, packets=packets, meta=meta)
    files = analyze_files(path, show_status=False, packets=packets, meta=meta)
    summary = ObfuscationSummary(path, flows.total_packets, len(files.artifacts), errors=list(dict.fromkeys([*flows.errors, *files.errors])))
    for item in files.artifacts:
        summary.hidden += [
            HiddenCode(item.packet_index, item.ts, item.src_ip, item.dst_ip, item.hostname or "", item.filename, one.kind, one.what, one.runs, one.encoding,
                       one.size_bytes, one.sha256, one.address, (item.dst_ip if item.to_server else item.src_ip) if item.proxied else "")
            for one in item.hides
        ]
    summary.hidden.sort(key=lambda row: row.packet)

    rows: dict[tuple, OddTraffic] = {}
    groups: dict[tuple[str, str, int, str], list[DataTalk]] = defaultdict(list)
    for talk in sorted(flows.talks, key=lambda talk: talk.packet):
        if not is_outside(talk.server, talk.client) or is_outside(talk.client, talk.server):
            continue
        summary.connection_count += bool(talk.opening)
        expected = _expected(talk)
        if expected is None:
            continue
        spoken = "" if talk.says == "unknown" else talk.says or ""
        row = rows.setdefault((talk.client, talk.server, talk.port, spoken), OddTraffic(
            talk.client, talk.server, talk.port, expected, spoken, _shown(talk.opening)))
        _widen(row, talk)
        groups[talk.client, expected, talk.port, spoken].append(talk)
    summary.odd = sorted(rows.values(), key=lambda row: (not row.expected, -row.client_bytes - row.server_bytes, row.client, row.server))
    summary.detections = _hidden_findings(summary.hidden) + _odd_findings(groups)

    times = [row.ts for row in summary.hidden if row.ts is not None]
    times += [ts for row in summary.odd for ts in (row.first_seen, row.last_seen) if ts is not None]
    if times:
        summary.first_seen, summary.last_seen = min(times), max(times)
    for name, listed in (("hidden pieces of code", summary.hidden), ("odd connections", summary.odd)):
        if len(listed) > _MOST_ROWS:
            summary.errors.append(f"{len(listed):,} {name}, the first {_MOST_ROWS:,} are listed.")
            del listed[_MOST_ROWS:]
    return summary
