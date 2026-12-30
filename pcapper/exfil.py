"""Data that leaves the network: what each host sends to each server outside,
over what, how much and how fast, and which files are known to be in it.

What one host sends to one server is one finding, graded by what is unusual
about it: a connection that opens with no known protocol, a request that asks
for a bare address, a service where anybody can leave files, much more going out
than coming back. Uploads to software vendors, calls, and what the network's own
servers hand out are listed, not judged. Tunnels through DNS and ICMP are told by
--dns and --icmp, uploads over FTP by --ftp."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .data_flows import WEB_PORTS, DataTalk, analyze_data_flows, is_unknown, service_of
from .dns import vt_lookup_candidate
from .file_types import extension
from .files import FileArtifact, analyze_files, hash_text
from .hostname import analyze_hostname, names_by_address
from .http import analyze_http
from .pcap_cache import PcapMeta
from .quic import analyze_quic
from .tls_wire import analyze_tls_sessions
from .utils import fan_out, format_duration, ip_object, is_outside, memoize_analysis, plural, some
from .utils import format_bytes_as_mb as size_of
from .vendor_hosts import drop_site, is_vendor_domain

_MOST_ROWS = 500  # that a summary keeps of each kind of flow
KB, MB = 1 << 10, 1 << 20
_SOME, _MUCH, _VERY_MUCH = 50 * KB, MB, 10 * MB
_ONE_WAY = 3  # times as much out as back
_AT_ONCE = 8 * KB  # no request without something to hand over is that long, nor a mere knock
_SEVERAL = 2  # findings of a kind about one host that are still told one by one
_MAIL_PORTS = frozenset({25, 465, 587, 2525})
_FTP = "FTP data"  # from port 20, or to a port that the server named
# Documents, archives, records and mailboxes, by their content or their name.
_CONTENT = frozenset({"ZIP/Office", "RAR", "7Z", "CAB", "GZIP", "BZ2", "XZ", "TAR", "OLE2/Office", "PDF", "RTF", "PCAP", "DICOM", "SQLite"})
_NAMES = frozenset((".zip .rar .7z .tar .gz .tgz .bz2 .xz .csv .sql .bak .db .sqlite .dump .doc .docx .xls .xlsx .ppt .pptx .pcap .pcapng .log .cfg"
                    " .conf .ini .pst .ost .kdbx .pdf .eml").split())


@dataclass
class DataFlow:
    """All that one host and one service of a server sent each other. Bytes are
    those of the data, without headers and repetitions."""

    client: str
    server: str
    server_port: int
    protocol: str  # as far as its first bytes or the port tell
    name: str = ""  # of the server, or of what a proxy was asked for
    connection_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    client_packets: int = 0
    server_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SentFile:
    """A file that a host of the network gave to a server outside."""

    packet: int
    ts: Optional[float]
    client: str
    server: str
    protocol: str
    filename: str
    file_type: str
    size_bytes: int
    sha256: str
    site: str = ""  # that the server, a proxy, was asked for


@dataclass
class ExfilSummary:
    path: Path
    total_packets: int = 0
    outbound: list[DataFlow] = field(default_factory=list)  # to servers outside, by what was sent
    served: list[DataFlow] = field(default_factory=list)  # clients outside and the network's servers, by what these gave
    internal: list[DataFlow] = field(default_factory=list)  # between two hosts of the network, by what moved
    files: list[SentFile] = field(default_factory=list)
    sent_by: Counter[str] = field(default_factory=Counter)  # bytes to servers outside, by host
    received_by: Counter[str] = field(default_factory=Counter)  # and back
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _is_address(host: str) -> bool:
    return ip_object(host.strip("[]") if host.startswith("[") else host.partition(":")[0]) is not None


def _rows(talks: Iterable[DataTalk], asked: dict[tuple, str], names: dict[str, list[str]]) -> dict[tuple, tuple[DataFlow, list[DataTalk]]]:
    """The connections by host, server, service and what was asked for."""
    talks = list(talks)
    controlled = {(talk.client, talk.server) for talk in talks if talk.tcp and talk.port == 21}
    rows: dict[tuple, tuple[DataFlow, list[DataTalk]]] = {}
    for talk in talks:
        ends = (talk.client, talk.client_port, talk.server, talk.port)
        if not talk.tcp and (*ends, "QUIC") in asked:
            talk.says = "QUIC"
        name = asked.get(ends, "") or talk.host
        if talk.says != "HTTP to a proxy":
            name = "" if _is_address(name) else name.partition(":")[0]
            name = name or ("" if talk.host else next(iter(names.get(talk.server, ())), ""))
        protocol = service_of(talk)
        if talk.port == 20 or is_unknown(protocol) and (talk.client, talk.server) in controlled:
            protocol = _FTP
        key = (talk.client, talk.server, talk.port if protocol != _FTP else 20, protocol, name)
        row, members = rows.setdefault(key, (DataFlow(*key), []))
        members.append(talk)
        row.connection_count += len(talk.ports) or 1
        row.client_bytes += talk.sent
        row.server_bytes += talk.received
        row.client_packets += talk.sent_packets
        row.server_packets += talk.received_packets
        if talk.first is not None and talk.last is not None:
            row.first_seen = talk.first if row.first_seen is None else min(row.first_seen, talk.first)
            row.last_seen = talk.last if row.last_seen is None else max(row.last_seen, talk.last)
    return rows


def _through_a_proxy(row: DataFlow) -> bool:
    """One of the network: the name is that of the site it was asked for."""
    return row.protocol == "HTTP through a proxy" and not is_outside(row.server, row.client)


def _leaves(row: DataFlow) -> bool:
    """To a server outside, or through the network's proxy to one."""
    if _through_a_proxy(row):
        host = row.name.partition(":")[0]
        return is_outside(host, row.client) if _is_address(row.name) else vt_lookup_candidate(host)
    return is_outside(row.server, row.client)


def _sent_files(artifacts: Iterable[FileArtifact]) -> list[SentFile]:
    """The files that a host gave to a server outside, as its client: what it
    hands out as a server is meant for others."""
    return [
        SentFile(item.packet_index, item.ts, item.src_ip, item.dst_ip, item.protocol, item.filename, item.file_type, int(item.size_bytes or 0),
                 hash_text(item) if item.sha256 else "", (item.hostname or "") if item.proxied and not is_outside(item.dst_ip, item.src_ip) else "")
        for item in artifacts if item.to_server and (item.proxied or is_outside(item.dst_ip, item.src_ip))
    ]


def _kept(item: SentFile) -> bool:
    """A file that people keep things in, rather than what a page tells its own server."""
    return item.file_type in _CONTENT or extension(item.filename) in _NAMES


def _is_mail(item: SentFile) -> bool:
    return item.protocol in ("SMTP", "IMAP", "POP3")


def _list(files: list[SentFile]) -> str:
    return some([f"{item.filename} ({size_of(item.size_bytes)})" for item in files], 2)


def _proof(item: SentFile) -> str:
    return f"{item.filename}: {item.file_type}, {size_of(item.size_bytes)}, packet {item.packet:,}" + (f", {item.sha256}" if item.sha256 else "")


class _Judge:
    """The findings about one summary."""

    def __init__(self, summary: ExfilSummary, rows: dict[tuple, tuple[DataFlow, list[DataTalk]]], posts: Iterable[dict[str, Any]],
                 fetched: dict[tuple[str, str], int]) -> None:
        self.summary = summary
        self.fetched = fetched  # by host and whom it serves as a proxy: the bytes it handed on
        self.members = {id(row): members for row, members in rows.values()}
        self.files: dict[tuple[str, str], list[SentFile]] = defaultdict(list)
        for item in summary.files:
            if _kept(item):
                self.files[item.client, item.site or item.server].append(item)
        self.posts: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for post in posts:
            self.posts[str(post["src"]), str(post["dst"])].append(post)
        self.found: list[dict[str, object]] = []

    def grade(self, group: list[DataFlow], talks: list[DataTalk]) -> tuple[str, str, str, str]:
        """Severity, title, technique and remark on what one host sent to one
        server; no severity for an ordinary upload."""
        row, sent, back = group[0], sum(row.client_bytes for row in group), sum(row.server_bytes for row in group)
        nothing, much = ("", "", "", ""), sent >= _MUCH
        if sent < _SOME or sent < _ONE_WAY * back or row.server_port in _MAIL_PORTS and sent < _VERY_MUCH:
            return nothing
        if row.protocol == "DNS" or row.protocol.startswith(("RTP", "STUN")):  # told by --dns, and calls
            return nothing
        large, clear = "Large upload to a public server", row.protocol.startswith("HTTP") and row.protocol != "HTTPS"
        technique = "T1048.002" if row.protocol.startswith(("HTTPS", "TLS", "SSH", "QUIC")) else "T1048.003" if clear or row.protocol == _FTP else "T1048"
        asks = row.protocol.startswith(("HTTP", "TLS", "QUIC"))  # request by request; elsewhere a connection may trickle
        if max(talk.longest if asks else talk.sent for talk in talks) < _AT_ONCE:
            return nothing
        if sent <= 1.2 * self.fetched.get((row.client, row.server), 0):
            return ("low", large, technique, "what it fetched as the other's proxy (--http)") if much else nothing
        if not any(talk.answered for talk in talks):  # whether more came back can't be told
            return ("low", large, technique, "the server's side is not in the capture") if much else nothing
        drop = drop_site(row.name.partition(":")[0])
        if drop:
            return "warning" if much else "low", "Upload to a file-sharing service", drop, ""
        if is_vendor_domain(row.name):
            return nothing
        if is_unknown(row.protocol) and any(talk.says == "unknown" for talk in talks):
            odd = row.server_port < 1024 or row.server_port in WEB_PORTS
            return "high" if much and odd else "warning", large if much else "Upload in an unknown protocol", technique, "no protocol known here"
        if clear and any(talk.host and _is_address(talk.host) for talk in talks):
            return "high" if much else "warning", large if much else "Upload to a bare address", technique, "asked for by its address, not by a name"
        share = sent / max(1, self.summary.sent_by[row.client])
        if sent >= _VERY_MUCH or much and (share >= 0.5 or not row.name):
            return "warning", large, technique, "" if row.name else "no name known for the server"
        if much:
            return "low", large, technique, ""
        if clear:
            return "low", "Upload over clear HTTP", technique, ""
        if row.name or not any(talk.opening for talk in talks):  # it may have been looked up before the capture began
            return nothing
        return "low", "Upload to a server without a name", technique, "no name known for the server"

    @staticmethod
    def _place(row: DataFlow) -> str:
        return row.name.partition(":")[0] if _through_a_proxy(row) else row.server

    def upload(self, group: list[DataFlow]) -> None:
        talks = [talk for row in group for talk in self.members[id(row)]]
        severity, title, technique, remark = self.grade(group, talks)
        if not severity:
            return
        top = group[0]
        sent, back = sum(row.client_bytes for row in group), sum(row.server_bytes for row in group)
        files = [item for row in group for item in self.files.pop((row.client, self._place(row)), ())]
        if files and severity == "low":
            severity = "warning"
        begins, ends = ([ts for ts in times if ts is not None] for times in zip(*((row.first_seen, row.last_seen) for row in group)))
        seconds = max(ends) - min(begins) if begins and ends else 0.0
        details = (f"{size_of(sent)} over {top.protocol}" + (f" to {top.name}" if top.name else "") + (f" in {format_duration(seconds)}" if seconds else "")
                   + f", {size_of(back) if back else 'nothing'} back, {sent / max(1, self.summary.sent_by[top.client]):.0%} of all it sends out")
        details += (f"; with {_list(files)}" if files else "") + (f"; {remark}" if remark else "")
        posts = sorted((post for row in group for post in self.posts.get((row.client, row.server), ()) if top.protocol.startswith("HTTP")
                        and (not _through_a_proxy(row) or str(post["host"]).partition(":")[0] == self._place(row))),
                       key=lambda post: -int(post["bytes"]))
        item: dict[str, object] = {
            "severity": severity, "summary": title, "details": details, "src": top.client, "dst": top.server, "ts": min(begins, default=None),
            "packet": min((talk.packet for talk in talks if talk.packet), default=0), "bytes": sent,
            "evidence": [
                f"{plural(sum(row.connection_count for row in group), 'connection')}, {plural(sum(row.client_packets for row in group), 'packet')} with data out"
                + (f", {size_of(int(sent / seconds))} a second" if seconds >= 1 else ""),
                *(f"{size_of(row.client_bytes)} to {row.server}:{row.server_port}" for row in group[:8] if len(group) > 1),
                *(f"POST of {size_of(int(post['bytes']))} to {str(post['host'])[:60]}{str(post['uri'])[:40]}, {post['content_type'] or 'kind not given'}, "
                  f"packet {post['packet']:,}" for post in posts[:3]),
                *map(_proof, files[:20]),
            ],
        }
        if severity != "low":
            item["attack"] = technique
        servers: Counter[str] = Counter()
        for row in group:
            servers[row.server] += row.client_bytes
        if len(servers) > 1:
            item.pop("dst")
            item["top_destinations"] = servers.most_common(10)
        if top.protocol == _FTP:
            item["from"] = "FTP"  # which knows the names of the files
        if _through_a_proxy(top):
            item["proxy"] = top.server
        self.found.append(item)

    def left_over(self) -> None:
        """Files in what was too little, or too ordinary, to count by its size.
        What goes out by mail is one finding for each host that sends it."""
        names = {self._place(row): row.name for row in reversed(self.summary.outbound) if row.name}
        groups: dict[tuple[str, str, bool], list[SentFile]] = defaultdict(list)
        for (client, server), files in self.files.items():
            for item in files:
                groups[client, "" if _is_mail(item) else server, _is_mail(item)].append(item)
        for (client, server, mailed), files in groups.items():
            if is_vendor_domain(names.get(server, "")) or is_vendor_domain(files[0].site):
                continue
            first, to = min(files, key=lambda item: item.packet), Counter(item.server for item in files)
            name = first.site or names.get(first.server)
            ways = some(dict.fromkeys(item.protocol for item in files))
            count = f"{plural(len(files), 'file')}, {size_of(sum(item.size_bytes for item in files))}: " if len(files) > 1 else ""
            item: dict[str, object] = {
                "severity": "low" if mailed else "warning", "summary": "Files sent out by mail" if mailed else "Files sent to a public server",
                "details": f"{count}{_list(files)} over {ways}" + (f" to {name}" if name and len(to) == 1 else "") + (", through a proxy" if first.site else ""),
                "src": client, "dst": first.server, "ts": first.ts, "packet": first.packet, "evidence": list(map(_proof, files[:20])),
            }
            if len(to) > 1:
                item.pop("dst")
                item["top_destinations"] = to.most_common(10)
            if not mailed:
                item["attack"] = "T1048.003"
            if ways == "FTP":
                item["from"] = "FTP"
            if first.site:
                item["proxy"] = first.server
            self.found.append(item)

    def together(self) -> list[dict[str, object]]:
        """The same said of one host and many servers becomes one finding."""
        groups: dict[tuple, list[dict[str, object]]] = defaultdict(list)
        for item in self.found:
            groups[item["severity"], item["summary"], item["src"], item.get("from"), "bytes" in item].append(item)
        out: list[dict[str, object]] = []
        for group in groups.values():
            if len(group) <= _SEVERAL or "bytes" not in group[0]:
                out += group
                continue
            group.sort(key=lambda item: -int(item["bytes"]))  # type: ignore[call-overload]
            total = sum(int(item["bytes"]) for item in group)  # type: ignore[call-overload]
            first = min(group, key=lambda item: int(item["packet"]))  # type: ignore[call-overload]
            if group[0]["summary"] == "Upload over clear HTTP":  # one host that tells the same to many
                group[0].update(severity="warning", attack="T1048.003")
            servers: Counter[str] = Counter()
            for item in group:
                servers.update(dict(item.get("top_destinations") or [(item.get("dst"), int(item["bytes"]))]))  # type: ignore[call-overload]
            whole = {**group[0], "details": f"{size_of(total)} to {plural(len(group), 'server')}, the most: {group[0]['details']}", "ts": first["ts"],
                     "packet": first["packet"], "top_destinations": servers.most_common(10), "evidence": [str(item["details"]) for item in group[:20]]}
            whole.pop("dst", None)
            out.append(whole)
        for item in out:
            item.pop("bytes", None)
        return out


@fan_out
@memoize_analysis
def analyze_exfil(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ExfilSummary:
    view: dict[str, Any] = {"show_status": show_status, "packets": packets, "meta": meta}
    flows = analyze_data_flows(path, **view)
    view["show_status"] = False
    files, tls, quic = analyze_files(path, **view), analyze_tls_sessions(path, **view), analyze_quic(path, **view)
    names, http = analyze_hostname(path, "", **view), analyze_http(path, **view)
    asked = {(one.client, one.client_port, one.server, one.server_port): one.name for one in tls.sessions if one.name}
    for one in quic.connections:
        ends = (one["client"], one["client_port"], one["server"], one["server_port"])
        asked[ends], asked[(*ends, "QUIC")] = str(one["sni"] or ""), ""
    summary = ExfilSummary(path, flows.total_packets)
    rows = _rows(flows.talks, asked, names_by_address(names.findings))
    for row, _members in rows.values():
        if _leaves(row):
            summary.outbound.append(row)
            summary.sent_by[row.client] += row.client_bytes
            summary.received_by[row.client] += row.server_bytes
        elif is_outside(row.client, row.server):
            summary.served.append(row)
        else:
            summary.internal.append(row)
    summary.outbound.sort(key=lambda row: (-row.client_bytes, row.client, row.server, row.server_port))
    summary.served.sort(key=lambda row: (-row.server_bytes, row.client, row.server, row.server_port))
    summary.internal.sort(key=lambda row: (-row.client_bytes - row.server_bytes, row.client, row.server, row.server_port))
    summary.files = _sent_files(files.artifacts)

    as_proxy = {(item["src"], item["dst"]) for item in http.detections if item.get("type") == "proxy"}
    fetched = {(row.server_ip, row.client_ip): row.received_bytes for row in http.conversations if (row.server_ip, row.client_ip) in as_proxy}
    judge, groups = _Judge(summary, rows, http.post_payloads, fetched), defaultdict(list)
    for row in summary.outbound:
        groups[row.client, row.name or row.server, row.server_port, row.protocol].append(row)
    for group in groups.values():
        judge.upload(group)
    judge.left_over()
    summary.detections = judge.together()

    times = [ts for row in summary.outbound for ts in (row.first_seen, row.last_seen) if ts is not None]
    if times:
        summary.first_seen, summary.last_seen = min(times), max(times)
        summary.duration_seconds = summary.last_seen - summary.first_seen
    for listed in (summary.outbound, summary.served, summary.internal):
        del listed[_MOST_ROWS:]
    summary.errors = list(dict.fromkeys([*flows.errors, *files.errors, *names.errors, *http.errors]))
    return summary
