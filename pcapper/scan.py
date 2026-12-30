"""Who looks for hosts and services, and what that found.

Breadth alone is no scan: a master polls its ten controllers, a browser opens
connections to fifty hosts. What tells a scan is that the attempts lead to
nothing: the ports refuse, keep silent, or are opened and dropped without a
word. A host is scanned when many of its ports are tried like that, a network
is swept when one port is tried like that on many hosts. Packets whose TCP
flags no connection ever sends are there to look for ports, however few.

Sweeps by ARP and by ping are judged where those packets are read (``arp``,
``icmp``); the report lists them with the others. What the other reports say
about scans comes from here (``scans_over``).
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Iterable, Optional

from . import dns_wire
from .arp import analyze_arp
from .icmp import analyze_icmp
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .services import _OT_SERVICE_PORTS, answers_a_client, is_service_port, port_name, seldom_name
from .utils import (
    env_int,
    format_duration,
    innermost,
    ip_object,
    is_public_ip,
    is_unicast_host_ip,
    memoize_analysis,
    plural,
    some,
    time_of,
    transport_of,
)

try:
    from scapy.layers.inet import IP, TCP
except Exception:  # pragma: no cover
    IP = TCP = None  # type: ignore[assignment, misc]

_PORTS = 15  # of one host, tried in vain
_HOSTS = 10  # tried in vain for one port, as in the ARP and ICMP analyses
_ODD = 5  # ports that were sent flags no connection has
_PATIENCE = 8  # packets for one port: a system gives up before that, a program that polls a dead host goes on
_MAX_TRIES = env_int("PCAPPER_SCAN_MAX_TRIES", 500_000, minimum=1)

_OPEN, _REFUSED, _USED, _KEPT = 1, 2, 4, 8  # what became of an attempt
_NEVER_NORMAL = {0x00: "NULL", 0x01: "FIN", 0x29: "Xmas", 0x03: "SYN/FIN"}
_OS_PROBE = 0x2B  # SYN, FIN, PSH and URG: the third of the packets by which Nmap tells systems apart (osscan2.cc)
_NORMAL_LATER = {0x11: "FIN/ACK", 0x10: "ACK"}  # in the middle of a connection
_SWEPT_TOGETHER = 3  # ports up to which a sweep is for hosts rather than for services
_TRACEROUTE = range(33434, 33735)
_NAME_LOOKUP = 137  # Windows asks a peer for its NetBIOS name
_WEB = {80, 443}  # what a host without a way to the internet tries in vain all day
_PEER_TO_PEER = {6346: "Gnutella", 6347: "Gnutella", **{port: "BitTorrent" for port in range(6881, 6890)}}


@dataclass
class Scan:
    """One host's search by one method."""

    source: str
    kind: str  # "Port scan" of one host, "Host sweep" for up to three ports, "Network scan"
    method: str  # "TCP SYN", "TCP connect", "TCP Xmas", "UDP", "ARP", "ping" ...
    tool: str = ""  # that built the packets, where a constant of its own gives it away
    hosts: int = 0
    ports: int = 0
    first_host: str = ""
    last_host: str = ""
    tried_ports: list[int] = field(default_factory=list)
    ot_ports: list[int] = field(default_factory=list)  # among them
    opened: int = 0  # ports, or hosts that answered a sweep by ARP or ping
    refused: int = 0
    silent: int = 0
    found: dict[str, list[int]] = field(default_factory=dict)  # host -> its open ports
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def seconds(self) -> float:
        return max(0.0, self.last_seen - self.first_seen) if self.first_seen is not None and self.last_seen is not None else 0.0


@dataclass
class ScanSummary:
    path: Path
    total_packets: int = 0
    scan_packets: int = 0  # the attempts themselves
    scans: list[Scan] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None  # of the scans
    last_seen: Optional[float] = None

    @property
    def scanners(self) -> list[str]:
        return list(dict.fromkeys(scan.source for scan in self.scans))


def _address_order(address: str) -> tuple[int, int]:
    found = ip_object(address)
    return (found.version, int(found)) if found is not None else (9, 0)


# --- the tool that built a SYN -------------------------------------------------


def _header(pkt: object) -> Optional[bytes]:
    """The IPv4 and TCP headers of a packet, None for anything else."""
    if type(pkt) is LitePacket:
        l3 = pkt.headers()[1]
        if l3 is None or l3 is UNSUPPORTED or l3[0] != 4:
            return None
        data = bytes(innermost(pkt.materialize()).net)[:100] if pkt.may_be_tunnel() else bytes(pkt.original[l3[1] - 12 : l3[1] + 72])
    else:
        _ether, net, transport = innermost(pkt)
        if type(net) is not IP or type(transport) is not TCP:
            return None
        data = bytes(net)[:100]
    return data if len(data) >= 40 and data[0] == 0x45 and data[9] == 6 else None


def _tool_of(header: bytes) -> str:
    """The scanner that this SYN's constants give away, "" for none.

    Mirai puts the target's address into the sequence number (Antonakakis et
    al., "Understanding the Mirai Botnet", USENIX Security 2017); masscan's IP
    identification is address, port and sequence number XORed (templ-pkt.c);
    Nmap's own SYN has a window of 1,024 (older versions: up to four times
    that) and no option but a segment size of 1,460 (tcpip.cc, nmap.h).
    """
    target, sequence = int.from_bytes(header[16:20], "big"), int.from_bytes(header[24:28], "big")
    port, mark = int.from_bytes(header[22:24], "big"), int.from_bytes(header[4:6], "big")
    if sequence == target:
        return "Mirai or a relative"
    if mark == (target ^ port ^ sequence) & 0xFFFF:
        return "masscan"
    if header[34:36] in (b"\x04\x00", b"\x08\x00", b"\x0c\x00", b"\x10\x00") and header[32] >> 4 == 6 and header[40:44] == b"\x02\x04\x05\xb4":
        return "Nmap"
    return ""


# --- reading -------------------------------------------------------------------


class _Reader:
    def __init__(self) -> None:
        # (source, method) -> (target, port) -> [what became of it, packets, first, last]
        self.tries: dict[tuple[str, str], dict[tuple[str, int], list]] = {}
        self.count = 0
        self.full = False
        self.talked: set[tuple[str, str, int]] = set()  # data between them, in a connection opened before the capture
        self.named: set[str] = set()  # addresses that a DNS answer gave: looked up, not guessed
        self.spoke: set[tuple[str, int]] = set()  # the UDP ports that hosts sent from
        self.tools: dict[str, Counter[str]] = defaultdict(Counter)
        # (source, target) -> [kinds of probes for the system, packets, first, last]
        self.os_probes: dict[tuple[str, str], list] = {}

    def _find(self, source: str, method: str, target: str, port: int) -> Optional[list]:
        table = self.tries.get((source, method))
        return table.get((target, port)) if table else None

    def _try(self, source: str, method: str, target: str, port: int, ts: Optional[float]) -> Optional[list]:
        if not is_unicast_host_ip(target):
            return None
        table = self.tries.setdefault((source, method), {})
        row = table.get((target, port))
        if row is None:
            if self.count >= _MAX_TRIES:
                self.full = True
                return None
            self.count += 1
            row = table[(target, port)] = [0, 0, ts, ts]
        row[1] += 1
        if ts is not None:
            row[2], row[3] = ts if row[2] is None else min(row[2], ts), ts if row[3] is None else max(row[3], ts)
        return row

    def feed(self, pkt: object) -> None:
        found = transport_of(pkt)
        if found is None:
            return
        is_tcp, src, dst, sport, dport, _seq, flags, payload, lost = found
        ts = time_of(pkt)
        if is_tcp:
            self._segment(src, dst, sport, dport, flags & 0x3F, bool(payload or lost), ts, pkt)
        else:
            self._datagram(src, dst, sport, dport, payload, ts)

    def _odd(self, src: str, dst: str, flags: int, ts: Optional[float]) -> None:
        if (src, dst) not in self.os_probes and len(self.os_probes) >= 10_000:
            return
        row = self.os_probes.setdefault((src, dst), [set(), 0, ts, ts])
        row[0].add(flags)
        row[1] += 1
        row[3] = ts

    def _segment(self, src: str, dst: str, sport: int, dport: int, flags: int, data: bool, ts: Optional[float], pkt: object) -> None:
        if not data and (flags in _NEVER_NORMAL or flags == _OS_PROBE):
            self._odd(src, dst, flags, ts)
            if flags in _NEVER_NORMAL:
                self._try(src, _NEVER_NORMAL[flags], dst, dport, ts)
            return
        if flags & 0x02:
            if flags & 0x10:
                row = self._find(dst, "SYN", src, sport)
                if row is not None:
                    row[0] |= _OPEN
                return
            row = self._try(src, "SYN", dst, dport, ts)
            tools = self.tools[src]
            if sum(tools.values()) < 200:
                header = _header(pkt)
                if header is not None:
                    tools[_tool_of(header)] += 1
            if row is not None and data:
                row[0] |= _USED
            return
        if flags & 0x04:
            for method in ("SYN", *_NEVER_NORMAL.values(), *_NORMAL_LATER.values()):
                row = self._find(dst, method, src, sport)
                if row is not None and not row[0] & _OPEN:
                    row[0] |= _REFUSED
            return
        asked, asking = self._find(src, "SYN", dst, dport), self._find(dst, "SYN", src, sport)
        if data:
            if asked is not None or asking is not None:
                for row in (asked, asking):
                    if row is not None:
                        row[0] |= _USED
            elif len(self.talked) < _MAX_TRIES:
                self.talked.update(((src, dst, dport), (dst, src, sport)))
        elif asked is not None:
            if flags == 0x10 and asked[0] & _OPEN:
                asked[0] |= _KEPT
        elif asking is None and flags in _NORMAL_LATER and (is_service_port(dport) or not is_service_port(sport)):
            self._try(src, _NORMAL_LATER[flags], dst, dport, ts)

    def _datagram(self, src: str, dst: str, sport: int, dport: int, payload: bytes, ts: Optional[float]) -> None:
        if sport in (53, 5353, 5355):
            message = dns_wire.read(payload)
            if message is not None and message.answers and len(self.named) < _MAX_TRIES:
                self.named.update(entry.address for entry in dns_wire.named_addresses(message))
        if len(self.spoke) < _MAX_TRIES:
            self.spoke.add((src, sport))
        row = self._find(dst, "UDP", src, sport)
        if row is not None:
            row[0] |= _USED
        elif (dst, dport) in self.spoke:
            pass  # an answer to what that port asked everybody (LLMNR, SSDP, WS-Discovery): nobody else knows of it
        elif not answers_a_client(sport, dport, payload) and dport not in _TRACEROUTE:  # a route is looked for with these
            self._try(src, "UDP", dst, dport, ts)

    def refusals(self, unreachable: Iterable[dict[str, object]]) -> None:
        """The ports that an ICMP error calls closed."""
        for row in unreachable:
            carrier, _slash, port = str(row["service"]).partition("/")
            if carrier in ("UDP", "TCP") and port.isdigit() and "ort unreachable" in str(row["problem"]):
                tried = self._find(str(row["src"]), "UDP" if carrier == "UDP" else "SYN", str(row["dst"]), int(port))
                if tried is not None and not tried[0] & (_OPEN | _USED):
                    tried[0] |= _REFUSED

    def tool(self, source: str) -> str:
        tools = self.tools.get(source)
        if not tools:
            return ""
        name, times = tools.most_common(1)[0]
        return name if times >= 5 and times * 10 >= sum(tools.values()) * 9 else ""


# --- judging -------------------------------------------------------------------


def _searched(read: _Reader, source: str, method: str) -> set[tuple[str, int]]:
    """The attempts of one source by one method that belong to a scan."""
    table = read.tries[(source, method)]
    vain = {key for key, row in table.items() if not row[0] & _USED}
    if method in _NEVER_NORMAL.values():
        return vain if len(vain) >= _ODD else set()
    if method in _NORMAL_LATER.values():
        vain = {key for key in vain if (source, *key) not in read.talked}
    if method == "UDP":
        met = {host for other in ("SYN", "UDP") for host, port in read.tries.get((source, other), ()) if port != _NAME_LOOKUP}
        vain = {(host, port) for host, port in vain if port != _NAME_LOOKUP or host not in met}
    ports, hosts = defaultdict(list), defaultdict(list)
    looked_up = {host for host, _port in table if host in read.named and is_public_ip(host)}
    for key in vain:
        ports[key[0]].append(key)
        if key[0] not in looked_up:
            hosts[key[1]].append(key)
    all_ports, all_hosts = Counter(host for host, _port in table), Counter(port for _host, port in table)

    def patient(keys: list[tuple[str, int]]) -> bool:
        return median(table[key][1] for key in keys) <= _PATIENCE

    scanned = {host for host, keys in ports.items() if len(keys) >= _PORTS and 2 * len(keys) >= all_ports[host] and patient(keys)}
    swept = set() if method in _NORMAL_LATER.values() else {
        port for port, keys in hosts.items() if len(keys) >= _HOSTS and 2 * len(keys) >= all_hosts[port] and patient(keys)
        and not (port in _WEB and not any(table[key][0] for key in keys) and all(is_public_ip(host) for host, _port in keys))}
    return {(host, port) for host, port in table if host in scanned or (port in swept and host not in looked_up)}


def _scan(read: _Reader, source: str, method: str, keys: set[tuple[str, int]]) -> Scan:
    table = read.tries[(source, method)]
    rows = [table[key] for key in keys]
    hosts, ports = {host for host, _port in keys}, {port for _host, port in keys}
    order = sorted(hosts, key=_address_order)
    answers = _USED if method == "UDP" else _OPEN
    found: dict[str, list[int]] = defaultdict(list)
    for host, port in keys:
        if table[(host, port)][0] & answers:
            found[host].append(port)
    tool = read.tool(source) if method == "SYN" else ""
    if method == "SYN":  # a tool that builds its own packets never completes a connection
        name = "TCP connect" if not tool and any(row[0] & _KEPT for row in rows) else "TCP SYN"
    else:
        name = method if method == "UDP" else f"TCP {method}"
    times = [row[2] for row in rows if row[2] is not None], [row[3] for row in rows if row[3] is not None]
    refused = sum(1 for row in rows if row[0] & _REFUSED and not row[0] & answers)
    opened = sum(map(len, found.values()))
    return Scan(
        source, "Port scan" if len(hosts) == 1 else "Host sweep" if len(ports) <= _SWEPT_TOGETHER else "Network scan", name,
        tool=tool, hosts=len(hosts), ports=len(ports), first_host=order[0], last_host=order[-1],
        tried_ports=sorted(ports), ot_ports=sorted(ports & _OT_SERVICE_PORTS), opened=opened, refused=refused,
        silent=len(rows) - opened - refused, found={host: sorted(found[host]) for host in order if host in found},
        packets=sum(row[1] for row in rows), first_seen=min(times[0], default=None), last_seen=max(times[1], default=None),
    )


def _finding(scan: Scan) -> dict[str, object]:
    away = is_public_ip(scan.first_host) and is_public_ip(scan.last_host)
    inbound = is_public_ip(scan.source) and not away
    outbound = away and not is_public_ip(scan.source)
    learned = sorted({port for ports in scan.found.values() for port in ports})
    learned_ot = [port for port in learned if port in _OT_SERVICE_PORTS]
    tcp = not scan.method.startswith("UDP")
    title, attack = scan.kind, "T1046" if scan.kind != "Host sweep" else "T1018"
    if scan.ot_ports and 2 * len(scan.ot_ports) >= scan.ports:
        severity, title, attack = "high", "Scan for OT services", "T0846"
    elif scan.hosts > 1 and set(scan.tried_ports) <= set(_PEER_TO_PEER):
        severity, title, attack = "low", "Peer-to-peer program looks for peers", ""
    elif outbound and scan.hosts > 1 and 5 * scan.opened >= 2 * scan.hosts and not any(port_name(port, tcp) for port in scan.tried_ports):
        severity, title, attack = "low", "Peer-to-peer program looks for peers", ""  # so many are there because others named them
    elif outbound and scan.hosts > 1:
        known = all(seldom_name(0, port, tcp) for port in scan.tried_ports)  # a router's own protocol, not a bot's port
        severity, title, attack = "low" if known else "high", "Many public addresses tried in vain", ""
    elif inbound:
        severity = "high" if learned_ot else "warning" if learned else "low"
        title += " from the internet"
        attack = "T1595.001" if severity != "low" else ""
    else:
        severity = "high" if learned_ot else "warning"
    many = severity == "high" and outbound and not attack
    what = f"port{'s' if scan.ports > 1 else ''} {some(scan.tried_ports, 6)}" if scan.ports <= _SWEPT_TOGETHER else f"{scan.ports:,} ports"
    if title.startswith("Peer-to-peer"):
        what += f" ({name})" if (name := _PEER_TO_PEER.get(scan.tried_ports[0])) else ""
    if scan.hosts > 1:
        what += f" on {scan.hosts:,} " + ("addresses that no DNS answer gave" if many else "hosts")
    results = [f"{scan.opened:,} open" + (f" ({some(learned_ot or learned, 6)})" if scan.ports > 1 else "")] if scan.opened else []
    results += [f"{number:,} {word}" for number, word in ((scan.refused, "refused"), (scan.silent, "silent")) if number]
    how = [scan.method + (f", {scan.tool}" if scan.tool else ""), format_duration(scan.seconds) if scan.seconds else "",
           f"{scan.first_host} to {scan.last_host}" if scan.hosts > 1 else ""]
    if many:
        how.insert(0, "a spam bot tries mail servers like this" if scan.tried_ports == [25] else
                   "a bot looks for its peers like this, a worm for hosts to infect")
    return {
        "severity": severity, "summary": title, "src": scan.source, "dst": scan.first_host if scan.hosts == 1 else "", "ts": scan.first_seen,
        "attack": attack or ("T1046" if many else ""), "carrier": scan.method.split()[0], "details": f"{what}: {', '.join(results)}; " + "; ".join(filter(None, how)),
        "evidence": [f"{host}: open {some(ports, 12)}" for host, ports in
                     sorted(scan.found.items(), key=lambda item: (-len(item[1]), _address_order(item[0])))[:12]],
    }


def _system_probes(read: _Reader) -> list[dict[str, object]]:
    """Packets whose answers tell one operating system from another."""
    found = []
    scanned = {(source, method) for source, method in read.tries if method in _NEVER_NORMAL.values() and _searched(read, source, method)}
    for (source, target), (kinds, packets, first, _last) in read.os_probes.items():
        if _OS_PROBE not in kinds and (len(kinds) < 2 or any((source, _NEVER_NORMAL[kind]) in scanned for kind in kinds)):
            continue
        names = [name for kind, name in ((0x00, "no flags"), (_OS_PROBE, "SYN, FIN, PSH and URG"), (0x29, "FIN, PSH and URG"),
                                         (0x01, "FIN alone"), (0x03, "SYN and FIN")) if kind in kinds]
        found.append({
            "severity": "warning", "summary": "Operating system probed", "src": source, "dst": target, "ts": first, "attack": "T1046",
            "carrier": "TCP", "details": ("Nmap tells systems apart by the answers to these: " if _OS_PROBE in kinds else "")
                                         + f"{plural(packets, 'packet')} with flags no connection has ({'; '.join(names)})",
        })
    return found


# --- the analysis ----------------------------------------------------------------


@memoize_analysis
def analyze_scan(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ScanSummary:
    summary = ScanSummary(path=path)
    read = _Reader()
    skipped, first_skip = 0, ""
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            summary.total_packets += 1
            try:
                read.feed(pkt)
            except Exception as exc:  # noqa: BLE001 — one malformed packet must not end the pass
                skipped += 1
                first_skip = first_skip or f"{type(exc).__name__}: {exc}"
    except Exception as exc:
        summary.errors.append(f"Error reading pcap: {type(exc).__name__}: {exc}")
    if skipped:
        summary.errors.append(f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_skip}); counts are lower bounds.")
    if read.full:
        summary.errors.append(f"More than {_MAX_TRIES:,} ports tried (PCAPPER_SCAN_MAX_TRIES): the scans may be larger than shown.")

    icmp = analyze_icmp(path, show_status=False, packets=packets, meta=meta)
    arp = analyze_arp(path, show_status=False, packets=packets, meta=meta)
    summary.errors += [error for error in dict.fromkeys([*icmp.errors, *arp.errors]) if error not in summary.errors]
    read.refusals(icmp.unreachable)
    for source, method in read.tries:
        keys = _searched(read, source, method)
        if keys:
            scan = _scan(read, source, method, keys)
            summary.scans.append(scan)
            summary.detections.append(_finding(scan))
    summary.detections += _system_probes(read)
    for method, sweeps, told, name in (("ARP", arp.sweeps, arp.detections, "ARP sweep"), ("ping", icmp.sweeps, icmp.detections, "Ping sweep")):
        for row in sweeps:
            hosts, answered = int(str(row["targets"])), int(str(row["answered"]))
            summary.scans.append(Scan(
                str(row["src"]), "Host sweep", method, hosts=hosts, first_host=str(row["first_host"]), last_host=str(row["last_host"]),
                opened=answered, silent=hosts - answered, packets=int(str(row["requests"])),
                first_seen=row["first_seen"], last_seen=row["last_seen"]))  # type: ignore[arg-type]
        summary.detections += [{**item, "from": "ARP" if method == "ARP" else "ICMP"} for item in told if item["summary"] == name]
    summary.scans.sort(key=lambda scan: (-scan.ports * scan.hosts, -scan.hosts, scan.source, scan.method))
    summary.scan_packets = sum(scan.packets for scan in summary.scans)
    summary.first_seen = min((scan.first_seen for scan in summary.scans if scan.first_seen is not None), default=None)
    summary.last_seen = max((scan.last_seen for scan in summary.scans if scan.last_seen is not None), default=None)
    return summary


def scans_over(carriers: Iterable[str], path: Path, packets: list[object] | None, meta: PcapMeta | None,
               host: str = "") -> tuple[list[dict[str, object]], list[str]]:
    """The findings on scans by ``carriers`` ("TCP", "UDP") for a report on
    those, and what went wrong; with ``host`` only that host's. They stay this
    analysis's: ``from`` says so to the reports that ask both."""
    summary = analyze_scan(path, show_status=False, packets=packets, meta=meta)
    wanted = set(carriers)
    return [{**item, "from": "Scan"} for item in summary.detections
            if item.get("carrier") in wanted and (not host or host in (item["src"], item["dst"]))], summary.errors
