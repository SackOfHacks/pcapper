"""NTP: who keeps time by whom, how far each time server is from the capture's
own clock, and what else goes over port 123 -- ntpd's control messages (mode 6),
ntpdc's private ones (mode 7, monlist), a domain controller asked for the hashes
of its accounts (timeroasting), and traffic that is no NTP at all."""

from __future__ import annotations

import socket
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Iterable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .transport import size_stats
from .utils import env_int, format_duration, memoize_analysis, plural, safe_float, transport_of

NTP_PORT = 123
_MODE_NAMES = {0: "reserved", 1: "symmetric active", 2: "symmetric passive", 3: "client", 4: "server", 5: "broadcast", 6: "control", 7: "private"}
_UNIX = 2208988800  # seconds from 1900, where NTP counts from, to 1970
_MAX_SERVERS = env_int("PCAPPER_MAX_NTP_SERVERS", 20000, minimum=100)

# ntp_control.h (mode 6) and ntp_request.h (mode 7) of ntpd.
_CONTROL = {1: "read status", 2: "read variables", 3: "write variables", 4: "read clock", 5: "write clock", 6: "set trap", 7: "message",
            8: "configure", 9: "save configuration", 10: "read client list", 11: "read ordered list", 12: "nonce", 31: "unset trap"}
_CONTROL_CHANGES = {3, 5, 6, 8, 9, 31}
_MONLIST = {20, 42}
_PRIVATE = {0: "peer list", 1: "peer summary", 2: "peer info", 3: "peer statistics", 4: "system info", 5: "system statistics", 10: "add peer",
            11: "remove peer", 12: "set flags", 13: "clear flags", 16: "restrict list", 17: "add restriction", 18: "remove restriction flags",
            19: "remove restriction", 21: "reset statistics", 22: "reset peer statistics", 23: "reread keys", 26: "trust key", 27: "untrust key",
            28: "authentication info", 30: "add trap", 31: "clear trap", 32: "set request key", 33: "set control key", 37: "set clock fudge",
            38: "kernel info"}
_PRIVATE_CHANGES = {10, 11, 12, 13, 17, 18, 19, 21, 22, 23, 26, 27, 30, 31, 32, 33, 37}

_REFUSALS = {"DENY", "RSTR", "RATE"}  # the kiss codes that send a client away (RFC 5905); others say that the server is not ready

_TOGETHER = 60.0  # answers this close in time (seconds) are compared
_APART = 10.0  # time servers further apart than this disagree
_ACCOUNTS = 10  # a machine asks for its own account's hash, and seldom another's


@dataclass
class TimeServer:
    server: str
    clients: Counter[str] = field(default_factory=Counter)  # by request or answer
    requests: int = 0
    replies: int = 0
    broadcast_packets: int = 0
    strata: Counter[int] = field(default_factory=Counter)
    references: Counter[str] = field(default_factory=Counter)  # what it takes its own time from
    versions: Counter[int] = field(default_factory=Counter)
    unsynchronized: int = 0
    refusals: Counter[str] = field(default_factory=Counter)  # by kiss code
    clock: dict[str, float] = field(default_factory=dict)  # its clock minus the capture's, in seconds
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ControlTalk:
    """One kind of control message between two hosts."""

    client: str
    server: str
    what: str
    changes: bool  # the server's configuration or state
    requests: int = 0
    replies: int = 0
    refusals: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    system: str = ""  # what the server says of itself
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class NtpSummary:
    path: Path
    total_packets: int = 0
    ntp_packets: int = 0
    client_counts: Counter[str] = field(default_factory=Counter)
    server_counts: Counter[str] = field(default_factory=Counter)
    mode_counts: Counter[str] = field(default_factory=Counter)
    version_counts: Counter[int] = field(default_factory=Counter)
    servers: list[TimeServer] = field(default_factory=list)
    control: list[ControlTalk] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _seen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


def _reference(stratum: int, version: int, raw: bytes) -> str:
    """A primary server's clock by name (GPS), another's own time server."""
    if stratum <= 1:
        return raw.rstrip(b"\0").decode("latin-1") if raw.rstrip(b"\0").isalnum() else ""
    if raw[:3] == b"\x7f\x7f\x01":
        return "its own clock"
    return socket.inet_ntoa(raw)


class _Reader:
    def __init__(self) -> None:
        self.servers: dict[str, TimeServer] = {}
        self.control: dict[tuple[str, str, str], ControlTalk] = {}
        self.offsets: dict[str, list[float]] = defaultdict(list)
        self.answers: dict[str, list[tuple[float, str, float]]] = defaultdict(list)  # the latest that each client got
        self.apart: dict[str, Counter[frozenset[str]]] = defaultdict(Counter)  # client -> pairs of servers that disagree
        self.agree: dict[str, Counter[frozenset[str]]] = defaultdict(Counter)
        self.accounts: dict[tuple[str, str], tuple[set[int], set[int], list[float]]] = {}  # (client, server) -> asked, answered, times
        self.foreign: Counter[tuple[str, str, int]] = Counter()  # (sender, receiver, side with port 123): no NTP
        self.full = False

    def server(self, address: str) -> TimeServer:
        row = self.servers.get(address)
        if row is None:
            if len(self.servers) >= _MAX_SERVERS:
                self.full = True
                return TimeServer(address)
            row = self.servers[address] = TimeServer(address)
        return row

    def message(self, src: str, dst: str, data: bytes, mode: int, ts: Optional[float]) -> None:
        """A message that carries time (modes 0 to 5)."""
        if mode in (0, 1, 3):
            row = self.server(dst)
            row.clients[src] += 1
            row.requests += 1
            _seen(row, ts)
            if len(data) == 68 and mode == 3:  # Microsoft's way of signing: the number of the account asked for
                asked, _answered, times = self.accounts.setdefault((src, dst), (set(), set(), []))
                asked.add(struct.unpack_from("<I", data, 48)[0] & 0x7FFFFFFF)
                times[:] = [*times[:1], ts or 0.0]
            return
        row = self.server(src)
        _seen(row, ts)
        if mode == 5:
            row.broadcast_packets += 1
        else:
            row.clients[dst] += 1
            row.replies += 1
        stratum = data[1]
        row.strata[stratum] += 1
        row.versions[data[0] >> 3 & 7] += 1
        reference = _reference(stratum, data[0] >> 3 & 7, data[12:16])
        if stratum == 0 and reference in _REFUSALS:
            row.refusals[reference] += 1
            return
        if data[0] >> 6 == 3 or not 0 < stratum < 16:
            row.unsynchronized += 1
            return
        if reference:
            row.references[reference] += 1
        whole, part = struct.unpack_from("!II", data, 40)
        if whole and ts is not None:
            offset = (whole - _UNIX if whole >= 1 << 31 else whole + (1 << 32) - _UNIX) + part / 2**32 - ts  # NTP starts over in 2036
            self.offsets[src].append(offset)
            if mode == 4:
                self._compare(dst, src, offset, ts)
        known = self.accounts.get((dst, src))
        if known is not None and len(data) == 68 and any(data[52:]):
            known[1].add(struct.unpack_from("<I", data, 48)[0] & 0x7FFFFFFF)

    def _compare(self, client: str, server: str, offset: float, ts: float) -> None:
        latest = self.answers[client] = [entry for entry in self.answers[client] if entry[1] != server and ts - entry[0] <= _TOGETHER][-16:]
        for _then, other, theirs in latest:
            (self.apart if abs(offset - theirs) > _APART else self.agree)[client][frozenset((server, other))] += 1
        latest.append((ts, server, offset))

    def private(self, src: str, dst: str, data: bytes, mode: int, ts: Optional[float]) -> None:
        """A control message: read with ntpq (mode 6) or ntpdc (mode 7)."""
        if mode == 6:
            code, answers, refused = data[1] & 31, bool(data[1] & 0x80), bool(data[1] & 0x40)
            what, changes = _CONTROL.get(code, f"operation {code}"), code in _CONTROL_CHANGES
        else:
            code, answers = data[3], bool(data[0] & 0x80)
            refused = answers and data[4] >> 4 != 0
            what, changes = "monlist" if code in _MONLIST else _PRIVATE.get(code, f"request {code}"), code in _PRIVATE_CHANGES
        client, server = (dst, src) if answers else (src, dst)
        talk = self.control.get((client, server, what))
        if talk is None:
            if len(self.control) >= _MAX_SERVERS:
                self.full = True
                return
            talk = self.control[(client, server, what)] = ControlTalk(client, server, what, changes)
        _seen(talk, ts)
        if not answers:
            talk.requests += 1
            talk.sent_bytes += len(data)
            return
        talk.replies += 1
        talk.refusals += refused
        talk.received_bytes += len(data)
        if mode == 6 and not talk.system:
            told = dict(part.strip().split("=", 1) for part in data[12:].decode("latin-1").split(",") if "=" in part)
            talk.system = ", ".join(told[key].strip('" ')[:60] for key in ("version", "system") if told.get(key))


def _span(seconds: float) -> str:
    return format_duration(float(round(seconds))) if seconds >= 1 else format_duration(seconds)


def _disagreements(read: _Reader) -> list[dict[str, object]]:
    """Per client: the time server that differs from the others it asked."""
    out: list[dict[str, object]] = []
    for client, pairs in read.apart.items():
        odd = Counter(server for pair, _n in pairs.items() for server in pair)
        others = {server for pair in read.agree[client] for server in pair}
        wrong = [server for server in odd if server not in others] if others else []
        if len(wrong) > 1 or (others and not wrong):
            continue  # no majority to go by
        about = median(read.offsets[wrong[0]]) - median(o for s in others for o in read.offsets[s]) if wrong else 0.0
        first, second = sorted(odd, key=lambda server: (-odd[server], server))[:2]
        apart = abs(about) if wrong else abs(median(read.offsets[first]) - median(read.offsets[second]))
        out.append({
            "severity": "warning", "summary": "Time servers disagree", "src": wrong[0] if wrong else first, "dst": client,
            "details": f"{wrong[0]} tells {client} a time {_span(apart)} {'ahead of' if about > 0 else 'behind'} the other {plural(len(others), 'server')} it asks"
            if wrong else f"{first} and {second} tell {client} times {_span(apart)} apart: one of them is wrong, or not who it says it is",
        })
    return out


def _findings(read: _Reader) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []

    def add(severity: str, title: str, details: str, **more: object) -> None:
        out.append({"severity": severity, "summary": title, "details": details, **more})

    for (client, server), (asked, answered, times) in read.accounts.items():
        if len(asked) >= _ACCOUNTS:
            add("high" if answered else "warning", "Timeroasting" if answered else "Timeroasting tried",
                f"asked for the password hashes of {plural(len(asked), 'account')} (RID {min(asked)} to {max(asked)}) in time requests: "
                f"{len(answered):,} given; crackable offline (hashcat mode 31300)",
                src=client, dst=server, ts=times[0] or None, attack="T1110.002")
    for talk in read.control.values():
        if talk.client == talk.server:
            continue  # an administrator on the server itself
        took = talk.replies > talk.refusals
        flow = {"src": talk.client, "dst": talk.server, "ts": talk.first_seen}
        if talk.changes:
            add("high" if took else "warning", "Time server reconfigured" if took else "Time server reconfiguration tried",
                f"{plural(talk.requests, 'request')} to {talk.what}: " + ("accepted" if took else "refused" if talk.replies else "no answer"), **flow)
        elif talk.what == "monlist":
            if took:
                add("warning", "Time server answers monlist (CVE-2013-5211)",
                    f"{plural(talk.sent_bytes, 'byte')} asked, {plural(talk.received_bytes, 'byte')} answered: it lists its last clients to anyone, "
                    "and floods whoever a forged request names" if talk.requests else
                    f"{plural(talk.received_bytes, 'byte')} answered that the client never asked for in this capture: a reflection attack looks like "
                    "this to its target", **flow)
            else:
                add("low", "Monlist asked for", f"{plural(talk.requests, 'request')}, " + ("refused" if talk.replies else "no answer"), **flow)
        elif took:
            add("low", "Time server answers control queries", f"{talk.what}: {plural(talk.replies, 'answer')}" + (f"; it runs {talk.system}" if talk.system else ""),
                **flow)
    out += _disagreements(read)
    for row in read.servers.values():
        if row.unsynchronized and not row.references and row.replies:
            add("low", "Time server is not synchronized", f"{plural(row.replies, 'answer')} to {plural(len(row.clients), 'client')}, none with a valid time",
                src=row.server, ts=row.first_seen)
        if row.refusals:
            add("low", "Time server turns clients away", f"{', '.join(row.refusals)} to {plural(len(row.clients), 'client')}", src=row.server, ts=row.first_seen)
    for (src, dst, _port), count in read.foreign.items():
        back = read.foreign.get((dst, src, 1 - _port), 0)
        if _port and count >= 3 and back >= 3:  # told once, from the side that called
            add("warning", "Something other than NTP on port 123", f"{plural(count + back, 'datagram')} both ways, none of them NTP: a tunnel, or a service "
                "that hides behind an open port", src=src, dst=dst, attack="T1571")
    return out


@memoize_analysis
def analyze_ntp(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> NtpSummary:
    read = _Reader()
    total_packets = ntp_packets = 0
    clients: Counter[str] = Counter()
    modes: Counter[str] = Counter()
    versions: Counter[int] = Counter()
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total_packets += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and (l4[0] or NTP_PORT not in (l4[1], l4[2]))):
                    continue
            found = transport_of(pkt)
            if found is None or found[0] or NTP_PORT not in (found[3], found[4]):
                continue
            _tcp, src, dst, sport, dport, _seq, _flags, data, lost = found
            if not data:
                continue
            version, mode = data[0] >> 3 & 7, data[0] & 7
            if not 1 <= version <= 4 or len(data) + lost < (48 if mode < 6 else 12 if mode == 6 else 8):
                read.foreign[(src, dst, int(dport == NTP_PORT))] += 1
                continue
            if len(data) < (48 if mode < 6 else 12 if mode == 6 else 8):
                continue  # the capture cut it short
            ts = safe_float(getattr(pkt, "time", None))
            ntp_packets += 1
            modes[_MODE_NAMES[mode]] += 1
            versions[version] += 1
            if ts is not None:
                first_seen = ts if first_seen is None else min(first_seen, ts)
                last_seen = ts if last_seen is None else max(last_seen, ts)
            if mode < 6:
                read.message(src, dst, data, mode, ts)
            else:
                read.private(src, dst, data, mode, ts)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")

    if read.full:
        errors.append(f"More than {_MAX_SERVERS:,} time servers: only the first are listed (PCAPPER_MAX_NTP_SERVERS).")
    for address, offsets in read.offsets.items():
        if address in read.servers:
            read.servers[address].clock = size_stats(Counter(offsets))  # type: ignore[arg-type]
    servers = sorted(read.servers.values(), key=lambda row: (-(row.requests + row.replies + row.broadcast_packets), row.server))
    for row in servers:
        clients.update(row.clients)
    return NtpSummary(
        path=path, total_packets=total_packets, ntp_packets=ntp_packets, client_counts=clients,
        server_counts=Counter({row.server: row.requests + row.replies + row.broadcast_packets for row in servers}),
        mode_counts=modes, version_counts=versions, servers=servers,
        control=sorted(read.control.values(), key=lambda talk: (not talk.changes, -talk.replies, talk.client, talk.server)),
        detections=_findings(read), errors=errors, first_seen=first_seen, last_seen=last_seen,
        duration_seconds=last_seen - first_seen if first_seen is not None and last_seen is not None else None,
    )


def capture_clock(servers: Iterable[TimeServer]) -> tuple[float, int]:
    """How far the time servers are ahead of the capture's own clock (seconds,
    the median of those with a valid time) and how many say so."""
    middles = [row.clock["p50"] for row in servers if row.clock]
    return (median(middles), len(middles)) if middles else (0.0, 0)
