"""SSDP, by which UPnP devices are found: the devices with what they are and
where they describe themselves, who looks for what with which program, and its
abuse -- a host that poses as whatever is asked for, a device that answers the
internet, an overlong search aimed at the parser."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .utils import env_int, is_public_ip, is_unicast_host_ip, memoize_analysis, plural, safe_float, transport_of

_STARTS = (b"M-SEARCH *", b"NOTIFY *", b"HTTP/1.")
_MAX_HOSTS = env_int("PCAPPER_MAX_SSDP_HOSTS", 20000, minimum=100)
_LONGEST = 256  # characters of a search target; libupnp copied it into buffers of that order
_GENERIC = {"ssdp:all": "everything", "upnp:rootdevice": "any device"}


@dataclass
class UpnpDevice:
    address: str
    servers: Counter[str] = field(default_factory=Counter)  # its own words: system, UPnP version, product
    kinds: Counter[str] = field(default_factory=Counter)  # device types, such as MediaServer
    services: Counter[str] = field(default_factory=Counter)
    locations: Counter[str] = field(default_factory=Counter)  # of its description
    uuids: set[str] = field(default_factory=set)
    announcement_count: int = 0
    answer_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class Searcher:
    address: str
    wanted: Counter[str] = field(default_factory=Counter)
    programs: Counter[str] = field(default_factory=Counter)
    search_count: int = 0
    answer_count: int = 0  # that it got
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class SsdpSummary:
    path: Path
    total_packets: int = 0
    ssdp_packets: int = 0
    total_bytes: int = 0
    msearch_count: int = 0
    notify_count: int = 0
    response_count: int = 0
    devices: list[UpnpDevice] = field(default_factory=list)
    searchers: list[Searcher] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def _headers(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in data.decode("latin-1").splitlines()[1:]:
        name, colon, value = line.partition(":")
        if colon:
            out.setdefault(name.strip().lower(), value.strip())
    return out


def _kind(target: str) -> tuple[str, bool]:
    """(what a search target or announcement names, whether it is a service):
    "urn:schemas-upnp-org:device:MediaServer:1" is a MediaServer."""
    parts = target.split(":")
    if len(parts) >= 4 and parts[0].lower() == "urn":
        return parts[3], parts[2].lower() == "service"
    return _GENERIC.get(target.lower(), "one device by its number" if parts[0].lower() == "uuid" else target), False


def _uuid(name: str) -> str:
    """The number that a unique service name starts with, without "uuid:"."""
    return name.split("::")[0].strip().lower().removeprefix("uuid:") if name.lower().startswith("uuid:") else ""


def _seen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


class _Reader:
    def __init__(self) -> None:
        self.devices: dict[str, UpnpDevice] = {}
        self.searchers: dict[str, Searcher] = {}
        self.posing: dict[str, list] = {}  # host -> [proof, answers, first time, whom it answered]
        self.outside: dict[tuple[str, str], list] = {}  # (public asker, device) -> [searches, answers, first time]
        self.long: dict[tuple[str, str], list] = {}  # (sender, receiver) -> [searches, longest, first time]
        self.full = False

    def _row(self, rows: dict, address: str, kind: type):
        row = rows.get(address)
        if row is None:
            row = kind(address)
            if len(rows) < _MAX_HOSTS:
                rows[address] = row
            else:
                self.full = True
        return row

    def search(self, src: str, dst: str, told: dict[str, str], ts: Optional[float]) -> None:
        row = self._row(self.searchers, src, Searcher)
        _seen(row, ts)
        row.search_count += 1
        target = told.get("st", "")
        if target:
            row.wanted[_kind(target)[0][:80]] += 1
        program = told.get("user-agent") or told.get("cpfn.upnp.org")
        if program:
            row.programs[program[:120]] += 1
        if is_unicast_host_ip(dst) and is_public_ip(src):
            self.outside.setdefault((src, dst), [0, 0, ts])[0] += 1
        if len(target) > _LONGEST:
            hit = self.long.setdefault((src, dst), [0, 0, ts])
            hit[0], hit[1] = hit[0] + 1, max(hit[1], len(target))

    def device(self, src: str, dst: str, told: dict[str, str], ts: Optional[float], answers: bool) -> None:
        row = self._row(self.devices, src, UpnpDevice)
        _seen(row, ts)
        if answers:
            row.answer_count += 1
            if dst in self.searchers:
                self.searchers[dst].answer_count += 1
            if (dst, src) in self.outside:
                self.outside[(dst, src)][1] += 1
        else:
            row.announcement_count += 1
        server, location, target = told.get("server", ""), told.get("location", ""), told.get("st" if answers else "nt", "")
        if server:
            row.servers[server[:160]] += 1
        if location:
            row.locations[location[:200]] += 1
        own = _uuid(told.get("usn", ""))
        if own:
            row.uuids.add(own)
        if target.lower().startswith("urn:"):
            name, service = _kind(target)
            (row.services if service else row.kinds)[name[:80]] += 1
        if answers:
            asked = _uuid(target)
            proof = "it answers for a device with another number than its own" if asked and own and asked != own else \
                "its answers are those of the tool evil-ssdp" if server == "UPnP/1.0" and location.endswith("/ssdp/device-desc.xml") else ""
            if proof:
                hit = self.posing.setdefault(src, [proof, 0, ts, Counter()])
                hit[1] += 1
                hit[3][dst] += 1


def _findings(read: _Reader) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for host, (proof, answers, ts, whom) in read.posing.items():
        kinds = {*read.devices[host].kinds, *read.devices[host].services} if host in read.devices else set()
        out.append({
            "severity": "high", "summary": "Host poses as any UPnP device", "src": host, "dst": next(iter(whom)), "ts": ts, "attack": "T1557",
            "details": f"{proof}; {plural(answers, 'answer')} to {plural(len(whom), 'host')}" + (f" as {', '.join(sorted(kinds)[:4])}" if kinds else "")
            + ": whoever opens it reaches a page of the attacker's, that asks for a password",
        })
    for (src, dst), (searches, longest, ts) in read.long.items():
        out.append({
            "severity": "high", "summary": "Overlong search sent to a UPnP device", "src": src, "dst": dst, "ts": ts, "attack": "T1210",
            "details": f"{plural(searches, 'search', 'searches')} for a target of {longest:,} characters, as attacks on the parser of libupnp have (CVE-2012-5958)",
        })
    for (src, dst), (searches, answers, ts) in read.outside.items():
        if answers:
            out.append({
                "severity": "warning", "summary": "UPnP device answers the internet", "src": src, "dst": dst, "ts": ts,
                "details": f"{plural(searches, 'search', 'searches')} from outside, {plural(answers, 'answer')}: it tells what it is, and floods whoever a forged "
                "search names",
            })
        else:
            out.append({
                "severity": "low", "summary": "UPnP search from the internet", "src": src, "dst": dst, "ts": ts,
                "details": f"{plural(searches, 'search', 'searches')}, no answer",
            })
    for row in read.devices.values():
        for location in row.locations:
            try:
                host = urlsplit(location).hostname or ""
            except ValueError:
                host = ""
            if host != row.address and is_public_ip(host):
                out.append({
                    "severity": "warning", "summary": "UPnP device described on the internet", "src": row.address, "dst": host, "ts": row.first_seen,
                    "details": f"{location}: hosts that look for devices are sent there",
                })
                break
    return out


@memoize_analysis
def analyze_ssdp(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SsdpSummary:
    read = _Reader()
    total_packets = ssdp_packets = total_bytes = searches = notices = answers = 0
    errors: list[str] = []
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total_packets += 1
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or (l4 is not UNSUPPORTED and (l4[0] or not pkt.original.startswith(_STARTS, l4[7]))):
                    continue
            found = transport_of(pkt)
            if found is None or found[0] or not found[7].startswith(_STARTS):
                continue
            src, dst, data, ts = found[1], found[2], found[7], safe_float(getattr(pkt, "time", None))
            told = _headers(data)
            kind = data[:1]
            if kind == b"H" and (data[8:12] != b" 200" or not ("st" in told or "usn" in told)):
                continue
            ssdp_packets += 1
            total_bytes += len(data)
            if ts is not None:
                first_seen = ts if first_seen is None else min(first_seen, ts)
                last_seen = ts if last_seen is None else max(last_seen, ts)
            if kind == b"M":
                searches += 1
                read.search(src, dst, told, ts)
            else:
                answers += kind == b"H"
                notices += kind == b"N"
                read.device(src, dst, told, ts, kind == b"H")
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    if read.full:
        errors.append(f"More than {_MAX_HOSTS:,} hosts: only the first are listed (PCAPPER_MAX_SSDP_HOSTS).")
    return SsdpSummary(
        path=path, total_packets=total_packets, ssdp_packets=ssdp_packets, total_bytes=total_bytes, msearch_count=searches, notify_count=notices,
        response_count=answers, devices=sorted(read.devices.values(), key=lambda row: (-row.announcement_count - row.answer_count, row.address)),
        searchers=sorted(read.searchers.values(), key=lambda row: (-row.search_count, row.address)), detections=_findings(read), errors=errors,
        first_seen=first_seen, last_seen=last_seen, duration_seconds=last_seen - first_seen if first_seen is not None and last_seen is not None else None,
    )
