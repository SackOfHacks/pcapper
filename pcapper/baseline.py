"""Baselines: what a network normally does, and what is different now.

``--baseline`` writes what a capture shows (with -summarize several together)
into a JSON file: hosts and services, conversations with their volume and
rhythm, what clients of industrial devices asked of them, the values the
devices stood at, and the MAC address behind each address. ``--baseline-diff``
holds another capture against it. Every difference that counts is a finding of
one fixed rule below, with what was before and what is now."""

from __future__ import annotations

import json
import os
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from .baseline_profile import Binding, FlowStats, TrafficProfile, classify_port, interval_stats, passing
from .coloring import severity_rank
from .control_loop import ControlLoopSummary, number_text
from .hosts import HostSummary, merge_hosts_summaries
from .ipmac import mac_manufacturer
from .ot_commands import OtCommandSummary
from .services import ServiceSummary, merge_services_summaries
from .utils import env_int, format_duration, is_public_ip, plural, safe_read_text, some

SCHEMA_VERSION = 3
BASELINE_SUFFIX = ".baseline.json"
MAX_VALUES = env_int("PCAPPER_MAX_BASELINE_VALUES", 20_000, minimum=1)

# --- What the rules go by ---------------------------------------------------
# Rates are compared when both captures span this many seconds ...
MIN_WINDOW = 30.0
# ... on conversations of this many packets, commands of this many requests.
MIN_RATE_PACKETS, MIN_RATE_COMMANDS = 20, 5
# So many times more or less than before is a change; so many times more, and
# at least so many packets a minute, is a flood.
RATE_FACTOR, FLOOD_FACTOR, FLOOD_PER_MINUTE = 3.0, 5.0, 6_000.0
# Of other traffic only this many times more, and this many bytes more, counts.
VOLUME_FACTOR, VOLUME_BYTES = 10.0, 10 * 1024 * 1024
# The time between two polls, over this many of them on both sides: a change by
# this factor and this many seconds.
MIN_INTERVALS, INTERVAL_FACTOR, INTERVAL_SECONDS = 10, 1.5, 0.05
# The share by which it varies: regular up to the first, irregular from the second on.
REGULAR, IRREGULAR = 0.10, 0.30
# A conversation is missing once so many of its polls should have come.
MISSING_POLLS = 3
# A MAC address with so many addresses behind it is a router's.
ROUTER_ADDRESSES = 3
MOST_NAMED = 20  # hosts at one end of a finding
MANY_PORTS = 10  # of one server, new to one client: told together
# A value: seen this often on both sides; beyond its range by this share of it, and by 1 at least.
MIN_SAMPLES, RANGE_MARGIN = 5, 0.10

REMOTE_ACCESS = {21: "FTP", 22: "SSH", 23: "Telnet", 69: "TFTP", 135: "RPC", 139: "SMB", 445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh",
                 3389: "RDP", 5800: "VNC", 5900: "VNC", 5901: "VNC", 5985: "WinRM", 5986: "WinRM"}
SHARING = (135, 139, 445)  # what Windows hosts of one network do among themselves
_ONE_WAY = (138, 162, 514, 1900, 2055, 4739, 5353, 5355, 6343, 9995, 9996)  # datagrams that nobody answers
_KIN = {"Apple": ("Apple", "macOS", "iOS", "iPadOS", "Mac OS"),
        "Linux": ("Linux", "Android", "Ubuntu", "Debian", "Red Hat", "CentOS", "Fedora", "SUSE", "Raspbian")}
_BETWEEN_SWITCHES = ("LLDP", "PTP")  # layer 2, but no control
_VIRTUAL_MACS = ("00:00:5e:00:01", "00:00:5e:00:02", "00:00:0c:07:ac", "00:00:0c:9f:f")  # VRRP, CARP, HSRP: they move by design
# What an OT port is called, by the analyzers that decode it.
_DECODED_AS = {"ENIP": ("EtherNet/IP", "CIP"), "CIP": ("CIP", "EtherNet/IP"), "S7": ("S7", "MMS", "ICCP/TASE.2"), "SRTP": ("GE SRTP",),
               "Synchrophasor": ("C37.118",), "LonTalk CN/IP": ("LonTalk",), "Crimson": ("Crimson V3",), "Modbus": ("Modbus", "Modicon UMAS")}
_NO_DECODER = ("P-NET", "CIP Security")
_IT_SPOKEN = frozenset({"HTTP", "HTTPS", "TLS", "SSH", "SMB", "RDP", "FTP", "SMTP", "Telnet", "VNC", "DNS"})
_OLD_NAMES = {"ICCP": "ICCP/TASE.2", "OPC-UA": "OPC UA"}  # protocols, up to version 3.7.0


@dataclass(frozen=True)
class BaselineSnapshot:
    created_at: str
    pcapper_version: str
    sources: list[str]
    hosts: list[dict[str, Any]] = field(default_factory=list)
    services: list[dict[str, Any]] = field(default_factory=list)
    flows: list[dict[str, Any]] = field(default_factory=list)
    l2_flows: list[dict[str, Any]] = field(default_factory=list)
    ip_macs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    pair_commands: list[dict[str, Any]] = field(default_factory=list)
    control_targets: dict[str, dict[str, int]] = field(default_factory=dict)  # what was written to, by protocol
    values: list[dict[str, Any]] = field(default_factory=list)
    capture: dict[str, Any] = field(default_factory=dict)
    ot_command_mode: str = ""
    notes: list[str] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION

    @property
    def seconds(self) -> float:
        return float(self.capture.get("duration_seconds") or 0.0)

    def to_dict(self) -> dict[str, Any]:
        first = ("schema_version", "created_at", "pcapper_version", "sources", "capture")
        return {name: getattr(self, name) for name in (*first, *(name for name in self.__dataclass_fields__ if name not in first))}


@dataclass(frozen=True)
class BaselineDelta:
    path: Path
    baseline: dict[str, Any] = field(default_factory=dict)  # which captures, how long, by which version
    current: dict[str, Any] = field(default_factory=dict)
    detections: list[dict[str, Any]] = field(default_factory=list)  # the gravest first; each with ``before`` and ``now``
    notes: list[str] = field(default_factory=list)


@dataclass
class CaptureParts:
    """What one capture contributes to a baseline."""

    path: Path
    hosts: Optional[HostSummary] = None
    services: Optional[ServiceSummary] = None
    ot_commands: Optional[OtCommandSummary] = None
    profile: Optional[TrafficProfile] = None
    modbus: Optional[Any] = None  # every register, also those that never moved
    values: Optional[ControlLoopSummary] = None  # of the other protocols those that moved or were written
    errors: list[str] = field(default_factory=list)


def collect_capture_parts(
    path: Path,
    *,
    fast: bool = False,
    config: object = None,
    packets: list[object] | None = None,
    meta: object = None,
    show_status: bool = False,
) -> CaptureParts:
    """Runs the analyses that a baseline is built from. Each is memoized; when
    one fails, the others still count."""
    from .baseline_profile import analyze_baseline_profile
    from .control_loop import analyze_control_loop
    from .hosts import analyze_hosts
    from .modbus import analyze_modbus
    from .ot_commands import analyze_ot_commands
    from .services import analyze_services

    parts = CaptureParts(path=path)
    view = {"packets": packets, "meta": meta, "show_status": show_status}
    runs = [("profile", "the conversations", analyze_baseline_profile, {}), ("hosts", "the hosts", analyze_hosts, {}),
            ("services", "the services", analyze_services, {}),
            ("ot_commands", "the OT commands", analyze_ot_commands, {"fast": fast, "config": config}),
            ("modbus", "the Modbus registers", analyze_modbus, {})]
    if not fast:  # it asks some analyzers that the fast mode leaves out
        runs.append(("values", "the process values", analyze_control_loop, {}))
    for name, what, analyze, extra in runs:
        try:
            setattr(parts, name, analyze(path, **view, **extra))
        except Exception as exc:  # noqa: BLE001 - the rest of the baseline stands
            parts.errors.append(f"{what} of {path.name} could not be read: {exc}")
    return parts


# --- Building ---------------------------------------------------------------


def _round(value: Optional[float], digits: int = 6) -> Optional[float]:
    return None if value is None else round(float(value), digits)


def _earlier(one: Optional[float], other: Optional[float]) -> Optional[float]:
    return min((ts for ts in (one, other) if ts is not None), default=None)


def _later(one: Optional[float], other: Optional[float]) -> Optional[float]:
    return max((ts for ts in (one, other) if ts is not None), default=None)


def _joined(tables: Iterable[dict[tuple, FlowStats]]) -> dict[tuple, FlowStats]:
    """The conversations of several captures. The time between two of them is no
    interval between requests."""
    out: dict[tuple, FlowStats] = {}
    for table in tables:
        for key, stats in table.items():
            have = out.setdefault(key, FlowStats())
            for name in ("packets", "bytes", "requests", "answers", "refusals"):
                setattr(have, name, getattr(have, name) + getattr(stats, name))
            have.first_seen, have.last_seen = _earlier(have.first_seen, stats.first_seen), _later(have.last_seen, stats.last_seen)
            have.certain, have.client_port = have.certain or stats.certain, have.client_port or stats.client_port
            have.intervals = have.intervals + stats.intervals
    return out


def _rhythm(stats: FlowStats) -> dict[str, Any]:
    usual, jitter = interval_stats(stats.intervals)
    return {"first_seen": stats.first_seen, "last_seen": stats.last_seen, "interval_median": _round(usual), "interval_jitter": _round(jitter, 4),
            "interval_samples": len(stats.intervals)}


@lru_cache(maxsize=1)
def fast_protocols() -> frozenset[str]:
    """Those that --baseline-fast looks for."""
    from .ot_commands import _FAST
    from .threats import sources

    return frozenset(source.protocol for source in sources() if source.protocol and source.flag in _FAST)


def _other_use(name: str, stats: FlowStats, decoded: set[str], fast: bool) -> bool:
    """Whether something else than its protocol used an OT port: now and then a
    client is given one by chance."""
    if not stats.requests or not stats.answers or name in _NO_DECODER:
        return False
    readers = _DECODED_AS.get(name, (name,))
    return not decoded.intersection(readers) and not (fast and not fast_protocols().intersection(readers))


def _flows(parts: list[CaptureParts], services: list[Any]) -> list[dict[str, Any]]:
    spoken = {(asset.ip, asset.port, asset.protocol): asset.service_name for asset in services}
    decoded = {name for part in parts if part.ot_commands for name in part.ot_commands.protocol_packets}
    fast = any(part.ot_commands.fast_mode for part in parts if part.ot_commands)
    asked = {(client, device): protocol for part in parts if part.ot_commands
             for protocol, client, device, _name, _write in part.ot_commands.pair_commands}
    flows = []
    for (client, server, transport, port), stats in sorted(_joined(part.profile.flows for part in parts if part.profile).items()):
        protocol, category = classify_port(port, transport) if port else (transport, "IT")
        says = spoken.get((server, port, transport), "")
        if category == "OT" and (says in _IT_SPOKEN or _other_use(protocol, stats, decoded, fast)):
            protocol, category = says if says in _IT_SPOKEN else "", "IT"
        elif category == "IT" and port:
            if not protocol and (client, server) in asked and stats.requests and stats.answers:
                protocol, category = asked[(client, server)], "OT"  # on a port of its own
            else:
                protocol = says or protocol
        flows.append({
            "client": client, "server": server, "transport": transport, "port": port,
            "protocol": protocol or f"{transport}/{port}", "category": category,
            "packets": stats.packets, "bytes": stats.bytes, "requests": stats.requests,
            "answered": stats.answers > 0, "refused": stats.refusals > 0 and not stats.answers,
            "certain": stats.certain, **({} if stats.certain else {"client_port": stats.client_port}), **_rhythm(stats)})
    return flows


def _vendor(mac: str) -> str:
    name = str(mac_manufacturer(mac) or "").strip()
    return "" if name.lower() in ("-", "unknown") else name


def _bindings(profiles: list[TrafficProfile]) -> dict[str, list[dict[str, Any]]]:
    merged: dict[tuple[str, str], Binding] = {}
    for profile in profiles:
        for key, one in profile.ip_macs.items():
            have = merged.setdefault(key, Binding())
            have.frames += one.frames
            have.first_seen, have.last_seen = _earlier(have.first_seen, one.first_seen), _later(have.last_seen, one.last_seen)
    out: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (address, mac), one in sorted(merged.items()):
        out[address].append({"mac": mac, "vendor": _vendor(mac), "frames": one.frames, "first_seen": one.first_seen, "last_seen": one.last_seen})
    return dict(out)


def _commands(summaries: list[OtCommandSummary]) -> list[dict[str, Any]]:
    """What each client asked of each device, but for opening and closing the
    conversation itself."""
    rows: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for summary in summaries:
        for command in summary.commands:
            if command.kind == "setup":
                continue
            refused = command.refused_count > 0 and command.refused_count + command.unanswered_count >= command.request_count
            for flow, count in command.flows.items():
                client, _, device = flow.partition(" -> ")
                window = command.windows.get(flow) or {}
                row = rows.setdefault((command.protocol, client, device, command.name), {
                    "protocol": command.protocol, "src": client, "dst": device, "command": command.name, "write": False, "kind": command.kind,
                    "count": 0, "refused": True, "first_seen": None, "last_seen": None})
                row["write"], row["refused"], row["count"] = row["write"] or command.changes, row["refused"] and refused, row["count"] + count
                row["first_seen"] = _earlier(row["first_seen"], window.get("first_seen"))
                row["last_seen"] = _later(row["last_seen"], window.get("last_seen"))
    return [rows[key] for key in sorted(rows)]


def _values(parts: list[CaptureParts], notes: list[str]) -> list[dict[str, Any]]:
    rows: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add(protocol: str, device: str, place: str, low: float, high: float, seen: int, low_ts: Optional[float], high_ts: Optional[float]) -> None:
        row = rows.setdefault((protocol, device, place), {
            "protocol": protocol, "device": device, "place": place, "min": low, "max": high, "samples": 0,
            "min_first_seen": low_ts, "max_first_seen": high_ts})
        if low < row["min"]:
            row["min"], row["min_first_seen"] = low, low_ts
        if high > row["max"]:
            row["max"], row["max_first_seen"] = high, high_ts
        row["samples"] += seen

    for part in parts:
        for (server, unit, kind, number), (low, high, seen, low_ts, high_ts) in (getattr(part.modbus, "register_ranges", None) or {}).items():
            add("Modbus", server, _register(unit, kind, number), low, high, seen, low_ts or None, high_ts or None)
        for value in part.values.values if part.values else ():
            if value.protocol != "Modbus":
                add(value.protocol, value.device, value.place, value.min_value, value.max_value, value.seen_count, value.first_seen, value.first_seen)
    ranked = sorted(rows.values(), key=lambda row: (-row["samples"], row["protocol"], row["device"], row["place"]))
    if len(ranked) > MAX_VALUES:
        notes.append(f"Of {len(ranked):,} process values the {MAX_VALUES:,} seen most often are kept (PCAPPER_MAX_BASELINE_VALUES).")
    return sorted(ranked[:MAX_VALUES], key=lambda row: (row["protocol"], row["device"], row["place"]))


def _register(unit: object, kind: object, number: object) -> str:
    return f"unit {unit} {str(kind).replace('_', ' ')} {number}"


def build_baseline_from_parts(pcapper_version: str, parts: list[CaptureParts]) -> BaselineSnapshot:
    notes: list[str] = []
    profiles = [part.profile for part in parts if part.profile]
    services = merge_services_summaries([part.services for part in parts if part.services]).assets
    hosts = merge_hosts_summaries([part.hosts for part in parts if part.hosts]).hosts
    # A public address is a host of this network when its own MAC address is known.
    here = [host for host in hosts if not passing(host.ip) and (host.mac_addresses or not is_public_ip(host.ip))]
    inside = {host.ip for host in here}
    commands = [part.ot_commands for part in parts if part.ot_commands]
    targets: dict[str, Counter[str]] = defaultdict(Counter)
    for summary in commands:
        for protocol, places in summary.control_targets.items():
            targets[protocol].update(places)
    firsts = [one.first_seen for one in profiles if one.first_seen is not None]
    lasts = [one.last_seen for one in profiles if one.last_seen is not None]
    values = _values(parts, notes)
    for part in parts:
        notes += part.errors + [f"{part.path.name}: {error}" for error in (part.profile.errors if part.profile else ())]
    return BaselineSnapshot(
        created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        pcapper_version=pcapper_version,
        sources=[str(part.path) for part in parts],
        hosts=[{"ip": host.ip, "macs": list(host.mac_addresses), "hostnames": list(host.hostnames), "os": host.operating_system} for host in here],
        services=[{"ip": asset.ip, "port": asset.port, "protocol": asset.protocol, "service": asset.service_name, "software": asset.software or "",
                   "clients": sorted(asset.clients)} for asset in services if asset.ip in inside],
        flows=_flows(parts, services),
        l2_flows=[{"src_mac": source, "dst_mac": destination, "protocol": protocol, "packets": stats.packets, "bytes": stats.bytes, **_rhythm(stats)}
                  for (source, destination, protocol), stats in sorted(_joined(one.l2_flows for one in profiles).items())],
        ip_macs=_bindings(profiles),
        pair_commands=_commands(commands),
        control_targets={protocol: dict(sorted(places.items())) for protocol, places in sorted(targets.items())},
        values=values,
        # The spans added up: the time between two captures counts for no rate.
        capture={"packets": sum(one.total_packets for one in profiles),
                 "first_seen": min(firsts, default=None), "last_seen": max(lasts, default=None),
                 "duration_seconds": round(sum(one.duration_seconds for one in profiles), 6), "captures": len(parts)},
        ot_command_mode=("fast" if any(one.fast_mode for one in commands) else "full") if commands else "",
        notes=notes,
    )


# --- The file ---------------------------------------------------------------


def baseline_file_name(paths: list[Path]) -> str:
    """``X.pcap`` -> ``X.baseline.json``; several captures by what their names
    begin with: ``Site-A-1.pcap``, ``Site-A-2.pcap`` -> ``Site-A.baseline.json``."""
    stems = [re.sub(r"(?i)(?:\.(?:pcapng|pcap|cap))?(?:\.gz)?$", "", path.name, count=1) or path.stem for path in map(Path, paths)]
    if len(stems) == 1:
        return stems[0] + BASELINE_SUFFIX
    prefix = os.path.commonprefix(stems).rstrip(" ._-")
    if any(stem != prefix for stem in stems):  # "capture-1", "capture-12": the number belongs to one of them
        prefix = re.sub(r"[ ._-]*\d+$", "", prefix)
    return (prefix or f"merged-{len(stems)}-captures") + BASELINE_SUFFIX


def is_baseline_file(path: Path) -> bool:
    """A baseline (JSON) rather than a capture."""
    if path.suffix.lower() == ".json":
        return True
    try:
        with open(path, "rb") as handle:
            return handle.read(64).lstrip().startswith(b"{")
    except OSError:
        return False


def write_baseline(snapshot: BaselineSnapshot, path: Path) -> None:
    from .utils import safe_write_text

    safe_write_text(path, json.dumps(snapshot.to_dict(), indent=2), encoding="utf-8", context="baseline save")


def load_baseline(path: Path) -> BaselineSnapshot:
    """A ValueError says in one sentence why a file can't be used."""
    text = safe_read_text(path, encoding="utf-8-sig", error_list=None, context="baseline read")
    if not text.strip():
        raise ValueError(f"{path} is empty or can't be read")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("hosts"), list) or "pcapper_version" not in data:
        raise ValueError(f"{path} is no baseline: write one with --baseline")
    try:
        schema = int(data.get("schema_version") or 1)
        if schema > SCHEMA_VERSION:
            raise ValueError(f"it was written by pcapper {data['pcapper_version']}, which is newer than this one")
        return _from_dict(data, schema)
    except (TypeError, ValueError, AttributeError, KeyError) as exc:
        raise ValueError(f"{path} can't be used as a baseline: {exc}") from exc


def _rows(data: dict, name: str) -> list[dict[str, Any]]:
    rows = data.get(name) or []
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError(f"{name} is not a list of objects")
    return rows


def _from_dict(data: dict, schema: int) -> BaselineSnapshot:
    bindings, targets = data.get("ip_macs") or {}, data.get("control_targets") or {}
    values = _rows(data, "values")
    for row in _rows(data, "registers"):  # up to version 3.7.0, Modbus only
        values.append({"protocol": "Modbus", "device": row["server"], "place": _register(row["unit"], row["type"], row["address"]), **{
            name: row.get(name) for name in ("min", "max", "samples", "min_first_seen", "max_first_seen")}})
    for row in values:
        float(row["min"]), float(row["max"]), int(row["samples"])
    flows = _rows(data, "flows")
    for row in flows:
        row["port"], row["packets"], row["bytes"] = int(row["port"]), int(row["packets"]), int(row["bytes"])
    return BaselineSnapshot(
        created_at=str(data.get("created_at") or ""),
        pcapper_version=str(data["pcapper_version"]),
        sources=[str(item) for item in data.get("sources") or []],
        hosts=_rows(data, "hosts"),
        services=_rows(data, "services"),
        flows=flows,
        l2_flows=_rows(data, "l2_flows"),
        ip_macs={str(address): _rows(bindings, address) for address in bindings},
        pair_commands=_rows(data, "pair_commands"),
        control_targets={str(protocol): {str(place): int(count) for place, count in places.items()} for protocol, places in targets.items()},
        values=values,
        capture=dict(data.get("capture") or {}),
        ot_command_mode=str(data.get("ot_command_mode") or ""),
        notes=[str(note) for note in data.get("notes") or []],
        schema_version=schema,
    )


# --- Comparing --------------------------------------------------------------


def describe_flow(flow: dict[str, Any]) -> str:
    """"Modbus on 502/tcp"."""
    transport, port, protocol = str(flow["transport"]), int(flow["port"]), str(flow["protocol"])
    where = f"{port}/{transport.lower()}"
    return protocol if not port else where if protocol.lower() in (f"{transport}/{port}".lower(), "") else f"{protocol} on {where}"


def _every(seconds: float) -> str:
    return f"every {seconds * 1000:.0f} ms" if seconds < 1 else f"every {format_duration(seconds)}"


def _per_minute(count: object, seconds: float) -> float:
    return float(count or 0) * 60.0 / seconds if seconds > 0 else 0.0  # type: ignore[arg-type]


def _span(low: float, high: float) -> str:
    return number_text(low) if low == high else f"{number_text(low)} to {number_text(high)}"


def _lower(severity: str) -> str:
    return {"high": "warning", "warning": "low"}.get(severity, severity)


class _Comparison:
    def __init__(self, before: BaselineSnapshot, now: BaselineSnapshot) -> None:
        self.before, self.now = before, now
        self.found: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.old_flows = {self._key(flow): flow for flow in before.flows}
        self.flows = {self._key(flow): flow for flow in now.flows}
        self.old_pairs = {(key[2], frozenset(key[:2])) for key, flow in self.old_flows.items() if flow["category"] != "OT"}
        self.pairs = {(key[2], frozenset(key[:2])) for key in self.flows}
        self.old_clients: dict[tuple[str, str, int], set[str]] = defaultdict(set)
        for client, server, transport, port in self.old_flows:
            self.old_clients[(server, transport, port)].add(client)
        # Hosts of the baseline, whatever shows them.
        self.known = {str(host.get("ip")) for host in before.hosts} | set(before.ip_macs) | {end for key in self.old_flows for end in key[:2]}
        self.masters = {key[0] for key, flow in self.old_flows.items() if flow["category"] == "OT" and flow.get("answered", True)}
        self.masters |= {row["src"] for row in before.pair_commands}
        plant = [flow for flow in before.flows if flow["category"] in ("OT", "IoT") and flow.get("answered", True)]
        self.plant = {end for flow in plant for end in (flow["client"], flow["server"])}
        self.plant |= {end for row in before.pair_commands for end in (row["src"], row["dst"])}
        self.plant |= {flow["server"] for flow in now.flows if flow["category"] == "OT" and flow.get("answered", True)}
        self.plant = {address for address in self.plant if not passing(address)}
        self.new_hosts = {str(host["ip"]) for host in now.hosts} - self.known
        self.new_services = {(row["ip"], int(row["port"]), row["protocol"]) for row in now.services if row["ip"] in self.known}
        self.new_services -= {(row["ip"], int(row["port"]), row["protocol"]) for row in before.services}
        self.new_services -= {(server, port, transport) for _client, server, transport, port in self.old_flows}
        self.told_services: set[tuple[str, int, str]] = set()  # with who uses them
        self.wrote: set[tuple[str, str]] = set()  # pairs whose first commands are told
        self.flooded: set[tuple[str, str]] = set()
        # The conversations of both whose client is not certain, by the port that may be the server's as well.
        self.old_loose, self.loose = ({(key[0], key[1], key[2], int(flow.get("client_port") or 0)) for key, flow in flows.items()
                                       if not self._certain(flow, snapshot)} for flows, snapshot in ((self.old_flows, before), (self.flows, now)))
        self.by_pair: tuple[dict, dict] = {}, {}  # the commands of both, by protocol, client and device

    @staticmethod
    def _certain(flow: dict[str, Any], snapshot: BaselineSnapshot) -> bool:
        """Up to version 3.7.0 the lower port was the server's, whoever opened the connection."""
        return bool(flow.get("certain", snapshot.schema_version >= 3))

    @staticmethod
    def _key(flow: dict[str, Any]) -> tuple[str, str, str, int]:
        return flow["client"], flow["server"], flow["transport"], int(flow["port"])

    def tell(self, severity: str, title: str, now: str, before: str, src: str = "", dst: str = "", *, ts: Optional[float] = None, attack: str = "",
             evidence: Iterable[str] = (), others: Iterable[Any] = (), clients: Iterable[Any] = ()) -> None:
        row = {"severity": severity, "summary": title, "details": f"{now}; before: {before}" if now != "none" else f"before: {before}",
               "src": src, "dst": dst, "ts": ts, "attack": attack, "evidence": list(evidence)[:20], "before": before, "now": now,
               "top_destinations": list(others), "top_sources": list(clients)}
        for name in ("top_destinations", "top_sources"):
            if len(row[name]) > MOST_NAMED:  # the text says how many
                row["evidence"] += [one if isinstance(one, str) else f"{one[0]} ×{one[1]:,}" if one[1] > 1 else one[0]
                                    for one in row.pop(name)[:MOST_NAMED]]
        self.found.append({key: value for key, value in row.items() if value not in ("", None, [])})

    # -- commands --

    def _comparable(self, row: dict[str, Any]) -> bool:
        """Only what both scans look for."""
        return "fast" not in (self.before.ot_command_mode, self.now.ot_command_mode) or row["protocol"] in fast_protocols()

    def commands(self) -> None:
        if not self.before.ot_command_mode or not self.now.ot_command_mode:
            return
        renamed = self.before.schema_version < 3
        old: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
        new: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
        for snapshot, table in ((self.before, old), (self.now, new)):
            for row in snapshot.pair_commands:
                if self._comparable(row):
                    table[(_OLD_NAMES.get(row["protocol"], row["protocol"]), row["src"], row["dst"])][row["command"]] = row
        writers: dict[str, set[str]] = defaultdict(set)
        for (_protocol, client, device), rows in old.items():
            if any(row["write"] for row in rows.values()):
                writers[device].add(client)
        for pair, rows in sorted(new.items()):
            protocol, client, device = pair
            was = old.get(pair, {})
            fresh = [row for name, row in rows.items() if name not in was]
            changing = [row for row in fresh if row["write"]]
            if renamed:  # what that version called the writes of Modbus, they are still called
                changing = [row for row in changing if was and protocol == "Modbus" and row["command"].startswith("Write ")]
            if changing and not any(row["write"] for row in was.values()):
                self._first_write(protocol, client, device, changing, bool(was), writers[device])
            elif renamed:
                continue
            elif changing:
                self._command("warning", "New command to a device", protocol, client, device, changing,
                              f"it sent {some(sorted(name for name, row in was.items() if row['write']))}")
            reading = [row for row in fresh if not row["write"]]
            if reading and was and not renamed:
                self._command("low", "New request to a device", protocol, client, device, reading, f"it asked for {some(sorted(was))}")
        if renamed:
            return
        for pair, rows in sorted(old.items()):
            gone = [name for name in rows if name not in new.get(pair, {})]
            if gone and pair in new:
                self.tell("info", "Requests missing", "none", f"{pair[0]}: {some(sorted(gone))}", pair[1], pair[2])
        self._places()
        self.by_pair = old, new

    def _command(self, severity: str, title: str, protocol: str, client: str, device: str, rows: list[dict[str, Any]], before: str,
                 attack: str = "") -> None:
        refused = all(row.get("refused") for row in rows)
        names = [row["command"] + (f" ×{row['count']:,}" if row["count"] > 1 else "") for row in sorted(rows, key=lambda row: -row["count"])]
        self.tell(_lower(severity) if refused else severity, title + (" refused" if refused else ""), f"{protocol}: {some(names)}", before,
                  client, device, ts=_first(rows), attack="" if refused else attack, evidence=names if len(names) > 3 else ())

    def _first_write(self, protocol: str, client: str, device: str, rows: list[dict[str, Any]], known: bool, writers: set[str]) -> None:
        self.wrote.add((client, device))
        others = f"only {some(sorted(writers))} did" if writers else "nobody did"
        before = "it only read" if known else others if client in self.known else f"{client} wasn't there, {others}"
        self._command("warning" if known else "high", "First command to a device", protocol, client, device, rows, before,
                      "" if known else "T1692.001")

    def command_rates(self) -> None:
        old, new = self.by_pair
        if min(self.before.seconds, self.now.seconds) < MIN_WINDOW:
            return
        for pair in sorted(old.keys() & new.keys()):
            if pair[1:] in self.flooded:
                continue
            for name in sorted(old[pair].keys() & new[pair].keys()):
                one, other = old[pair][name], new[pair][name]
                was, is_ = _per_minute(one["count"], self.before.seconds), _per_minute(other["count"], self.now.seconds)
                if other["write"] and one["count"] >= MIN_RATE_COMMANDS and is_ >= was * RATE_FACTOR:
                    self.tell("warning", "Device commanded more often", f"{pair[0]}: {name} {is_:,.1f} times a minute", f"{was:,.1f} times", pair[1],
                              pair[2], ts=other["first_seen"])

    def _places(self) -> None:
        """Points that known writers never wrote to."""
        told = {device for _client, device in self.wrote}
        said: set[tuple[str, tuple[str, ...]]] = set()  # CIP is read with EtherNet/IP, too
        for protocol, places in self.now.control_targets.items():
            old = self.before.control_targets.get(protocol, {})
            by_device: dict[str, list[str]] = defaultdict(list)
            for place in places:
                device, _, point = place.partition(" ")
                if place not in old and device not in told and point and (self._comparable({"protocol": protocol})):
                    by_device[device].append(point)
            for device, points in sorted(by_device.items()):
                if (device, tuple(points)) in said:
                    continue
                said.add((device, tuple(points)))
                rows = [row for row in self.now.pair_commands if row["dst"] == device and row["protocol"] == protocol and row["write"]]
                clients = {row["src"] for row in rows}
                had = [place.partition(" ")[2] for place in old if place.partition(" ")[0] == device]
                before = f"{plural(len(had), 'other point')} ({some(had)})" if had else "none"
                self.tell("warning", "New points written", f"{protocol}: {some(points)}", before,
                          next(iter(clients)) if len(clients) == 1 else "", device, ts=_first(rows), evidence=points if len(points) > 3 else ())

    # -- conversations --

    def _judge(self, flow: dict[str, Any]) -> tuple[str, str, str]:
        """(severity, title, technique) of a conversation that is new."""
        client, server, port = flow["client"], flow["server"], int(flow["port"])
        if flow["category"] == "OT":
            if passing(server):
                return ("warning", "New host calls for OT devices", "") if client not in self.masters else ("low", "New OT conversation", "")
            return ("high", "New client of an OT device", "") if client not in self.masters else ("warning", "New OT conversation", "")
        if flow["category"] == "IoT":
            return ("warning", "New client of an IoT service", "") if client not in self.known else ("low", "New IoT conversation", "")
        if server in self.plant and is_public_ip(client) and not is_public_ip(server):
            return "high", "OT host reached from the internet", "T0883"
        if client in self.plant and is_public_ip(server) and not is_public_ip(client):
            return "warning", "OT host in touch with the internet", ""
        if port in REMOTE_ACCESS and server in self.plant:
            return ("warning" if port in SHARING and client in self.known else "high"), "Remote access to an OT host", "T0886"
        if port in REMOTE_ACCESS and client in self.plant:
            return "warning", "Remote access from an OT host", ""
        if server in self.plant or client in self.plant:
            return "low", "New conversation of an OT host", ""
        return ("info" if is_public_ip(server) else "low"), "New conversation", ""

    def floods(self, flows: list[dict[str, Any]]) -> None:
        """New conversations with a device that bring far more packets than all
        that it had before, from one sender or, with forged addresses, many."""
        by_service: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
        for flow in flows:
            if flow["server"] in self.plant and flow.get("first_seen") is not None:
                by_service[(flow["server"], flow["transport"], int(flow["port"]))].append(flow)
        for (server, _transport, _port), rows in sorted(by_service.items()):
            packets, last = sum(flow["packets"] for flow in rows), max(flow["last_seen"] for flow in rows)
            rate = _per_minute(packets, max(1.0, last - min(flow["first_seen"] for flow in rows)))
            usual = _per_minute(sum(old["packets"] for key, old in self.old_flows.items() if key[1] == server), self.before.seconds)
            if packets >= FLOOD_PER_MINUTE / 10 and rate >= max(FLOOD_PER_MINUTE, FLOOD_FACTOR * usual):
                self.flooded.update((flow["client"], server) for flow in rows)
                before = f"{usual:,.0f} packets a minute from all others" if usual else "none"
                self._new(["high", "Flood of packets to an OT device", "T0814"], rows, before)

    def _turned(self, key: tuple[str, str, str, int], flow: dict[str, Any], here: BaselineSnapshot) -> bool:
        """Whether the other capture has it the other way round, which happens to a
        conversation whose opening is in one of them only."""
        there, flows, loose = (self.now, self.flows, self.loose) if here is self.before else (self.before, self.old_flows, self.old_loose)
        back = (key[1], key[0], key[2])
        if (*back, key[3]) in loose:
            return True
        if self._certain(flow, here):
            return (*back, key[3]) in flows and not self._certain(flows[(*back, key[3])], there)
        return (*back, key[3]) in flows or (*back, int(flow.get("client_port") or 0)) in flows

    def _was_there(self, key: tuple[str, str, str, int], flow: dict[str, Any]) -> bool:
        if key in self.old_flows or self._turned(key, flow, self.now):
            return True
        return (self.before.schema_version < 3 and flow["category"] == "IT" and key[3] not in REMOTE_ACCESS
                and (key[2], frozenset(key[:2])) in self.old_pairs)

    def new_conversations(self) -> None:
        groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
        fresh = [(key, flow) for key, flow in sorted(self.flows.items()) if not self._was_there(key, flow)]
        self.floods([flow for _key, flow in fresh])
        for key, flow in fresh:
            if (key[0], key[1]) in self.flooded or flow["category"] == "OT" and (key[0], key[1]) in self.wrote:
                continue
            severity, title, attack = self._judge(flow)
            if severity in ("low", "info") and (key[0] in self.new_hosts or (key[1], key[3], key[2]) in self.new_services):
                continue  # told with the host, or the service
            if not flow.get("answered", True) and not passing(key[1]) and not (key[2] == "UDP" and key[3] in _ONE_WAY):
                severity, title, attack = _lower(severity), title + (", refused" if flow.get("refused") else ", no answer"), ""
            groups[(severity, title, attack, flow["transport"], key[3], key[0])].append(flow)
        ports: dict[tuple, set[int]] = defaultdict(set)
        for flows in groups.values():
            for flow in flows:
                ports[(flow["client"], flow["server"], flow["transport"])].add(int(flow["port"]))
        many = {pair for pair, found in ports.items() if len(found) >= MANY_PORTS}
        scans: dict[tuple, list[tuple[list, dict[str, Any]]]] = defaultdict(list)
        for what in list(groups):
            for flow in list(groups[what]):
                pair = (flow["client"], flow["server"], flow["transport"])
                if pair in many:
                    scans[pair].append((list(what[:3]), flow))
                    groups[what].remove(flow)
            if not groups[what]:
                del groups[what]
        for rows in scans.values():
            worst, _flow = max(rows, key=lambda row: severity_rank(row[0][0]))
            self._new(worst, [flow for _what, flow in rows])
        by_server: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
        for (*what, client), flows in groups.items():
            if len(flows) > 1:
                self._new(what, flows)
            else:
                by_server[(*what, flows[0]["server"])].append(flows[0])
        for (*what, _server), flows in by_server.items():
            self._new(what, flows)

    def _new(self, what: list, flows: list[dict[str, Any]], before: str = "") -> None:
        severity, title, attack = what[:3]
        self.told_services.update((flow["server"], int(flow["port"]), flow["transport"]) for flow in flows)
        clients, servers = Counter(), Counter()
        for flow in flows:
            clients[flow["client"]] += flow["packets"]
            servers[flow["server"]] += flow["packets"]
        first = flows[0]
        ports = {(flow["transport"], int(flow["port"])) for flow in flows}
        text = describe_flow(first)
        if len(ports) > 1:
            shown = sorted(flows, key=lambda flow: (not flow.get("answered", True), int(flow["port"])))
            text = f"{plural(len(ports), 'port')}, such as {some(map(describe_flow, shown), 2)}"
        if len(servers) > 1 or len(clients) > 1:
            text += f" with {plural(len(servers), 'host')}" if len(servers) > 1 else f" from {plural(len(clients), 'address')}"
        text += f", {plural(sum(flow['packets'] for flow in flows), 'packet')}"
        if len(flows) == 1 and first.get("interval_median") and first.get("interval_samples", 0) >= MIN_INTERVALS:
            text += f", {_every(float(first['interval_median']))}"
        self.tell(severity, title, text, before or self._instead(flows),
                  first["client"] if len(clients) == 1 else "", first["server"] if len(servers) == 1 else "", ts=_first(flows), attack=attack,
                  others=servers.most_common() if len(servers) > 1 else (), clients=clients.most_common() if len(clients) > 1 else ())

    def _instead(self, flows: list[dict[str, Any]]) -> str:
        """What the baseline has in the place of a new conversation."""
        first = flows[0]
        client, server = first["client"], first["server"]
        if len({flow["client"] for flow in flows}) == 1 and client not in self.known:
            return f"{client} wasn't there"
        if len({flow["server"] for flow in flows}) == 1:
            if server not in self.known and not passing(server):
                return f"{server} wasn't there"
            others = self.old_clients.get((server, first["transport"], int(first["port"])))
            if others and first["port"]:
                return f"only {some(sorted(others))} did that"
        return "they had no such conversation"

    def missing_conversations(self) -> None:
        groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
        for key, flow in sorted(self.old_flows.items()):
            if key in self.flows or self._turned(key, flow, self.before):
                continue
            if flow["category"] not in ("OT", "IoT") and (passing(key[0]) or passing(key[1])):
                continue  # recorded up to version 3.7.0
            ordinary = flow["category"] != "OT" and (key[2], frozenset(key[:2])) in self.pairs
            if self.before.schema_version < 3 and (ordinary or key[2].startswith("ICMP")):
                continue  # it had an answer to a ping as a conversation of its own, and took the lower port for the server's
            every = float(flow.get("interval_median") or 0.0)
            due = self.now.seconds >= MISSING_POLLS * every if every else self.now.seconds >= self.before.seconds / 2
            polled = flow["category"] == "OT" and flow["packets"] >= 10 and due and not passing(key[1])
            groups[("warning", "OT conversation missing", key[1]) if polled else ("info", "Conversation missing", key[0])].append(flow)
        for (severity, title, _host), flows in groups.items():
            first = flows[0]
            clients, servers = {flow["client"] for flow in flows}, {flow["server"] for flow in flows}
            every = float(first.get("interval_median") or 0.0)
            before = some(dict.fromkeys(describe_flow(flow) for flow in flows)) + f", {plural(sum(flow['packets'] for flow in flows), 'packet')}" + (
                f", {_every(every)}" if every and len(flows) == 1 else "")
            self.tell(severity, title, "none", before, first["client"] if len(clients) == 1 else "", first["server"] if len(servers) == 1 else "",
                      others=sorted(servers) if len(servers) > 1 else (), clients=sorted(clients) if len(clients) > 1 else ())

    def rhythms(self) -> None:
        long = min(self.before.seconds, self.now.seconds) >= MIN_WINDOW
        for key in sorted(self.old_flows.keys() & self.flows.keys()):
            old, new = self.old_flows[key], self.flows[key]
            if passing(key[1]):
                continue  # calls to all come as they come
            plant, what = new["category"] in ("OT", "IoT"), describe_flow(new)
            where = {"src": key[0], "dst": key[1], "ts": new.get("first_seen")}
            if long and plant and old["packets"] >= MIN_RATE_PACKETS:
                was, is_ = _per_minute(old["packets"], self.before.seconds), _per_minute(new["packets"], self.now.seconds)
                now, then = f"{what}: {is_:,.0f} packets a minute", f"{was:,.0f}"
                if is_ >= was * FLOOD_FACTOR and is_ >= FLOOD_PER_MINUTE:
                    self.flooded.add((key[0], key[1]))
                    self.tell("high", "Flood of packets to an OT device", now, then, attack="T0814", **where)
                    continue
                if is_ >= was * RATE_FACTOR or is_ <= was / RATE_FACTOR:
                    self.tell("warning", "Far more OT traffic" if is_ > was else "Far less OT traffic", now, then, **where)
                    continue
            elif long and not plant:
                expected = old["bytes"] * self.now.seconds / self.before.seconds
                if new["bytes"] >= expected * VOLUME_FACTOR and new["bytes"] - expected >= VOLUME_BYTES:
                    self.tell("low", "Far more data than before", f"{what}: {new['bytes'] / 1048576:,.0f} MB",
                              f"{expected / 1048576:,.1f} MB in the same time", **where)
            counted = min(old.get("interval_samples") or 0, new.get("interval_samples") or 0)
            if plant and counted >= MIN_INTERVALS and old.get("interval_median") and new.get("interval_median"):
                was, is_ = float(old["interval_median"]), float(new["interval_median"])
                if abs(is_ - was) >= INTERVAL_SECONDS and (is_ >= was * INTERVAL_FACTOR or is_ <= was / INTERVAL_FACTOR):
                    self.tell("warning", "Device polled slower" if is_ > was else "Device polled faster", f"{what}: {_every(is_)}", _every(was),
                              **where)
                elif float(old.get("interval_jitter") or 0.0) <= REGULAR and float(new.get("interval_jitter") or 0.0) >= IRREGULAR:
                    self.tell("warning", "Device polled irregularly", f"{what}: {_every(is_)}, off by {float(new['interval_jitter']):.0%} usually",
                              f"{_every(was)}, off by {float(old.get('interval_jitter') or 0.0):.0%}", **where)

    # -- layer 2, addresses, values --

    def layer2(self) -> None:
        old = {(row["src_mac"], row["dst_mac"], row["protocol"]): row for row in self.before.l2_flows}
        new = {(row["src_mac"], row["dst_mac"], row["protocol"]): row for row in self.now.l2_flows}
        macs = {key[0] for key in old} | {one["mac"] for rows in self.before.ip_macs.values() for one in rows}
        senders: dict[str, set[str]] = defaultdict(set)
        for source, _destination, protocol in old:
            senders[protocol].add(source)
        for key in sorted(new.keys() - old.keys()):
            source, destination, protocol = key
            row, others = new[key], senders[protocol]
            severity = "low" if protocol in _BETWEEN_SWITCHES else "warning" if source in macs else "high"
            before = "it wasn't there" if source not in macs else "it sent none" if source not in others else "it sent them to others"
            if others - {source}:
                before += f", {plural(len(others - {source}), 'other')} sent {protocol}"
            elif not others:
                before += f", nobody sent {protocol}"
            self.tell(severity, "New sender of layer-2 OT frames" if source not in others else "New layer-2 OT stream",
                      f"{protocol}, {plural(row['packets'], 'frame')}", before, source, destination, ts=row.get("first_seen"))
        for key in sorted(old.keys() - new.keys()):
            row, every = old[key], float(old[key].get("interval_median") or 0.0)
            long = self.now.seconds >= (MISSING_POLLS * every if every else self.before.seconds / 2)
            before = f"{key[2]}, {plural(row['packets'], 'frame')}" + (f", {_every(every)}" if every else "")
            self.tell("warning" if long and key[2] not in _BETWEEN_SWITCHES and row["packets"] >= 10 else "info", "Layer-2 OT stream missing",
                      "none", before, key[0], key[1])

    def addresses(self) -> None:
        old = {address: {one["mac"]: one for one in rows} for address, rows in self.before.ip_macs.items()}
        new = {address: {one["mac"]: one for one in rows} for address, rows in self.now.ip_macs.items()}
        here = {row["ip"] for row in self.before.hosts} if self.before.schema_version >= 3 else set()
        behind = {mac: max(sum(mac in macs for address, macs in table.items() if ":" not in address) for table in (old, new))
                  for table in (old, new) for macs in table.values() for mac in macs}
        for address in sorted(old.keys() & new.keys()):
            fresh = [one for mac, one in new[address].items() if mac not in old[address] and not mac.startswith(_VIRTUAL_MACS)]
            if not fresh or passing(address) or is_public_ip(address) and address not in here:
                continue
            mine = {one["mac"] for one in fresh}
            if all(behind[mac] >= ROUTER_ADDRESSES for mac in (*old[address], *mine)):
                continue  # another router
            others = sorted(other for other, macs in new.items() if other != address and (":" in other) == (":" in address) and mine & macs.keys())
            # Its own address: it had it before, or the baseline doesn't know it. The rest are further victims.
            owners = [other for other in others if mine & old.get(other, {}).keys() or other not in old]
            beside = "also " if old[address].keys() & new[address].keys() else ""
            now, before = f"{beside}sent from {some(map(_mac_text, fresh))}", f"from {some(map(_mac_text, old[address].values()))}"
            if len(owners or others) > 1 or others and not owners:
                now += f", as {some(owners or others)}"
            if owners or others and address in self.plant:
                self.tell("high", "Address taken over by another host", now, before, owners[0] if owners else "", address, ts=_first(fresh),
                          attack="T0830" if address in self.plant else "T1557")
            else:
                self.tell("warning" if address in self.plant else "low", "Address with another MAC address", now, before, "", address,
                          ts=_first(fresh))

    def values(self) -> None:
        old = {(row["protocol"], row["device"], row["place"]): row for row in self.before.values}
        new = {(row["protocol"], row["device"], row["place"]): row for row in self.now.values}
        moved: dict[tuple[str, str, str], list[tuple[str, str, str, Optional[float]]]] = defaultdict(list)
        for key in sorted(old.keys() & new.keys()):
            was, is_ = old[key], new[key]
            if min(int(was["samples"]), int(is_["samples"])) < MIN_SAMPLES:
                continue
            low, high, least, most = float(was["min"]), float(was["max"]), float(is_["min"]), float(is_["max"])
            still = low == high
            margin = 0.0 if still else max(1.0, (high - low) * RANGE_MARGIN)
            if least >= low - margin and most <= high + margin:
                continue
            left = _first([{"first_seen": is_.get("min_first_seen")}] * (least < low) + [{"first_seen": is_.get("max_first_seen")}] * (most > high))
            far = max(low - least, most - high) > high - low
            title = "Constant value changed" if still else "Value far beyond its range" if far else "Value beyond its range"
            moved[(key[0], key[1], title)].append((key[2], _span(least, most), ("always " if still else "") + _span(low, high), left))
        for (protocol, device, title), rows in moved.items():
            place, now, before, _left = rows[0]
            texts = [f"{one}: {is_}, before {was}" for one, is_, was, _ts in rows]
            self.tell("low" if title == "Value beyond its range" else "warning", title,
                      f"{protocol}: {place} stands at {now}" if len(rows) == 1
                      else f"{protocol}: {plural(len(rows), 'value')}, such as {place} at {now}", before, "", device,
                      ts=_first([{"first_seen": row[3]} for row in rows]), evidence=texts if len(rows) > 1 else ())
        devices = {key[:2] for key in old if key[0] == "Modbus"}
        unknown: dict[tuple[str, str], list[str]] = defaultdict(list)
        for protocol, device, place in sorted(new.keys() - old.keys()):
            if (protocol, device) in devices:
                unknown[(protocol, device)].append(place)
        for (protocol, device), places in unknown.items():
            count = sum(key[:2] == (protocol, device) for key in old)
            self.tell("low", "New registers in use", f"{protocol}: {plural(len(places), 'register')}, such as {some(places, 2)}",
                      f"{plural(count, 'other register')}", "", device,
                      evidence=places if len(places) > 2 else ())

    # -- hosts and services --

    def hosts(self) -> None:
        told = {end for row in self.found for end in (row.get("src"), row.get("dst"))}
        first: dict[str, float] = {}
        talks: dict[str, set[str]] = defaultdict(set)
        for (client, server, _transport, _port), flow in self.flows.items():
            for one, other in ((client, server), (server, client)):
                talks[one].add(other)
                if flow.get("first_seen") is not None:
                    first[one] = min(first.get(one, float("inf")), flow["first_seen"])
        old = {row["ip"]: row for row in self.before.hosts}
        new = {row["ip"]: row for row in self.now.hosts}
        behind: dict[str, list[str]] = defaultdict(list)
        for address in sorted(self.new_hosts - told - {client for client, _server in self.flooded}):
            behind[next(iter(new[address].get("macs") or []), "")].append(address)
        for mac, addresses in behind.items():
            maker = _mac_text({"mac": mac, "vendor": _vendor(mac)}) if mac else ""
            for some_of in [addresses] if mac and len(addresses) >= ROUTER_ADDRESSES else [[address] for address in addresses]:
                address = some_of[0]
                peers = sorted({peer for one in some_of for peer in talks[one]} - set(some_of))
                plant = [peer for peer in peers if peer in self.plant]
                severity, seen = "warning" if plant else "low", min((first[one] for one in some_of if one in first), default=None)
                if len(some_of) > 1:
                    text = f"{plural(len(some_of), 'address')}, such as {address}, behind {maker}"
                    text += f", talk with {some(plant or peers)}" if peers else ""
                    self.tell(severity, "New hosts behind one MAC address", text, "none of them was there", ts=seen, clients=some_of)
                    continue
                names = [str(name) for name in (new[address].get("hostnames") or [])[:1]]
                text = ", ".join(filter(None, (*names, maker, f"talks with {some(plant or peers)}" if peers else "")))
                self.tell(severity, "New host", text or "seen", "it wasn't there", address, ts=seen)
        for address in sorted(old.keys() - new.keys() - {end for key in self.flows for end in key[:2]} - set(self.now.ip_macs)):
            if self.before.schema_version < 3 and address not in self.before.ip_macs or passing(address):
                continue  # that version counted addresses that never answered, too
            macs = [_mac_text({"mac": mac, "vendor": _vendor(mac)}) for mac in old[address].get("macs") or []]
            before = ", ".join(filter(None, (some(old[address].get("hostnames") or [], 1), some(macs, 1))))
            self.tell("info", "Host missing", "none", before or "there", address)
        if self.before.schema_version < 3:
            return  # that version knew other names and systems
        for address in sorted(old.keys() & new.keys()):
            if is_public_ip(address):
                continue
            was, is_ = (str(row.get("os") or "Unknown") for row in (old[address], new[address]))
            if "Unknown" not in (was, is_) and not _same_system(was, is_):
                self.tell("low", "Host with another system", is_, was, address)
            had, has = (list(row.get("hostnames") or []) for row in (old[address], new[address]))
            if had and has and not {_short(name) for name in had} & {_short(name) for name in has}:
                self.tell("low", "Host under another name", some(has), some(had), address)

    def services(self) -> None:
        old = {(row["ip"], int(row["port"]), row["protocol"]): row for row in self.before.services}
        new = {(row["ip"], int(row["port"]), row["protocol"]): row for row in self.now.services}
        since = {(key[1], key[3], key[2]): flow.get("first_seen") for key, flow in self.flows.items()}
        for key in sorted(self.new_services - self.told_services):
            address, row = key[0], new[key]
            clients = row.get("clients") or []
            self.tell("warning" if address in self.plant else "low", "New service",
                      _service_text(row) + (f", used by {some(clients)}" if clients else ""),
                      some([_service_text(one) for one in old.values() if one["ip"] == address], 3) or "it had none", "", address, ts=since.get(key))
        if self.before.schema_version < 3:
            return
        for key in sorted(new.keys() & old.keys()):
            was, is_ = old[key], new[key]
            if was.get("software") and is_.get("software") and was["software"] != is_["software"]:
                self.tell("warning" if key[0] in self.plant else "low", "Service with other software", _service_text(is_), _service_text(was), "",
                          key[0], ts=since.get(key))

    # -- all --

    def remark(self) -> None:
        before, now = self.before, self.now
        if before.schema_version < 2:
            self.notes.append(f"The baseline of pcapper {before.pcapper_version} holds hosts and services only. "
                              "Write it anew with --baseline to compare the rest.")
        elif before.schema_version < 3:
            self.notes.append(f"The baseline is of pcapper {before.pcapper_version}, which called most commands of OT protocols otherwise and knew "
                              "systems and software by other rules. Of these only who writes over Modbus is compared. "
                              "Write the baseline anew with --baseline to compare all.")
        if before.ot_command_mode and now.ot_command_mode and before.ot_command_mode != now.ot_command_mode:
            self.notes.append("One of the two was read with --baseline-fast: commands are compared for the protocols of that mode only.")
        if before.schema_version < 2:
            return
        shorter = format_duration(min(before.seconds, now.seconds))
        if min(before.seconds, now.seconds) < MIN_WINDOW:
            self.notes.append(f"The {'baseline' if before.seconds < now.seconds else 'capture'} spans {shorter} only: "
                              f"how often something happens is compared from {MIN_WINDOW:.0f} s on.")
        elif before.seconds < now.seconds / 10:
            self.notes.append(f"The baseline spans {shorter}, this capture {format_duration(now.seconds)}: some of what is new may just be rare.")

    def run(self) -> None:
        if self.before.schema_version >= 2:
            self.commands()
            self.new_conversations()
            self.missing_conversations()
            self.rhythms()
            self.command_rates()
            self.layer2()
            self.addresses()
            self.values()
        self.hosts()
        self.services()
        self.remark()


def _first(rows: Iterable[dict[str, Any]]) -> Optional[float]:
    return min((float(row["first_seen"]) for row in rows if row.get("first_seen")), default=None)


def _short(name: str) -> str:
    return name.split(".")[0].lower()


def _same_system(one: str, other: str) -> bool:
    """"Windows" may be "Windows 10 or newer", and that "Windows 10 or 11"; of
    systems of one kin a capture shows now this, now that."""
    first, second = one.split(), other.split()
    if first[:1] == second[:1]:
        return min(len(first), len(second)) < 2 or first[1] == second[1] or first[0] != "Windows"
    kin = [next((name for name, words in _KIN.items() if any(word in text for word in words)), text) for text in (one, other)]
    return kin[0] == kin[1]


def _mac_text(one: dict[str, Any]) -> str:
    return one["mac"] + (f" ({one['vendor']})" if one.get("vendor") else "")


def _service_text(row: dict[str, Any]) -> str:
    where = f"{row['port']}/{str(row['protocol']).lower()}"
    name = str(row.get("service") or "")
    text = where if not name or name.lower().endswith(f"/{row['port']}") else f"{name} on {where}"
    return text + (f" ({row['software']})" if row.get("software") else "")


def compare_baseline(current: BaselineSnapshot, baseline: BaselineSnapshot) -> BaselineDelta:
    comparison = _Comparison(baseline, current)
    comparison.run()
    about = [{"sources": list(one.sources), "pcapper_version": one.pcapper_version, "created_at": one.created_at, **one.capture}
             for one in (baseline, current)]
    return BaselineDelta(
        path=Path(current.sources[0]) if len(current.sources) == 1 else Path(f"ALL_PCAPS_{len(current.sources)}"),
        baseline=about[0],
        current=about[1],
        detections=sorted(comparison.found, key=lambda row: (-severity_rank(row["severity"]), row.get("ts") or float("inf"))),
        notes=list(dict.fromkeys(comparison.notes + baseline.notes + current.notes)),
    )
