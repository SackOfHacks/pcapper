"""What several captures have in common: outside addresses, hosts and services;
and what turns up under another address in another capture, machines and names."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .hosts import HostRecord, analyze_hosts
from .ips import IpEndpoint, analyze_ips
from .pcap_cache import PcapMeta
from .services import ServiceAsset, analyze_services
from .utils import is_public_ip, is_unicast_host_ip


@dataclass(frozen=True)
class Appearance:
    """What one capture shows of its addresses."""

    path: Path
    hosts: list[HostRecord] = field(default_factory=list)
    endpoints: list[IpEndpoint] = field(default_factory=list)  # also those that never sent anything
    services: list[ServiceAsset] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Capture:
    name: str
    hosts: int = 0  # addresses that sent something
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class CommonAddress:
    ip: str
    captures: list[str]
    outside: bool
    names: list[str] = field(default_factory=list)
    peers: list[str] = field(default_factory=list)  # who it talked with
    services: list[str] = field(default_factory=list)
    packets: int = 0
    bytes: int = 0
    silent: bool = False  # it never sent anything
    machine: str = ""  # whether it is the same one in each


@dataclass(frozen=True)
class CommonService:
    ip: str
    port: int
    protocol: str
    service: str
    captures: list[str]
    software: list[str] = field(default_factory=list)
    clients: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Moved:
    """A machine or a name that has another address in another capture."""

    name: str
    mac: str = ""
    addresses: dict[str, list[str]] = field(default_factory=dict)  # by capture


@dataclass(frozen=True)
class CorrelationSummary:
    path: Path
    captures: list[Capture] = field(default_factory=list)
    min_count: int = 2
    addresses: list[CommonAddress] = field(default_factory=list)
    services: list[CommonService] = field(default_factory=list)
    machines: list[Moved] = field(default_factory=list)
    names: list[Moved] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def appearance(path: Path, show_status: bool = False, packets: list[object] | None = None, meta: PcapMeta | None = None) -> Appearance:
    hosts = analyze_hosts(path, show_status=show_status, packets=packets, meta=meta)
    endpoints = analyze_ips(path, show_status=False, packets=packets, meta=meta).endpoints
    services = analyze_services(path, show_status=False, packets=packets, meta=meta).assets
    return Appearance(path, [one for one in hosts.hosts if _comparable(one.ip)], [one for one in endpoints if _comparable(one.ip)],
                      [one for one in services if _comparable(one.ip)], list(hosts.errors))


def _comparable(ip: str) -> bool:
    """Every machine has a 127.0.0.1 of its own."""
    return is_unicast_host_ip(ip) and not ip.startswith("127.") and ip != "::1"


def _captures(items: list[Appearance]) -> list[Capture]:
    """One name each: its folder with it where two files are called the same."""
    seen = Counter(item.path.name for item in items)
    names: list[str] = []
    for item in items:
        name = item.path.name if seen[item.path.name] == 1 else f"{item.path.parent.name}/{item.path.name}"
        names.append(name if name not in names else str(item.path))
    out = []
    for name, item in zip(names, items):
        firsts, lasts = [one.first_seen for one in item.endpoints if one.first_seen], [one.last_seen for one in item.endpoints if one.last_seen]
        out.append(Capture(name, len(item.hosts), min(firsts, default=None), max(lasts, default=None)))
    return out


def _own_macs(hosts: Iterable[HostRecord]) -> dict[str, str]:
    """address: its MAC, if no other address of the kind goes by it: behind a
    router every host has the router's."""
    users: dict[tuple[str, bool], set[str]] = defaultdict(set)
    first: dict[str, str] = {}
    for host in hosts:
        for mac in host.mac_addresses:
            users[(mac, ":" in host.ip)].add(host.ip)
        if host.mac_addresses and not is_public_ip(host.ip):
            first[host.ip] = host.mac_addresses[0]
    return {ip: mac for ip, mac in first.items() if len(users[(mac, ":" in ip)]) == 1}


def _short(name: str) -> str:
    return name.split(".")[0].lower()


def _machine(macs: list[str], names: list[list[str]]) -> str:
    """Whether an address is the same machine in every capture that has it."""
    macs = [mac for mac in macs if mac]
    known = [{_short(name) for name in one} for one in names if one]
    same_name = len(known) > 1 and bool(set.intersection(*known))
    if len(macs) > 1 and len(set(macs)) == 1:
        return "the same (MAC)"
    if len(macs) > 1:
        return "another MAC, the same name" if same_name else "another one (MAC)"
    return "the same (name)" if same_name else "another name" if len(known) > 1 else ""


def _moved(where: dict[str, dict[str, set[str]]], min_count: int) -> dict[str, dict[str, list[str]]]:
    """What has addresses in enough captures, and in two of them no common one."""
    out = {}
    for name, by_capture in where.items():
        sets = list(by_capture.values())
        if len(sets) >= min_count and any(not one & other for at, one in enumerate(sets) for other in sets[at + 1:]):
            out[name] = {capture: sorted(ips) for capture, ips in by_capture.items()}
    return out


def _machines(items: list[tuple[str, Appearance]], min_count: int) -> list[Moved]:
    macs: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    named: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    called: dict[str, str] = {}
    for capture, item in items:
        own = _own_macs(item.hosts)
        for host in item.hosts:
            if is_public_ip(host.ip) or ":" in host.ip:
                continue
            if host.hostnames:
                named[_short(host.hostnames[0])][capture].add(host.ip)
                called.setdefault(_short(host.hostnames[0]), host.hostnames[0])
            if host.ip in own:
                macs[own[host.ip]][capture].add(host.ip)
                if host.hostnames:
                    called.setdefault(own[host.ip], host.hostnames[0])
    by_mac = _moved(macs, min_count)
    rows = [Moved(called.get(mac, ""), mac, where) for mac, where in by_mac.items()]
    told = {_short(row.name) for row in rows if row.name}
    # A name that several addresses share in one capture is a domain's or a server's with several cards.
    rows += [Moved(called[name], "", where) for name, where in _moved(named, min_count).items()
             if name not in told and all(len(ips) == 1 for ips in where.values())]
    return sorted(rows, key=lambda row: (-len(row.addresses), row.name, row.mac))


def _names(items: list[tuple[str, Appearance]], min_count: int) -> list[Moved]:
    where: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for capture, item in items:
        for host in item.hosts:
            if is_public_ip(host.ip):
                for name in host.hostnames:
                    if not name.startswith("*"):  # a certificate's
                        where[name.lower()][capture].add(host.ip)
    return sorted((Moved(name, "", rows) for name, rows in _moved(where, min_count).items()), key=lambda row: (-len(row.addresses), row.name))


def correlate(appearances: Iterable[Appearance], min_count: int = 2) -> CorrelationSummary:
    items = list(appearances)
    captures = _captures(items)
    named = [(capture.name, item) for capture, item in zip(captures, items)]

    endpoints: dict[str, dict[str, IpEndpoint]] = defaultdict(dict)
    hosts: dict[str, dict[str, HostRecord]] = defaultdict(dict)
    services: dict[tuple[str, int, str], dict[str, ServiceAsset]] = defaultdict(dict)
    macs: dict[str, dict[str, str]] = {}
    for capture, item in named:
        macs[capture] = _own_macs(item.hosts)
        for one in item.endpoints:
            endpoints[one.ip][capture] = one
        for host in item.hosts:
            hosts[host.ip][capture] = host
        for asset in item.services:
            services[(asset.ip, asset.port, asset.protocol)][capture] = asset

    common = []
    for ip in {ip for table in (endpoints, hosts) for ip in table}:
        seen = {**endpoints.get(ip, {}), **hosts.get(ip, {})}
        where = [capture for capture, _item in named if capture in seen]
        ends = list(endpoints.get(ip, {}).values())
        # A silent address of the network is what a scan asked for; an outside one may be a server that is gone.
        if len(where) < min_count or (ip not in hosts and not is_public_ip(ip)):
            continue
        rows = [hosts[ip][capture] for capture in where if capture in hosts.get(ip, {})]
        common.append(CommonAddress(
            ip=ip,
            captures=where,
            outside=is_public_ip(ip),
            names=list(dict.fromkeys(name for row in rows for name in row.hostnames)),
            peers=sorted({peer for one in ends for peer in one.peers if is_unicast_host_ip(peer)}),
            services=list(dict.fromkeys(f"{port.port} {port.service}" for row in rows for port in row.open_ports)),
            packets=sum(one.packets_sent + one.packets_recv for one in ends),
            bytes=sum(one.bytes_total for one in ends),
            silent=not rows,
            machine="" if is_public_ip(ip) else _machine([macs[capture].get(ip, "") for capture in where], [row.hostnames for row in rows]),
        ))
    shared = [
        CommonService(
            ip=ip,
            port=port,
            protocol=protocol,
            service=next(iter(rows.values())).service_name,
            captures=[capture for capture, _item in named if capture in rows],
            software=list(dict.fromkeys(asset.software for asset in rows.values() if asset.software)),
            clients=sorted({client for asset in rows.values() for client in asset.clients}),
        )
        for (ip, port, protocol), rows in services.items() if len(rows) >= min_count
    ]
    return CorrelationSummary(
        path=Path("ALL_PCAPS"),
        captures=captures,
        min_count=min_count,
        addresses=sorted(common, key=lambda one: (one.machine.startswith("another one"), -len(one.captures), -len(one.peers), -one.bytes, one.ip)),
        services=sorted(shared, key=lambda one: (-len(one.captures), -len(one.clients), one.ip, one.port)),
        machines=_machines(named, min_count),
        names=_names(named, min_count),
        errors=list(dict.fromkeys(error for item in items for error in item.errors if error)),
    )
