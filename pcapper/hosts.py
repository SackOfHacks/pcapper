"""The hosts of a capture, one row for each address that sent something: its
names and MAC addresses, the system it runs with what shows that, its role, and
the services it answered on. ``--baseline`` keeps this inventory and compares
it, ``--correlate`` looks for the same hosts in several captures."""

from __future__ import annotations

import re
import struct
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .arp import analyze_arp
from .dhcp import analyze_dhcp
from .frame_heads import carried, head_of, ip_ends
from .ips import analyze_ips, host_role
from .pcap_cache import PcapMeta, iter_packets
from .rollup import rollup_path
from .services import ServiceAsset, analyze_services
from .utils import gateway_macs, is_unicast_host_ip, memoize_analysis
from .utils import is_public_ip as _is_public_ip
from .utils import is_valid_ip as _valid_ip

_HANDSHAKES = 250  # of one host that are looked at
UNKNOWN = "Unknown"


@dataclass(frozen=True)
class HostPort:
    port: int
    protocol: str
    service: str
    software: Optional[str] = None


@dataclass(frozen=True)
class HostRecord:
    ip: str
    mac_addresses: list[str]
    hostnames: list[str]  # the best one first
    operating_system: str
    os_evidence: list[str]
    packets_sent: int
    packets_recv: int
    bytes_sent: int
    bytes_recv: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    open_ports: list[HostPort]
    role: str = ""


@dataclass(frozen=True)
class HostSummary:
    path: Path
    hosts: list[HostRecord] = field(default_factory=list)  # most traffic first
    silent_count: int = 0  # addresses that packets went to, but none came from
    errors: list[str] = field(default_factory=list)


def _normalize_mac(value: str) -> str | None:
    """A host's own MAC, or None: a group address (the broadcast an ARP
    request is sent to, multicast) is never one host's address."""
    mac = value.strip().lower()
    if not mac or mac == "00:00:00:00:00:00":
        return None
    try:
        if int(mac.split(":")[0], 16) & 0x01:
            return None
    except ValueError:
        pass
    return mac


def _build_macs(ips_summary, arp_summary, dhcp_summary) -> dict[str, Counter[str]]:
    macs_by_ip: dict[str, Counter[str]] = defaultdict(Counter)

    arp_pairs: list[tuple[str, str]] = []
    for row in getattr(arp_summary, "hosts", []) or []:  # who owns an address, not who poisons it
        ip_value, mac_norm = str(row.get("ip") or ""), _normalize_mac(str(row.get("mac") or ""))
        if ip_value and _valid_ip(ip_value) and mac_norm:
            arp_pairs.append((ip_value, mac_norm))
    dhcp_pairs: list[tuple[str, str]] = []
    for client in getattr(dhcp_summary, "clients", []) or []:
        client_ip = str(getattr(client, "client_ip", "") or "")
        client_mac = _normalize_mac(str(getattr(client, "client_mac", "") or ""))
        if client_ip and _valid_ip(client_ip) and client_mac:
            dhcp_pairs.append((client_ip, client_mac))
    bound: dict[str, set[str]] = defaultdict(set)  # ARP / DHCP: the address owner's own MAC
    for ip_value, mac_norm in arp_pairs + dhcp_pairs:
        bound[ip_value].add(mac_norm)

    # Frame addresses: the MAC on a frame to or from an off-link address is
    # the gateway's, so a gateway MAC is not that address's unless ARP or
    # DHCP binds them. Private addresses keep it (the router's own LAN
    # address is usually one of them).
    ip_mac_counts = getattr(ips_summary, "ip_mac_counts", {}) or {}
    gateways = gateway_macs(ip_mac_counts)
    for ip_value, counter in ip_mac_counts.items():
        if not _valid_ip(ip_value):
            continue
        off_link = _is_public_ip(str(ip_value))
        for mac, count in counter.items():
            mac_norm = _normalize_mac(str(mac))
            if not mac_norm:
                continue
            if off_link and mac_norm in gateways and mac_norm not in bound.get(ip_value, ()):
                continue
            try:
                macs_by_ip[ip_value][mac_norm] += int(count)
            except Exception:
                macs_by_ip[ip_value][mac_norm] += 1

    for ip_value, mac_norm in arp_pairs + dhcp_pairs:
        macs_by_ip[ip_value][mac_norm] += 1

    for row in getattr(arp_summary, "contested", []) or []:
        if row.get("poisons"):  # it forwards frames in the name of its victims
            macs_by_ip[str(row.get("ip") or "")].pop(_normalize_mac(str(row.get("mac") or "")), None)
    return macs_by_ip


def _default_ttl(ttl: int | None) -> int | None:
    if ttl is None:
        return None
    if ttl <= 32:
        return 32
    if ttl <= 64:
        return 64
    if ttl <= 128:
        return 128
    return 255


def _fingerprint_os_hint(
    ttl: int | None,
    window: int | None,
    mss: int | None,
    wscale: int | None,
    sack: bool,
    ts: bool,
) -> tuple[str | None, int]:
    norm_ttl = _default_ttl(ttl)
    if norm_ttl == 128:
        if wscale is not None and wscale >= 8:
            return "Windows", 3
        return "Windows", 2
    if norm_ttl == 64:
        if wscale in {7, 8} and sack and ts:
            return "Linux/Unix", 3
        if wscale in {6} and ts and (mss in {1460, 1440}):
            return "macOS", 3
        return "Linux/Unix", 2
    if norm_ttl == 255:
        return "Network/Appliance", 2
    if norm_ttl == 32:
        return "Embedded/IoT", 1
    return None, 0


def _options(data: bytes) -> tuple[Optional[int], Optional[int], bool, bool]:
    """(largest segment, window scale, selective acknowledgements, timestamps)
    of a SYN's options."""
    mss = scale = None
    sack = stamps = False
    at = 0
    while at < len(data) and data[at]:
        kind = data[at]
        if kind == 1:
            at += 1
            continue
        size = data[at + 1] if at + 1 < len(data) else 0
        if size < 2:
            break
        if kind == 2 and size == 4 and at + 4 <= len(data):
            mss = data[at + 2] << 8 | data[at + 3]
        elif kind == 3 and at + 3 <= len(data):
            scale = data[at + 2]
        sack, stamps = sack or kind in (4, 5), stamps or kind == 8
        at += size
    return mss, scale, sack, stamps


def _collect_os_fingerprints(
    path: Path,
    show_status: bool,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> tuple[dict[str, Counter[str]], dict[str, str]]:
    """What the SYNs of the hosts here look like: the systems they fit, and one
    of them for each host. A server's answer depends on what it was asked, and
    what comes from the internet passed other devices, so neither counts."""
    hints: dict[str, Counter[str]] = defaultdict(Counter)
    shown: dict[str, str] = {}
    looked: Counter[str] = Counter()
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        data, head = head_of(pkt, inside=True)
        if not head.version:
            continue
        number, at = carried(data, head)
        if number != 6 or at < 0 or at + 20 > len(data) or data[at + 13] & 0x12 != 0x02:
            continue
        host = ip_ends(data, head)[0]
        if looked[host] >= _HANDSHAKES or _is_public_ip(host):
            continue
        looked[host] += 1
        ttl = data[head.at + (8 if head.version == 4 else 7)]
        window = struct.unpack_from(">H", data, at + 14)[0]
        mss, scale, sack, stamps = _options(data[at + 20:at + (data[at + 12] >> 4) * 4])
        hint, weight = _fingerprint_os_hint(ttl, window, mss, scale, sack, stamps)
        if hint:
            hints[host][hint] += weight
            shown.setdefault(host, f"TTL {ttl}, window {window:,}" + (f", segments of {mss:,}" if mss else "") + (f", scale {scale}"
                                                                                                                  if scale is not None else ""))
    return dict(hints), shown


_IIS = {"5.0": "Windows 2000", "5.1": "Windows XP", "6.0": "Windows Server 2003", "7.0": "Windows Server 2008", "7.5": "Windows Server 2008 R2",
        "8.0": "Windows Server 2012", "8.5": "Windows Server 2012 R2"}
_DISTRIBUTIONS = re.compile(r"(?i)\b(ubuntu|debian|raspbian|centos|red ?hat|fedora|rocky|alma|suse|gentoo|freebsd|openbsd|netbsd|solaris)\b")
_MICROSOFT = re.compile(r"\bMicrosoft-IIS/(\d+\.\d+)|\bMicrosoft-HTTPAPI|\bMicrosoft (?:ESMTP|FTP|Exchange)|\bfor_Windows\b|\bWin(?:32|64)\b")


def _by_software(services: Iterable[ServiceAsset]) -> tuple[str, str]:
    """(system, evidence) that the software of a host's services names."""
    for asset in services:
        for banner in asset.banners:
            microsoft = _MICROSOFT.search(banner)
            named = _IIS.get(microsoft[1] or "", "Windows") if microsoft else ""
            if not named:
                match = _DISTRIBUTIONS.search(banner)
                named = {"redhat": "Red Hat", "red hat": "Red Hat", "centos": "CentOS", "suse": "SUSE", "freebsd": "FreeBSD", "openbsd": "OpenBSD",
                         "netbsd": "NetBSD"}.get(match[1].lower(), match[1].title()) if match else ""
            if named:
                return named, f"port {asset.port} says {banner[:80]}"
    return "", ""


def _system(asked: str, announced: str, services: list[ServiceAsset], hints: Counter[str], shown: str) -> tuple[str, list[str]]:
    """(system, evidence), the surest first: what the host says of itself, what
    its software says, how it opens connections."""
    found = [(asked, "asks for its address as this system does (DHCP)"), (announced, "announces it (NetBIOS)"), _by_software(services)]
    if hints:
        # Most weight, ties by name: the order must not depend on the packets'.
        found.append((min(hints, key=lambda name: (-hints[name], name)), f"opens connections like it ({shown})"))
    found = [(name, why) for name, why in found if name]
    return (found[0][0], [f"{name}: {why}" for name, why in found]) if found else (UNKNOWN, [])


def _role(role: str, services: list[ServiceAsset]) -> str:
    names = {asset.service_name for asset in services}
    if "Kerberos" in names and names & {"LDAP", "LDAPS", "LDAP-GC"}:
        return "domain controller"
    return "" if role in ("-", "silent") else role


@memoize_analysis
def analyze_hosts(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> HostSummary:
    view: dict[str, object] = {"packets": packets, "meta": meta}
    # This analysis's own pass over the capture comes first: inside a shared
    # pass it then reads in the round that computes the analyses below.
    hints, shown = _collect_os_fingerprints(path, False, **view)  # type: ignore[arg-type]
    ips = analyze_ips(path, show_status=show_status, **view)
    services = analyze_services(path, show_status=False, **view)
    arp = analyze_arp(path, show_status=False, **view)
    dhcp = analyze_dhcp(path, show_status=False, **view)

    by_host: dict[str, list[ServiceAsset]] = defaultdict(list)
    for asset in services.assets:
        by_host[asset.ip].append(asset)
    macs = _build_macs(ips, arp, dhcp)
    systems = {client.client_ip: client.system for client in dhcp.clients if client.client_ip and client.system}
    endpoints = {one.ip: one for one in ips.endpoints if is_unicast_host_ip(one.ip)}
    speaking = {ip for ip, one in endpoints.items() if one.packets_sent}
    speaking |= {str(row["ip"]) for row in arp.hosts if is_unicast_host_ip(str(row.get("ip") or ""))}  # who owns an address there
    hosts = []
    for ip in speaking:
        one, own = endpoints.get(ip), by_host.get(ip, [])
        system, evidence = _system(systems.get(ip, ""), ips.ip_os.get(ip, ""), own, hints.get(ip, Counter()), shown.get(ip, ""))
        hosts.append(HostRecord(
            ip=ip,
            mac_addresses=[mac for mac, _count in sorted(macs.get(ip, Counter()).items(), key=lambda pair: (-pair[1], pair[0]))],
            hostnames=list(ips.ip_hostnames.get(ip, [])),
            operating_system=system,
            os_evidence=evidence,
            packets_sent=one.packets_sent if one else 0,
            packets_recv=one.packets_recv if one else 0,
            bytes_sent=one.bytes_sent if one else 0,
            bytes_recv=one.bytes_recv if one else 0,
            first_seen=one.first_seen if one else None,
            last_seen=one.last_seen if one else None,
            open_ports=[HostPort(asset.port, asset.protocol, asset.service_name, asset.software) for asset in own],
            role=_role(host_role(ips, ip), own),
        ))
    errors = [error for part in (ips, services, arp, dhcp) for error in part.errors or ()]
    return HostSummary(path=path, hosts=_ranked(hosts), silent_count=len(set(endpoints) - speaking), errors=list(dict.fromkeys(errors)))


def _ranked(hosts: Iterable[HostRecord]) -> list[HostRecord]:
    return sorted(hosts, key=lambda one: (-one.bytes_sent - one.bytes_recv, -one.packets_sent - one.packets_recv, one.ip))


def _joined(rows: list[HostRecord]) -> HostRecord:
    """What several captures show of one host."""
    ports: dict[tuple[int, str], HostPort] = {}
    for row in rows:
        for port in row.open_ports:
            have = ports.get((port.port, port.protocol))
            if have is None or (port.software and not have.software):
                ports[(port.port, port.protocol)] = port
    known = Counter(row.operating_system for row in rows if row.operating_system and row.operating_system != UNKNOWN)
    firsts, lasts = [row.first_seen for row in rows if row.first_seen is not None], [row.last_seen for row in rows if row.last_seen is not None]
    return HostRecord(
        ip=rows[0].ip,
        mac_addresses=list(dict.fromkeys(mac for row in rows for mac in row.mac_addresses)),
        hostnames=list(dict.fromkeys(name for row in rows for name in row.hostnames)),
        operating_system=min(known, key=lambda name: (-known[name], name)) if known else UNKNOWN,
        os_evidence=list(dict.fromkeys(text for row in rows for text in row.os_evidence)),
        packets_sent=sum(row.packets_sent for row in rows),
        packets_recv=sum(row.packets_recv for row in rows),
        bytes_sent=sum(row.bytes_sent for row in rows),
        bytes_recv=sum(row.bytes_recv for row in rows),
        first_seen=min(firsts, default=None),
        last_seen=max(lasts, default=None),
        open_ports=[ports[key] for key in sorted(ports)],
        role=next((row.role for row in rows if row.role), ""),
    )


def merge_hosts_summaries(summaries: Iterable[HostSummary]) -> HostSummary:
    items = list(summaries)
    rows: dict[str, list[HostRecord]] = defaultdict(list)
    for item in items:
        for host in item.hosts:
            rows[host.ip].append(host)
    return HostSummary(path=rollup_path(len(items)), hosts=_ranked(map(_joined, rows.values())),
                       silent_count=max((item.silent_count for item in items), default=0),
                       errors=list(dict.fromkeys(error for item in items for error in item.errors)))
