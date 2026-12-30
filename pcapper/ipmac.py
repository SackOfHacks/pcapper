"""IP <-> MAC association lookups (``--mac`` and ``--ip``).

One packet pass serves both directions: every ARP sender/target pair and
every Ethernet src/dst pair is an (ip, mac, method) observation, and the two
CLI modes differ only in which side of the pair the query filters on.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import iter_packets
from .utils import arp_ends, extract_packet_endpoints, innermost, memoize_analysis, plural

try:
    from scapy.layers.l2 import ARP, Ether  # type: ignore
except Exception:  # pragma: no cover
    ARP = None  # type: ignore
    Ether = None  # type: ignore

try:
    from scapy.config import conf as scapy_conf  # type: ignore
except Exception:  # pragma: no cover
    scapy_conf = None  # type: ignore

_FRAMES_INSIDE = frozenset({4789, 6081, 8472})  # UDP ports of VXLAN and Geneve
_MAC_HEX_RE = re.compile(r"^[0-9a-fA-F]{12}$")


@dataclass(frozen=True)
class IpMacAssociation:
    ip: str
    mac: str
    discovery_method: str
    count: int


@dataclass(frozen=True)
class MacLookupSummary:
    path: Path
    query_ip: str
    total_packets: int
    matches: int
    associations: list[IpMacAssociation]
    errors: list[str]


@dataclass(frozen=True)
class IpLookupSummary:
    path: Path
    query_mac: str
    total_packets: int
    matches: int
    associations: list[IpMacAssociation]
    ip_hostnames: dict[str, list[str]]
    errors: list[str]


def _canonical_mac(value: str | None) -> str:
    if not value:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", str(value))
    if not _MAC_HEX_RE.match(cleaned):
        return str(value).strip().lower()
    lower = cleaned.lower()
    return ":".join(lower[i : i + 2] for i in range(0, 12, 2))


def _is_usable_mac(value: str) -> bool:
    normalized = _canonical_mac(value)
    return bool(normalized and normalized != "00:00:00:00:00:00")


@lru_cache(maxsize=4096)
def mac_manufacturer(mac_value: str | None) -> str:
    mac = _canonical_mac(mac_value)
    if not _is_usable_mac(mac):
        return "-"
    if scapy_conf is None:
        return "-"
    manufdb = getattr(scapy_conf, "manufdb", None)
    if manufdb is None:
        return "-"
    try:
        result = manufdb.lookup(mac)
        if isinstance(result, tuple):
            # (short, long): Wireshark's 12-character label ("HewlettPacka")
            # reads as cut off in a table; the long name is the maker's.
            for candidate in reversed(result):
                text = str(candidate or "").strip()
                if text and text.lower() != mac:
                    return text
            return "-"
        text = str(result or "").strip()
        if not text or text.lower() == mac:
            return "-"
        return text
    except Exception:
        return "-"


def _may_hold_a_frame(l4: Optional[tuple]) -> bool:
    return l4 is not None and not l4[0] and not _FRAMES_INSIDE.isdisjoint(l4[1:3])


def _ip_mac_pass(
    path: Path,
    *,
    keep: Callable[[str, str], bool],
    show_status: bool,
    packets: list[object] | None,
    meta: object | None,
) -> tuple[int, dict[tuple[str, str, str], int], list[str]]:
    """Count every (ip, canonical mac, method) observation ``keep`` accepts.

    Returns ``(total_packets, counts, errors)``. A packet that raises during
    dissection is skipped and counted, not allowed to end the pass.
    """
    counts: dict[tuple[str, str, str], int] = {}
    total_packets = 0
    skipped = 0
    first_error: str | None = None

    plain: Counter[tuple[bytes, Optional[str], Optional[str]]] = Counter()  # (MACs of receiver and sender, source, destination) of Ethernet

    def add(ip_value: object, mac_value: object, method: str, times: int = 1) -> None:
        ip_text = str(ip_value or "").strip()
        mac = _canonical_mac(str(mac_value or ""))
        if not ip_text or not _is_usable_mac(mac) or not keep(ip_text, mac):
            return
        key = (ip_text, mac, method)
        counts[key] = counts.get(key, 0) + times

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        try:
            if type(pkt) is LitePacket:
                ether, l3, l4 = pkt.headers()
                if UNSUPPORTED not in (ether, l3, l4) and (l3 is None or l3[0] != 1) and not _may_hold_a_frame(l4):
                    if l3 is not None and pkt.linktype == 1:
                        plain[(pkt.original[:12], *pkt.lite_endpoints())] += 1
                    continue
                pkt = pkt.materialize()  # ARP, also in a tunnel, and what only scapy can tell
            getlayer = pkt.getlayer  # type: ignore[attr-defined]
            arp = getlayer(ARP) if ARP is not None else None
            if arp is not None:
                sender_ip, sender_mac, target_ip, target_mac = arp_ends(arp)
                add(sender_ip, sender_mac, "ARP sender")
                add(target_ip, target_mac, "ARP target")
            eth = getlayer(Ether) if Ether is not None else None
            if eth is not None:
                src_ip, dst_ip = extract_packet_endpoints(pkt, include_arp=False, outermost=True)
                add(src_ip or "", getattr(eth, "src", ""), "Ethernet src")
                add(dst_ip or "", getattr(eth, "dst", ""), "Ethernet dst")
                inside = innermost(pkt)
                if inside.ether is not None and inside.ether is not eth and type(inside.net) is not ARP:  # a frame in a tunnel
                    add(inside.net.src, inside.ether.src, "Ethernet src")
                    add(inside.net.dst, inside.ether.dst, "Ethernet dst")
        except Exception as exc:  # noqa: BLE001 — one bad packet must not end the pass
            skipped += 1
            if first_error is None:
                first_error = f"{type(exc).__name__}: {exc}"
    for (macs, src_ip, dst_ip), times in plain.items():
        add(src_ip, macs[6:].hex(":"), "Ethernet src", times)
        add(dst_ip, macs[:6].hex(":"), "Ethernet dst", times)

    errors: list[str] = []
    if skipped:
        errors.append(
            f"{plural(skipped, 'packet')} skipped during IP/MAC association "
            f"(first error: {first_error}); counts are lower bounds."
        )
    return total_packets, counts, errors


def _associations(
    counts: dict[tuple[str, str, str], int], key: Callable[[IpMacAssociation], tuple]
) -> list[IpMacAssociation]:
    return sorted(
        (
            IpMacAssociation(ip=ip, mac=mac, discovery_method=method, count=count)
            for (ip, mac, method), count in counts.items()
        ),
        key=key,
    )


@memoize_analysis
def analyze_mac_lookup(
    path: Path,
    ip_query: str | None,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> MacLookupSummary:
    """MACs seen for an IP (``--mac -ip X``), or every IP->MAC pair."""
    query = str(ip_query or "").strip()
    if ARP is None and Ether is None:
        return MacLookupSummary(path, query, 0, 0, [], ["Scapy L2 layers unavailable"])
    total, counts, errors = _ip_mac_pass(
        path,
        keep=lambda ip, _mac: not query or ip == query,
        show_status=show_status,
        packets=packets,
        meta=meta,
    )
    associations = _associations(counts, key=lambda a: (-a.count, a.ip, a.mac, a.discovery_method))
    return MacLookupSummary(path, query, total, len(associations), associations, errors)


@memoize_analysis
def analyze_ip_lookup(
    path: Path,
    mac_query: str | None,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: object | None = None,
) -> IpLookupSummary:
    """IPs seen for a MAC (``--ip -mac X``), or every MAC->IP pair, with the
    hostnames discovered for each IP."""
    query = _canonical_mac(mac_query)
    if ARP is None and Ether is None:
        return IpLookupSummary(path, query, 0, 0, [], {}, ["Scapy L2 layers unavailable"])
    total, counts, errors = _ip_mac_pass(
        path,
        keep=lambda _ip, mac: not query or mac == query,
        show_status=show_status,
        packets=packets,
        meta=meta,
    )
    associations = _associations(counts, key=lambda a: (-a.count, a.mac, a.ip, a.discovery_method))

    ip_hostnames: dict[str, list[str]] = {}
    try:
        from .hostname import analyze_hostname, names_by_address  # which reads DHCP, which names makers of cards

        known = names_by_address(analyze_hostname(path, target_ip=None, show_status=False).findings)
        ip_hostnames = {address: names[:3] for address, names in known.items()}
    except Exception as exc:  # noqa: BLE001
        errors = [*errors, f"hostname enrichment unavailable: {type(exc).__name__}: {exc}"]
    return IpLookupSummary(
        path, query, total, len(associations), associations, ip_hostnames, errors
    )


@dataclass(frozen=True)
class L2Pair:
    ip: str
    mac: str
    methods: tuple[str, ...]  # "ARP", "Ethernet"
    frames: int
    arp_claims: int  # ARP packets in which this MAC said it has this IP


@dataclass(frozen=True)
class L2Gateway:
    mac: str
    own_ips: tuple[str, ...]  # the addresses it answers ARP for
    fronted: tuple[tuple[str, int], ...]  # (ip, frames): the addresses behind it, busiest first
    frames: int


@dataclass(frozen=True)
class L2Inventory:
    hosts: list[L2Pair]  # addresses on this segment and their MACs, busiest first
    gateways: list[L2Gateway]
    conflicts: dict[str, list[str]]  # an address two or more MACs claim
    # A MAC answering ARP for several IPv4 addresses: proxy ARP, aliases, or
    # a poisoner claiming the gateway's address beside its own.
    multi_claims: dict[str, list[str]] = field(default_factory=dict)


# A host has an address or two (an IPv4 and an IPv6). A MAC carrying two
# IPv4 addresses it never claimed in ARP forwards for them: a next hop
# (router, or a poisoner relaying what it intercepts). So is one carrying
# this many in all.
_GATEWAY_MIN_IPV4 = 4


def _group_mac(mac: str) -> bool:
    try:
        return bool(int(mac.split(":", 1)[0], 16) & 1)  # multicast/broadcast bit
    except ValueError:
        return False


def _group_ip(ip: str) -> bool:
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_multicast or addr.is_unspecified or ip == "255.255.255.255"


def l2_inventory(associations: list[IpMacAssociation]) -> L2Inventory:
    """The observations as a segment's inventory: each address's MAC once
    (ARP and Ethernet folded together), the MACs that front many addresses
    (gateways), and the addresses two MACs claim. Multicast and broadcast
    pairs (01:00:5e:..., ff:ff:...) are derived mappings, not hosts."""
    frames: dict[tuple[str, str], int] = {}
    methods: dict[tuple[str, str], set[str]] = {}
    claims: dict[tuple[str, str], int] = {}
    for a in associations:
        ip, mac = str(a.ip), str(a.mac)
        if _group_mac(mac) or _group_ip(ip):
            continue
        key = (ip, mac)
        frames[key] = frames.get(key, 0) + int(a.count or 0)
        methods.setdefault(key, set()).add("ARP" if str(a.discovery_method).startswith("ARP") else "Ethernet")
        if a.discovery_method == "ARP sender":
            claims[key] = claims.get(key, 0) + int(a.count or 0)
    ips_of: dict[str, set[str]] = {}
    for ip, mac in frames:
        ips_of.setdefault(mac, set()).add(ip)
    gateways: list[L2Gateway] = []
    gateway_macs: set[str] = set()
    for mac, ips in ips_of.items():
        v4 = [ip for ip in ips if ":" not in ip]
        unclaimed = [ip for ip in v4 if not claims.get((ip, mac))]
        if len(unclaimed) < 2 and len(v4) < _GATEWAY_MIN_IPV4:
            continue
        own = tuple(sorted(ip for ip in ips if claims.get((ip, mac))))
        fronted = tuple(sorted(((ip, frames[(ip, mac)]) for ip in ips if ip not in own), key=lambda x: (-x[1], x[0])))
        gateways.append(L2Gateway(mac, own, fronted, sum(frames[(ip, mac)] for ip in ips)))
        gateway_macs.add(mac)
    gateways.sort(key=lambda g: (-g.frames, g.mac))
    hosts = [
        L2Pair(ip, mac, tuple(sorted(methods[(ip, mac)])), n, claims.get((ip, mac), 0))
        for (ip, mac), n in frames.items()
        if mac not in gateway_macs or claims.get((ip, mac))
    ]
    hosts.sort(key=lambda p: (-p.frames, p.ip, p.mac))
    macs_of: dict[str, list[str]] = {}
    for pair in hosts:
        macs_of.setdefault(pair.ip, []).append(pair.mac)
    conflicts = {ip: sorted(macs) for ip, macs in macs_of.items() if len(macs) > 1}
    claimed_by: dict[str, list[str]] = {}
    for ip, mac in claims:
        # A host without a lease gives itself a 169.254 address: no claim to another's.
        if ":" not in ip and not ip.startswith("169.254."):
            claimed_by.setdefault(mac, []).append(ip)
    multi = {mac: sorted(ips) for mac, ips in claimed_by.items() if len(ips) > 1}
    return L2Inventory(hosts, gateways, conflicts, multi)


def _merged_counts(
    summaries: list, key: Callable[[IpMacAssociation], tuple]
) -> tuple[int, list[IpMacAssociation], list[str]]:
    total_packets = sum(int(item.total_packets or 0) for item in summaries)
    counts: dict[tuple[str, str, str], int] = {}
    errors: list[str] = []
    for item in summaries:
        errors.extend(list(item.errors or []))
        for assoc in list(item.associations or []):
            k = (str(assoc.ip), str(assoc.mac), str(assoc.discovery_method))
            counts[k] = counts.get(k, 0) + int(assoc.count or 0)
    return total_packets, _associations(counts, key=key), errors


def merge_mac_lookup_summaries(summaries: list[MacLookupSummary]) -> MacLookupSummary:
    if not summaries:
        return MacLookupSummary(Path("ALL_PCAPS"), "", 0, 0, [], [])
    total, associations, errors = _merged_counts(
        summaries, key=lambda a: (-a.count, a.ip, a.mac)
    )
    return MacLookupSummary(
        Path("ALL_PCAPS"), summaries[0].query_ip, total, len(associations), associations, errors
    )


def merge_ip_lookup_summaries(summaries: list[IpLookupSummary]) -> IpLookupSummary:
    if not summaries:
        return IpLookupSummary(Path("ALL_PCAPS"), "", 0, 0, [], {}, [])
    total, associations, errors = _merged_counts(
        summaries, key=lambda a: (-a.count, a.mac, a.ip)
    )
    hostnames_by_ip: dict[str, list[str]] = {}
    for item in summaries:
        for ip_value, names in dict(item.ip_hostnames or {}).items():
            existing = hostnames_by_ip.setdefault(str(ip_value), [])
            for name in list(names or []):
                text = str(name or "").strip()
                if text and text not in existing:
                    existing.append(text)
    return IpLookupSummary(
        Path("ALL_PCAPS"),
        summaries[0].query_mac,
        total,
        len(associations),
        associations,
        hostnames_by_ip,
        errors,
    )
