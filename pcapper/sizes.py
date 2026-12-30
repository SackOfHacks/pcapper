"""The sizes of a capture's packets, as they were on the wire (``--sizes``):
how they spread, what is usual for each protocol in each direction, and which
size comes most often. Sizes alone prove no attack, so nothing is judged here;
one thing they do prove is a capture that holds larger segments than were sent."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

from .frame_heads import Head, carried, head_of, ip_ends
from .lite import LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .protocols import _dissected
from .services import ethertype_name, ip_protocol_name, port_name
from .transport import sender_serves
from .utils import is_public_ip, is_unicast_host_ip, is_valid_ip, memoize_analysis, packet_wirelen, time_of
from .wlan import _KINDS as _WIFI_KINDS

# The ranges of Wireshark's "Packet Lengths", so that both can be compared. The
# last one is open: network cards join segments to packets of 64 KB and more.
SIZE_RANGES = ((19, "0-19"), (39, "20-39"), (79, "40-79"), (159, "80-159"), (319, "160-319"), (639, "320-639"), (1279, "640-1279"),
               (2559, "1280-2559"), (5119, "2560-5119"), (1 << 32, "5120+"))
LARGEST_FRAME = 1522  # of Ethernet, with a VLAN tag

TO_SERVER, TO_CLIENT = "to the server", "to the client"
OUT, IN, INSIDE, PUBLIC = "to the internet", "from the internet", "inside the network", "between public addresses"
GROUP, NO_IP = "to a group", "without IP"
_MOST_SERVICES = 200_000  # remembered by their SYN; behind them the ports tell the server
_FEW = 10  # packets: ports without a name that saw fewer share a row


@dataclass
class SizeRow:
    """Packets that went one way."""

    protocol: str  # "" in the rows of all protocols together
    direction: str
    packets: int = 0
    bytes: int = 0
    sizes: Counter[int] = field(default_factory=Counter)  # size on the wire -> packets

    def add(self, size: int) -> None:
        self.packets += 1
        self.bytes += size
        self.sizes[size] += 1


@dataclass(frozen=True)
class SizeSummary:
    path: Path
    total_packets: int = 0
    total_bytes: int = 0
    protocols: list[SizeRow] = field(default_factory=list)  # each protocol to its server and to its client
    directions: list[SizeRow] = field(default_factory=list)  # inside, to and from the internet
    # TCP segments with more data than any side of the capture allows in one
    # (the largest MSS option): the capturing host's network card joined them.
    joined_packets: int = 0
    max_segment: int = 0  # that largest MSS option, 0 without any
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None


def size_range(size: int) -> str:
    return next(label for ceiling, label in SIZE_RANGES if size <= ceiling)


def all_sizes(rows: Iterable[SizeRow]) -> Counter[int]:
    """How often each size occurs in ``rows``."""
    out: Counter[int] = Counter()
    for row in rows:
        out.update(row.sizes)
    return out


@lru_cache(maxsize=65536)
def _way(src: str, dst: str) -> str:
    if not is_valid_ip(src) or not is_valid_ip(dst):
        return NO_IP
    if not is_unicast_host_ip(dst):
        return GROUP
    return {(False, True): OUT, (True, False): IN, (True, True): PUBLIC}.get((is_public_ip(src), is_public_ip(dst)), INSIDE)


@lru_cache(maxsize=65536)
def _named(is_tcp: bool, port: int) -> str:
    return port_name(port, is_tcp) or f"{'TCP' if is_tcp else 'UDP'}/{port}"


@lru_cache(maxsize=65536)
def _by_ports(is_tcp: bool, sport: int, dport: int) -> tuple[str, str]:
    """(protocol, direction) by the ports alone."""
    serves = sender_serves(sport, dport)
    if serves is None:
        return f"other {'TCP' if is_tcp else 'UDP'}", ""
    return _named(is_tcp, sport if serves else dport), TO_CLIENT if serves else TO_SERVER


def service_of(is_tcp: bool, src: str, dst: str, sport: int, dport: int, opened: set[tuple[str, int]]) -> tuple[str, str]:
    """(protocol, direction) of a packet: the side in ``opened``, which was sent a
    SYN, is the server whatever its port, else the ports tell."""
    if is_tcp and (dst, dport) in opened:
        return _named(True, dport), TO_SERVER
    if is_tcp and (src, sport) in opened:
        return _named(True, sport), TO_CLIENT
    return _by_ports(is_tcp, sport, dport)


def _mss(options: bytes) -> int:
    """The largest segment that the sender of a SYN takes, 0 when it says nothing."""
    at = 0
    while at + 1 < len(options) and options[at]:
        if options[at] == 1:
            at += 1
            continue
        if options[at] == 2 and options[at + 1] == 4 and at + 4 <= len(options):
            return (options[at + 2] << 8) | options[at + 3]
        at += max(2, options[at + 1])
    return 0


def _tcp(data: bytes, head: Head, at: int, ends: tuple[str, str], opened: set[tuple[str, int]]) -> tuple[int, int]:
    """(data bytes, MSS option) of a TCP segment; the service is noted in
    ``opened`` where the segment opens a connection."""
    flags, body = data[at + 13], at + (data[at + 12] >> 4) * 4
    if head.version == 4:
        carries = head.at + (data[head.at + 2] << 8 | data[head.at + 3]) - body
    else:
        carries = head.at + 40 + (data[head.at + 4] << 8 | data[head.at + 5]) - body
    if not flags & 0x02:
        return carries, 0
    if len(opened) < _MOST_SERVICES:
        opened.add((ends[0], data[at] << 8 | data[at + 1]) if flags & 0x10 else (ends[1], data[at + 2] << 8 | data[at + 3]))
    return carries, _mss(data[at + 20:body])


def _kind(pkt: object, data: bytes, head: Head, opened: set[tuple[str, int]]) -> tuple[str, str, str]:
    """(protocol, direction between client and server, way) of a frame."""
    if head.version:
        ends = ip_ends(data, head)
        number, at = carried(data, head)
        if number in (6, 17) and 0 <= at <= len(data) - 4:
            ports = data[at] << 8 | data[at + 1], data[at + 2] << 8 | data[at + 3]
            return (*service_of(number == 6, *ends, *ports, opened), _way(*ends))
        return ip_protocol_name(number) + (" fragments" if at < 0 else ""), "", _way(*ends)
    if head.wifi >= 0:
        kind = head.wifi >> 2
        return f"Wi-Fi {_WIFI_KINDS.get(kind, 'management') if not kind & 3 else 'data' if kind & 3 == 2 else 'control'}", "", NO_IP
    if head.ethertype >= 0:
        return ethertype_name(head.ethertype), "", NO_IP
    _tags, layers, src, dst, _ports, _has_data = _dissected(pkt.materialize() if type(pkt) is LitePacket else pkt)
    return layers[-1], "", _way(src, dst)


def _folded(rows: Iterable[SizeRow]) -> list[SizeRow]:
    """The rows, most packets first; those of a scanner's many ports in one."""
    out: dict[tuple[str, str], SizeRow] = {}
    for row in rows:
        transport, slash, port = row.protocol.partition("/")
        name = f"other {transport}" if slash and port.isdigit() and row.packets < _FEW else row.protocol
        into = out.setdefault((name, row.direction), SizeRow(name, row.direction))
        into.packets += row.packets
        into.bytes += row.bytes
        into.sizes.update(row.sizes)
    return sorted(out.values(), key=lambda row: (-row.packets, row.protocol, row.direction))


@memoize_analysis
def analyze_sizes(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SizeSummary:
    protocols: dict[tuple[str, str], SizeRow] = {}
    directions: dict[str, SizeRow] = {}
    opened: set[tuple[str, int]] = set()  # TCP services that somebody sent a SYN
    segments: Counter[int] = Counter()  # data bytes of the segments in frames that Ethernet doesn't carry
    max_segment = total_packets = total_bytes = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    errors: list[str] = []
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            size = packet_wirelen(pkt)
            ts = time_of(pkt)
            if ts is not None:
                first_seen = ts if first_seen is None or ts < first_seen else first_seen
                last_seen = ts if last_seen is None or ts > last_seen else last_seen
            total_packets += 1
            total_bytes += size
            data, head = head_of(pkt)
            if head.version:
                number, at = carried(data, head)
                if number == 6 and 0 <= at <= len(data) - 20:
                    carries, mss = _tcp(data, head, at, ip_ends(data, head), opened)
                    max_segment = max(max_segment, mss)
                    if size > LARGEST_FRAME and carries > 0:
                        segments[carries] += 1
            protocol, direction, way = _kind(pkt, data, head, opened)
            for rows, key, names in ((protocols, (protocol, direction), (protocol, direction)), (directions, way, ("", way))):
                row = rows.get(key)  # type: ignore[attr-defined]
                if row is None:
                    row = rows[key] = SizeRow(*names)  # type: ignore[index]
                row.add(size)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    return SizeSummary(
        path=path, total_packets=total_packets, total_bytes=total_bytes,
        protocols=_folded(protocols.values()),
        directions=sorted(directions.values(), key=lambda row: (-row.packets, row.direction)),
        joined_packets=sum(n for carries, n in segments.items() if carries > max_segment) if max_segment else 0, max_segment=max_segment,
        errors=errors, first_seen=first_seen, last_seen=last_seen,
        duration_seconds=last_seen - first_seen if first_seen is not None and last_seen is not None else None,
    )
