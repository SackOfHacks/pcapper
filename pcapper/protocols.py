"""The protocols of a capture (``--protocols``): what is carried in what, how
much of it, and which hosts speak it with each other.

A protocol above TCP or UDP is named by the server's port, unless its messages
proved another one (:mod:`pcapper.confirmed_services`); what is made up of calls
of RPC, as WMI is, goes by its own name. Packets inside a tunnel count for the
hosts and the protocol inside. What is wrong with any of it is
told by the reports on the protocols themselves."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Optional

try:
    from scapy.layers.inet import IP, TCP, UDP, IPerror
    from scapy.layers.inet6 import IPerror6, IPv6, IPv6ExtHdrFragment
    from scapy.layers.l2 import ARP, Dot1AD, Dot1Q, Dot3, Ether
    from scapy.packet import NoPayload, Padding, Raw
except ImportError:
    IP = TCP = UDP = IPerror = IPerror6 = IPv6 = IPv6ExtHdrFragment = ARP = Dot1AD = Dot1Q = Dot3 = Ether = NoPayload = Padding = Raw = None

try:
    from scapy.layers.dot11 import Dot11
    from scapy.layers.eap import EAPOL
except ImportError:
    Dot11 = EAPOL = None

try:
    from scapy.config import conf  # type: ignore
    from scapy.layers.inet6 import IPv46  # type: ignore
    from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Loopback, LoopbackOpenBSD  # type: ignore

    # Link types besides Ethernet the lite parser reads past: the class
    # scapy's reader builds for a record, the length of that header, and the
    # layer it is (raw IP: none -- IPv46 picks IP or IPv6 by the version).
    _LINK_LAYERS: dict = {
        0: (Loopback, 4, Loopback),
        108: (LoopbackOpenBSD, 4, LoopbackOpenBSD),
        113: (CookedLinux, 16, CookedLinux),
        276: (CookedLinuxV2, 20, CookedLinuxV2),
        12: (IPv46, 0, None),
        101: (IPv46, 0, None),
        228: (IP, 0, None),
        229: (IPv6, 0, None),
    }
except Exception:  # pragma: no cover - older scapy: Ethernet records only
    conf = CookedLinuxV2 = None  # type: ignore
    _LINK_LAYERS = {}

from .confirmed_services import confirmed_tcp_endpoints, moved_ports, name_servers_elsewhere, protocols_within_rpc
from .dns_wire import may_be_dns
from .link_types import TAKEN_KEY
from .lite import _ETHER_NEXT, _VLAN_NEXT, UNSUPPORTED, WLAN_LINKTYPES, LitePacket, _ether_next, _vlan_next, frame_bytes
from .pcap_cache import PcapMeta, iter_packets
from .port_heuristics import fit_of
from .rollup import merge_undirected, merge_window, rollup_path
from .services import ETHERTYPE_PROTOCOLS, datagram_name, ethertype_name, ip_protocol_name, length_frame_name, link_name, port_name, seldom_name
from .transport import sender_serves
from .utils import arp_ends, env_int, innermost, memoize_analysis, packet_length, plural, time_of, transport_of, transport_payload
from .wlan import frame_shape


@dataclass
class ProtocolStat:
    """A protocol inside the one above it."""

    name: str
    packets: int = 0
    bytes: int = 0
    sub_protocols: dict[str, "ProtocolStat"] = field(default_factory=dict)

    def inside(self, name: str, packets: int, size: int) -> "ProtocolStat":
        node = self.sub_protocols.get(name)
        if node is None:
            node = self.sub_protocols[name] = ProtocolStat(name)
        node.packets += packets
        node.bytes += size
        return node


@dataclass
class Conversation:
    """What two hosts said to each other in one protocol. ``src`` spoke first."""

    src: str
    dst: str
    protocol: str
    packets: int
    bytes: int
    start_ts: Optional[float]
    end_ts: Optional[float]
    ports: set[int]
    src_bytes: int = 0
    dst_bytes: int = 0
    server_ports: set[int] = field(default_factory=set)  # those of them that a TCP connection was opened to


@dataclass
class Endpoint:
    address: str
    packets_sent: int = 0
    packets_recv: int = 0
    bytes_sent: int = 0
    bytes_recv: int = 0
    protocols: set[str] = field(default_factory=set)


@dataclass
class ProtocolSummary:
    path: Path
    total_packets: int = 0
    duration: float = 0.0
    hierarchy: ProtocolStat = field(default_factory=lambda: ProtocolStat("Root"))
    conversations: list[Conversation] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    # Packets by every layer they hold, by what they were sent for, and by EtherType.
    top_protocols: list[tuple[str, int]] = field(default_factory=list)
    port_protocols: list[tuple[str, int]] = field(default_factory=list)
    ethertype_protocols: list[tuple[str, int]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _ranked(counter: Counter) -> list[tuple[str, int]]:
    """By count, ties by name: Counter.most_common breaks ties by insertion
    order, which differs between a capture and a merge of several."""
    return sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))


def _layer_counts(root: ProtocolStat) -> Counter[str]:
    """Packets by the layers they hold. A layer inside itself (IP in GRE in IP)
    is one packet of it, not two."""
    counts: Counter[str] = Counter()

    def _walk(node: ProtocolStat, above: frozenset) -> None:
        for child in node.sub_protocols.values():
            if child.name not in above:
                counts[child.name] += child.packets
            _walk(child, above | {child.name})

    _walk(root, frozenset())
    return counts


def merge_protocols_summaries(summaries: Iterable[ProtocolSummary]) -> ProtocolSummary:
    items = list(summaries)
    root = ProtocolStat("Root")
    named: Counter[str] = Counter()
    ethertypes: Counter[str] = Counter()
    endpoints: dict[str, Endpoint] = {}

    def _add(target: ProtocolStat, source: ProtocolStat) -> None:
        for name, child in source.sub_protocols.items():
            _add(target.inside(name, child.packets, child.bytes), child)

    for item in items:
        root.packets += item.hierarchy.packets
        root.bytes += item.hierarchy.bytes
        _add(root, item.hierarchy)
        named.update(dict(item.port_protocols))
        ethertypes.update(dict(item.ethertype_protocols))
        for one in item.endpoints:
            row = endpoints.setdefault(one.address, Endpoint(one.address))
            row.packets_sent += one.packets_sent
            row.packets_recv += one.packets_recv
            row.bytes_sent += one.bytes_sent
            row.bytes_recv += one.bytes_recv
            row.protocols |= one.protocols
    merged = ProtocolSummary(
        path=rollup_path(len(items)),
        total_packets=sum(item.total_packets for item in items),
        duration=sum(item.duration for item in items),
        hierarchy=root,
        # Another capture may hold A <-> B as B <-> A: its byte counts swap
        # with its ends.
        conversations=merge_undirected([item.conversations for item in items], paired=(("src_bytes", "dst_bytes"),)),
        endpoints=list(endpoints.values()),
        top_protocols=_ranked(_layer_counts(root)),
        port_protocols=_ranked(named),
        ethertype_protocols=_ranked(ethertypes),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
    )
    merge_window(merged, items)
    return merged


_LIKE_DNS = "UDP, like DNS"  # until its answers tell whether it is
NO_DATA = "without data"  # connections tried, refused or only kept open; empty datagrams
_TAGS = frozenset({"802.1Q", "802.1AD"})
_NAMES = {"IP": "IPv4", "cooked linux": "Linux cooked", "Spanning Tree Protocol": "STP"}
_MAX_LAYERS = 64
_MOST_SHAPES = 10_000  # of Wi-Fi frames that are remembered


@lru_cache(maxsize=1024)
def _layer_name(cls: type) -> str:
    name = str(cls().name or cls.__name__)  # type: ignore[attr-defined]
    return "ICMPv6" if name.startswith(("ICMPv6", "MLD")) else _NAMES.get(name, name)


@lru_cache(maxsize=4096)
def _nesting(classes: tuple, carried: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``(tags, path)`` of a packet with these layers: the protocols from the
    link up to the transport of the innermost IP packet, or up to the last one
    where there is no IP. VLAN tags stand beside the frame they tag, not around
    what it carries. ``carried`` is what that IP header says it carries."""
    names = [_layer_name(cls) for cls in classes]
    last = max((i for i, cls in enumerate(classes) if cls is IP or cls is IPv6), default=None)
    if last is not None:
        names = names[:last + 1] + [carried]
    path: list[str] = []
    for name in names:
        if name in _TAGS or (path and path[-1] == name):
            continue
        if path.count(name) == 3:
            break  # a packet that goes round (IP in GRE in IP ...)
        path.append(name)
    return tuple(dict.fromkeys(name for name in names if name in _TAGS)), tuple(path) or ("Undecoded",)


def _type_of(frame) -> int:  # type: ignore[no-untyped-def]
    """The EtherType of what a frame carries, behind its tags."""
    while type(frame.payload) in (Dot1Q, Dot1AD):
        frame = frame.payload
    return int(frame.type or 0)


def _dissected(pkt) -> tuple:  # type: ignore[no-untyped-def]
    """``(tags, path, src, dst, (is_tcp, sport, dport, TCP flags) or None, has
    data)`` of a packet only scapy can read."""
    classes: list[type] = []
    net = transport = None
    layer = pkt
    while len(classes) < _MAX_LAYERS:
        cls = type(layer)
        if cls in (Raw, Padding, NoPayload, IPerror, IPerror6):
            break  # data, or a packet quoted by an ICMP error
        classes.append(cls)
        if cls is IP or cls is IPv6:
            net, transport = layer, None
        elif cls is ARP:
            net = None  # in a tunnel, too, it is what counts
        elif transport is None and net is not None and cls in (TCP, UDP):
            transport = layer
        layer = layer.payload
    inside = innermost(pkt)
    if net is not None and inside.net is not None:
        ports = (type(transport) is TCP, int(transport.sport), int(transport.dport),
                 int(transport.flags) if type(transport) is TCP else 0) if transport is not None else None
        carried = ("TCP" if ports[0] else "UDP") if ports else carried_in(net)
        has_data = ports is None or bool(transport_payload(transport))
        return (*_nesting(tuple(classes), carried), net.src, net.dst, ports, has_data)
    tags, path = _nesting(tuple(classes), "")
    if inside.ether is not None and inside.net is None and inside.ether is not pkt:  # a frame of another protocol in a tunnel
        frame = inside.ether
        return tags, (*filter(None, path), ethertype_name(_type_of(frame))), str(frame.src), str(frame.dst), None, True
    air = next((at for at, cls in enumerate(classes) if Dot11 is not None and issubclass(cls, Dot11)), None)
    if air is not None and classes[-1] is not ARP:
        frame, sealed = pkt.getlayer(classes[air]), False
        if frame.type == 2:
            sealed = bool(int(frame.FCfield) & 0x40)
        name = "EAPOL" if EAPOL in classes else ("Wi-Fi management", "Wi-Fi control", "Wi-Fi data", "Wi-Fi extension")[int(frame.type)]
        return tags, (*(_layer_name(cls) for cls in classes[:air]), name + (", encrypted" if sealed else "")), "", "", None, True
    if classes and classes[-1] is ARP:
        src, _mac, dst, _other = arp_ends(layer if type(layer) is ARP else pkt.getlayer(ARP))
        path = (*(name for name in path if name and name != "ARP"), "ARP")
        # An address that is only asked for may belong to nobody.
        return tags, path, "" if src == "0.0.0.0" else src, "" if pkt.getlayer(ARP).op == 1 else dst, None, True
    if len(classes) == 1 and classes[0] in (CookedLinux, CookedLinuxV2) and pkt.proto >= 0x600:
        return tags, ("CDP" if pkt.proto == 0x2000 else "OSI" if pkt.proto == 0xFEFE else ethertype_name(int(pkt.proto)),), "", "", None, True
    if classes and classes[0] in (Ether, Dot3):
        if classes[0] is Ether and len(classes) == 1 + sum(_layer_name(cls) in _TAGS for cls in classes):
            tagged = [cls for cls in classes if cls is not Ether]
            number = pkt.getlayer(tagged[-1]).type if tagged else pkt.type
            behind = 14 + 4 * len(tagged)
            path = (*path, ethertype_name(int(number)) if number >= 0x600 else length_frame_name(frame_bytes(pkt)[0][behind:]))
        elif classes[0] is Dot3 and path[-1] != (name := length_frame_name(frame_bytes(pkt)[0][14:])):
            path = (*path, name)
        return tags, path, str(pkt.src), str(pkt.dst), None, True
    return tags, path, "", "", None, True


def _in_the_air(pkt: LitePacket, known: dict[tuple, tuple]) -> tuple:
    """:func:`_dissected` of a Wi-Fi record. Those without a packet in them are
    many and alike: ``known`` has what came of each shape."""
    shape = frame_shape(pkt.original, pkt.linktype) if pkt.headers() == (None, None, None) else None
    found = known.get(shape) if shape is not None else None
    if found is None:
        found = _dissected(pkt.materialize())
        if shape is not None and len(known) < _MOST_SHAPES:
            known[shape] = found
    return found


def carried_in(net) -> str:  # type: ignore[no-untyped-def]
    """What an IP header says it carries, "TCP fragments" for parts of it. IPv6
    names it in the last of its extension headers."""
    number = net.proto if type(net) is IP else net.nh
    part = type(net) is IP and bool(net.frag or int(net.flags) & 1)
    layer = net.payload
    # Asked of the header's own fields: scapy looks an attribute up in what the
    # layer carries too, and an ICMPv6 error carries another packet's header.
    while type(net) is IPv6 and any(field.name == "nh" for field in layer.fields_desc):
        part = part or type(layer) is IPv6ExtHdrFragment and bool(layer.offset or layer.m)
        number, layer = layer.nh, layer.payload
    return ip_protocol_name(int(number)) + (" fragments" if part else "")


def _lite_layer_chain(record: LitePacket, whole: bool = True) -> Optional[tuple]:
    """``(classes, l4, l3_offset)`` when scapy provably dissects ``record`` as
    a link layer (Ether and any 802.1Q or 802.1ad tags, a Linux cooked or BSD
    loopback header, or none for raw IP) / IPv4 without options or IPv6
    without extension headers / its only TCP or UDP layer, then nothing but a
    ``Raw`` payload (present iff ``l4[6] > l4[5]``) and ``Padding``:
    ``classes`` are the layer classes up to the transport, ``l4`` is
    ``record.lite_l4()`` and ``l3_offset`` where the IP header starts. None
    when only scapy can tell. With ``whole`` off, what the transport carries
    doesn't matter: DNS, NetBIOS and the like are answered for too.

    The classes come from the lookups the lite parser made to reach the same
    headers, and must land where it found the IP source address."""
    if Ether is None:
        return None
    l4 = record.lite_l4() if whole else record.lite_ports()
    if l4 is None or l4 is UNSUPPORTED or (whole and l4[5] < 0):
        return None
    l3 = record.headers()[1]
    data = record.original
    linktype = record.linktype
    if linktype == 1:
        etype = (data[12] << 8) | data[13]
        cls = _ETHER_NEXT.get(etype) or _ether_next(etype)
        classes = [Ether]
        off = 14
        while cls is Dot1Q or cls is Dot1AD:
            if len(data) < off + 4:
                return None
            classes.append(cls)
            vtype = (data[off + 2] << 8) | data[off + 3]
            key = vtype | (0x10000 if cls is Dot1AD else 0)
            cls = _VLAN_NEXT.get(key) or _vlan_next(cls, vtype, key)
            off += 4
    else:
        link = _LINK_LAYERS.get(linktype)
        if link is None or conf.l2types.num2layer.get(linktype) is not link[0]:
            return None
        classes = [] if link[2] is None else [link[2]]
        off = link[1]
        # The lite parser reads IP/IPv6 only where that class sits.
        kind = l3[0] if type(l3) is tuple else None
        cls = IP if kind == 4 else IPv6 if kind == 6 else None
    if cls is IP:
        if l3 != (4, off + 12):
            return None
    elif cls is IPv6:
        if l3 != (6, off + 8):
            return None
    else:
        return None
    classes.append(cls)
    classes.append(TCP if l4[0] else UDP)
    return classes, l4, off


@memoize_analysis
def analyze_protocols(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> ProtocolSummary:
    summary = ProtocolSummary(path=path)
    if IP is None:
        summary.errors.append("Scapy is not available.")
        return summary

    most = env_int("PCAPPER_MAX_PROTOCOL_FLOWS", 200_000, minimum=1)
    root = summary.hierarchy
    named: Counter[str] = Counter()
    ethertypes: Counter[str] = Counter()
    endpoints: dict[str, Endpoint] = {}
    # A TCP connection by its two sockets (its messages may prove another
    # protocol than its port says, or never come), any other talk by its hosts
    # and name: [src, dst, name, ports, packets, bytes, src bytes, first, last,
    # {node: [node, packets, bytes]}, whether data was sent, the port that was
    # opened, whether that is what the port of a plant protocol is for]
    talks: dict[tuple, list] = {}
    connections = left_out = 0
    known: dict[tuple, tuple] = {}  # Wi-Fi frames by their shape
    moved = moved_ports(path)

    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        summary.total_packets += 1
        size = packet_length(pkt)
        ts = time_of(pkt)
        if ts is not None:
            summary.first_seen = ts if summary.first_seen is None or ts < summary.first_seen else summary.first_seen
            summary.last_seen = ts if summary.last_seen is None or ts > summary.last_seen else summary.last_seen

        chain = _lite_layer_chain(pkt, whole=False) if type(pkt) is LitePacket else None
        if chain is not None:
            classes, l4, _l3 = chain
            tags, layers = _nesting(tuple(classes[:-1]), "TCP" if l4[0] else "UDP")
            src, dst = pkt.lite_endpoints()
            ports = (*l4[:3], int(l4[4]) if l4[0] else 0)
            has_data = bool(pkt.wire_payload()[0])
            data = pkt.original
            frame_type = (data[12] << 8) | data[13] if classes[0] is Ether else None
        else:
            if type(pkt) is LitePacket and pkt.linktype in WLAN_LINKTYPES:
                found = _in_the_air(pkt, known)
            else:
                link = link_name(frame_bytes(pkt)[1])
                pkt = pkt.materialize() if type(pkt) is LitePacket else pkt
                found = _dissected(pkt)
                if link and not found[2] and not found[3]:
                    found = (found[0], (link,), *found[2:])
            tags, layers, src, dst, ports, has_data = found
            frame_type = int(pkt.type) if type(pkt) is Ether else None
        if frame_type is not None and frame_type in ETHERTYPE_PROTOCOLS:
            ethertypes[ETHERTYPE_PROTOCOLS[frame_type]] += 1

        taken = pkt.taken if type(pkt) is LitePacket else pkt.__dict__.get(TAKEN_KEY)
        if taken is not None and taken.tag:
            tags = (*tags, taken.tag)
        root.packets += 1
        root.bytes += size
        node = root.inside(layers[0], 1, size)
        for tag in tags:
            node.inside(tag, 1, size)
        for name in layers[1:]:
            node = node.inside(name, 1, size)
        name = layers[-1]
        if ports is not None:
            is_tcp, sport, dport, flags = ports
            name = port_name(sport if sender_serves(sport, dport) else dport, bool(is_tcp)) or name
            if not is_tcp:
                name = moved.get((False, sport)) or moved.get((False, dport)) or (name if has_data else f"UDP {NO_DATA}")
                if name == "UDP":
                    data, at = (pkt.original, l4[7]) if chain is not None else ((sent[7], 0) if (sent := transport_of(pkt)) else (b"", 0))
                    name = datagram_name(data, at) or seldom_name(sport, dport, False) or (_LIKE_DNS if may_be_dns(data, at) else name)

        if src:
            sender = endpoints.get(src) or endpoints.setdefault(src, Endpoint(src))
            sender.packets_sent += 1
            sender.bytes_sent += size
        if dst:
            receiver = endpoints.get(dst) or endpoints.setdefault(dst, Endpoint(dst))
            receiver.packets_recv += 1
            receiver.bytes_recv += size
        if not (src and dst):
            named[name] += 1
            if src:
                endpoints[src].protocols.add(name)
            continue

        key: tuple = (src, dst, name) if src < dst else (dst, src, name)
        if ports is not None and is_tcp:
            ends = ((src, sport), (dst, dport))
            socket_pair = ends if ends[0] < ends[1] else ends[::-1]
            if socket_pair in talks or connections < most:
                connections += socket_pair not in talks
                key = socket_pair
            else:
                left_out += 1
        talk = talks.get(key)
        if talk is None:
            talk = talks[key] = [src, dst, name, set(), 0, 0, 0, ts, ts, {}, False, 0, fit_of(bool(is_tcp), dport, sport) if ports is not None else None]
        if talk[12] is not None and has_data and not talk[12].fits and (sent := transport_of(pkt)):
            talk[12].see(sent[7], len(sent[7]) + sent[8], src)
        if ports is not None:
            talk[3].update((sport, dport))
        talk[4] += 1
        talk[5] += size
        if src == talk[0]:
            talk[6] += size
        if ts is not None:
            talk[7] = ts if talk[7] is None else min(talk[7], ts)
            talk[8] = ts if talk[8] is None else max(talk[8], ts)
        held = talk[9].get(id(node))
        if held is None:
            held = talk[9][id(node)] = [node, 0, 0]
        held[1] += 1
        held[2] += size
        talk[10] = talk[10] or has_data
        if ports is not None and flags & 0x02:
            talk[11] = sport if flags & 0x10 else dport

    # Asked for after the loop: inside a shared pass, a dependency taken first
    # would move this analysis to a read round of its own.
    proven = confirmed_tcp_endpoints(path, packets=packets, meta=meta)
    called = protocols_within_rpc(path, packets=packets, meta=meta)
    name_servers = name_servers_elsewhere(path, packets=packets, meta=meta)
    together: dict[tuple, Conversation] = {}
    for key, (src, dst, name, ports, count, size, src_bytes, first, last, nodes, has_data, opened, fit) in talks.items():
        within = ""
        another = fit is not None and fit.is_another  # a plant protocol by its port, and not by what it says
        if len(key) == 2:
            if opened:
                name = port_name(opened, True) or seldom_name(0, opened, True) or "TCP"
            if another:
                name = fit.otherwise or "TCP"
            elif name == "TCP":
                name = seldom_name(key[0][1], key[1][1], True) or seldom_name(key[1][1], key[0][1], True) or name
            name = (proven.get(key[0]) or proven.get(key[1]) or moved.get((True, key[0][1])) or moved.get((True, key[1][1]))
                    or name) if has_data else f"TCP {NO_DATA}"
            if within := called.get(key, ""):
                name = within
        elif another:
            name = "UDP"
        elif name == _LIKE_DNS:
            name = "DNS" if any((end, port) in name_servers for end in (src, dst) for port in ports) else "UDP"
        named[name] += count
        for node, node_packets, node_bytes in nodes.values():
            if within:
                node = node.inside("RPC", node_packets, node_bytes)
            if node.name != name:
                node.inside(name, node_packets, node_bytes)
        pair = (src, dst, name) if src < dst else (dst, src, name)
        row = together.get(pair)
        if row is None:
            row = together[pair] = Conversation(src, dst, name, 0, 0, first, last, set())
        elif first is not None and (row.start_ts is None or first < row.start_ts):
            row.start_ts = first
        if last is not None and (row.end_ts is None or last > row.end_ts):
            row.end_ts = last
        row.packets += count
        row.bytes += size
        row.ports |= ports
        if opened:
            row.server_ports.add(opened)
        ahead, back = (src_bytes, size - src_bytes) if src == row.src else (size - src_bytes, src_bytes)
        row.src_bytes += ahead
        row.dst_bytes += back
        endpoints[src].protocols.add(name)
        endpoints[dst].protocols.add(name)

    if left_out:
        summary.errors.append(
            f"{plural(left_out, 'packet')} of TCP connections beyond the first {most:,} are named by their port only "
            "(PCAPPER_MAX_PROTOCOL_FLOWS raises the limit).")
    if summary.first_seen is not None and summary.last_seen is not None:
        summary.duration = summary.last_seen - summary.first_seen
    summary.conversations = list(together.values())
    summary.endpoints = list(endpoints.values())
    summary.top_protocols = _ranked(_layer_counts(root))
    summary.port_protocols = _ranked(named)
    summary.ethertype_protocols = _ranked(ethertypes)
    return summary
