"""Lightweight packets: transport fields read straight from the capture bytes.

scapy dissects every layer of every packet it reads, about 150 µs per packet
on a typical OT capture, and an analyzer that only needs ports, endpoints and
the TCP/UDP payload pays all of it. A :class:`LitePacket` holds the raw record
(bytes, link type, timestamp, pcapng metadata) and answers three questions by
parsing a few header bytes itself:

* the transport record (TCP/UDP, ports, sequence number, flags, payload),
* the endpoints :func:`pcapper.utils.extract_packet_endpoints` reports,
* the EtherType view ``_match_ethertype`` uses for L2 OT protocols.

Every answer is the one scapy would give. Which class scapy builds for a
payload (DNS on udp/53, TLS on tcp/443, Dot3 for an 802.3 length field, a
tunnel that hides an inner TCP header ...) is resolved by scapy's own binding
tables, once per key, and anything the parser does not reproduce exactly --
IP options, IPv6 extension headers, tunnels, ICMP errors, truncated headers,
non-Ethernet link types it does not know, payloads scapy dissects into a
non-``Raw`` layer -- is answered by the real scapy packet instead.

That packet is built on demand (:meth:`LitePacket.materialize`) exactly as
scapy's capture readers build it (same class, bytes, ``time``, ``wirelen``
and pcapng comments/direction/interface/process information), and any
attribute the lite packet does not define is read from it. Code that was
handed a lite packet and uses scapy's API on it therefore still sees scapy's
answers; it only stops being fast.
"""

from __future__ import annotations

import socket
import struct
import threading
from decimal import Decimal
from importlib import import_module
from typing import Any, Optional

from .link_types import TAKEN_KEY, Taken

try:  # pragma: no cover - exercised whenever scapy is installed
    from scapy.config import conf
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment
    from scapy.layers.l2 import ARP, LLC, SNAP, CookedLinux, Dot1AD, Dot1Q, Ether, Loopback, LoopbackOpenBSD
    from scapy.fields import ByteField, MACField
    from scapy.packet import Packet, Raw, bind_layers
    from scapy.utils import EDecimal

    try:
        from scapy.layers.l2 import CookedLinuxV2
    except Exception:  # older scapy
        CookedLinuxV2 = None  # type: ignore[assignment, misc]
    _SCAPY = True
except Exception:  # pragma: no cover - scapy missing
    _SCAPY = False
    conf = None  # type: ignore[assignment]
    Packet = Raw = IP = IPv6 = IPv6ExtHdrFragment = TCP = UDP = ICMP = ARP = Ether = SNAP = None  # type: ignore[assignment, misc]
    Dot1Q = Dot1AD = CookedLinux = CookedLinuxV2 = None  # type: ignore[assignment, misc]
    Loopback = LoopbackOpenBSD = None  # type: ignore[assignment, misc]
    EDecimal = Decimal  # type: ignore[assignment, misc]

__all__ = [
    "LitePacket",
    "UNSUPPORTED",
    "is_lite",
    "lite_available",
    "refresh_bindings",
]


if _SCAPY:
    # A BSD loopback header names IPv6 by the capturing system's AF_INET6:
    # 24 on NetBSD/OpenBSD, 28 on FreeBSD, 30 on macOS, 10 on Linux. scapy
    # knows only the value of the system it runs on, and left the IPv6 half
    # of a macOS loopback capture undecoded.
    for _family in (10, 24, 28, 30):
        bind_layers(Loopback, IPv6, type=_family)
        bind_layers(LoopbackOpenBSD, IPv6, type=_family)

    class Fddi(Packet):
        """FDDI frame (link type 10): frame control and addresses, then LLC.
        scapy has no such layer, so every report said "no TCP traffic"."""

        name = "FDDI"
        fields_desc = [ByteField("fc", 0x50), MACField("dst", None), MACField("src", None)]

    bind_layers(Fddi, LLC)
    if conf.l2types.num2layer.get(10) is None:
        conf.l2types.register(10, Fddi)


class _Unsupported:
    """Sentinel: the lite parser cannot answer exactly; ask scapy."""

    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "UNSUPPORTED"


UNSUPPORTED = _Unsupported()

# Timestamp powers exactly as scapy's PcapReader computes them.
_POW = {"us": Decimal(10) ** Decimal(-6), "ns": Decimal(10) ** Decimal(-9)}

# Serialises on-demand dissection when several threads share one lite packet
# (the shared analysis pass); scapy itself is not re-entrant per packet.
_MATERIALIZE_LOCK = threading.Lock()
# Set by pcap_cache.install_layer_memo(): the key under which a packet keeps
# its layer lookups. A packet built here is shared by every analysis of a
# shared pass and never modified, as one held in memory is.
LAYER_MEMO_KEY: Optional[str] = None
FRAME_KEY = "_pcapper_frame"  # under which a scapy packet that holds a whole datagram keeps its own frame
PIECE_KEY = "_pcapper_piece"  # and one whose datagram another packet holds
NUMBER_KEY = "_pcapper_number"  # under which a scapy packet keeps its number in the capture


def lite_available() -> bool:
    return _SCAPY


def is_lite(pkt: object) -> bool:
    return type(pkt) is LitePacket


WLAN_LINKTYPES = frozenset({105, 119, 127, 163, 192})  # 802.11 bare, and behind a Prism, radiotap, AVS or PPI header
_LINKTYPES = {
    "Ether": 1, "CookedLinux": 113, "CookedLinuxV2": 276, "RadioTap": 127, "Dot11": 105, "Dot11FCS": 105, "PrismHeader": 119,
    "AVSWLANHeader": 163, "PPI": 192, "PPP": 9, "HDLC": 50, "IP": 101, "IPv6": 101, "Loopback": 0, "LoopbackOpenBSD": 108,
}


def bytes_of(pkt: object) -> bytes:
    """What a scapy packet was read from. One that was read from a file and has
    no bytes stays empty: scapy would build a frame for it. One that was built
    by a program has none yet."""
    raw = getattr(pkt, "original", None)
    if isinstance(raw, (bytes, bytearray)) and (raw or getattr(pkt, "wirelen", None) is not None):
        return bytes(raw)
    return bytes(pkt)  # type: ignore[call-overload]


def frame_bytes(pkt: object, whole: bool = False) -> tuple[bytes, int]:
    """A record's own bytes and its link type, of a lite or a scapy packet.
    ``whole``: with the last fragment of a datagram, all of the datagram."""
    if type(pkt) is LitePacket:
        return (pkt.original if whole else pkt.frame), pkt.linktype
    try:
        data = None if whole else (getattr(pkt, "__dict__", None) or {}).get(FRAME_KEY)
        if data is None:
            data = bytes_of(pkt)
    except Exception:  # noqa: BLE001 -- a packet that scapy cannot build has none
        return b"", -1
    return data, _LINKTYPES.get(type(pkt).__name__, 1)


class LitePacket:
    """One capture record, dissected only when somebody needs scapy's view.

    ``original``/``wirelen``/``comments``/``direction``/``process_information``
    /``sniffed_on`` and ``time`` hold what scapy's reader would set on the
    packet it builds from this record.
    """

    __slots__ = (
        "original",
        "wirelen",
        "comments",
        "direction",
        "process_information",
        "sniffed_on",
        "_linktype",
        "_tspec",
        "_time",
        "_hdr",
        "_pkt",
        "_cache",
        "_pcapng",
        "_ep",
        "number",
        "transport",
        "_seconds",
        "_frame",
        "piece",
        "taken",
    )

    def __init__(
        self,
        data: bytes,
        linktype: int,
        tspec: tuple,
        wirelen: int,
        *,
        pcapng: bool = False,
        comments: object = None,
        direction: Optional[int] = None,
        process_information: Optional[dict] = None,
        sniffed_on: Optional[str] = None,
        taken: Optional[Taken] = None,
    ) -> None:
        self.original = data
        self.wirelen = wirelen
        self.comments = comments
        self.direction = direction
        self.process_information = process_information
        self.sniffed_on = sniffed_on
        self._linktype = linktype
        self._tspec = tspec
        self._time = None
        self._hdr = None
        self._pkt = None
        self._cache = None
        self._pcapng = pcapng
        self._ep = None
        self.number: Optional[int] = None  # in the capture, where a filter left others out
        self.transport: object = UNSUPPORTED  # what utils.transport_of() found; two dozen analyses ask
        self._seconds: Optional[float] = None
        self._frame: Optional[bytes] = None
        self.piece = False  # a fragment whose datagram another record stands for (ip_fragments)
        self.taken = taken  # where the file has the frame in another form (link_types)

    @property
    def frame(self) -> bytes:
        """The frame as it was captured. ``original`` differs for the last
        fragment of a datagram, which holds all of it."""
        return self.original if self._frame is None else self._frame

    def hold(self, whole: bytes) -> "LitePacket":
        """From now on this record stands for a whole datagram: the frame with
        all of it instead of its last fragment."""
        self._frame, self.original = self.frame, whole
        self.forget_derived()
        return self

    def become_piece(self) -> "LitePacket":
        """From now on another record stands for this one's datagram."""
        self.piece = True
        self.forget_derived()
        return self

    # -- timestamp ---------------------------------------------------------
    @property
    def time(self):  # type: ignore[no-untyped-def]
        value = self._time
        if value is None:
            spec = self._tspec
            kind = spec[0]
            if kind == "ng":
                value = EDecimal(spec[1]) / spec[2]
            elif kind == "none":  # the file has no time for it (a Simple Packet Block)
                return None
            else:
                value = EDecimal(spec[1] + _POW[kind] * spec[2])
            self._time = value
        return value

    @property
    def seconds(self) -> Optional[float]:
        """:attr:`time` as a float."""
        value = self._seconds
        if value is None and (exact := self.time) is not None:
            value = self._seconds = float(exact)
        return value

    @property
    def linktype(self) -> int:
        return self._linktype

    # -- scapy fallback ----------------------------------------------------
    def materialize(self) -> object:
        """The scapy packet scapy's own reader would have produced."""
        pkt = self._pkt
        if pkt is not None:
            return pkt
        with _MATERIALIZE_LOCK:
            pkt = self._pkt
            if pkt is None:
                pkt = _build_scapy(self)
                memo_key = LAYER_MEMO_KEY
                if memo_key is not None:
                    store = getattr(pkt, "__dict__", None)
                    if store is not None:
                        store[memo_key] = (id(pkt), {})
                self._pkt = pkt
        return pkt

    def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
        # Reached only for names that are not slots/properties above.
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return getattr(self.materialize(), name)

    def __bytes__(self) -> bytes:
        return bytes(self.materialize())  # type: ignore[call-overload]

    def __len__(self) -> int:
        return len(self.materialize())  # type: ignore[arg-type]

    def __getitem__(self, item):  # type: ignore[no-untyped-def]
        return self.materialize()[item]  # type: ignore[index]

    def __contains__(self, item) -> bool:  # type: ignore[no-untyped-def]
        return item in self.materialize()  # type: ignore[operator]

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self.materialize())  # type: ignore[call-overload]

    def __bool__(self) -> bool:
        return True

    def __repr__(self) -> str:
        return repr(self.materialize())

    def __str__(self) -> str:
        return str(self.materialize())

    def forget_derived(self) -> None:
        """Drop what was worked out under scapy's binding tables -- the header
        parse, endpoints, cached answers and the scapy packet -- so asked again
        it is worked out under the current ones, as for a record read now."""
        self._hdr = None
        self._ep = None
        self._cache = None
        self._pkt = None
        self.transport = UNSUPPORTED

    # -- fast answers --------------------------------------------------------
    def headers(self) -> tuple:
        """``(ether, l3, l4)`` offsets parsed once; formatted only on request."""
        hdr = self._hdr
        if hdr is None:
            if _BINDINGS is None:
                refresh_bindings()
            try:
                hdr = _parse(self.original, self._linktype)
            except Exception:  # noqa: BLE001 - any surprise means "ask scapy"
                hdr = _ALL_UNSUPPORTED
            if self.piece and hdr[2] is not UNSUPPORTED:
                hdr = (hdr[0], hdr[1], None)  # ports and data are told once, with the whole datagram
            self._hdr = hdr
        return hdr

    def lite_ports(self):  # type: ignore[no-untyped-def]
        """``(is_tcp, sport, dport, ...)`` / ``None`` (no TCP/UDP) / UNSUPPORTED,
        without building the payload."""
        return self.headers()[2]

    def lite_l4(self):  # type: ignore[no-untyped-def]
        """:meth:`lite_ports` when that layer is the packet's only TCP/UDP
        layer, so ``getlayer(TCP)`` and ``getlayer(UDP)`` both answer from it
        (the one that does not match finds nothing); UNSUPPORTED when an IPv4
        TCP payload scapy dissects further could hide another one."""
        hdr = self.headers()
        l4 = hdr[2]
        if l4 is None or l4 is UNSUPPORTED or l4[5] >= 0 or not l4[0]:
            return l4
        return l4 if _nothing_below(hdr) else UNSUPPORTED

    def lite_app_class(self) -> object:
        """The class scapy builds from the transport payload (``Raw`` for bytes
        it does not know), where :meth:`lite_l4` answers; None or UNSUPPORTED
        where that says so."""
        l4 = self.lite_l4()
        if l4 is None or l4 is UNSUPPORTED:
            return l4
        return _RAW if l4[5] >= 0 else _app_class(l4[0], l4[1], l4[2])

    def lite_transport(self):  # type: ignore[no-untyped-def]
        """``(is_tcp, sport, dport, seq, flags, payload)`` / ``None`` / UNSUPPORTED.

        ``payload`` is the padding-stripped transport payload, or ``None`` when
        scapy would dissect it into a non-``Raw`` layer (ask scapy for it).
        ``seq``/``flags`` are ``None`` for UDP.
        """
        l4 = self.headers()[2]
        if l4 is None or l4 is UNSUPPORTED:
            return l4
        start = l4[5]
        payload = None if start < 0 else self.original[start : l4[6]]
        return (l4[0], l4[1], l4[2], l4[3], l4[4], payload)

    def lite_payload(self) -> Optional[bytes]:
        """Transport payload, or None when only scapy can produce it."""
        l4 = self.headers()[2]
        if l4 is None or l4 is UNSUPPORTED or l4[5] < 0:
            return None
        return self.original[l4[5] : l4[6]]

    def wire_payload(self) -> Optional[tuple]:
        """``(payload, lost)`` of the first transport layer as it was on the
        wire, whatever scapy dissects it into and without the frame's padding;
        ``lost`` bytes of it the snaplen cut off. None: no such layer, or only
        scapy can tell."""
        _ether, l3, l4 = self.headers()
        if l4 is None or l4 is UNSUPPORTED:
            return None
        data, start = self.original, l4[7]
        if l3[0] == 4:
            off = l3[1] - 12
            total = (data[off + 2] << 8) | data[off + 3]
            end = off + total if total >= 20 else len(data)  # 0: segmentation offload
        else:
            off = l3[1] - 8
            total = (data[off + 4] << 8) | data[off + 5]
            end = off + 40 + total if total else len(data)
        if not l4[0]:
            length = (data[start - 4] << 8) | data[start - 3]
            if length >= 8:
                end = min(end, start - 8 + length)
        return data[start:end], max(0, end - max(len(data), start))

    def lite_endpoints(self, include_arp: bool = True):  # type: ignore[no-untyped-def]
        l3 = self.headers()[1]
        if l3 is UNSUPPORTED:
            return UNSUPPORTED
        if l3 is None:
            return (None, None)
        kind = l3[0]
        if kind == 1 and not include_arp:
            return (None, None)
        endpoints = self._ep
        if endpoints is None:
            data, off = self.original, l3[1]
            if kind == 4:
                endpoints = (_inet_ntoa(data[off : off + 4]), _inet_ntoa(data[off + 4 : off + 8]))
            elif kind == 6:
                endpoints = (_ntop6(data[off : off + 16]), _ntop6(data[off + 16 : off + 32]))
            else:  # ARP: psrc, then pdst 10 bytes on (past hwdst)
                endpoints = (_inet_ntoa(data[off : off + 4]), _inet_ntoa(data[off + 10 : off + 14]))
            self._ep = endpoints
        return endpoints

    def may_be_tunnel(self) -> bool:
        """Whether the IP header read is perhaps that of a tunnel, whose content
        only scapy can tell."""
        _ether, l3, l4 = self.headers()
        return l4 is UNSUPPORTED and type(l3) is tuple and (l3[0] != 4 or self.original[l3[1] - 3] not in (1, 6))  # ICMP, TCP

    def frame_inside(self) -> Optional[bytes]:
        """The Ethernet frame that a tunnel carries (:mod:`.tunnels`), None
        without one."""
        if not self.may_be_tunnel():
            return None
        store = self.cache()
        if "_frame_inside" not in store:
            from .tunnels import frame_in

            store["_frame_inside"] = frame_in(self.original, self._linktype)
        return store["_frame_inside"]

    def lite_ether(self, ethertype: int):  # type: ignore[no-untyped-def]
        """``_match_ethertype`` answer: ``(src, dst, payload)`` / ``None`` / UNSUPPORTED."""
        hdr = self.headers()
        ether = hdr[0]
        if ether is None:
            # No outer Ethernet header; getlayer(Ether) would still find one
            # tunnelled further in (GRE/TEB, VXLAN ...) in a cooked or raw-IP
            # capture, so "none" stands only when every layer is accounted for.
            return None if _nothing_below(hdr) else UNSUPPORTED
        if ether is UNSUPPORTED:
            return ether
        final_type, payload_offset = ether
        if final_type is UNSUPPORTED:
            return UNSUPPORTED
        if final_type != ethertype:
            inside = self.frame_inside()
            if inside is None:
                return None
            from .tunnels import payload_of_type

            return payload_of_type(inside, ethertype)
        if payload_offset < 0:
            return UNSUPPORTED
        data = self.original
        return (_mac(data, 6), _mac(data, 0), data[payload_offset:])

    def lite_first_ether(self):  # type: ignore[no-untyped-def]
        """``getlayer(Ether)`` without walking VLAN tags: ``(type, src, dst,
        payload_offset)`` of the first Ethernet layer (``payload_offset`` -1
        when scapy dissects its payload into a non-Raw layer), ``None`` when
        the packet has none, UNSUPPORTED when only scapy can tell."""
        if self._linktype != 1:
            return None if _nothing_below(self.headers()) else UNSUPPORTED
        if _BINDINGS is None:
            refresh_bindings()
        data = self.original
        if len(data) < 14:
            return UNSUPPORTED
        etype = (data[12] << 8) | data[13]
        if etype <= 1500:  # Ether.dispatch_hook -> Dot3
            return UNSUPPORTED
        cls = _ETHER_NEXT.get(etype) or _ether_next(etype)
        return (etype, _mac(data, 6), _mac(data, 0), 14 if cls is _RAW else -1)

    def cache(self) -> dict:
        store = self._cache
        if store is None:
            store = self._cache = {}
        return store


def is_piece(pkt: object) -> bool:
    """Whether it is a fragment of a datagram that another packet stands for."""
    return pkt.piece if type(pkt) is LitePacket else PIECE_KEY in (getattr(pkt, "__dict__", None) or ())


def without_transport(pkt: object) -> object:
    """A scapy packet of a fragment, its content left as bytes: scapy reads a
    first fragment as if it were the message."""
    layer = pkt
    while layer:
        if type(layer) is IPv6ExtHdrFragment or type(layer) is IP and (layer.frag or int(layer.flags) & 1):  # type: ignore[attr-defined]
            content = layer.payload  # type: ignore[attr-defined]
            if type(content) is not Raw:
                data = bytes(getattr(content, "original", b"") or b"")
                layer.remove_payload()  # type: ignore[attr-defined]
                layer.add_payload(Raw(data))  # type: ignore[attr-defined]
            break
        layer = getattr(layer, "payload", None)
    pkt.__dict__[PIECE_KEY] = True
    return pkt


def _build_scapy(lite: LitePacket) -> object:
    data = lite.original
    cls = conf.l2types.num2layer.get(lite._linktype)
    if lite.headers() is TOO_DEEP:  # nor does scapy get to take it apart
        cls = _shallow if cls is Ether else conf.raw_layer
    try:
        if cls is None:
            raise KeyError(lite._linktype)
        pkt = cls(data)
    except KeyboardInterrupt:
        raise
    except Exception:
        if conf.debug_dissector:
            raise
        pkt = conf.raw_layer(data)
    pkt.time = lite.time
    pkt.wirelen = lite.wirelen
    if lite._frame is not None:
        pkt.__dict__[FRAME_KEY] = lite._frame
    if lite.piece:
        without_transport(pkt)
    if lite.number is not None:
        pkt.__dict__[NUMBER_KEY] = lite.number
    if lite.taken is not None:
        pkt.__dict__[TAKEN_KEY] = lite.taken
    if lite._pcapng:
        pkt.comments = lite.comments
        pkt.direction = lite.direction
        info = lite.process_information
        pkt.process_information = info.copy() if isinstance(info, dict) else info
        if lite.sniffed_on is not None:
            pkt.sniffed_on = lite.sniffed_on
    return pkt


def _shallow(data: bytes) -> object:
    """An Ethernet frame whose content stays bytes."""
    return Ether(data[:14]) / Raw(data[14:])


def _mac(data: bytes, offset: int) -> str:
    return ":".join("%02x" % b for b in data[offset : offset + 6])


# ---------------------------------------------------------------------------
# Binding resolution: which class does scapy build next?  Asked of scapy's
# own guess_payload_class on a template instance, memoised per integer key
# and dropped whenever scapy's binding tables change (refresh_bindings).
# ---------------------------------------------------------------------------

_ALL_UNSUPPORTED = (UNSUPPORTED, UNSUPPORTED, UNSUPPORTED)
_L3L4_UNSUPPORTED = (UNSUPPORTED, UNSUPPORTED)
_VLAN_TYPES = frozenset((0x8100, 0x88A8, 0x9100))  # industrial_helpers._VLAN_ETHERTYPES
_TERMINAL: dict[object, bool] = {}
_ETHER_NEXT: dict[int, object] = {}
_VLAN_NEXT: dict[int, object] = {}
_IP_NEXT: dict[int, object] = {}
_SLL_NEXT: dict[int, object] = {}
_LOOP_NEXT: dict[tuple, object] = {}
_SNAP_NEXT: dict[int, object] = {}
_APP_NEXT: dict[tuple, object] = {}
_MEMOS = (_TERMINAL, _ETHER_NEXT, _VLAN_NEXT, _IP_NEXT, _SLL_NEXT, _LOOP_NEXT, _SNAP_NEXT, _APP_NEXT)
_DYNAMIC_HOOKS = (
    "guess_payload_class",
    "default_payload_class",
    "dispatch_hook",
    "do_dissect_payload",
    "dissect",
)


# Wrappers that scapy opens only with these modules loaded: the labels of a
# provider's network, traffic that a switch mirrors to a sensor, and overlay
# networks. Those that scapy doesn't know, or only by a port that a client may
# have been given, come from .tunnel_layers.
for _wrapper in ("scapy.contrib.mpls", "scapy.contrib.erspan", "scapy.contrib.geneve", "scapy.contrib.etherip", "pcapper.tunnel_layers"):
    try:
        import_module(_wrapper)
    except Exception:  # noqa: BLE001 - an older scapy
        pass

# Layers that choose what follows them by its bytes, and never an IP packet:
# SMB, LDAP and DCE/RPC messages (checked against scapy on 800,000 packets),
# and EtherCAT's datagrams.
_CLOSED_MODULES = frozenset(("scapy.layers.smb", "scapy.layers.ldap", "scapy.layers.dcerpc", "scapy.contrib.ethercat"))


def _dynamic(cls: object) -> bool:
    """A class whose next layer (or own class) depends on the bytes."""
    for hook in _DYNAMIC_HOOKS:
        for base in cls.__mro__:  # type: ignore[attr-defined]
            if hook in base.__dict__:
                if base is not Packet:
                    return True
                break
    return False


def _transport_classes() -> frozenset:
    names = [IP, IPv6, TCP, UDP, ARP, Ether, Dot1Q, Dot1AD, CookedLinux]
    if CookedLinuxV2 is not None:
        names.append(CookedLinuxV2)
    return frozenset(names)


def _terminal(cls: object, _seen: Optional[set] = None) -> bool:
    """True when nothing scapy can build below ``cls`` is an exact IP, IPv6,
    TCP, UDP, ARP or Ethernet layer (so the outer answers stand)."""
    cached = _TERMINAL.get(cls)
    if cached is not None:
        return cached
    seen = _seen if _seen is not None else set()
    if cls in seen:
        return True
    seen.add(cls)
    result = True
    if cls is Raw or cls is conf.raw_layer or cls is conf.padding_layer:
        result = True
    elif cls not in _TRANSPORT_SET and cls.__module__ in _CLOSED_MODULES:
        result = True
    elif cls in _TRANSPORT_SET or _dynamic(cls):
        result = False
    else:
        for alias in getattr(cls, "aliastypes", ()) or ():
            for _fields, child in getattr(alias, "payload_guess", ()) or ():
                if not _terminal(child, seen):
                    result = False
                    break
            if not result:
                break
    if _seen is None:
        _TERMINAL[cls] = result
    return result


def _port_index(cls: object) -> Optional[frozenset]:
    """Ports named by ``cls``'s bindings, or None when a binding keys on
    anything else (then every pair is resolved through scapy)."""
    ports: set[int] = set()
    for alias in cls.aliastypes:  # type: ignore[attr-defined]
        for fields, _child in alias.payload_guess:
            if not fields or set(fields) - {"sport", "dport"}:
                return None
            ports.update(int(v) for v in fields.values())
    return frozenset(ports)


if _SCAPY:
    _TRANSPORT_SET = _transport_classes()
    _RAW = conf.raw_layer
    _ICMP_ERRORS = frozenset((3, 4, 5, 11, 12))
else:  # pragma: no cover
    _TRANSPORT_SET = frozenset()
    _RAW = None
    _ICMP_ERRORS = frozenset()
_TCP_PORTS: Optional[frozenset] = None
_UDP_PORTS: Optional[frozenset] = None
_IPV6_DIRECT = False  # IPv6 next-header 6/17 always builds TCP/UDP
_BINDINGS: Optional[tuple] = None


def _binding_signature() -> tuple:
    classes = (
        Packet, Ether, Dot1Q, Dot1AD, SNAP, IP, IPv6, TCP, UDP, ARP,
        CookedLinux, CookedLinuxV2, Loopback, LoopbackOpenBSD,
    )
    sizes = tuple(len(getattr(cls, "payload_guess", ()) or ()) for cls in classes if cls is not None)
    return sizes + (len(conf.layers),)


def refresh_bindings() -> None:
    """Re-read scapy's binding tables when they changed (a layer module such
    as TLS bound itself after this module was imported). Called before each
    pass; every memoised answer is dropped with the old tables."""
    global _TCP_PORTS, _UDP_PORTS, _IPV6_DIRECT, _BINDINGS
    if not _SCAPY:
        return
    signature = _binding_signature()
    if signature == _BINDINGS:
        return
    for memo in _MEMOS:
        memo.clear()
    _TCP_PORTS = None if _dynamic(TCP) else _port_index(TCP)
    _UDP_PORTS = None if _dynamic(UDP) else _port_index(UDP)
    probe = b"\x00" * 48
    _IPV6_DIRECT = (
        IPv6(nh=6).guess_payload_class(probe) is TCP
        and IPv6(nh=17).guess_payload_class(probe) is UDP
    )
    _BINDINGS = signature


def _ether_next(etype: int) -> object:
    cls = _ETHER_NEXT[etype] = Ether(type=etype).guess_payload_class(b"")
    return cls


def _vlan_next(owner: object, vtype: int, key: int) -> object:
    cls = _VLAN_NEXT[key] = owner(type=vtype).guess_payload_class(b"")  # type: ignore[operator]
    return cls


def _ip_next(proto: int, frag: int, key: int) -> object:
    cls = _IP_NEXT[key] = IP(proto=proto, frag=frag).guess_payload_class(b"")
    return cls


def _sll_next(owner: object, proto: int, key: int) -> object:
    cls = _SLL_NEXT[key] = owner(proto=proto).guess_payload_class(b"")  # type: ignore[operator]
    return cls


def _loopback_next(linktype: int, data: bytes) -> object:
    """The layer scapy builds after a BSD loopback header (linktype 0 or
    108), its family decoded by scapy's own field (on Linux only the first of
    the four bytes counts, and only Linux's AF_INET6 value names IPv6)."""
    owner = conf.l2types.num2layer.get(linktype)
    if owner is None or _dynamic(owner):
        return UNSUPPORTED
    field = owner.fields_desc[0]
    family = field.m2i(None, field.struct.unpack_from(data, 0)[0])
    key = (linktype, family)
    cls = _LOOP_NEXT.get(key)
    if cls is None:
        cls = _LOOP_NEXT[key] = owner(**{field.name: family}).guess_payload_class(b"")
    return cls


def _app_class(is_tcp: bool, sport: int, dport: int) -> object:
    ports = _TCP_PORTS if is_tcp else _UDP_PORTS
    if ports is not None:
        # Only ports some binding names can matter: every other port
        # collapses to -1 (matches nothing), which keeps the memo bounded by
        # the bound ports instead of growing with every ephemeral port.
        sport = sport if sport in ports else -1
        dport = dport if dport in ports else -1
        if sport == -1 and dport == -1:
            return _RAW
    key = (is_tcp, sport, dport)
    cls = _APP_NEXT.get(key)
    if cls is None:
        owner = TCP if is_tcp else UDP
        cls = _APP_NEXT[key] = owner(sport=sport, dport=dport).guess_payload_class(b"")  # type: ignore[misc]
    return cls


def _nothing_below(hdr: tuple) -> bool:
    """True when no exact IP/IPv6/TCP/UDP/ARP/Ethernet layer can sit below
    the headers parsed into ``hdr`` (its ``(ether, l3, l4)``)."""
    l3, l4 = hdr[1], hdr[2]
    if l3 is UNSUPPORTED or l4 is UNSUPPORTED:
        return False
    if l4 is None or l4[5] >= 0:
        return True
    # A non-Raw payload layer: UDP and IPv6-TCP ones were checked terminal
    # while parsing; an IPv4-TCP one is checked here.
    return _terminal(_app_class(l4[0], l4[1], l4[2]))


_TCP_UNPACK = struct.Struct("!HHI4xBB").unpack_from
_UDP_UNPACK = struct.Struct("!HHH").unpack_from
_inet_ntoa = socket.inet_ntoa


def _ntop6(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


# Headers of tags, labels and tunnels in front of the packet that counts. Real
# frames have up to four or so; one that is made of nothing else had scapy copy
# the rest of it for each of them, 60,000 labels in one frame.
MOST_NESTED = 8
TOO_DEEP: tuple = ((0, -1), None, None)  # what the headers of such a frame are taken for
_CARRIES = {4: 0x0800, 41: 0x86DD, 47: 0x880B, 137: 0x8847}  # IP's protocols for a packet inside: the last two are GRE and MPLS
_BY_VERSION = {4: 0x0800, 6: 0x86DD}


def _too_deep(data: bytes, kind: int, at: int) -> bool:
    """Whether more than MOST_NESTED headers follow each other; ``kind`` is the
    EtherType of the one at ``at``."""
    n, levels = len(data), 0
    while levels <= MOST_NESTED:
        if at + 4 > n:
            return False
        if kind in _VLAN_TYPES or kind == 0x88A8:
            kind, at = data[at + 2] << 8 | data[at + 3], at + 4
        elif kind in (0x8847, 0x8848):
            at += 4
            if data[at - 2] & 1:  # the last label: a version tells what follows
                kind = _BY_VERSION.get(data[at] >> 4, 0) if at < n else 0
        elif kind == 0x8864:  # PPPoE
            kind, at = {0x0021: 0x0800, 0x0057: 0x86DD}.get(int.from_bytes(data[at + 6 : at + 8], "big"), 0), at + 8
        elif kind == 0x6558:  # a frame in GRE
            kind, at = int.from_bytes(data[at + 12 : at + 14], "big"), at + 14
        elif kind == 0x880B:  # GRE itself
            flags = data[at]
            kind, at = data[at + 2] << 8 | data[at + 3], at + 4 + 4 * (bool(flags & 0xC0) + bool(flags & 0x20) + bool(flags & 0x10))
        elif kind == 0x0800 and at + 20 <= n:
            kind, at = _CARRIES.get(data[at + 9], 0), at + max(20, (data[at] & 15) * 4)
        elif kind == 0x86DD and at + 40 <= n:
            carried, at = data[at + 6], at + 40
            while carried in (0, 43, 60) and at + 8 <= n and levels <= MOST_NESTED:
                carried, at, levels = data[at], at + 8 + 8 * data[at + 1], levels + 1
            kind = _CARRIES.get(carried, 0)
        else:
            return False
        levels += 1
    return True


def _parse(data: bytes, linktype: int) -> tuple:
    headers = _read_headers(data, linktype)
    if headers[1] is UNSUPPORTED or headers[2] is UNSUPPORTED:
        if linktype == 1 and len(data) > 14:
            deep = _too_deep(data, data[12] << 8 | data[13], 14)
        else:
            deep = linktype in _RAW_IP and len(data) > 20 and _too_deep(data, _BY_VERSION.get(data[0] >> 4, 0), 0)
        if deep:
            return TOO_DEEP
    return headers


_RAW_IP = frozenset({12, 101, 228, 229})


def _read_headers(data: bytes, linktype: int) -> tuple:
    """``(ether, l3, l4)`` for one record.

    * ether: None (no Ethernet layer) / UNSUPPORTED / ``(type, payload_off)``,
      the EtherType ``_match_ethertype`` ends on and where its payload starts
      (-1: only scapy can tell)
    * l3: None (no IP/IPv6/ARP layer) / UNSUPPORTED / ``(4|6|1, offset)``,
      IPv4/IPv6/ARP and where the source address sits
    * l4: None (no TCP/UDP) / UNSUPPORTED /
      ``(is_tcp, sport, dport, seq, flags, payload_start, payload_end, body)``,
      ``payload_start`` -1 when scapy dissects the payload into a non-Raw
      layer; ``body`` is where the payload starts in the record either way
    """
    n = len(data)
    ether: object = None
    if linktype == 1:
        if n < 14:
            return _ALL_UNSUPPORTED
        etype = (data[12] << 8) | data[13]
        if etype <= 1500:  # Ether.dispatch_hook -> Dot3 (802.3 length field)
            return _ALL_UNSUPPORTED
        cls = _ETHER_NEXT.get(etype) or _ether_next(etype)
        off = 14
        depth = 0
        while cls is Dot1Q or cls is Dot1AD:
            if n < off + 4 or depth > 8:
                return _ALL_UNSUPPORTED
            vtype = (data[off + 2] << 8) | data[off + 3]
            if vtype <= 1500:  # Dot1Q length field -> LLC + padding split
                return _ALL_UNSUPPORTED
            key = vtype | (0x10000 if cls is Dot1AD else 0)
            cls = _VLAN_NEXT.get(key) or _vlan_next(cls, vtype, key)
            etype = vtype
            off += 4
            depth += 1
        # _match_ethertype walks VLAN tags by their ``type`` field; a VLAN
        # EtherType scapy left as Raw (0x9100) ends that walk at type 0.
        if etype in _VLAN_TYPES:
            ether = (0 if cls is _RAW else UNSUPPORTED, -1)
        else:
            ether = (etype, off)
    elif linktype == 113:  # Linux cooked capture
        if n < 16:
            return _ALL_UNSUPPORTED
        proto = (data[14] << 8) | data[15]
        cls = _SLL_NEXT.get(proto) or _sll_next(CookedLinux, proto, proto)
        off = 16
    elif linktype == 276 and CookedLinuxV2 is not None:
        if n < 20:
            return _ALL_UNSUPPORTED
        proto = (data[0] << 8) | data[1]
        key = proto | 0x10000
        cls = _SLL_NEXT.get(key) or _sll_next(CookedLinuxV2, proto, key)
        off = 20
    elif linktype == 12 or linktype == 101:  # IPv46: version nibble picks
        if not n:
            return _ALL_UNSUPPORTED
        version = data[0] >> 4
        if version == 4:
            cls = IP
        elif version == 6:
            cls = IPv6
        else:
            return _ALL_UNSUPPORTED
        off = 0
    elif linktype == 0 or linktype == 108:  # BSD loopback: 4-byte address family
        if n < 4 or Loopback is None:
            return _ALL_UNSUPPORTED
        cls = _loopback_next(linktype, data)
        if cls is UNSUPPORTED:
            return _ALL_UNSUPPORTED
        off = 4
    elif linktype == 228:
        cls, off = IP, 0
    elif linktype == 229:
        cls, off = IPv6, 0
    elif linktype in WLAN_LINKTYPES:
        off, n = _wlan_packet(data, linktype)
        if off <= 0:
            return _ALL_UNSUPPORTED if off else (None, None, None)
        code = (data[off - 2] << 8) | data[off - 1]
        cls = _SNAP_NEXT.get(code)
        if cls is None:
            cls = _SNAP_NEXT[code] = SNAP(OUI=0, code=code).guess_payload_class(b"")
    else:
        return _ALL_UNSUPPORTED

    if cls is IP:
        l3, l4 = _parse_ipv4(data, off, n)
    elif cls is IPv6:
        l3, l4 = _parse_ipv6(data, off, n)
    elif cls is ARP:
        l3, l4 = _parse_arp(data, off, n), None
    elif cls is _RAW or _terminal(cls):
        l3, l4 = None, None
    else:
        l3, l4 = UNSUPPORTED, UNSUPPORTED
    return (ether, l3, l4)


_wlan_start: Any = None  # wlan._frame_start, which that module gives when it can


def _wlan_packet(data: bytes, linktype: int) -> tuple[int, int]:
    """Where the packet in a Wi-Fi frame starts, behind its LLC and SNAP
    headers, and where the frame ends. 0: there is none to see, in most of
    them: beacons, acknowledgements, encrypted data. -1: only scapy can tell."""
    global _wlan_start
    if _wlan_start is None:
        from .wlan import _frame_start as _wlan_start  # noqa: PLW0127 - it imports this module
    start = _wlan_start(data, linktype)
    at, n = start.at, start.end
    if at < 0 or at + 2 > n or data[at] & 3:
        return -1, n
    kind, flags = data[at], data[at + 1]
    if kind >> 2 & 3 != 2 or kind & 0x40 or flags & 0x40:
        return 0, n
    body = at + (30 if flags & 3 == 3 else 24)
    if kind & 0x80:  # quality of service
        if start.padded:
            return -1, n
        body += 2 + (4 if flags & 0x80 else 0)
    # Anything else in clear: several packets in one frame, a mesh, no SNAP.
    return (body + 8 if body + 8 <= n and data[body : body + 6] == b"\xaa\xaa\x03\0\0\0" else -1), n


def _parse_ipv4(data: bytes, off: int, n: int) -> tuple:
    if n < off + 20 or data[off] != 0x45:  # IPv4 without options, else scapy
        return _L3L4_UNSUPPORTED
    total = (data[off + 2] << 8) | data[off + 3]
    frag = ((data[off + 6] << 8) | data[off + 7]) & 0x1FFF
    proto = data[off + 9]
    l3 = (4, off + 12)
    start = off + 20
    # IP.extract_padding: payload is total length minus header, unless negative
    end = n if total < 20 else (off + total if off + total < n else n)
    key = proto | (frag << 8)
    nxt = _IP_NEXT.get(key) or _ip_next(proto, frag, key)
    if nxt is TCP:
        return (l3, _parse_tcp(data, start, end, False))
    if nxt is UDP:
        return (l3, _parse_udp(data, start, end))
    if nxt is ICMP:
        if start < end and data[start] in _ICMP_ERRORS:
            return (l3, UNSUPPORTED)  # quotes an inner IP header
        return (l3, None)
    if nxt is _RAW or _terminal(nxt):
        return (l3, None)
    return (l3, UNSUPPORTED)


_EXTENSIONS = frozenset({0, 43, 44, 51, 60})


def _behind_extensions(data: bytes, number: int, at: int, end: int) -> tuple[int, int]:
    """(protocol, where it starts) behind IPv6's extension headers; that of a
    fragment stays, unless the packet is whole."""
    while number in _EXTENSIONS and at + 8 <= end:
        if number == 44 and (data[at + 2] or data[at + 3] & 0xF9):
            break
        number, at = data[at], at + 8 + (0 if number == 44 else (4 if number == 51 else 8) * data[at + 1])
    return number, at


def _parse_ipv6(data: bytes, off: int, n: int) -> tuple:
    if n < off + 40 or data[off] >> 4 != 6 or not _IPV6_DIRECT:
        return _L3L4_UNSUPPORTED
    plen = (data[off + 4] << 8) | data[off + 5]
    nh = data[off + 6]
    if plen == 0 and nh == 0:  # jumbogram
        return _L3L4_UNSUPPORTED
    start = off + 40
    end = start + plen if start + plen < n else n
    if nh in _EXTENSIONS:  # however many there are: 8 bytes at least are done with each
        transport, at = _behind_extensions(data, nh, start, end)
        if transport == 6 or transport == 17:
            nh, start = transport, at
    # extract_packet_endpoints looks for an IPv4 layer first: the IPv6
    # endpoints stand only when nothing below can be an IPv4 header.
    if nh == 6:
        l4 = _parse_tcp(data, start, end, True)
        if l4 is UNSUPPORTED:
            return _L3L4_UNSUPPORTED
    elif nh == 17:
        l4 = _parse_udp(data, start, end)
        if l4 is UNSUPPORTED:
            return _L3L4_UNSUPPORTED
    elif nh == 58:
        if start < end and (data[start] < 128 or data[start] == 137):
            return _L3L4_UNSUPPORTED  # ICMPv6 errors/redirects quote packets
        l4 = None
    elif nh == 59:
        l4 = None
    else:
        return _L3L4_UNSUPPORTED
    return ((6, off + 8), l4)


def _ao_breaks_scapy(data: bytes, pos: int, end: int) -> bool:
    """True when scapy's TCP option parser raises on the options
    ``data[pos:end]``: a TCP-AO option (kind 29) whose value is one byte long
    (announced length 3, or cut short by the end of the options) makes
    ``TCPAOValue`` fail, and scapy then keeps the whole TCP segment as a Raw
    payload of the IP layer -- the packet has no TCP layer at all. Walks the
    options exactly as ``TCPOptionsField.m2i`` does; no other option can
    raise there (the others are unpacked only when their size matches)."""
    while pos < end:
        kind = data[pos]
        if kind == 0:  # EOL
            return False
        if kind == 1:  # NOP
            pos += 1
            continue
        olen = data[pos + 1] if pos + 1 < end else 0
        if olen < 2:
            olen = 2
        if kind == 29 and min(pos + olen, end) - (pos + 2) == 1:
            return True
        pos += olen
    return False


def _parse_tcp(data: bytes, start: int, end: int, need_terminal: bool) -> object:
    """``need_terminal``: the caller's endpoints (IPv6) are only right when no
    IPv4 header can be dissected out of the payload."""
    if end - start < 20:
        return UNSUPPORTED
    sport, dport, seq, offbyte, flagbyte = _TCP_UNPACK(data, start)
    doff = offbyte >> 4
    if doff < 5:
        return UNSUPPORTED
    body = start + doff * 4
    if body > end:
        return UNSUPPORTED
    if body > start + 20 and data.find(b"\x1d", start + 20, body) >= 0 and _ao_breaks_scapy(data, start + 20, body):
        return UNSUPPORTED  # scapy keeps this segment as Raw: no TCP layer
    ports = _TCP_PORTS
    if ports is not None and sport not in ports and dport not in ports:
        app = _RAW
    else:
        app = _app_class(True, sport, dport)
    if app is _RAW:
        pstart, pend = body, end
    elif need_terminal and not _terminal(app):
        return UNSUPPORTED
    else:
        pstart = pend = -1
    return (True, sport, dport, seq, ((offbyte & 1) << 8) | flagbyte, pstart, pend, body)


def _parse_udp(data: bytes, start: int, end: int) -> object:
    if end - start < 8:
        return UNSUPPORTED
    sport, dport, length = _UDP_UNPACK(data, start)
    ports = _UDP_PORTS
    if ports is not None and sport not in ports and dport not in ports:
        app = _RAW
    else:
        app = _app_class(False, sport, dport)
    if app is _RAW:
        # UDP.extract_padding: s[:len - 8], with Python slice semantics
        pstart = start + 8
        avail = end - pstart
        keep = length - 8
        if keep >= 0:
            size = keep if keep < avail else avail
        else:
            size = avail + keep if avail + keep > 0 else 0
        return (False, sport, dport, None, None, pstart, pstart + size, pstart)
    if _terminal(app):
        return (False, sport, dport, None, None, -1, -1, start + 8)
    return UNSUPPORTED  # a tunnel (VXLAN, L2TP ...) may hide a TCP header


def _parse_arp(data: bytes, off: int, n: int) -> object:
    if n < off + 28:
        return UNSUPPORTED
    if data[off + 2] != 0x08 or data[off + 3] != 0x00 or data[off + 4] != 6 or data[off + 5] != 4:
        return UNSUPPORTED
    return (1, off + 14)
