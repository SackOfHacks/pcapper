"""IP datagrams that a network cut into fragments, whole again.

Only the first fragment has the ports, and none has the whole message: a DNS
answer or a Kerberos ticket above the MTU, a tunnel's packets, and whatever
somebody cut up to get past a sensor. As in tshark, the fragment that completes
a datagram stands for all of it and the others for nothing but their own size.
Records keep their order, number, time and size, and the frame as it was
captured (``LitePacket.frame``). A mirrored network has its fragments inside a
tunnel (VXLAN, ERSPAN, GRE), so they are looked for there, too.

The records between a first fragment and the completing one are held back, so
that the first isn't read as a message that ends early; at most ``_AHEAD`` of
them, so a fragment that never gets its rest is read as what it is.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from operator import attrgetter
from typing import Any, Callable, Iterable, Iterator, NamedTuple, Optional

from .lite import FRAME_KEY, WLAN_LINKTYPES, LitePacket, bytes_of, frame_bytes, without_transport
from .tunnels import BEGINS, CARRIED, WRAPS, ip_headers

_AHEAD = 256  # records held back behind a first fragment
_OPEN = 1024  # datagrams under way
_HELD_BYTES = 16 << 20  # that they hold together
_SECONDS = 60.0  # after which a sender may use the number again (RFC 791, RFC 8200)
_TRIES = 4  # at a datagram whose pieces overlap and leave a gap
_LARGEST = 65535

# ---- where a fragment is

_SNAP = b"\xaa\xaa\x03\x00\x00"  # in front of a packet in a Wi-Fi frame that isn't encrypted
_OPENED = frozenset({b"\x81\x00", b"\x88\xa8", b"\x91\x00", b"\x92\x00", b"\x93\x00", b"\x88\x47", b"\x88\x48", b"\x88\x64"})  # tags, MPLS, PPPoE
_V4, _V6 = b"\x08\x00", b"\x86\xdd"
_TCP, _UDP, _GRE, _FRAGMENT, _ICMPV6 = 6, 17, 47, 44, 58


class Fragment(NamedTuple):
    key: tuple
    offset: int
    last: bool
    at: int  # where its IP header starts
    header: bytes  # of the whole datagram, its length left open
    body: bytes
    size: int  # of the IP packet that it is
    lengths: tuple[int, ...]  # where headers in front of it say how much follows them


def _is_whole(data: bytes, linktype: int) -> bool:
    """Whether a look at a few bytes shows that a frame carries no fragment, as
    nearly all of them do."""
    if linktype in WLAN_LINKTYPES:
        return _SNAP not in data
    begins = BEGINS.get(linktype)
    if begins is None:
        return False
    named, at = begins
    kind = data[named : named + 2] if named >= 0 else b""
    if len(data) > at + 23 and data[at] == 0x45 and (named < 0 or kind == _V4):
        if data[at + 6] & 0x3F or data[at + 7]:
            return False
        number = data[at + 9]
        return number == _TCP or (data[at + 22 : at + 24] not in WRAPS if number == _UDP else number != _GRE and number not in CARRIED)
    if len(data) > at + 43 and data[at] >> 4 == 6 and (named < 0 or kind == _V6):
        number = data[at + 6]
        return number in (_TCP, _ICMPV6) or number == _UDP and data[at + 42 : at + 44] not in WRAPS
    return named >= 0 and kind not in _OPENED and kind != _V4 and kind != _V6


def fragment_of(data: bytes, linktype: int) -> Optional[Fragment]:
    """The fragment that a frame carries, None for a whole packet and for a
    fragment that the snaplen cut short."""
    for header in ip_headers(data, linktype):
        if header.is_part:
            return (_ipv4 if header.version == 4 else _ipv6)(data, header.at, header.lengths)
    return None


def _ipv4(data: bytes, at: int, lengths: tuple[int, ...]) -> Optional[Fragment]:
    word, size, total = data[at + 6] << 8 | data[at + 7], (data[at] & 15) * 4, data[at + 2] << 8 | data[at + 3]
    if size < 20 or total <= size or at + total > len(data):
        return None
    return Fragment((data[at + 12 : at + 20], data[at + 9], data[at + 4 : at + 6]), (word & 0x1FFF) * 8, not word & 0x2000, at,
                    data[at : at + size], data[at + size : at + total], total, lengths)


def _ipv6(data: bytes, at: int, lengths: tuple[int, ...]) -> Optional[Fragment]:
    named, begin, end = at + 6, at + 40, at + 40 + (data[at + 4] << 8 | data[at + 5])
    while data[named] != _FRAGMENT:
        named, begin = begin, begin + 8 + 8 * data[begin + 1]
    word = data[begin + 2] << 8 | data[begin + 3]
    if not begin + 8 < end <= len(data):
        return None
    header = data[at:named] + data[begin : begin + 1] + data[named + 1 : begin]
    # Whose pieces belong together the addresses and the number say, and what they hold the first of them (RFC 8200, 4.5).
    return Fragment((data[at + 8 : at + 40], data[begin + 4 : begin + 8]), word & 0xFFF8, not word & 1, at, header, data[begin + 8 : end],
                    end - at, lengths)


# ---- a datagram of them


def _with_length(header: bytes, body: bytes) -> bytes:
    """An IP packet that is no fragment, of a fragment's header and the whole body."""
    if header[0] >> 4 == 6:
        return header[:4] + (len(header) - 40 + len(body)).to_bytes(2, "big") + header[6:] + body
    head = bytearray(header)
    head[2:4] = (len(header) + len(body)).to_bytes(2, "big")
    head[6:8] = bytes((head[6] & 0x40, 0))
    head[10:12] = b"\0\0"
    total = sum(head[i] << 8 | head[i + 1] for i in range(0, len(head), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    head[10:12] = (~total & 0xFFFF).to_bytes(2, "big")
    return bytes(head) + body


def _whole_frame(data: bytes, piece: Fragment, header: bytes, body: bytes) -> Optional[bytes]:
    """The frame of a fragment with the whole datagram in it, None when that is
    longer than any can be."""
    if len(header) + len(body) > _LARGEST:
        return None
    whole = _with_length(header, body)
    front = bytearray(data[: piece.at])
    for place in piece.lengths:
        said = front[place] << 8 | front[place + 1]
        if said:  # 0: left to the network card
            if said + len(whole) - piece.size > _LARGEST:
                return None
            front[place : place + 2] = (said + len(whole) - piece.size).to_bytes(2, "big")
    return bytes(front) + whole


class _Datagram:
    __slots__ = ("bodies", "header", "size", "held", "waiting", "since", "tries")

    def __init__(self, since: Optional[float]) -> None:
        self.bodies: dict[int, bytes] = {}
        self.header = b""  # the first fragment's
        self.size = -1  # known with the last one
        self.held = 0
        self.waiting: list[list] = []  # its fragments that nobody has seen yet
        self.since = since
        self.tries = 0

    def add(self, piece: Fragment) -> int:
        """Bytes that are new; where two disagree the first stands."""
        if piece.last and self.size < 0:
            self.size = piece.offset + len(piece.body)
        if not piece.offset and not self.header:
            self.header = piece.header
        if piece.offset in self.bodies:
            return 0
        self.bodies[piece.offset] = piece.body
        self.held += len(piece.body)
        return len(piece.body)

    def whole(self) -> Optional[bytes]:
        if self.size < 0 or not self.header or self.held < self.size:
            return None
        self.tries += 1
        parts, at = [], 0
        for offset in sorted(self.bodies):
            if offset > at:
                return None
            part = self.bodies[offset][at - offset :]
            parts.append(part)
            at += len(part)
        return b"".join(parts)[: self.size] if at >= self.size else None

    @property
    def hopeless(self) -> bool:
        return self.tries >= _TRIES or self.size > _LARGEST or self.held > 2 * _LARGEST


class Joiner:
    """Hands records on in their order: ``read`` gives one's bytes and link
    type, ``time_of`` when it was captured. The one that completes a datagram
    goes on as ``whole`` makes it, given the frame with all of the datagram; the
    others of that datagram as ``piece`` makes them."""

    def __init__(self, read: Callable[[Any], tuple], whole: Callable[[Any, bytes], Any], piece: Callable[[Any], Any],
                 time_of: Callable[[Any], Optional[float]]) -> None:
        self._read, self._whole, self._piece, self._time_of = read, whole, piece, time_of
        self._held: deque[list] = deque()  # [record, its datagram while that is under way]
        self._open: OrderedDict[tuple, _Datagram] = OrderedDict()
        self._bytes = 0

    @property
    def busy(self) -> bool:
        """Whether records read already are still to come or to be completed."""
        return bool(self._held or self._open)

    def join(self, records: Iterable[Any]) -> Iterator[Any]:
        held, read = self._held, self._read
        for record in records:
            data, linktype = read(record)
            # Asked of every packet, so what nearly all of them are comes first: TCP in IPv4 on Ethernet, whole.
            if (linktype == 1 and len(data) > 23 and data[23] == _TCP and not data[21] and not data[20] & 0x3F and data[14] == 0x45
                    and data[12] == 8 and not data[13]):
                piece = None
            else:
                piece = None if _is_whole(data, linktype) else fragment_of(data, linktype)
            if piece is None:
                if not held:
                    yield record
                    continue
                held.append([record, None])
            else:
                held.append(self._take(record, piece, data))
            while held and (held[0][1] is None or len(held) > _AHEAD):
                yield self._release()
        while held:
            yield self._release()
        self._open.clear()

    def _release(self) -> Any:
        record, datagram = self._held.popleft()
        if datagram is not None:
            datagram.waiting.pop(0)  # both are in the order of the capture: it is the first
        return record

    def _take(self, record: Any, piece: Fragment, data: bytes) -> list:
        when = self._time_of(record)
        datagram = self._open.get(piece.key)
        if datagram is not None and None not in (when, datagram.since) and not -_SECONDS < when - datagram.since < _SECONDS:
            self._forget(piece.key)
            datagram = None
        if datagram is None:
            datagram = self._open[piece.key] = _Datagram(when)
        self._bytes += datagram.add(piece)
        body = datagram.whole()
        if body is None:
            entry = [record, datagram]
            datagram.waiting.append(entry)
            if datagram.hopeless:
                self._forget(piece.key)
            while len(self._open) > _OPEN or self._bytes > _HELD_BYTES:
                self._forget(next(iter(self._open)))
            return entry
        waiting, datagram.waiting = datagram.waiting, []
        self._forget(piece.key)
        frame = _whole_frame(data, piece, datagram.header, body)
        for entry in waiting:
            entry[0], entry[1] = self._piece(entry[0]) if frame is not None else entry[0], None
        return [self._whole(record, frame) if frame is not None else record, None]

    def _forget(self, key: tuple) -> None:
        datagram = self._open.pop(key)
        self._bytes -= datagram.held
        for entry in datagram.waiting:
            entry[1] = None
        datagram.waiting = []


# ---- of which records


def of_records() -> Joiner:
    """For light records."""
    return Joiner(attrgetter("original", "_linktype"), LitePacket.hold, LitePacket.become_piece, attrgetter("seconds"))


def _hold(pkt: Any, frame: bytes) -> Any:
    """A packet of scapy's for the whole datagram, in the place of its last fragment's."""
    made = type(pkt)(frame)
    made.time, made.wirelen = pkt.time, pkt.wirelen
    for name in ("comments", "direction", "process_information", "sniffed_on"):
        value = getattr(pkt, name, None)
        if value is not None:
            setattr(made, name, value)
    made.__dict__[FRAME_KEY] = bytes_of(pkt)
    return made


def of_scapy() -> Joiner:
    """For the packets of scapy's readers."""
    return Joiner(lambda pkt: frame_bytes(pkt, whole=True), _hold, without_transport,
                  lambda pkt: None if pkt.time is None else float(pkt.time))
