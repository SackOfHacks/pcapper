"""Wi-Fi (802.11): the networks in reach and how each is protected, the devices
on them, every logon with its outcome -- and forged frames: floods that throw
devices off the air, networks that don't exist, twins of real ones, WEP keys
attacked by replayed packets.

Read from the frames' own bytes. A frame that says who sent it proves nothing:
management frames are only signed where 802.11w is on. What does prove a
forgery is the clock in a beacon, which a real access point counts up by the
microsecond."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Deque, Dict, List, NamedTuple, Optional, Set, Tuple

from .lite import WLAN_LINKTYPES, frame_bytes
from .pcap_cache import PcapMeta, iter_packets
from .utils import env_int, memoize_analysis, plural, some, time_of

_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
_SNAP = _EAPOL[:6]
_BROADCAST = b"\xff" * 6
_KINDS = {
    0x00: "association request", 0x04: "association response", 0x08: "reassociation request", 0x0C: "reassociation response",
    0x10: "probe request", 0x14: "probe response", 0x20: "beacon", 0x24: "ATIM", 0x28: "disassociation", 0x2C: "authentication",
    0x30: "deauthentication", 0x34: "action", 0x38: "action, no answer wanted",
}
REASONS = {
    1: "unspecified", 2: "logon no longer valid", 3: "leaves the network", 4: "inactive", 5: "access point is full", 6: "not logged on", 7: "not joined",
    8: "leaves the network", 9: "not logged on", 14: "integrity check failed", 15: "handshake timed out", 16: "group key timed out",
    23: "802.1X logon failed",
}
# Key management types (tshark: wlan.rsn.akms.type).
_PSK, _SAE, _DOT1X, _OWE = {2, 4, 6, 19, 20}, {8, 9, 24, 25}, {1, 3, 5, 11, 12, 13}, 18
_WPS_REGISTRAR, _WPS = "WFA-SimpleConfig-Registrar", "WFA-SimpleConfig-"  # who logs on with a router's PIN; anyone who sets up by WPS

_FLOOD, _FLOOD_SECONDS = 50, 10.0  # forged goodbyes: aireplay-ng sends 128 at a time
_MADE_UP = 10  # networks that don't exist
_LONERS = 50  # senders that only ever ask one access point for a logon
_GUESSES = 10  # as everywhere
_REPLAYS = 200  # WEP packets sent before
_MAX_IVS = env_int("PCAPPER_MAX_WEP_IVS", 1000000, minimum=1000)
_MAX_STATIONS = env_int("PCAPPER_MAX_WLAN_DEVICES", 50000, minimum=100)


@dataclass
class WlanNetwork:
    bssid: str
    ssid: str = ""  # "" while it hides its name
    security: str = "-"
    standard: str = "-"
    channel: Optional[int] = None
    made_up: bool = False  # its beacons are forged
    beacon_count: int = 0
    iv_count: int = 0  # WEP: distinct initialization vectors captured
    clients: Set[str] = field(default_factory=set)
    max_signal_dbm: Optional[int] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class WlanClient:
    mac: str
    networks: Set[str] = field(default_factory=set)  # names, or the BSSID of a nameless one
    looks_for: Set[str] = field(default_factory=set)
    ips: Set[str] = field(default_factory=set)  # where its frames are readable
    data_packets: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    max_signal_dbm: Optional[int] = None
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class WlanLogon:
    """One device's logons to one access point."""

    client: str
    bssid: str
    ssid: str = ""
    method: str = "-"
    accounts: Set[str] = field(default_factory=set)
    attempts: int = 0
    accepted_count: int = 0
    refused_count: int = 0
    messages: Set[int] = field(default_factory=set)  # of the four-way handshake
    pmkid: bool = False
    hashes: List[str] = field(default_factory=list)  # lines for hashcat -m 22000
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class WlanGoodbye:
    """Frames that end a device's stay, as their (unsigned) sender has it."""

    bssid: str
    sender: str
    target: str
    reasons: Counter[str] = field(default_factory=Counter)
    packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class WlanSummary:
    path: Path
    total_packets: int = 0
    wlan_packets: int = 0
    broken_packets: int = 0  # received damaged: not read
    kind_counts: Counter[str] = field(default_factory=Counter)
    networks: List[WlanNetwork] = field(default_factory=list)
    clients: List[WlanClient] = field(default_factory=list)
    logons: List[WlanLogon] = field(default_factory=list)
    goodbyes: List[WlanGoodbye] = field(default_factory=list)
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


class _Start(NamedTuple):
    at: int  # where the 802.11 header starts, -1 in a damaged record
    end: int
    signal: Optional[int]
    padded: bool


_BROKEN = _Start(-1, 0, None, False)


def _frame_start(raw: bytes, linktype: int) -> _Start:
    """Past the header that the capturing card puts in front."""
    if linktype == 127:
        length, present = int.from_bytes(raw[2:4], "little"), int.from_bytes(raw[4:8], "little")
        at, more = 8, present
        while more & 0x80000000 and at + 4 <= length:
            more = int.from_bytes(raw[at : at + 4], "little")
            at += 4
        flags, signal = 0, None
        if present & 0x01:
            at = (at + 7 & ~7) + 8
        if present & 0x02 and at < len(raw):
            flags, at = raw[at], at + 1
        if present & 0x04:
            at += 1
        if present & 0x08:
            at = (at + 1 & ~1) + 4
        if present & 0x10:
            at += 2
        if present & 0x20 and at < min(length, len(raw)):
            signal = raw[at] - 256 if raw[at] > 127 else None  # nothing is received above 0 dBm: such a value stands for none
        if length < 8 or flags & 0x40:  # the checksum was wrong
            return _BROKEN
        return _Start(length, len(raw) - (4 if flags & 0x10 else 0), signal, bool(flags & 0x20))
    if linktype == 105:
        return _Start(0, len(raw), None, False)
    if linktype == 119:  # Prism, or AVS under the same number
        length = int.from_bytes(raw[4:8], "big" if raw[:2] == b"\x80\x21" else "little")
    else:
        length = int.from_bytes(raw[4:8], "big") if linktype == 163 else int.from_bytes(raw[2:4], "little")
    return _Start(length, len(raw), None, False) if 8 <= length < len(raw) else _BROKEN


# Bytes in front of the elements of a management frame, by its subtype.
_BEFORE_ELEMENTS = {0x00: 4, 0x10: 6, 0x20: 10, 0x30: 6, 0x40: 0, 0x50: 12, 0x80: 12, 0xA0: 2, 0xB0: 6, 0xC0: 2}


def frame_shape(raw: bytes, linktype: int) -> Optional[tuple]:
    """All that scapy's layers of a frame without a packet in it depend on: the
    form of the card's header, its kind and flags, how it is encrypted, which
    elements it has. Frames of one shape need to be dissected once. None where
    that can't be said."""
    start = _frame_start(raw, linktype)
    at, end = start.at, start.end
    if at < 0 or at + 10 > end or start.padded:
        return None
    kind, flags = raw[at], raw[at + 1]
    words = min(8, at)  # which fields the header has; a set highest bit says that one more word follows
    while linktype == 127 and words < at and raw[words - 1] & 0x80:
        words += 4
    shape = (linktype, raw[:words], kind, flags & 0xC3, len(raw) - end, min(end - at, 64))
    if kind >> 2 & 3 == 2:
        if not flags & 0x40:
            return shape
        body = at + (30 if flags & 3 == 3 else 24) + ((2 + (4 if flags & 0x80 else 0)) if kind & 0x80 else 0)
        first = raw[body : body + 4]
        if len(first) < 4:
            return None
        return (*shape, end - body >= 8, first[3] & 0x20, first[1] == (first[0] | 0x20) & 0x7F, first[2] == 0)
    if kind >> 2 & 3:  # a control frame; the few of the fourth kind have elements in a place of their own
        return shape if kind >> 2 & 3 == 1 and not flags & 0x40 else None
    before = _BEFORE_ELEMENTS.get(kind)
    if before is None or flags & 0x40:
        return None
    at += 24 + before
    elements = []
    while at + 2 <= end:
        size = raw[at + 1]
        # The name of a network and what a maker adds in its own form don't matter, but for the maker's number.
        elements.append((raw[at], 0 if raw[at] == 0 else size, raw[at + 2 : at + 26] if raw[at] in (48, 221) else b""))
        at += 2 + size
    return (*shape[:-1], tuple(elements)) if at == end else None


def _elements(data: bytes) -> List[Tuple[int, bytes]]:
    out, at = [], 0
    while at + 2 <= len(data):
        size = data[at + 1]
        out.append((data[at], data[at + 2 : at + 2 + size]))
        at += 2 + size
    return out


def _key_management(info: bytes) -> Set[int]:
    """The types in an RSN element, or in Microsoft's WPA one behind its number."""
    at = 6
    at += 2 + 4 * int.from_bytes(info[at : at + 2], "little")
    count = int.from_bytes(info[at : at + 2], "little")
    return {suite[3] for suite in (info[at + 2 + 4 * n : at + 6 + 4 * n] for n in range(min(count, 32))) if len(suite) == 4}


def _security(elements: List[Tuple[int, bytes]], privacy: bool) -> Tuple[str, Set[int]]:
    """How a network is protected, in the trade's own words, and its key types."""
    rsn: Optional[Set[int]] = None
    wpa: Optional[Set[int]] = None
    for number, info in elements:
        if number == 48:
            rsn = _key_management(info)
        elif number == 221 and info[:4] == b"\x00\x50\xf2\x01":
            wpa = _key_management(info[4:])
    keys = (rsn or set()) | (wpa or set())
    if rsn is None and wpa is None:
        return ("WEP" if privacy else "Open"), keys
    if _OWE in keys and not keys & (_PSK | _SAE | _DOT1X):
        return "Enhanced Open", keys
    versions = (["WPA"] if wpa is not None else []) + (["WPA2"] if rsn is not None and (rsn & (_PSK | _DOT1X) or not rsn & _SAE) else [])
    if rsn is not None and rsn & _SAE:
        versions.append("WPA3")
    return "/".join(versions) + ("-Enterprise" if keys & _DOT1X and not keys & (_PSK | _SAE) else "-Personal"), keys


def _standard(elements: List[Tuple[int, bytes]]) -> str:
    numbers = {number for number, _info in elements}
    extended = {info[0] for number, info in elements if number == 255 and info}
    return ("802.11be" if extended & {106, 108} else "802.11ax" if extended & {35, 36} else "802.11ac" if 191 in numbers
            else "802.11n" if numbers & {45, 61} else "802.11a/b/g")


def _eapol_message(frame: bytes) -> int:
    """Which message of the four-way handshake an EAPOL-Key frame is (1-4), 0 for
    any other: IEEE 802.11 key information bits pairwise, ACK, MIC, and whether
    the station's nonce is there to tell message 2 from 4."""
    if len(frame) < 49 or frame[1] != 3:
        return 0
    info = int.from_bytes(frame[5:7], "big")
    pairwise, ack, mic = info & 0x08, info & 0x80, info & 0x100
    if not pairwise:
        return 0
    if ack:
        return 3 if mic else 1
    return (2 if any(frame[17:49]) else 4) if mic else 0


class _Clock:
    """The clocks heard in the beacons of one address. An access point has one,
    which runs with time, and another after a restart."""

    __slots__ = ("known", "strays", "last", "returns", "stamps", "stands")

    def __init__(self) -> None:
        self.known: List[List[float]] = []  # [first time, first reading, last time, last reading, readings]
        self.strays = 0  # readings that fit none, once there are six
        self.last = -1
        self.returns = 0  # changes back to a clock known before
        self.stamps: Set[int] = set()
        self.stands = 0  # readings that were given before

    def heard(self, ts: float, stamp: int) -> None:
        self.stands += stamp in self.stamps
        if len(self.stamps) < 64:
            self.stamps.add(stamp)
        reading = stamp / 1e6
        for n, clock in enumerate(self.known):
            if abs((reading - clock[3]) - (ts - clock[2])) <= 1.0:
                clock[2:] = [ts, reading, clock[4] + 1]
                self.returns += n != self.last
                self.last = n
                return
        if len(self.known) < 6:
            self.known.append([ts, reading, ts, reading, 1])
            self.last = len(self.known) - 1
        else:
            self.strays += 1

    def runs(self) -> List[int]:
        """How often each clock was read that keeps time, give or take a fifth."""
        return [int(count) for since, start, until, end, count in self.known
                if abs((end - start) - (until - since)) <= 1.0 + 0.2 * (until - since)]

    @property
    def forged(self) -> bool:
        """No access point's: it stands still, or keeps no time."""
        readings = self.strays + sum(int(clock[4]) for clock in self.known)
        return self.stands * 2 > readings or (readings >= 6 and max(self.runs(), default=0) * 3 < readings)


class _Net:
    __slots__ = ("name", "names", "security", "keys", "standard", "channel", "beacons", "clock", "clients", "signal", "first", "last",
                 "ivs", "clear", "askers", "joined")

    def __init__(self) -> None:
        self.name = b""
        self.names: Set[bytes] = set()  # that it answers to
        self.security: Counter[str] = Counter()
        self.keys: Set[int] = set()
        self.standard, self.channel = "-", None
        self.beacons = 0
        self.clock = _Clock()
        self.clients: Set[bytes] = set()
        self.signal: Optional[int] = None
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.ivs: Counter[Tuple[bytes, bytes]] = Counter()  # (sender, WEP initialization vector)
        self.clear = 0  # readable data frames
        self.askers: Set[bytes] = set()  # who asked for a logon
        self.joined: Set[bytes] = set()

    @property
    def kind(self) -> str:
        return self.security.most_common(1)[0][0] if self.security else "WEP" if self.ivs else "Open" if self.clear else "-"


class _Device:
    __slots__ = ("nets", "names", "ips", "frames", "sent", "received", "signal", "first", "last")

    def __init__(self) -> None:
        self.nets: Set[bytes] = set()
        self.names: Set[bytes] = set()
        self.ips: Set[str] = set()
        self.frames = self.sent = self.received = 0
        self.signal: Optional[int] = None
        self.first: Optional[float] = None
        self.last: Optional[float] = None


class _Handshake:
    __slots__ = ("offer", "answer", "answers", "confirm", "done")

    def __init__(self) -> None:
        self.offer: Optional[bytes] = None  # message 1
        self.answer: Optional[bytes] = None  # message 2
        self.answers = 0
        self.confirm: Optional[bytes] = None  # message 3
        self.done = False  # message 4, or sealed data after message 2


class _Join:
    """The logons of one device to one access point."""

    __slots__ = ("method", "keys", "accounts", "tries", "accepted", "refused", "messages", "pins", "pmkid", "best", "now", "eap", "first", "last")

    def __init__(self) -> None:
        self.method = ""
        self.keys: Set[int] = set()
        self.accounts: Set[str] = set()
        self.tries = self.accepted = self.refused = self.pins = 0
        self.messages: Set[int] = set()
        self.pmkid = b""
        self.best: Optional[Tuple[int, bytes, bytes]] = None  # hashcat's message pair, the access point's nonce, message 2
        self.now: Optional[_Handshake] = None
        self.eap = False
        self.first: Optional[float] = None
        self.last: Optional[float] = None

    def told(self, accepted: bool) -> None:
        self.tries += 1
        self.accepted += accepted
        self.refused += not accepted

    def key_frame(self, frame: bytes) -> None:
        message = _eapol_message(frame)
        if not message:
            return
        self.messages.add(message)
        now = self.now
        if now is None:
            now = self.now = _Handshake()
        if message == 1:
            now.offer = frame
            at = frame.find(b"\xdd\x14\x00\x0f\xac\x04", 99)
            if at >= 0 and any(frame[at + 6 : at + 22]) and len(frame) >= at + 22:
                self.pmkid = frame[at + 6 : at + 22]
        elif message == 2:
            now.answer, now.answers = frame, now.answers + 1
        elif message == 3:
            now.confirm = frame
        else:
            now.done = True

    def close(self, refused: bool = False) -> None:
        """The stay ended, or another begins: what became of the handshake."""
        now, self.now = self.now, None
        if now is None:
            return
        if not self.method.startswith(("WPA3", "802.1X")):  # those were judged by their own exchange
            self.tries += 1
            if now.confirm or now.done:
                self.accepted += 1
            elif refused and now.answer:
                self.refused += 1
        if now.answer is None:
            return
        counter = int.from_bytes(now.answer[9:17], "big")
        for pair, frame, expected in ((2, now.confirm, counter + 1), (0, now.offer, counter)):
            if frame is not None:
                pair |= 0 if int.from_bytes(frame[9:17], "big") == expected else 0x80  # the replay counters don't fit
                if self.best is None or (pair & 0x80, -(pair & 2)) < (self.best[0] & 0x80, -(self.best[0] & 2)):
                    self.best = (pair, frame[17:49], now.answer)
                return


class _Goodbyes:
    """Deauthentications and disassociations at one access point."""

    __slots__ = ("pairs", "recent", "flood", "first", "last")

    def __init__(self) -> None:
        self.pairs: Dict[Tuple[bytes, bytes], WlanGoodbye] = {}
        self.recent: Deque[float] = deque(maxlen=_FLOOD)
        self.flood = False
        self.first: Optional[float] = None
        self.last: Optional[float] = None


def _seen(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        if row.first is None or ts < row.first:  # type: ignore[attr-defined]
            row.first = ts  # type: ignore[attr-defined]
        if row.last is None or ts > row.last:  # type: ignore[attr-defined]
            row.last = ts  # type: ignore[attr-defined]


class _Air:
    """What the frames of a capture tell, in their order."""

    def __init__(self) -> None:
        self.frames = self.broken = 0
        self.kinds: Counter[int] = Counter()
        self.nets: Dict[bytes, _Net] = {}
        self.devices: Dict[bytes, _Device] = {}
        self.joins: Dict[Tuple[bytes, bytes], _Join] = {}  # (device, BSSID)
        self.goodbyes: Dict[bytes, _Goodbyes] = {}
        self.stamps: Dict[int, Set[bytes]] = {}  # a beacon's clock -> who gave it
        self.numbers: Dict[bytes, bytes] = {}  # sender -> the number of its last frame
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.ivs = 0
        self.full: Set[str] = set()

    def net(self, bssid: bytes, ts: Optional[float], signal: Optional[int] = None) -> _Net:
        row = self.nets.get(bssid)
        if row is None:
            row = _Net()
            if len(self.nets) < _MAX_STATIONS:
                self.nets[bssid] = row
            else:
                self.full.add("PCAPPER_MAX_WLAN_DEVICES")
        _seen(row, ts)
        if signal is not None and (row.signal is None or signal > row.signal):
            row.signal = signal
        return row

    def device(self, mac: bytes, ts: Optional[float], signal: Optional[int] = None) -> _Device:
        row = self.devices.get(mac)
        if row is None:
            row = _Device()
            if len(self.devices) < _MAX_STATIONS:
                self.devices[mac] = row
            else:
                self.full.add("PCAPPER_MAX_WLAN_DEVICES")
        _seen(row, ts)
        if signal is not None and (row.signal is None or signal > row.signal):
            row.signal = signal
        return row

    def join(self, device: bytes, bssid: bytes, ts: Optional[float]) -> _Join:
        row = self.joins.get((device, bssid))
        if row is None:
            row = _Join()
            if len(self.joins) < _MAX_STATIONS:
                self.joins[(device, bssid)] = row
        _seen(row, ts)
        return row

    def hear(self, raw: bytes, linktype: int, ts: Optional[float]) -> None:
        at, end, signal, padded = _frame_start(raw, linktype)
        if at < 0 or at + 10 > len(raw) or raw[at] & 3:
            self.broken += 1
            return
        self.frames += 1
        self.kinds[raw[at] >> 2] += 1
        _seen(self, ts)
        kind, subtype, flags = raw[at] >> 2 & 3, raw[at] >> 4, raw[at + 1]
        if kind in (1, 3) or end < at + 24:
            return
        to, by, third = raw[at + 4 : at + 10], raw[at + 10 : at + 16], raw[at + 16 : at + 22]
        number = raw[at + 22 : at + 24]
        if flags & 0x08 and self.numbers.get(by) == number:
            return  # the card sent it again for want of an acknowledgement
        self.numbers[by] = number
        if kind == 0:
            if not flags & 0x40:  # an encrypted one is signed, too
                self._management(subtype, to, by, third, raw[at + (28 if flags & 0x80 else 24) : end], ts, signal)
        elif not subtype & 4 and flags & 3 != 3:  # with content, and not between two access points
            body = 24 + (2 if subtype & 8 else 0) + (4 if subtype & 8 and flags & 0x80 else 0)
            if padded:
                body = body + 3 & ~3
            self._data(flags, to, by, third, raw[at + body : end], ts, signal)

    def _management(self, subtype: int, to: bytes, by: bytes, bssid: bytes, body: bytes, ts: Optional[float], signal: Optional[int]) -> None:
        if subtype in (8, 5):  # a beacon, or the answer to a probe
            if len(body) < 12:
                return
            net = self.net(bssid, ts, signal if by == bssid else None)
            elements = _elements(body[12:])
            security, keys = _security(elements, bool(body[10] & 0x10))
            net.security[security] += 1
            net.keys |= keys
            net.standard = _standard(elements)
            for number, info in elements:
                if number == 0 and any(info):
                    net.name = info
                    if subtype == 5:
                        net.names.add(info)
                elif number in (3, 61) and info:
                    net.channel = info[0]
            if subtype == 8:
                net.beacons += 1
                stamp = int.from_bytes(body[:8], "little")
                if stamp and ts is not None:
                    net.clock.heard(ts, stamp)
                    givers = self.stamps.get(stamp)
                    if givers is None:
                        if len(self.stamps) < 200000:
                            self.stamps[stamp] = {bssid}
                    elif len(givers) < 100000:
                        givers.add(bssid)
        elif subtype == 4:
            if not by[0] & 1:
                device = self.device(by, ts, signal)
                for number, info in _elements(body):
                    if number == 0 and any(info) and len(device.names) < 200:
                        device.names.add(info)
        elif subtype in (0, 2):
            net = self.net(bssid, ts)
            net.joined.add(by)
            self.device(by, ts, signal)
            join = self.join(by, bssid, ts)
            join.close()
            for number, info in _elements(body[4 if subtype == 0 else 10 :]):
                if number == 0 and any(info):
                    net.name = net.name or info
                elif number == 48:
                    join.keys = _key_management(info)
                elif number == 221 and info[:4] == b"\x00\x50\xf2\x01" and not join.keys:
                    join.keys = _key_management(info[4:])
        elif subtype in (1, 3):
            if len(body) >= 4 and body[2:4] == b"\0\0":
                self.net(bssid, ts).clients.add(to)
                self.device(to, ts).nets.add(bssid)
        elif subtype == 11:
            self._authentication(to, by, bssid, body, ts, signal)
        elif subtype in (10, 12):
            self._goodbye(to, by, bssid, body, ts)

    def _authentication(self, to: bytes, by: bytes, bssid: bytes, body: bytes, ts: Optional[float], signal: Optional[int]) -> None:
        if len(body) < 6:
            return
        method, step, status = (int.from_bytes(body[n : n + 2], "little") for n in (0, 2, 4))
        if step == 1 and by != bssid:
            net = self.net(bssid, ts)
            if len(net.askers) < _MAX_STATIONS:
                net.askers.add(by)
            self.device(by, ts, signal)
        device = by if by != bssid else to
        known = self.joins.get((device, bssid))
        if method == 3:
            join = self.join(device, bssid, ts)
            join.method = "WPA3 password"
            if by == bssid and (step == 2 or status in (1, 15)):
                join.told(status == 0)
        elif method == 1 or (known is not None and known.method == "WEP key" and by == bssid and status):  # some garble the refusal
            join = self.join(device, bssid, ts)
            join.method = "WEP key"
            if by == bssid and (step == 4 or status):
                join.told(status == 0)

    def _goodbye(self, to: bytes, by: bytes, bssid: bytes, body: bytes, ts: Optional[float]) -> None:
        reason = int.from_bytes(body[:2], "little")
        rows = self.goodbyes.setdefault(bssid, _Goodbyes()) if len(self.goodbyes) < _MAX_STATIONS else _Goodbyes()
        _seen(rows, ts)
        row = rows.pairs.get((by, to))
        if row is None:
            row = WlanGoodbye(_mac(bssid), _mac(by), _mac(to))
            if len(rows.pairs) < _MAX_STATIONS:
                rows.pairs[(by, to)] = row
        row.packets += 1
        row.reasons[f"{reason} {REASONS[reason]}" if reason in REASONS else str(reason)] += 1
        if ts is not None:
            row.first_seen, row.last_seen = ts if row.first_seen is None else row.first_seen, ts
            rows.recent.append(ts)
            rows.flood = rows.flood or (len(rows.recent) == _FLOOD and ts - rows.recent[0] <= _FLOOD_SECONDS)
        device = to if by == bssid else by
        join = self.joins.get((device, bssid))
        if join is not None:
            now = join.now
            join.close(refused=by == bssid and now is not None and (reason in (2, 15) or now.answers > 1))

    def _data(self, flags: int, to: bytes, by: bytes, third: bytes, body: bytes, ts: Optional[float], signal: Optional[int]) -> None:
        bssid, mac = (to, by) if flags & 1 else (by, to) if flags & 2 else (third, by)
        net = self.net(bssid, ts, signal if by == bssid else None)
        if not mac[0] & 1:
            device = self.device(mac, ts, signal if by == mac else None)
            device.nets.add(bssid)
            net.clients.add(mac)
            device.frames += 1
            if by == mac:
                device.sent += len(body)
            else:
                device.received += len(body)
        if flags & 0x40:
            if len(body) >= 4 and not body[3] & 0x20:  # no extended vector: WEP
                key = (by, body[:3])
                if key in net.ivs or self.ivs < _MAX_IVS:
                    self.ivs += key not in net.ivs
                    net.ivs[key] += 1
                else:
                    self.full.add("PCAPPER_MAX_WEP_IVS")
            elif by == mac:
                join = self.joins.get((mac, bssid))
                if join is not None and join.now is not None and join.now.answer is not None:
                    join.now.done = True
        elif body.startswith(_EAPOL):
            self._logon(mac, bssid, by == bssid, body[8:], ts)
        elif body.startswith(_SNAP):
            net.clear += 1
            address = body[20:24] if body[6:8] == b"\x08\x00" else body[22:26] if body[6:8] == b"\x08\x06" else b""
            if by == mac and len(address) == 4 and any(address) and len(self.device(mac, ts).ips) < 8:
                self.device(mac, ts).ips.add(".".join(str(byte) for byte in address))

    def _logon(self, mac: bytes, bssid: bytes, by_net: bool, frame: bytes, ts: Optional[float]) -> None:
        if len(frame) < 5:
            return
        join = self.join(mac, bssid, ts)
        frame = frame[: 4 + int.from_bytes(frame[2:4], "big")]
        if frame[1] == 3:
            join.key_frame(frame)
        elif frame[1] == 0 and len(frame) >= 8:
            code = frame[4]
            if code == 2 and not by_net and len(frame) > 9 and frame[8] == 1:
                name = frame[9:].decode("utf-8", "replace").strip("\0")
                if name.startswith(_WPS):
                    join.pins += name.startswith(_WPS_REGISTRAR)
                    join.eap = False
                else:
                    join.method, join.eap = "802.1X", True
                    if name:
                        join.accounts.add(name[:80])
            elif code in (3, 4) and by_net and join.eap:
                join.told(code == 3)
                join.eap = False


def _name(net: Optional[_Net]) -> str:
    return net.name.decode("utf-8", "replace") if net is not None else ""


def _label(net: Optional[_Net], bssid: bytes) -> str:
    """How a finding names a network."""
    return _name(net) or f"the nameless network {_mac(bssid)}"


def _made_up(air: _Air) -> Set[bytes]:
    """The networks that no access point can have announced: their clock stands
    still, or shows what the clock of two others shows, or runs at another speed
    than time; or their address is that of a group."""
    shared = {bssid for givers in air.stamps.values() if len(givers) >= 3 for bssid in givers}
    return {bssid for bssid, net in air.nets.items() if net.beacons and (bssid in shared or bssid[0] & 1 or net.clock.forged)}


def _hashes(join: _Join, net: Optional[_Net], mac: bytes, bssid: bytes) -> List[str]:
    """What hashcat -m 22000 takes; it has to know the network's name, and WPA3
    gives nothing away."""
    keys = join.keys or (net.keys if net else set())
    if net is None or not net.name or join.method or (keys and not keys & _PSK):
        return []
    both = f"{bssid.hex()}*{mac.hex()}*{net.name.hex()}"
    out = []
    if join.best is not None:
        pair, nonce, answer = join.best
        if len(answer) >= 99:
            sealed = answer[:81] + bytes(16) + answer[97:]
            out.append(f"WPA*02*{answer[81:97].hex()}*{both}*{nonce.hex()}*{sealed.hex()}*{pair:02x}")
    return out + ([f"WPA*01*{join.pmkid.hex()}*{both}***01"] if join.pmkid else [])


def _finding(severity: str, title: str, details: str, *, src: str = "", dst: str = "", ts: Optional[float] = None, attack: str = "",
             evidence: Optional[List[str]] = None) -> Dict[str, object]:
    item: Dict[str, object] = {"severity": severity, "summary": title, "details": details, "src": src or None, "dst": dst or None, "ts": ts}
    if attack:
        item["attack"] = attack
    if evidence:
        item["evidence"] = evidence[:12]
    return item


def _flood_finding(air: _Air, bssid: bytes, rows: _Goodbyes) -> Optional[Dict[str, object]]:
    """A flood of goodbyes, unless they are an access point's own answer to a
    device that sends without having joined."""
    if not rows.flood:
        return None
    ranked = sorted(rows.pairs.items(), key=lambda item: -item[1].packets)
    (sender, target), most = ranked[0]
    count = sum(row.packets for _pair, row in ranked)
    talker = air.devices.get(target)
    if sender == bssid and target != _BROADCAST and talker is not None and talker.frames >= most.packets and all(
        pair[0] == bssid and pair[1] != _BROADCAST for pair, row in ranked if row.packets >= 10
    ):
        return None
    targets: Counter[str] = Counter()
    for pair, row in ranked:
        if pair[1] != bssid:
            targets["every device" if pair[1] == _BROADCAST else row.target] += row.packets
    reasons: Counter[str] = Counter()
    for _pair, row in ranked:
        reasons.update(row.reasons)
    back = [mac for (mac, net), join in air.joins.items() if net == bssid and join.best is not None and rows.first is not None
            and join.last is not None and join.last >= rows.first]
    named = [name for name, n in targets.most_common() if n * 100 >= count] or ["its devices"]
    details = (f"{_label(air.nets.get(bssid), bssid)}: {count:,} unsigned frames send {some(named, 2)} away, "
               f"reason {reasons.most_common(1)[0][0]}")
    if back:
        details += f"; {plural(len(back), 'device')} logged on again in view: a handshake is enough to guess the password offline"
    return _finding("high", "Deauthentication flood", details, dst=_mac(bssid), ts=rows.first, attack="T1498",
                    evidence=[f"in the name of {row.sender} to {row.target}, {plural(row.packets, 'frame')}, reason {some(row.reasons, 2)}" for _pair, row in ranked])


def _findings(air: _Air, fake: Set[bytes]) -> List[Dict[str, object]]:
    out: List[Dict[str, object]] = []
    real = {bssid: net for bssid, net in air.nets.items() if bssid not in fake}
    for bssid, rows in air.goodbyes.items():
        flood = _flood_finding(air, bssid, rows)
        if flood:
            out.append(flood)
    if len(fake) >= _MADE_UP:
        ranked_fakes = sorted(fake, key=lambda b: (-air.nets[b].beacons, b))
        names = Counter(_name(air.nets[bssid]) or "(no name)" for bssid in ranked_fakes)
        copied = {_name(net): bssid for bssid, net in real.items() if net.name and net.beacons and _name(net) in names}
        text = f"{len(fake):,} access points that don't exist announce {some(name for name, _n in names.most_common())}: their clocks don't run"
        if copied:
            name, bssid = next(iter(copied.items()))
            text = f"{len(fake):,} access points that don't exist hide the real {name} ({_mac(bssid)}): their clocks don't run"
        out.append(_finding("high", "Beacon flood with made-up networks", text, ts=min((air.nets[b].first for b in fake if air.nets[b].first is not None), default=None),
                            attack="T1557.004" if copied else "T1498",
                            evidence=[f"{_mac(b)} {_name(air.nets[b]) or '(no name)'}, {plural(air.nets[b].beacons, 'beacon')}" for b in ranked_fakes]))
    by_name: Dict[bytes, List[bytes]] = {}
    for bssid, net in real.items():
        if net.name and net.beacons:
            by_name.setdefault(net.name, []).append(bssid)
        if len(net.names) >= 3:
            out.append(_finding("high", "Access point answers to any name", f"it claims to be {some(sorted(name.decode('utf-8', 'replace') for name in net.names))}",
                                src=_mac(bssid), ts=net.first, attack="T1557.004"))
        steady = [count for count in net.clock.runs() if count >= 10]
        if len(steady) >= 2 and net.clock.returns >= 5:
            out.append(_finding("high", "Two access points use one address", f"the beacons of {_label(net, bssid)} carry {len(steady)} clocks at a time, "
                                f"{' and '.join(f'{count:,}' for count in steady[:3])} readings: one of the two is a copy", src=_mac(bssid), ts=net.first, attack="T1557.004"))
        loners = net.askers - net.joined
        if len(loners) >= _LONERS:
            out.append(_finding("high", "Authentication flood", f"{len(loners):,} addresses asked {_label(net, bssid)} for a logon and never joined",
                                dst=_mac(bssid), ts=net.first, attack="T1498", evidence=[_mac(mac) for mac in sorted(loners)]))
        sent: Counter[bytes] = Counter()
        different: Counter[bytes] = Counter()
        for (sender, _vector), count in net.ivs.items():
            sent[sender] += count
            different[sender] += 1
        for sender, count in sent.items():
            if count - different[sender] >= max(_REPLAYS, different[sender]):
                out.append(_finding(
                    "high", "WEP key attacked by replayed packets", f"{_label(net, bssid)}: {count:,} frames, only {different[sender]:,} of them different; "
                    f"it answers each with a fresh one, and from enough of these its key follows ({sum(different.values()) - different[sender]:,} captured)",
                    src=_mac(sender), dst=_mac(bssid), ts=air.devices[sender].first if sender in air.devices else net.first, attack="T1110.002"))
        used = len(net.clients)
        if net.kind == "WEP" and (net.ivs or net.beacons):
            out.append(_finding("warning", "Network protected by WEP only", f"{_label(net, bssid)}, {plural(used, 'device')}: anyone in reach can work out its key and read along",
                                src=_mac(bssid), ts=net.first))
        elif net.kind.startswith("WPA-"):
            out.append(_finding("low", "Network protected by WPA1 only", f"{_label(net, bssid)}, {plural(used, 'device')}: superseded by WPA2 in 2004", src=_mac(bssid), ts=net.first))
        elif net.kind == "Open" and net.clear and used:
            out.append(_finding("low", "Open network in use", f"{_label(net, bssid)}, {plural(used, 'device')}: anyone in reach reads along", src=_mac(bssid), ts=net.first))
    for group in by_name.values():
        kinds = {bssid: air.nets[bssid].kind for bssid in group}
        bare = [bssid for bssid, kind in kinds.items() if kind == "Open"]
        sealed = [bssid for bssid, kind in kinds.items() if kind not in ("Open", "Enhanced Open", "-")]
        if bare and sealed:
            net = air.nets[bare[0]]
            out.append(_finding("warning", "Open copy of a protected network", f"{_label(net, bare[0])} is {kinds[sealed[0]]} at {_mac(sealed[0])}, and open here: a trap for its devices?",
                                src=_mac(bare[0]), ts=net.first, attack="T1557.004", evidence=[f"{_mac(bssid)} {kind}" for bssid, kind in kinds.items()]))
    for (mac, bssid), join in air.joins.items():
        where = _label(air.nets.get(bssid), bssid)
        if join.pins >= _GUESSES:
            out.append(_finding("high", "Guessing of a router's WPS PIN", f"{join.pins:,} logons to {where} as a registrar, who has to know the PIN",
                                src=_mac(mac), dst=_mac(bssid), ts=join.first, attack="T1110.001"))
        if join.refused >= _GUESSES:
            out.append(_finding("critical" if join.accepted else "high", "Wi-Fi password guessing" + (", one accepted" if join.accepted else ""),
                                f"{plural(join.refused, 'wrong password')} for {where}", src=_mac(mac), dst=_mac(bssid), ts=join.first, attack="T1110.001"))
        elif join.refused:
            out.append(_finding("low", "Wi-Fi logon refused", f"{plural(join.refused, 'wrong password')} for {where}"
                                + (f", {join.accepted:,} accepted" if join.accepted else ""), src=_mac(mac), dst=_mac(bssid), ts=join.first))
    order = {"critical": 0, "high": 1, "warning": 2, "low": 3}
    return sorted(out, key=lambda item: (order[str(item["severity"])], item["ts"] or 0.0))


def _summary(air: _Air, path: Path, total_packets: int, errors: List[str]) -> WlanSummary:
    for join in air.joins.values():
        join.close()
    fake = _made_up(air)
    nets = [WlanNetwork(
        _mac(bssid), _name(net), net.kind, net.standard, net.channel, bssid in fake, net.beacons, len({iv for _sender, iv in net.ivs}),
        {_mac(mac) for mac in net.clients}, net.signal, net.first, net.last,
    ) for bssid, net in air.nets.items()]
    points = {bssid for bssid, net in air.nets.items() if net.beacons or net.names}
    devices = [WlanClient(
        _mac(mac), {_name(air.nets.get(bssid)) or _mac(bssid) for bssid in row.nets}, {name.decode("utf-8", "replace") for name in row.names}, row.ips,
        row.frames, row.sent, row.received, row.signal, row.first, row.last,
    ) for mac, row in air.devices.items() if mac not in points]
    logons = []
    for (mac, bssid), join in air.joins.items():
        net = air.nets.get(bssid)
        if join.tries or join.messages or join.pins or join.accounts:
            keys = join.keys or (net.keys if net else set())
            method = join.method or ("WPS PIN" if join.pins else "WPA3 password" if keys & _SAE and not keys & _PSK else "WPA password" if not keys & _DOT1X or keys & _PSK else "802.1X")
            logons.append(WlanLogon(
                _mac(mac), _mac(bssid), _name(net), method, join.accounts, join.tries or join.pins, join.accepted, join.refused, join.messages,
                bool(join.pmkid), _hashes(join, net, mac, bssid), join.first, join.last,
            ))
    names = {1: "control", 3: "extension", 2: "data"}
    kinds: Counter[str] = Counter()
    for kind, count in air.kinds.items():
        kinds[_KINDS.get(kind, "other management") if not kind & 3 else names[kind & 3] if kind & 3 != 2 or not kind & 0x10 else "data, empty"] += count
    for limit in sorted(air.full):
        errors.append(f"Too many of a kind for the limit {limit}: only the first are counted.")
    return WlanSummary(
        path=path, total_packets=total_packets, wlan_packets=air.frames, broken_packets=air.broken, kind_counts=kinds,
        networks=sorted(nets, key=lambda net: (net.made_up, -len(net.clients), -net.beacon_count, net.bssid)),
        clients=sorted(devices, key=lambda row: (-(row.sent_bytes + row.received_bytes), row.mac)),
        logons=sorted(logons, key=lambda row: (row.first_seen or 0.0, row.client)),
        goodbyes=sorted((row for rows in air.goodbyes.values() for row in rows.pairs.values()), key=lambda row: -row.packets),
        detections=_findings(air, fake), errors=errors, first_seen=air.first, last_seen=air.last,
    )


@memoize_analysis
def analyze_wlan(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> WlanSummary:
    air, total_packets, errors = _Air(), 0, []
    try:
        for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
            total_packets += 1
            raw, linktype = frame_bytes(pkt)
            if linktype in WLAN_LINKTYPES:
                air.hear(raw, linktype, time_of(pkt))
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    return _summary(air, path, total_packets, errors)
