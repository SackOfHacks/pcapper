"""AIM and ICQ: who wrote what to whom, who logged on, and which files went
from one to the other.

Both speak OSCAR: FLAP frames that hold SNACs, each with its family and
subtype. A connection is known by them, on port 5190 as on 443, where the
clients go when a firewall lets nothing else out. The files go straight from
one user to the other and are read by :mod:`pcapper.files`; here they stand
with the messages that offered them."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from html import unescape
from pathlib import Path
from typing import Any, Optional

from .files import analyze_files
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .progress import run_with_busy_status
from .tcp_order import SEQ, Directions, Messages, Piece
from .utils import call_with_packet_view, fan_out, is_public_ip, memoize_analysis, plural, safe_float, some, tcp_ack_of, transport_of

OSCAR_PORT = 5190
_LOGON, _DATA = 1, 2  # channels of FLAP; 3 to 5 are errors, the end and keep-alives
_FAMILIES = frozenset({*range(0x01, 0x0F), 0x10, 0x13, 0x15, 0x17, 0x18, 0x22, 0x24, 0x25, 0x85})
_FILE_TRANSFER = bytes.fromhex("094613434c7f11d18222444553540000")
_TAG_RE = re.compile(r"<[^>]{0,400}>")
_CHARSETS = {2: "utf-16-be", 3: "latin-1"}  # 0: ASCII
_ERRORS = {1: "no such account", 4: "wrong password", 5: "wrong password", 7: "no such account", 8: "account deleted", 0x18: "too often",
           0x1D: "too often"}
_MOST_MESSAGES, _MOST_TEXT = 20_000, 1_000


@dataclass
class AimMessage:
    client: str
    server: str
    outgoing: bool  # the client wrote it
    account: str  # of the client
    other: str  # to whom, or from whom
    text: str
    packet: int
    ts: Optional[float] = None


@dataclass
class AimFile:
    """A file that one user offered another, or that went from one to the other."""

    src: str
    dst: str
    name: str
    size: int
    offered_to: str = ""  # an account
    outcome: str = "offered"  # sent, accepted, declined
    sha256: str = ""
    packet: int = 0
    ts: Optional[float] = None


@dataclass
class AimSession:
    client: str
    server: str
    port: int
    account: str = ""
    logon: str = ""  # accepted, refused with the reason; empty: not in the capture
    program: str = ""
    sent_count: int = 0
    received_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class AimSummary:
    path: Path
    sessions: list[AimSession] = field(default_factory=list)
    messages: list[AimMessage] = field(default_factory=list)
    files: list[AimFile] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _frame_size(data: bytes) -> Optional[int]:
    """How long the FLAP frame is that the bytes open with."""
    if data[0] != 0x2A or len(data) > 1 and not 1 <= data[1] <= 5:
        return 0
    return 6 + int.from_bytes(data[4:6], "big") if len(data) >= 6 else None


def _begins(payload: bytes) -> bool:
    """Whether a segment begins with a frame that only OSCAR has: the greeting
    of a logon, or a SNAC of a known family."""
    if len(payload) < 10 or payload[0] != 0x2A:
        return False
    if payload[1] == _LOGON:
        return payload[6:10] == b"\0\0\0\1"
    return payload[1] == _DATA and len(payload) >= 16 and payload[6] == 0 and payload[7] in _FAMILIES and payload[8] == 0 and payload[9] < 0x40


def _values(data: bytes, at: int = 0, most: int = 200) -> dict[int, bytes]:
    """The TLVs from a place on, the first of each type."""
    found: dict[int, bytes] = {}
    while at + 4 <= len(data) and most:
        kind, size = int.from_bytes(data[at : at + 2], "big"), int.from_bytes(data[at + 2 : at + 4], "big")
        found.setdefault(kind, data[at + 4 : at + 4 + size])
        at, most = at + 4 + size, most - 1
    return found


def _named(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip("\0 ")[:97]


def _message_text(block: bytes) -> str:
    """The text of a message block: fragments, of which kind 1 is text."""
    at, parts = 0, []
    while at + 4 <= len(block):
        size = int.from_bytes(block[at + 2 : at + 4], "big")
        body = block[at + 4 : at + 4 + size]
        if block[at] == 1 and len(body) > 4:
            parts.append(body[4:].decode(_CHARSETS.get(int.from_bytes(body[:2], "big"), "utf-8"), errors="replace"))
        at += 4 + size
    return " ".join(unescape(_TAG_RE.sub("", " ".join(parts))).split())[:_MOST_TEXT]


class _Reader:
    def __init__(self) -> None:
        self.sessions: dict[tuple[str, str, int, str], AimSession] = {}
        self.messages: list[AimMessage] = []
        self.offers: dict[tuple[str, bytes], AimFile] = {}  # (client, cookie) -> the offer
        self.ports: set[tuple[int, int]] = set()
        self.left_out = 0
        self._talks: dict[tuple, tuple[AimSession, bool]] = {}  # direction -> its session, whether it is the client's
        self._streams = Directions(lambda: Messages(_frame_size))

    def feed(self, found: tuple, ack: int, packet: int, ts: Optional[float]) -> None:
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if flags & 0x02 and key in self._talks and self._streams.opens(key, seq):
            self._read(self._streams.restart(key))
            if not flags & 0x10:
                del self._talks[key]
                self._talks.pop(back, None)
        if ack and back in self._streams.waiting:
            self._read(self._streams.acknowledged(back, ack))
        if not payload and not lost:
            return
        if key not in self._talks:
            if not _begins(payload):
                return
            by_client = dport in (OSCAR_PORT, 443) or sport not in (OSCAR_PORT, 443) and sport > dport
            client, server, port = (src, dst, dport) if by_client else (dst, src, sport)
            session = AimSession(client, server, port)
            self._talks[key], self._talks[back] = (session, by_client), (session, not by_client)
            self.ports |= {(sport, dport), (dport, sport)}
        session, _by_client = self._talks[key]
        if ts is not None:
            session.first_seen = ts if session.first_seen is None else min(session.first_seen, ts)
            session.last_seen = ts if session.last_seen is None else max(session.last_seen, ts)
        self._read(self._streams.feed(key, (seq + (flags >> 1 & 1)) % SEQ, payload, lost, (packet, ts)))

    def finish(self) -> None:
        self._read(self._streams.finish())
        for session, by_client in self._talks.values():
            if by_client:
                self._keep(session)

    def _keep(self, session: AimSession) -> None:
        self.sessions.setdefault((session.client, session.server, session.port, session.account), session)

    def _read(self, pieces: list[Piece]) -> None:
        for piece in pieces:
            if not piece.whole or piece.data is None or piece.key not in self._talks:
                continue
            session, by_client = self._talks[piece.key]
            channel, body = piece.data[1], piece.data[6:]
            if channel == _LOGON and len(body) > 4:
                self._introduced(session, _values(body, 4))
            elif channel == _DATA and len(body) >= 10:
                family, subtype, flags = (int.from_bytes(body[at : at + 2], "big") for at in (0, 2, 4))
                rest = body[10:]
                if flags & 0x8000:  # the version of its family stands before the rest
                    rest = rest[2 + int.from_bytes(rest[:2], "big") :]
                self._snac(session, by_client, family, subtype, rest, *piece.origin)

    def _introduced(self, session: AimSession, told: dict[int, bytes]) -> None:
        if told.get(1):
            session.account = session.account or _named(told[1])
        if told.get(3):
            session.program = session.program or _named(told[3])

    def _snac(self, session: AimSession, by_client: bool, family: int, subtype: int, data: bytes, packet: int, ts: Optional[float]) -> None:
        if family == 0x17 and subtype in (2, 3):
            told = _values(data)
            self._introduced(session, told)
            if subtype == 3:
                code = int.from_bytes(told.get(8, b""), "big")
                session.logon = f"refused ({_ERRORS.get(code, f'error {code}')})" if code else "accepted" if 6 in told else session.logon
        elif family == 1 and subtype == 0x0F and not by_client and data and len(data) > data[0]:  # what the server says of the account
            session.account, session.logon = session.account or _named(data[1 : 1 + data[0]]), session.logon or "accepted"
        elif family == 4 and subtype in (6, 7) and len(data) > 11 and by_client == (subtype == 6):
            self._letter(session, by_client, data, packet, ts)

    def _letter(self, session: AimSession, outgoing: bool, data: bytes, packet: int, ts: Optional[float]) -> None:
        cookie, channel, size = data[:8], int.from_bytes(data[8:10], "big"), data[10]
        other, at = _named(data[11 : 11 + size]), 11 + size
        if not outgoing:  # the sender's warning level, and what the server knows of him
            count = int.from_bytes(data[at + 2 : at + 4], "big")
            at += 4
            for _ in range(min(count, 100)):
                at += 4 + int.from_bytes(data[at + 2 : at + 4], "big")
        told = _values(data, at)
        if channel == 1 and (text := _message_text(told.get(2, b""))):
            if len(self.messages) >= _MOST_MESSAGES:
                self.left_out += 1
                return
            session.sent_count += outgoing
            session.received_count += not outgoing
            self.messages.append(AimMessage(session.client, session.server, outgoing, session.account, other, text, packet, ts))
        elif channel == 2 and told.get(5, b"")[10:26] == _FILE_TRANSFER:
            self._offer(session, outgoing, other, told[5], cookie, packet, ts)

    def _offer(self, session: AimSession, outgoing: bool, other: str, meeting: bytes, cookie: bytes, packet: int, ts: Optional[float]) -> None:
        """A request to meet for a file, or the answer to one."""
        kind, about = int.from_bytes(meeting[:2], "big"), _values(meeting, 26).get(0x2711, b"")
        known = self.offers.get((session.client, meeting[2:10]))
        if kind == 0 and known is None and len(about) > 8:
            name = _named(about[8:].split(b"\0", 1)[0])
            self.offers[(session.client, meeting[2:10])] = AimFile(
                session.client if outgoing else "", "" if outgoing else session.client, name, int.from_bytes(about[4:8], "big"),
                other if outgoing else session.account, packet=packet, ts=ts)
        elif known is not None and kind in (1, 2):
            known.outcome = "accepted" if kind == 2 else "declined" if known.outcome == "offered" else known.outcome


def _with_transfers(offers: list[AimFile], sent: list[Any]) -> list[AimFile]:
    """The files that went from one user to the other, each with its offer,
    and the offers that nothing came of."""
    out, left = [], list(offers)
    for item in sent:
        offer = next((one for one in left if one.name == item.filename and (item.src_ip in (one.src, one.dst) or item.dst_ip in (one.src, one.dst))),
                     None)
        if offer is not None:
            left.remove(offer)
        whole = "TRUNCATED" not in str(item.note or "")
        out.append(AimFile(
            item.src_ip, item.dst_ip, item.filename, item.size_bytes or 0, offer.offered_to if offer else "",
            "sent" if whole else "sent, a part is missing",
            (item.sha256 or "") if whole else "", item.packet_index, item.ts))
    return sorted(out + left, key=lambda row: row.packet)


def _findings(files: list[AimFile]) -> Iterator[dict[str, object]]:
    groups: dict[tuple[str, str], list[AimFile]] = {}
    for row in files:
        if row.outcome.startswith("sent"):
            groups.setdefault((row.src, row.dst), []).append(row)
    for (src, dst), rows in groups.items():
        yield {
            "severity": "warning", "summary": "File sent by instant messenger", "src": src, "dst": dst, "ts": rows[0].ts, "packet": rows[0].packet,
            **({"attack": "T1048.003"} if is_public_ip(dst) else {}),
            "details": some([f"{row.name} ({plural(row.size, 'byte')})" + (f" for {row.offered_to}" if row.offered_to else "") for row in rows], 2),
            "evidence": [f"packet {row.packet:,}: {row.name}" + (f", sha256 {row.sha256}" if row.sha256 else "") for row in rows[:100]]}


@fan_out
@memoize_analysis
def analyze_aim(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None,
) -> AimSummary:
    if show_status:
        return run_with_busy_status(path, True, "AIM", analyze_aim, path, show_status=False, packets=packets, meta=meta)

    summary, read = AimSummary(path), _Reader()
    ports = read.ports
    try:
        for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=False, lite=True), 1):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or l4 is not UNSUPPORTED and (not l4[0] or (l4[1], l4[2]) not in ports and pkt.original[l4[7] : l4[7] + 1] != b"\x2a"):
                    continue
            found = transport_of(pkt)
            if found is not None and found[0]:
                read.feed(found, tcp_ack_of(pkt) or 0, frame_number(pkt, position), safe_float(getattr(pkt, "time", None)))
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        summary.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    read.finish()
    carried = call_with_packet_view(analyze_files, path, packets=packets, meta=meta, show_status=False)
    summary.sessions = sorted(read.sessions.values(), key=lambda row: (row.first_seen or 0.0, row.client, row.server))
    summary.messages = read.messages
    summary.files = _with_transfers(list(read.offers.values()), [item for item in carried.artifacts if item.protocol == "AIM"])
    if read.left_out:
        summary.errors.append(f"{plural(read.left_out, 'message')} beyond the first {_MOST_MESSAGES:,} not listed.")
    times = [ts for ts in (*(row.first_seen for row in summary.sessions), *(row.last_seen for row in summary.sessions),
                           *(row.ts for row in summary.files)) if ts is not None]
    summary.first_seen, summary.last_seen = min(times, default=None), max(times, default=None)
    summary.detections = list(_findings(summary.files))
    return summary
