"""Logons inside other protocols: the NTLM and Kerberos tokens that SMB, RPC,
LDAP, HTTP, mail and the rest carry, each logon with the server's answer.

A token is known by its own first bytes, on any port. How the server takes it
stands in the protocol around it: an SMB status, an HTTP code, an LDAP result.
``--ntlm``, ``--kerberos``, ``--ldap`` and ``--creds`` all read it from here."""

from __future__ import annotations

import base64
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, List, Optional, Tuple, Union

from . import kerberos_wire, ntlm_wire
from .ldap_ber import bind_refusal, iter_ldap_messages
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .services import port_name
from .small_segments import WholeSegments
from .smb_wire import SMB1_MAGIC, SMB2_MAGIC, smb1_blocks, smb1_logon, u16, u32, u64
from .utils import asked_of_a_proxy, env_int, memoize_analysis, plural, time_of, transport_of

MAX_LOGONS = env_int("PCAPPER_MAX_LOGONS", 100_000, minimum=1)

_SEQ = 1 << 32
_LONGEST_CUT = 1 << 16  # bytes kept of a token that goes on in the next segment
_NTLM_TEXT, _NEGOTIATE = b"TlRMTVNTUA", b"egotiate "  # NTLM in base64; the HTTP scheme that carries either
_HTTP_HEADER = re.compile(rb"(?im)^(proxy-)?(?:authorization|www-authenticate|authenticate): *(?:ntlm|negotiate) +([a-z0-9+/=]+)(\r?\n)?")
_TEXT_TOKEN = re.compile(rb"(?m)(?:^|[ =])(TlRMTVNTUA[A-Za-z0-9+/=]+)(\r?\n)?")
_MAIL_PORTS = {25: "SMTP", 465: "SMTP", 587: "SMTP", 110: "POP3", 995: "POP3", 143: "IMAP", 993: "IMAP", 119: "NNTP", 563: "NNTP", 21: "FTP"}
_MAIL_ANSWER = re.compile(rb"(?i)(?:(2\d\d)|([45]\d\d)|(\+OK)|(-ERR)|[a-z0-9.]+ (?:(OK)|(NO|BAD)))\b")
_RPC_ANSWER = re.compile(rb"\x05[\x00\x01]([\x02\x03\x0d])[\x00-\xff]([\x00\x10])\x00\x00\x00", re.S)
_LDAP_PORTS, _KDC_PORTS, _SQL_PORT = frozenset({389, 636, 3268, 3269}), frozenset({88, 464}), 1433
_MORE_PROCESSING = 0xC0000016
_NEGOTIATE_SMB1, _LOGON_SMB1 = 0x72, 0x73


def _marked(data: bytes) -> bool:
    """Whether a token may start in these bytes."""
    return ntlm_wire.SIGNATURE in data or kerberos_wire.OPENING in data or _NTLM_TEXT in data or _NEGOTIATE in data or SMB1_MAGIC in data


@dataclass
class Logon:
    """A client that proves to a server who it is, or, without a ``proof``
    and a ``ticket``, only asked the server for its challenge."""

    client: str
    client_port: int
    server: str
    port: int
    carrier: str  # the protocol around it
    packet: int
    ts: Optional[float]
    accepted: Optional[bool] = None  # None: no answer captured
    reason: str = ""  # of a refusal
    offer: Optional[ntlm_wire.Message] = None
    challenge: Optional[ntlm_wire.Message] = None
    proof: Optional[ntlm_wire.Message] = None
    ticket: Optional[kerberos_wire.Message] = None
    by_proxy: bool = False  # the server was asked, as a proxy, for the site that wants the logon

    @property
    def ends(self) -> Tuple[str, int, str, int]:
        return self.client, self.client_port, self.server, self.port


@dataclass(frozen=True)
class LogonReading:
    path: Path
    total_packets: int = 0
    # Of NTLM: offers, challenges, answers to them; and the answers that old SMB carries without NTLMSSP.
    message_counts: Tuple[int, int, int, int] = (0, 0, 0, 0)
    logons: List[Logon] = field(default_factory=list)  # in the order in which the clients proved themselves
    errors: List[str] = field(default_factory=list)


@dataclass
class _Cut:
    """The start of a token that goes on in the next segment."""

    due: int  # sequence number of that one
    data: bytes
    carrier: str
    place: Any
    at: int  # where it began, for the token's own position
    packet: int
    ts: Optional[float]


class _Link:
    """One connection."""

    __slots__ = ("offers", "asked", "waiting", "seen", "cut", "open", "greeting", "by_proxy")

    def __init__(self) -> None:
        self.open = False  # something of a logon is still to come
        self.by_proxy = False
        self.offers: List[Logon] = []  # those that wait for the server's challenge
        self.asked: dict[Any, Logon] = {}  # ... for the client's answer to it, by the session that the carrier names
        self.waiting: dict[Any, Logon] = {}  # ... for the server's verdict
        self.seen: set[Tuple[str, int]] = set()  # tokens by sender and place, against segments sent or captured twice
        self.cut: dict[str, _Cut] = {}  # by sender
        self.greeting: Optional[ntlm_wire.Message] = None  # an old SMB server's challenge, for all logons of the connection


_Token = Union[ntlm_wire.Message, kerberos_wire.Message]


def _smb_before(data: bytes, at: int) -> Optional[Tuple[str, Any, bool]]:
    """What the SMB message says in which a token stands: the carrier, the
    session, and whether it only sets one up."""
    start = max(data.rfind(SMB2_MAGIC, 0, at), data.rfind(SMB1_MAGIC, 0, at))
    if start < 0 or at - start < 32:
        return None
    if data[start] == 0xFE:
        return ("SMB", u64(data, start + 40), True) if u16(data, start + 12) == 1 else ("RPC", None, False)
    return ("SMB", u16(data, start + 28), True) if data[start + 4] == 0x73 else ("RPC", None, False)


def _old_smb(data: bytes) -> Iterator[Tuple[int, Optional[ntlm_wire.Message]]]:
    """What SMB1 carries of NTLM without NTLMSSP (MS-CIFS 2.2.4.52 and 2.2.4.53): the
    server's challenge in its first answer, and the client's answers to it.
    None for a logon that goes on in the next segment."""
    at = data.find(SMB1_MAGIC)
    while at >= 0:
        message = data[at:]
        kind = message[4] if len(message) > 40 else 0
        if kind in (_NEGOTIATE_SMB1, _LOGON_SMB1):
            words, body, _start = smb1_blocks(message).get(kind, (b"", b"", 0))
            wide = bool(u16(message, 10) & 0x8000)
            if kind == _NEGOTIATE_SMB1 and message[9] & 0x80 and len(words) == 34 and words[33] == 8 and len(body) >= 8:
                names = body[8:].decode("utf-16le" if wide else "cp1252", "replace").split("\0")
                yield at, ntlm_wire.Message(ntlm_wire.CHALLENGE, 8, challenge=body[:8], names=dict(zip((2, 1), names)))
            elif kind == _LOGON_SMB1 and not message[9] & 0x80 and len(words) == 26:
                lm, nt = u16(words, 14), u16(words, 16)
                if len(body) < u16(message, 59):
                    yield at, None
                elif (nt >= 24 or lm == 24) and len(body) >= lm + nt:
                    user, domain = smb1_logon(message)
                    answers = {"lm_response": body[:lm], "nt_response": body[lm : lm + nt]}
                    yield at, ntlm_wire.Message(ntlm_wire.PROOF, lm + nt, domain=domain, user=user, **answers)
        at = data.find(SMB1_MAGIC, at + 4)


def _carrier(data: bytes, at: int, port: int, is_tcp: bool) -> Tuple[str, Any]:
    """The protocol around a token, and the session of it that is meant."""
    smb = _smb_before(data, at) if port in (445, 139) or data[4:8] in (SMB1_MAGIC, SMB2_MAGIC) else None
    if smb:
        return smb[0], smb[1]
    if data[:1] == b"\x05" and data[1:2] in (b"\x00", b"\x01") and data[2:3] in (b"\x0b", b"\x0c", b"\x0e", b"\x0f", b"\x10"):
        return "RPC", None
    if port in _LDAP_PORTS or (data[:1] == b"\x30" and b"GSS-SPNEGO" in data[:at]):
        return "LDAP", None
    if port == _SQL_PORT or (data[:1] in (b"\x04", b"\x10", b"\x11") and int.from_bytes(data[2:4], "big") == len(data)):
        return "MSSQL", None
    return port_name(port, is_tcp) or ("TCP" if is_tcp else "UDP") + f"/{port}", None


def _decoded(text: bytes) -> bytes:
    try:
        return base64.b64decode(text + b"=" * (-len(text) % 4))
    except ValueError:
        return b""


def _binary_tokens(data: bytes) -> Iterator[Tuple[int, Optional[_Token]]]:
    """(place, token); None for one that is cut."""
    at = data.find(ntlm_wire.SIGNATURE)
    while at >= 0:
        message = ntlm_wire.read_message(data[at:])
        if message is not None:
            yield at, message if message.kind else None
        at = data.find(ntlm_wire.SIGNATURE, at + max(message.size if message else 0, 8))
    for at, shown in kerberos_wire.tokens_in(data):
        yield at, None if shown.kind == kerberos_wire.AP_REQ and not (shown.ticket and shown.ticket.mark and shown.shown_with) else shown


def _tokens(data: bytes) -> Iterator[Tuple[int, str, Optional[_Token], bool]]:
    """(place, carrier where the token itself tells it, token, whether the
    client sends it) of all in a segment. An unfinished one has none."""
    for at, token in _binary_tokens(data):
        yield at, "", token, _from_client(token)
    if _NTLM_TEXT not in data and _NEGOTIATE not in data:
        return
    http = False
    for found in _HTTP_HEADER.finditer(data):
        http = True
        carrier = "HTTP proxy" if found[1] else "HTTP"
        inside = [token for _at, token in _binary_tokens(_decoded(found[2]))]
        if not found[3] and found.end() == len(data):
            yield found.start(), carrier, None, True
        elif inside and inside[0] is not None:
            yield found.start(), carrier, inside[0], _from_client(inside[0])
    if not http:
        for found in _TEXT_TOKEN.finditer(data):
            token = ntlm_wire.read_message(_decoded(found[1]))
            if not found[2] and found.end() == len(data):
                yield found.start(1), "", None, True
            elif token is not None and token.kind:
                yield found.start(1), "", token, _from_client(token)


def _from_client(token: Optional[_Token]) -> bool:
    if isinstance(token, ntlm_wire.Message):
        return token.kind != ntlm_wire.CHALLENGE
    return token is None or token.kind == kerberos_wire.AP_REQ


# --- the servers' answers ----------------------------------------------------------
_Verdict = Tuple[Optional[bool], str]  # accepted, why not


def _status(status: int) -> _Verdict:
    return status == 0, "" if status == 0 else ntlm_wire.NT_REASONS.get(status, f"status 0x{status:08X}")


_DOS_LOGON = {
    (2, 2): "wrong account or password", (1, 5): "access denied", (2, 5): "access denied", (2, 0x8BF): "account expired",
    (2, 0x8C2): "password expired",
}


def _in_old_smb(data: bytes, at: int) -> Tuple[str, int]:
    """What answers a logon without NTLMSSP has its number: the session gets one of its own only then."""
    return "message", u16(data, at + 30)


def _smb_answers(data: bytes) -> Iterator[Tuple[Any, _Verdict]]:
    """What a server says to the session setups that it answers in a segment."""
    at = data.find(SMB2_MAGIC)
    while at >= 0:
        if len(data) >= at + 48 and u16(data, at + 12) == 1 and data[at + 16] & 1 and u32(data, at + 8) != _MORE_PROCESSING:
            yield u64(data, at + 40), _status(u32(data, at + 8))
        at = data.find(SMB2_MAGIC, at + 4)
    at = data.find(SMB1_MAGIC)
    while at >= 0:
        if len(data) >= at + 32 and data[at + 4] == 0x73 and data[at + 9] & 0x80 and u32(data, at + 5) != _MORE_PROCESSING:
            nt_status = u16(data, at + 10) & 0x4000 or not u32(data, at + 5)
            verdict = _status(u32(data, at + 5)) if nt_status else (False, _DOS_LOGON.get((data[at + 5], u16(data, at + 7)), "refused"))
            yield u16(data, at + 28), verdict
            yield _in_old_smb(data, at), verdict
        at = data.find(SMB1_MAGIC, at + 4)


def _rpc_answer(data: bytes) -> Optional[_Verdict]:
    """An RPC server doesn't answer a proof: that it carries out the calls
    behind it, or refuses them, tells."""
    for found in _RPC_ANSWER.finditer(data):
        order = "little" if found[2] == b"\x10" else "big"
        if found[1] == b"\x02":
            return True, ""
        if found[1] == b"\x0d":
            return False, "logon not accepted"
        code = int.from_bytes(data[found.start() + 24 : found.start() + 28], order)  # type: ignore[arg-type]
        return (False, "access denied") if code == 5 else (False, "security error") if code == 0x721 else (True, "")
    return None


def _sql_answer(data: bytes) -> Optional[_Verdict]:
    """The first word of the answer to a logon (MS-TDS 2.2.7)."""
    if data[:1] != b"\x04" or len(data) < 16:
        return None
    if data[8] == 0xAA:
        number = u32(data, 11)
        return False, {18456: "wrong account or password", 18452: "account of a domain that is not trusted"}.get(number, f"error {number}")
    return (True, "") if data[8] in (0xAB, 0xAD, 0xE3) else None


def _answer(carrier: str, data: bytes) -> Optional[_Verdict]:
    """What a server's segment says to the logon that waits for it."""
    if carrier.startswith("HTTP"):
        code = int(data[9:12]) if data[:7] == b"HTTP/1." and data[9:12].isdigit() else 0
        if not code or code == 100:
            return None
        return (False, f"HTTP {code}") if code in (401, 407) else (True, "") if code < 500 else (None, f"HTTP {code}")
    if carrier == "LDAP":
        for message in iter_ldap_messages(data):
            if message.op == "BindResponse" and message.result_code not in (None, 14):  # 14: the next message decides
                return message.result_code == 0, bind_refusal(message.result_code or 0, message.diagnostic)
        return None
    if carrier == "RPC":
        return _rpc_answer(data)
    if carrier == "MSSQL":
        return _sql_answer(data)
    if carrier in _MAIL_PORTS.values():
        found = _MAIL_ANSWER.match(data)
        if found:
            fine = bool(found[1] or found[3] or found[5])
            return fine, "" if fine else data[: 80].split(b"\r")[0].decode("latin-1")
    return None


class LogonReader:
    """Follows the connections in which tokens were seen, packet by packet."""

    def __init__(self) -> None:
        self.logons: List[Logon] = []
        self.counts = [0, 0, 0, 0]
        self.full = False
        self.watched: Counter[Tuple[int, int]] = Counter()  # the ports, both ways, of the connections with a logon under way
        self._links: dict[Tuple[str, int, str, int], _Link] = {}

    def feed(self, segment: Tuple[Any, ...], packet: int, ts: Optional[float]) -> None:
        is_tcp, src, dst, sport, dport, seq, flags, data, _lost = segment
        link = self._links.get((src, sport, dst, dport))
        if is_tcp and flags & 0x02:
            if link is not None:  # another connection on the same ports
                self._watch(link, (sport, dport), False)
                self._drop(link, (src, sport, dst, dport))
            return
        if not data or not _KDC_PORTS.isdisjoint((sport, dport)):
            return
        held = link.cut.get(src) if link is not None else None
        carrier: str = ""
        place: Any = None
        position = seq
        if held is not None:
            ahead = (seq - held.due + _SEQ // 2) % _SEQ - _SEQ // 2
            if is_tcp and ahead < 0:
                return  # sent again
            del link.cut[src]  # type: ignore[union-attr]
            if ahead:
                self._rest(link, held, (src, sport, dst, dport))  # type: ignore[arg-type]
            else:
                data, carrier, place, position, packet, ts = held.data + data, held.carrier, held.place, held.at, held.packet, held.ts
        tokens = sorted(_tokens(data), key=lambda item: item[0]) if _marked(data) else []
        if link is None and (tokens or SMB1_MAGIC in data and next(_old_smb(data), None)):
            link = self._links[(src, sport, dst, dport)] = self._links[(dst, dport, src, sport)] = _Link()
        if link is None:
            return
        answered = [entry for entry in link.waiting.items() if entry[1].server == src and entry[1].port == sport]
        if answered:
            self._settle(link, answered, data)
        for at, own, token, asks in tokens:
            if token is None:
                if is_tcp and len(data) - at < _LONGEST_CUT:
                    where = (own, None) if own else (carrier, place) if carrier else _carrier(data, at, dport, True)
                    link.cut[src] = _Cut((position + len(data)) % _SEQ, data[at:], where[0], where[1], (position + at) % _SEQ, packet, ts)
                continue
            mark = (position + at) % _SEQ
            if is_tcp and (src, mark) in link.seen:
                continue
            link.seen.add((src, mark))
            where = (own, None) if own else (carrier, place) if carrier else _carrier(data, at, dport if asks else sport, is_tcp)
            ends = (src, sport, dst, dport) if asks else (dst, dport, src, sport)
            link.by_proxy = link.by_proxy or where[0] == "HTTP" and asks and asked_of_a_proxy(data) is not None
            self._take(link, token, ends, where, packet, ts)
        if SMB1_MAGIC in data:
            self._old(link, data, position, (src, sport, dst, dport), packet, ts)
        self._watch(link, (sport, dport), bool(link.offers or link.asked or link.waiting or link.cut))

    def _old(self, link: _Link, data: bytes, position: int, ends: Tuple[str, int, str, int], packet: int, ts: Optional[float]) -> None:
        for at, message in _old_smb(data):
            mark = (ends[0], (position + at) % _SEQ)
            if mark in link.seen:
                continue
            if message is None:
                if data.find(SMB1_MAGIC, at + 4) < 0 and ends[0] not in link.cut:
                    link.cut[ends[0]] = _Cut((position + len(data)) % _SEQ, data[at:], "SMB", None, mark[1], packet, ts)
                continue
            link.seen.add(mark)
            if message.kind == ntlm_wire.CHALLENGE:
                link.greeting = message
            else:
                self.counts[3] += 1
                self._add(link, _in_old_smb(data, at), Logon(*ends, "SMB", packet, ts, challenge=link.greeting, proof=message))

    def _watch(self, link: _Link, ports: Tuple[int, int], is_open: bool) -> None:
        if link.open != is_open:
            link.open = is_open
            for pair in (ports, ports[::-1]):
                self.watched[pair] += 1 if is_open else -1  # type: ignore[index]
                if not self.watched[pair]:  # type: ignore[index]
                    del self.watched[pair]  # type: ignore[arg-type]

    def _drop(self, link: _Link, ends: Tuple[str, int, str, int]) -> None:
        """The connection is over; what no more comes of it counts as it is."""
        for side in (ends, (*ends[2:], *ends[:2])):
            held = link.cut.pop(side[0], None)
            if held is not None:
                self._rest(link, held, side)  # type: ignore[arg-type]
            self._links.pop(side, None)  # type: ignore[call-overload]
        for logon in (*link.asked.values(), *link.offers):
            self._keep(logon)

    def _rest(self, link: _Link, held: _Cut, ends: Tuple[str, int, str, int]) -> None:
        """Of a token whose end was not captured, the ticket may still say enough."""
        for _at, token in kerberos_wire.tokens_in(held.data):
            if token.kind == kerberos_wire.AP_REQ and token.ticket and token.ticket.service.parts:
                self._take(link, token, ends, (held.carrier, held.place), held.packet, held.ts)

    def _settle(self, link: _Link, waiting: list, data: bytes) -> None:
        if any(logon.carrier == "SMB" for _key, logon in waiting):
            for session, (accepted, reason) in _smb_answers(data):
                logon = link.waiting.pop(session, None)
                if logon is not None:
                    logon.accepted, logon.reason = accepted, reason
        for key, logon in waiting:
            verdict = _answer(logon.carrier, data) if logon.carrier != "SMB" else None
            if verdict is not None:
                logon.accepted, logon.reason = verdict
                link.waiting.pop(key, None)

    def _take(self, link: _Link, token: _Token, ends: Tuple[str, int, str, int], where: Tuple[str, Any], packet: int, ts: Optional[float]) -> None:
        carrier, place = where
        if isinstance(token, kerberos_wire.Message):
            if token.kind == kerberos_wire.AP_REQ:
                self._add(link, place, Logon(*ends, carrier, packet, ts, ticket=token))
            else:  # the server proves itself in turn, or refuses
                for key, logon in [entry for entry in link.waiting.items() if entry[1].ticket is not None and entry[1].ends == ends]:
                    logon.accepted, logon.reason = token.error is None, token.reason
                    del link.waiting[key]
            return
        self.counts[token.kind - 1] += 1
        if token.kind == ntlm_wire.OFFER:
            link.offers.append(Logon(*ends, carrier, packet, ts, offer=token))
        elif token.kind == ntlm_wire.CHALLENGE:
            logon = link.offers.pop(0) if link.offers else Logon(*ends, carrier, packet, ts)
            logon.challenge, logon.by_proxy = token, link.by_proxy
            before = link.asked.get(place)
            if before is not None:
                self._keep(before)
            link.asked[place] = logon
        else:
            logon = link.asked.pop(place, None) or (link.offers.pop(0) if link.offers else Logon(*ends, carrier, packet, ts))
            logon.proof, logon.packet, logon.ts, logon.carrier, logon.by_proxy = token, packet, ts, carrier, link.by_proxy
            self._add(link, place, logon)

    def _keep(self, logon: Logon) -> None:
        if len(self.logons) < MAX_LOGONS:
            self.logons.append(logon)
        else:
            self.full = True

    def _add(self, link: _Link, place: Any, logon: Logon) -> None:
        link.waiting[place] = logon
        self._keep(logon)

    def finish(self) -> List[Logon]:
        """All logons; those that got no further than the server's challenge too."""
        for ends, link in list(self._links.items()):
            if ends in self._links:
                self._drop(link, ends)
        self.logons.sort(key=lambda logon: logon.packet)
        return self.logons


@memoize_analysis
def analyze_logon_tokens(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> LogonReading:
    """Every logon with NTLM or a Kerberos ticket in a capture, whatever carries it."""
    reader = LogonReader()
    skipped = 0
    first_error = ""
    segments = WholeSegments(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True))
    for pkt in segments:
        try:
            if type(pkt) is LitePacket and not _marked(pkt.original):
                if not reader.watched:
                    continue
                ports = pkt.lite_ports()
                if ports is None or ports is not UNSUPPORTED and (ports[1], ports[2]) not in reader.watched:
                    continue
            segment = transport_of(pkt)
            if segment is not None:
                reader.feed(segment, frame_number(pkt, segments.position), time_of(pkt))
        except Exception as exc:  # noqa: BLE001 -- one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    errors = [f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds."] if skipped else []
    logons = reader.finish()
    if reader.full:
        errors.append(f"Only the first {MAX_LOGONS:,} logons are listed (PCAPPER_MAX_LOGONS raises the limit).")
    return LogonReading(path, segments.count, (reader.counts[0], reader.counts[1], reader.counts[2], reader.counts[3]), logons, errors)
