"""DCE/RPC (C706, MS-RPCE) as it travels: every call with its answer, read from
TCP connections on any port, from the named pipes of SMB1 and SMB2/3, and from
datagrams.

The number of a call says little without the interface it belongs to, and that
is named only once, when the client binds: :class:`RpcReader` keeps the
bindings of each connection and of each open pipe, joins the fragments of a
call and matches the answer to it."""

from __future__ import annotations

import struct
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, NamedTuple, Optional, Union

from .ndr import variants_in
from .smb_wire import SMB1_MAGIC, SMB2_MAGIC, SmbMessage, SmbReader, smb1_blocks, smb1_logon, smb1_text, u16, u32, u64, utf16
from .tcp_order import Directions, Messages
from .utils import env_int, ntlm_names, set_add_cap

NO_ANSWER = "no answer captured"
NOT_ASKED = "sent (no answer asked for)"
BROKEN = "no answer: the connection broke"
ANSWERED = "answered"
SMB_PORTS = frozenset({139, 445})
WBEM_SERVICES = "9556dc99-828c-11cf-a37e-00aa003240c7"  # the interface by which WMI is asked and told

_REQUEST, _RESPONSE, _FAULT, _REJECT, _BIND, _BIND_ACK, _BIND_NAK, _ALTER, _ALTER_ACK, _AUTH3 = 0, 2, 3, 6, 11, 12, 13, 14, 15, 16
_KINDS = frozenset({0, 2, 3, 11, 12, 13, 14, 15, 16, 17, 18, 19})
_FROM_SERVER = frozenset({_RESPONSE, _FAULT, _BIND_ACK, _BIND_NAK, _ALTER_ACK, 17})
_SEALED = 6  # RPC_C_AUTHN_LEVEL_PKT_PRIVACY
_PIPE_TRANSCEIVE = 0x0011C017
_PENDING, _MORE = 0x00000103, 0x80000005  # an interim answer; one with more bytes behind it
_PIPE_GONE = frozenset({0xC000014B, 0xC00000B0})  # broken, disconnected
_SMB_HEAD = 1 << 14  # of an SMB message that is kept: more than one fragment through a pipe

MOST_BYTES = 1 << 16  # of the parameters of one call that are kept, if a report doesn't want more
_MOST_LINKS = env_int("PCAPPER_MAX_RPC_CONNECTIONS", 20000, minimum=100)
_MOST_PENDING = 256  # calls of one connection that wait for their answer

_PROFINET = "-6c97-11d1-8271-00a02442df7d"
_FAULTS = {  # C706 appendix E, MS-ERREF 2.1 and 2.2
    0x5: "access denied", 0x6D8: "cannot perform it", 0x6F7: "bad parameters", 0x721: "security error", 0x1C000006: "invalid tag",
    0x1C000007: "invalid bound", 0x1C000009: "rejected", 0x1C00001A: "unknown handle", 0x1C00001B: "out of memory",
    0x1C00001D: "authentication level not supported", 0x1C010002: "no such operation", 0x1C010003: "no such interface",
    0x1C01000B: "protocol error", 0x1C010014: "server too busy", 0x80010105: "the server failed", 0x80010108: "disconnected",
    0x800706D1: "no such operation", 0x80070776: "unknown object",
}
_REFUSALS = {1: "temporary congestion", 2: "limit exceeded", 3: "unknown address", 4: "protocol version not supported",
             8: "authentication type not known", 9: "invalid checksum"}
# How the UUIDs of the transfer syntaxes begin: 64-bit NDR, and one that only negotiates features.
_NDR64, _NEGOTIATION = "71710533", "6cb71c2c"


@dataclass
class RpcCall:
    """One call and its answer. ``request`` and ``response`` are the
    parameters as they stand on the wire (NDR), without header and
    authentication trailer, the fragments joined; at most ``MOST_BYTES`` of
    each (or what the reader was given), and none where they are sealed."""

    client: str
    server: str
    client_port: int
    server_port: int
    pipe: str  # the named pipe it went through; empty on a port of its own
    interface: str  # its UUID; empty when the capture lacks the bind
    opnum: int
    packet: int  # that completes the request, where Wireshark shows it
    ts: Optional[float] = None  # of the request
    answered_ts: Optional[float] = None  # of the answer's first packet
    sealed: bool = False  # authentication level 6: nothing but the operation's number is in clear
    outcome: str = NO_ANSWER  # ANSWERED, "fault: access denied", NOT_ASKED, BROKEN or NO_ANSWER
    account: str = ""  # DOMAIN\user of the NTLM logon it was made under; empty with Kerberos, whose tickets hide it
    big_endian: bool = False  # the byte order of the numbers in ``request``
    ndr64: bool = False  # the parameters are written in the 64-bit form: pointers and sizes of arrays take 8 bytes
    request_size: int = 0  # bytes of the parameters on the wire, sealed ones too
    response_size: int = 0
    object: str = ""  # DCOM: the interface of an object that is called (its IPID)
    # They hold passwords and whole programs: not for the JSON export.
    request: bytes = field(default=b"", repr=False, metadata={"export": False})
    response: bytes = field(default=b"", repr=False, metadata={"export": False})


class SmbLogon(NamedTuple):
    """An NTLM logon at an SMB server, whatever it was for."""

    client: str
    server: str
    account: str
    ts: Optional[float]


class RpcBind(NamedTuple):
    """One interface that a client asked for, and whether it got it."""

    client: str
    server: str
    client_port: int
    server_port: int
    pipe: str
    interface: str
    packet: int
    ts: Optional[float]
    refused: str = ""  # the server's reason; empty when it accepted, or its answer is not in the capture


Event = Union[RpcCall, RpcBind]


def is_wmi(call: RpcCall) -> bool:
    """A call of IWbemServices by what it carries: a query with the name of its
    language, or an object (MS-WMIO 2.2.1)."""
    if call.sealed:
        return False
    if call.opnum in (20, 21, 22, 23):
        return variants_in(call.request[:256])[:1] == ["WQL"]
    return call.opnum in (8, 9, 14, 15, 24, 25) and b"\x78\x56\x34\x12" in call.request


def interface_id(raw: bytes, big_endian: bool = False) -> str:
    if len(raw) != 16:
        return ""
    return str(uuid.UUID(bytes=raw) if big_endian else uuid.UUID(bytes_le=raw))


def opens_rpc(data: bytes) -> bool:
    """Whether bytes can open a connection-oriented RPC message (C706 12.6.3.1)."""
    return (data[:2] in (b"\x05\x00", b"\x05\x01") and len(data) >= 8 and data[2] in _KINDS and data[4] in (0x00, 0x10)
            and data[5] < 4 and data[6:8] == b"\0\0")


def _size(data: Any) -> Optional[int]:
    """How long the message is that ``data`` opens with (:class:`Messages`)."""
    head = bytes(data[:16])
    if len(head) < 8:
        return None if head[:1] == b"\x05" and head[1:2] in (b"", b"\x00", b"\x01") else 0
    if not opens_rpc(head):
        return 0
    if len(head) < 16:
        return None
    size, auth = struct.unpack("<HH" if head[4] else ">HH", head[8:12])
    return size if size >= 16 and (not auth or auth + 24 <= size) else 0


def _fault(code: int) -> str:
    return f"fault: {_FAULTS.get(code, f'0x{code:08x}')}"


def _account(names: tuple) -> str:
    user, domain, _workstation = names
    return f"{domain}\\{user}" if domain and user else user or "anonymous"


class _Link:
    """The state of one connection, or of one open pipe."""

    __slots__ = ("ends", "pipe", "interfaces", "wide", "asked", "accounts", "account", "calls", "parts")

    def __init__(self, ends: tuple, pipe: str = "") -> None:
        self.ends, self.pipe = ends, pipe  # (client, server, client port, server port)
        self.interfaces: dict[int, str] = {}  # context id: interface
        self.wide: set[int] = set()  # the contexts in 64-bit NDR
        self.asked: dict[int, list[RpcBind]] = {}  # call id: what a bind asked for, until the answer
        self.accounts: dict[int, str] = {}  # security context: who logged on
        self.account = ""  # the last of them, or that of the SMB session
        self.calls: OrderedDict[int, RpcCall] = OrderedDict()  # call id: waits for its answer
        self.parts = (bytearray(), bytearray())  # of a pipe: what has come of a message, to the server and back

    def cut(self, answers: bool, data: bytes) -> list[bytes]:
        """The whole messages in what went through a pipe one way. Reads and
        writes cut them as the buffers are, but a message opens where one does."""
        waiting = self.parts[answers]
        if waiting and opens_rpc(data) and (_size(waiting) or 0) != len(waiting) + len(data):
            waiting.clear()  # the rest of the last one is not in the capture
        waiting += data
        out: list[bytes] = []
        while waiting:
            size = _size(waiting)
            if size == 0:
                waiting.clear()
            if not size or len(waiting) < size:
                break
            out.append(bytes(waiting[:size]))
            del waiting[:size]
        return out


class RpcReader:
    """Reads the packets fed to it in the order of the capture. ``feed``,
    ``feed_datagram`` and ``finish`` return what became known: bindings, and
    calls once they are answered (at the end those that never were)."""

    def __init__(self, most: int = MOST_BYTES) -> None:
        self.most = most
        self.messages = 0  # RPC messages read
        self.full = False  # there were more connections than are followed at once
        self._tcp = Directions(lambda: Messages(_size), most=2 * _MOST_LINKS)
        self._smb = SmbReader(_SMB_HEAD)
        self._pipes = _Pipes()
        self._links: OrderedDict[tuple, _Link] = OrderedDict()
        self._ports: set[tuple[int, int]] = set()  # of the connections that speak RPC

    @property
    def logons(self) -> list[SmbLogon]:
        return self._pipes.logons

    def names_of(self, server: str) -> set[str]:
        """What clients called an SMB server when they connected to its shares."""
        return self._pipes.names.get(server, set())

    def wants(self, sport: int, dport: int, data: bytes, at: int) -> bool:
        """A quick look at a TCP segment whose payload starts ``at`` in
        ``data``: whether it can matter. An empty one does when segments are
        held back: it tells which bytes will not come any more."""
        return ((sport, dport) in self._ports or sport in SMB_PORTS or dport in SMB_PORTS
                or (data[at : at + 1] == b"\x05" and opens_rpc(data[at : at + 8])))

    def feed(self, src: str, dst: str, sport: int, dport: int, seq: int, data: bytes, *, lost: int = 0, flags: int = 0,
             ack: Optional[int] = None, packet: int = 0, ts: Optional[float] = None) -> list[Event]:
        """One TCP segment."""
        key, back = (src, dst, sport, dport), (dst, src, dport, sport)
        smb = sport in SMB_PORTS or dport in SMB_PORTS
        reader, read = (self._smb, self._smb_messages) if smb else (self._tcp, self._messages)
        out: list[Event] = []
        if flags & 0x02 and key in reader and reader.opens(key, seq):
            out = read(reader.restart(key) + reader.restart(back), None)
            for link in [link for link in self._links if link[:4] in (key, back)]:
                out += self._drop(link)
        if ack is not None and flags & 0x10 and back in reader.waiting:
            out += read(reader.acknowledged(back, ack), None)
        if data and (smb or (sport, dport) in self._ports or opens_rpc(data)):
            if not smb:
                self._ports |= {(sport, dport), (dport, sport)}
            out += read(reader.feed(key, seq, data, lost, (key, packet, ts)), (key, packet, ts))
        if flags & 0x05 and back in self._links:  # the server hangs up
            out += self._break(self._links[back])
        return out

    def feed_datagram(self, src: str, dst: str, sport: int, dport: int, data: bytes, *, packet: int = 0,
                      ts: Optional[float] = None) -> list[Event]:
        """One UDP datagram, if it is RPC's (C706 12.5)."""
        found = datagram(data)
        if found is None:
            return []
        self.messages += 1
        answers = found.kind in (_RESPONSE, _FAULT, _REJECT)
        if found.kind != _REQUEST and not answers:
            return []
        ends = (dst, src, dport, sport) if answers else (src, dst, sport, dport)
        link = self._link((ends[0], ends[1], "datagrams", found.activity), ends)
        if not answers:
            if found.number not in link.calls:  # else sent again, or a further fragment
                link.calls[found.number] = RpcCall(
                    *ends, "", found.interface, found.opnum, packet, ts, sealed=found.sealed, big_endian=found.big_endian,
                    outcome=NOT_ASKED if found.unanswered else NO_ANSWER, request_size=len(found.body), request=found.body)
            return self._crowd(link)
        call = link.calls.pop(found.number, None)
        if call is None:
            return []
        call.answered_ts = ts
        call.outcome = ANSWERED if found.kind == _RESPONSE else _fault(int.from_bytes(found.body[:4], "big" if found.big_endian else "little"))
        call.response = found.body if found.kind == _RESPONSE else b""
        call.response_size = len(call.response)
        return [call]

    def finish(self) -> list[Event]:
        """The end of the capture."""
        out = self._smb_messages(self._smb.finish(), None) + self._messages(self._tcp.finish(), None)
        for key in list(self._links):
            out += self._drop(key)
        return out

    # ---- connections and pipes ----------------------------------------------

    def _link(self, key: tuple, ends: tuple, pipe: str = "") -> _Link:
        link = self._links.get(key)
        if link is None:
            link = self._links[key] = _Link(ends, pipe)
            if len(self._links) > _MOST_LINKS:
                self.full = True
                self._links.popitem(last=False)
        else:
            self._links.move_to_end(key)
        return link

    def _drop(self, key: tuple) -> list[Event]:
        link = self._links.pop(key, None)
        if link is None:
            return []
        return [bind for asked in link.asked.values() for bind in asked if bind.interface] + list(link.calls.values())  # type: ignore[operator]

    def _break(self, link: _Link) -> list[Event]:
        calls = list(link.calls.values())
        link.calls.clear()
        for call in calls:
            call.outcome = BROKEN if call.answered_ts is None else call.outcome
        return calls  # type: ignore[return-value]

    def _crowd(self, link: _Link) -> list[Event]:
        return [link.calls.popitem(last=False)[1]] if len(link.calls) > _MOST_PENDING else []

    def _messages(self, pieces: list, now: Optional[tuple]) -> list[Event]:
        """``now``: the segment just read. It completes what came of its own
        direction; anything else is what the reader held back."""
        out: list[Event] = []
        for piece in pieces:
            if piece.whole:
                key, packet, ts = now if now and now[0] == piece.origin[0] else piece.origin
                ends = (key[1], key[0], key[3], key[2]) if piece.data[2] in _FROM_SERVER else key
                out += self._message(self._link(ends, ends), piece.data, packet, ts)
        return out

    def _smb_messages(self, messages: list[SmbMessage], now: Optional[tuple]) -> list[Event]:
        out: list[Event] = []
        for message in messages:
            key, packet, ts = now if now and now[0] == message.origin[0] else message.origin
            for ends, account, pipe, opened, answers, data in self._pipes.read(key, message.head, ts):
                link = self._link((*ends, opened), ends, pipe)
                link.account = link.account or account
                if data is None:
                    out += self._break(link)
                    continue
                for part in link.cut(answers, data):
                    out += self._message(link, part, packet, ts)
        return out

    # ---- one message (C706 12.6.4) --------------------------------------------

    def _message(self, link: _Link, data: bytes, packet: int, ts: Optional[float]) -> list[Event]:
        self.messages += 1
        kind, order = data[2], "<" if data[4] else ">"
        auth, call_id = struct.unpack_from(order + "HI", data, 10)
        sealed, context, stop = False, None, len(data)
        if auth:
            trailer = stop - auth - 8
            sealed = data[trailer + 1] == _SEALED
            context = struct.unpack_from(order + "I", data, trailer + 4)[0]
            stop = max(16, trailer - data[trailer + 2])
            if kind in (_BIND, _ALTER, _AUTH3):
                names = ntlm_names(data[trailer + 8 :])
                if names is not None:
                    link.account = link.accounts[context] = _account(names)
        body = data[:stop]
        if kind in (_BIND, _ALTER):
            return self._bind(link, body, call_id, order, packet, ts)
        if kind in (_BIND_ACK, _ALTER_ACK, _BIND_NAK):
            return self._bound(link, body, call_id, order)
        if kind == _REQUEST and len(body) >= 24:
            return self._asked(link, body, call_id, order, sealed, context, packet, ts)
        if kind in (_RESPONSE, _FAULT) and len(body) >= 24:
            return self._answered(link, body, call_id, order, sealed, ts)
        return []

    def _bind(self, link: _Link, data: bytes, call_id: int, order: str, packet: int, ts: Optional[float]) -> list[Event]:
        asked: list[RpcBind] = []
        at = 28
        for _ in range(data[24] if len(data) > 28 else 0):
            if at + 28 > len(data):
                break
            context, transfers = struct.unpack_from(order + "HB", data, at)
            interface = interface_id(data[at + 4 : at + 20], order == ">")
            encoding = (data[at + 24 : at + 28] if order == ">" else data[at + 24 : at + 28][::-1]).hex()
            link.interfaces[context] = interface
            (link.wide.add if encoding == _NDR64 else link.wide.discard)(context)
            if encoding == _NEGOTIATION:
                interface = ""
            asked.append(RpcBind(*link.ends, link.pipe, interface, packet, ts))
            at += 24 + 20 * transfers
        before = link.asked.pop(call_id, [])
        link.asked[call_id] = asked
        return [bind for bind in before if bind.interface]

    def _bound(self, link: _Link, data: bytes, call_id: int, order: str) -> list[Event]:
        """The answer to a bind: a result for each offer, in the order of the
        offers. An interface may be offered in two encodings, and one that is
        accepted is enough."""
        asked = link.asked.pop(call_id, [])
        if data[2] == _BIND_NAK:
            code = struct.unpack_from(order + "H", data, 16)[0] if len(data) >= 18 else 0
            results, reason = [code + 1] * len(asked), _REFUSALS.get(code, "refused")
        else:
            at = (26 + struct.unpack_from(order + "H", data, 24)[0] + 3) & ~3 if len(data) >= 26 else len(data)
            count, reason = data[at] if at < len(data) else 0, "no such interface"
            results = [struct.unpack_from(order + "H", data, at + 4 + 24 * n)[0] for n in range(count) if at + 6 + 24 * n <= len(data)]
        accepted = {bind.interface for bind, result in zip(asked, results + [0] * len(asked)) if not result}
        once = {bind.interface: bind for bind in reversed(asked) if bind.interface}
        return [bind if name in accepted else bind._replace(refused=reason) for name, bind in reversed(list(once.items()))]

    def _asked(self, link: _Link, data: bytes, call_id: int, order: str, sealed: bool, context: Optional[int], packet: int,
               ts: Optional[float]) -> list[Event]:
        body = data[40 if data[3] & 0x80 else 24 :]  # a DCOM call names its object in front
        known = link.calls.get(call_id)
        if known is not None and not data[3] & 0x01:  # a further fragment
            known.request_size += len(body)
            if not known.sealed:
                known.request += body[: max(0, self.most - len(known.request))]
            return []
        presentation, opnum = struct.unpack_from(order + "HH", data, 20)
        link.calls[call_id] = RpcCall(
            *link.ends, link.pipe, link.interfaces.get(presentation, ""), opnum, packet, ts, sealed=sealed, big_endian=order == ">",
            account=link.accounts.get(context, link.account) if context is not None else link.account,
            ndr64=presentation in link.wide, request_size=len(body), request=b"" if sealed else body[: self.most],
            object=interface_id(data[24:40], order == ">") if data[3] & 0x80 else "")
        return [known] if known is not None else self._crowd(link)

    def _answered(self, link: _Link, data: bytes, call_id: int, order: str, sealed: bool, ts: Optional[float]) -> list[Event]:
        call = link.calls.get(call_id)
        if call is None:
            return []
        if call.answered_ts is None:
            call.answered_ts = ts
        if data[2] == _FAULT:
            call.outcome = _fault(struct.unpack_from(order + "I", data, 24)[0] if len(data) >= 28 else 0)
        else:
            call.outcome = ANSWERED
            call.response_size += len(data) - 24
            if not sealed:
                call.response += data[24 : 24 + max(0, self.most - len(call.response))]
            if not data[3] & 0x02:
                return []  # more fragments follow
        del link.calls[call_id]
        return [call]


class Datagram(NamedTuple):
    """A connectionless RPC message. Each side writes numbers and UUIDs in its
    own byte order."""

    kind: int
    interface: str
    activity: str
    number: int  # of the call within its activity
    opnum: int
    big_endian: bool
    sealed: bool
    unanswered: bool  # the client wants no answer ("maybe")
    body: bytes


def datagram(data: bytes) -> Optional[Datagram]:
    """The message that a UDP payload is; None for another protocol's, and
    for PROFINET's, which profinet_wire reads."""
    if len(data) < 80 or data[0] != 4 or data[1] > 10 or data[4] not in (0x00, 0x10) or data[5] > 3 or data[6]:
        return None
    big = not data[4]
    number, opnum, _ihint, _ahint, size = struct.unpack_from((">" if big else "<") + "IHHHH", data, 64)
    interface = interface_id(data[24:40], big)
    if size > len(data) - 80 or data[78] not in (0, 1, 9, 10, 14, 16, 68) or not any(data[24:40]) or interface.endswith(_PROFINET):
        return None
    sealed = data[78] != 0  # the level stands in a verifier behind the body, that differs from one type to the next
    return Datagram(data[1], interface, interface_id(data[40:56], big), number, opnum, big, sealed,
                    bool(data[2] & 0x10), b"" if sealed else data[80 : 80 + size])


class _Pipes:
    """What the messages of SMB carry through named pipes, and which pipe it is."""

    def __init__(self) -> None:
        self._open: dict[tuple, tuple[str, int]] = {}  # (connection, session, file id): name, and which open it is
        self._opens = 0
        self._shares: set[tuple] = set()  # (connection, session, tree id) of a share for pipes
        self._accounts: dict[tuple, str] = {}  # (connection, session)
        self.logons: list[SmbLogon] = []
        self.names: dict[str, set[str]] = {}  # server: the names its clients used for it
        self._unread: dict[tuple, Any] = {}  # (connection, session): the file with more to read
        self._waiting: OrderedDict[tuple, Any] = OrderedDict()  # (connection, ids of a request): what the answer is about

    def read(self, key: tuple, head: bytes, ts: Optional[float]) -> list[tuple[tuple, str, str, tuple, bool, Optional[bytes]]]:
        """[(ends, account, pipe, the open file, whether it is an answer,
        bytes)], without bytes when the pipe broke."""
        if head[:4] == SMB2_MAGIC and len(head) >= 68:
            return self._smb2(key, head, ts)
        if head[:4] == SMB1_MAGIC and len(head) >= 35:
            return self._smb1(key, head, ts)
        return []

    def _logon(self, ends: tuple, session: int, names: tuple, ts: Optional[float]) -> str:
        account = self._accounts[(ends, session)] = _account(names)
        if len(self.logons) < _MOST_LINKS:
            self.logons.append(SmbLogon(ends[0], ends[1], account, ts))
        return account

    def _called(self, server: str, path: str) -> None:
        name = path.lstrip("\\").split("\\", 1)[0].lower()
        if path.startswith("\\\\") and name:
            set_add_cap(self.names.setdefault(server, set()), name, max_size=16)

    def _wait(self, key: tuple, value: Any) -> None:
        self._waiting[key] = value
        if len(self._waiting) > 20_000:
            self._waiting.popitem(last=False)

    def _opened(self, file: tuple, name: str) -> None:
        self._opens += 1
        self._open[file] = name, self._opens

    def _through(self, ends: tuple, session: int, file: Any, answers: bool, data: bytes, status: int = 0, user: int = 0) -> list:
        """``session`` (SMB2) or ``user`` (SMB1) is who the message is from."""
        opened = (ends, session, file)
        if status in _PIPE_GONE and opened in self._open:
            name, number = self._open[opened]
            return [(ends, "", name, (file, number), True, None)]
        if opened not in self._open:
            if not opens_rpc(data):
                return []  # a file, or a pipe for something else
            self._opened(opened, "")  # before the capture began
        name, number = self._open[opened]
        return [(ends, self._accounts.get((ends, session or user), ""), name, (file, number), answers, data)] if data else []

    def _smb2(self, key: tuple, head: bytes, ts: Optional[float]) -> list:
        """MS-SMB2 2.2. The header has 64 bytes; offsets count from its start."""
        status, command, answers, tree, session = u32(head, 8), u16(head, 12), bool(head[16] & 1), u32(head, 36), u64(head, 40)
        ends = (key[1], key[0], key[3], key[2]) if answers else key
        body, asked = head[64:], (ends, session, u64(head, 24))
        if answers and status == _PENDING:
            return []
        if command == 1 and not answers:
            names = ntlm_names(head)
            if names is not None:
                self._logon(ends, session, names, ts)
        elif command == 3 and not answers and len(body) >= 8:
            self._called(ends[1], utf16(head[u16(body, 4) : u16(body, 4) + u16(body, 6)]))
        elif command == 3 and answers and not status and body[2:3] == b"\x02":
            self._shares.add((ends, session, tree))
        elif command == 5 and not answers and len(body) >= 56:
            if (ends, session, tree) in self._shares:
                self._wait(asked, utf16(head[u16(body, 44) : u16(body, 44) + u16(body, 46)]))
        elif command == 5 and answers and len(body) >= 80:
            name = self._waiting.pop(asked, None)
            if name is not None and not status:
                self._opened((ends, session, body[64:80]), name)
        elif command == 8 and not answers and len(body) >= 32:
            self._wait(asked, body[16:32])
        elif command == 8 and answers:
            file = self._waiting.pop(asked, None) or self._unread.get((ends, session))
            self._unread[(ends, session)] = file if status == _MORE else None
            return self._through(ends, session, file, True, head[body[2] : body[2] + u32(body, 4)] if len(body) >= 16 else b"", status)
        elif command == 9 and not answers and len(body) >= 48:
            return self._through(ends, session, body[16:32], False, head[u16(body, 2) : u16(body, 2) + u32(body, 4)])
        elif command == 11 and not answers and len(body) >= 48 and u32(body, 4) == _PIPE_TRANSCEIVE:
            self._wait(asked, body[8:24])
            return self._through(ends, session, body[8:24], False, head[u32(body, 24) : u32(body, 24) + u32(body, 28)])
        elif command == 11 and answers:
            whole = len(body) >= 48 and u32(body, 4) == _PIPE_TRANSCEIVE
            file = self._waiting.pop(asked, None) or (body[8:24] if whole else None)
            if status == _MORE:
                self._unread[(ends, session)] = file
            return self._through(ends, session, file, True, head[u32(body, 32) : u32(body, 32) + u32(body, 36)] if whole else b"", status)
        return []

    def _smb1(self, key: tuple, head: bytes, ts: Optional[float]) -> list:
        """MS-CIFS 2.2.4, MS-SMB 2.2.4. File ids belong to the connection."""
        answers = bool(head[9] & 0x80)
        ends = (key[1], key[0], key[3], key[2]) if answers else key
        asked, user = (ends, head[26:28] + head[30:32]), u16(head, 28)  # process and multiplex id
        status = u32(head, 5) if answers and u16(head, 10) & 0x4000 else 0
        blocks = smb1_blocks(head)
        out: list = []

        def part(words: bytes, length: int, offset: int, more: int = 0) -> bytes:
            return head[u16(words, offset) : u16(words, offset) + u16(words, length) + (u16(words, more) << 16 if more else 0)]

        if 0x73 in blocks:  # Session Setup: the answer gives the user a number
            names = None if answers else ntlm_names(head)
            plain = ("", "") if answers or names is not None else smb1_logon(head)
            if names is not None or plain[0]:
                self._wait((*asked, 0x73), self._logon(ends, user, names or (*plain, ""), ts))
            elif answers and not status and (*asked, 0x73) in self._waiting:
                self._accounts[(ends, user)] = self._waiting.pop((*asked, 0x73))
        if 0x75 in blocks and not answers and len(blocks[0x75][0]) >= 8:  # Tree Connect: a password stands before the path
            words, data, start = blocks[0x75]
            self._called(ends[1], smb1_text(head, data, start, u16(words, 6)))
        if 0xA2 in blocks:  # NT Create
            words, data, start = blocks[0xA2]
            if not answers:
                self._wait((*asked, 0xA2), smb1_text(head, data, start).lstrip("\\"))
            elif len(words) >= 7:
                name = self._waiting.pop((*asked, 0xA2), None)
                if name is not None and (len(words) < 65 or u16(words, 63)):  # the kind of resource: 0 is a file
                    self._opened((ends, 0, u16(words, 5)), name)
        if 0x2F in blocks and not answers and len(blocks[0x2F][0]) >= 24:  # Write
            words = blocks[0x2F][0]
            out += self._through(ends, 0, u16(words, 4), False, part(words, 20, 22, 18), user=user)
        if 0x2E in blocks:  # Read
            words = blocks[0x2E][0]
            if not answers and len(words) >= 6:
                self._wait((*asked, 0x2E), u16(words, 4))
            elif answers:
                file = self._waiting.pop((*asked, 0x2E), None)
                out += self._through(ends, 0, file, True, part(words, 10, 12) if len(words) >= 14 else b"", status, user)
        if 0x25 in blocks:  # Transaction
            words = blocks[0x25][0]
            if not answers and len(words) >= 32 and u16(words, 28) == 0x26:  # TransactNmPipe
                self._wait((*asked, 0x25), u16(words, 30))
                out += self._through(ends, 0, u16(words, 30), False, part(words, 22, 24), user=user)
            elif answers and (*asked, 0x25) in self._waiting:
                file = self._waiting[(*asked, 0x25)]
                out += self._through(ends, 0, file, True, part(words, 12, 14) if len(words) >= 20 else b"", status, user)
        return out
