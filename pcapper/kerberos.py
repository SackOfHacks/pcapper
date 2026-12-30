"""Kerberos: which accounts asked which KDC for what and whether they got it,
the tickets for services with their encryption, where they were shown, and
what the messages prove of attacks on them.

The messages are read by :mod:`.kerberos_wire`; the tickets that clients show
to services stand in other protocols and come from :mod:`.logon_tokens`. A
ticket names nobody, but the KDC's answer that hands it out does: by its first
bytes a ticket is known again wherever it is shown."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from statistics import fmean
from typing import Any, Deque, Dict, Iterable, List, NamedTuple, Optional, Tuple

from . import kerberos_wire as wire
from .kerberos_wire import AP_REQ, AS_REP, AS_REQ, KRB_ERROR, TGS_REP, TGS_REQ, Message, etype_name
from .lite import UNSUPPORTED, LitePacket
from .logon_tokens import Logon, analyze_logon_tokens
from .logon_tries import ACCOUNTS, Try, guessing_findings
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import Directions, Messages, Piece
from .utils import env_int, format_duration, is_outside, is_unicast_host_ip, memoize_analysis, plural, some, time_of, transport_of

KDC_PORT, PASSWORD_PORT = 88, 464
_PORTS = frozenset({KDC_PORT, PASSWORD_PORT})
MAX_EXCHANGES = env_int("PCAPPER_MAX_KERBEROS_EXCHANGES", 20_000, minimum=100)

LOGON, TICKET, PASSWORD = "logon", "ticket", "password change"
_ROASTED, _COLLECTED = 3, 10  # services of people's accounts whose tickets one client takes: quickly guessed ones, any
_SOON = 60.0  # seconds
# What says that a logon failed for the account's sake, not for a clock's or an option's.
_ABOUT_ACCOUNTS = frozenset({1, wire.UNKNOWN_CLIENT, 12, wire.REVOKED, 21, 23, wire.WRONG_PASSWORD, wire.BAD_INTEGRITY, 62, 66, 71, 72, 75})
# What runs under a computer's own account ("host" stands for most of them) or is the domain itself.
_OF_COMPUTERS = frozenset({
    "host", "cifs", "ldap", "gc", "dns", "rpc", "rpcss", "termsrv", "wsman", "restrictedkrbhost", "krbtgt", "kadmin", "kpasswd", "nfs", "afpserver",
    "http", "dcom", "spooler", "netlogon", "browser", "schedule", "eventlog", "time", "e3514235-4b06-11d1-ab04-00c04fc2dcd2",
    "dfsr-12f9a27c-bf97-4787-9364-d31b6c55eb04", "ntfrs-88f5d2bd-b646-11d2-a6d3-00c04fc9b232", "exchangeab", "exchangerfr", "exchangemdb",
    "smtpsvc", "msserverclustermgmtapi", "msserverclustervirtualserver", "msclustervirtualserver",
    "hyper-v replica service", "microsoft virtual console service", "microsoft virtual system migration service",
})


@dataclass
class KerberosLogon:
    """An account that asked a KDC for the ticket by which it gets others."""

    account: str
    client: str
    kdc: str
    proof: str  # that it sent: "password", "certificate", "armoured", "none"
    encryption: str  # of the proof; without one, of the KDC's answer
    granted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    asked_count: int = 0  # told to prove itself first
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class ServiceTicket:
    """What an account asked of a KDC for a service."""

    account: str  # "" when neither the ticket that it showed nor the answer tells
    client: str
    kdc: str
    service: str
    encryption: str  # of the ticket: the service's own key
    behalf: str = ""  # in whose name, when not its own (S4U)
    granted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class TicketUse:
    """A ticket shown to a service, inside another protocol."""

    account: str  # "" when the KDC's answer with the ticket is not in the capture
    client: str
    server: str
    port: int
    carrier: str
    service: str
    encryption: str
    accepted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class KdcClock:
    kdc: str
    average_offset: float  # seconds by which it is ahead of the capture's


@dataclass(frozen=True)
class KerberosExchange:
    """One request and its answer."""

    packet: int
    ts: Optional[float]
    client: str
    kdc: str
    kind: str  # LOGON, TICKET, PASSWORD
    account: str
    service: str
    proof: str
    encryption: str
    outcome: str


@dataclass(frozen=True)
class Guessable:
    """What lets a password be guessed offline."""

    account: str
    client: str
    kdc: str
    kind: str  # "timestamp": sealed with the password; "reply": to a client that needn't prove it
    mode: int  # of hashcat
    secret: str  # the line that it takes
    packet: int
    ts: Optional[float]
    accepted: Optional[bool]


@dataclass
class KerberosAnalysis:
    path: Path
    total_packets: int = 0
    message_counts: Counter[str] = field(default_factory=Counter)  # to and from the KDCs
    logons: List[KerberosLogon] = field(default_factory=list)
    tickets: List[ServiceTicket] = field(default_factory=list)
    uses: List[TicketUse] = field(default_factory=list)
    exchanges: List[KerberosExchange] = field(default_factory=list)
    kdcs: Counter[str] = field(default_factory=Counter)  # who answered logons and requests for tickets, with how many
    clocks: List[KdcClock] = field(default_factory=list)
    realms: Counter[str] = field(default_factory=Counter)
    guessable: List[Guessable] = field(default_factory=list)
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    # Whose the tickets are that KDCs handed out, by the ticket's mark, for
    # the reports of the protocols in which they are shown.
    holders: Dict[str, str] = field(default_factory=dict, repr=False, metadata={"export": False})

    def accounts(self) -> List[Tuple[str, str, str, Optional[float]]]:
        """(account, host, the service or KDC that took it, when first) of the
        people's accounts that worked on a host; not those of computers."""
        found: Dict[Tuple[str, str, str], Optional[float]] = {}
        for row, server in [(row, row.kdc) for row in (*self.logons, *self.tickets)] + [(use, use.server) for use in self.uses]:
            fine = row.granted_count if not isinstance(row, TicketUse) else row.accepted_count
            if fine and row.account and not is_computer(row.account):
                found.setdefault((row.account, row.client, server), row.first_seen)
        return [(*key, ts) for key, ts in found.items()]


class _Origin(NamedTuple):
    packet: int
    ts: Optional[float]


@dataclass
class _Issued:
    """A ticket that a KDC handed out in the capture."""

    account: str
    client: str
    service: wire.Principal
    forwarded: bool  # to be given to a server that acts for the client
    proof: str = ""  # by which the client got it, if that was the logon
    ts: Optional[float] = None


@dataclass
class _Asked:
    """A request, with the answer once that is there."""

    client: str
    kdc: str
    request: Optional[Message]
    origin: _Origin
    reply: Optional[Message] = None


@dataclass
class _Weak:
    """A ticket for a service of somebody's account, under RC4 or taken in the
    way that tools do."""

    account: str
    client: str
    kdc: str
    service: str
    etype: int
    asked_for_weak: bool
    by_name: bool
    origin: _Origin


def is_computer(account: str) -> bool:
    """The account of a computer (``WS01$@CORP.EXAMPLE``), whose password is
    made up by the machine itself."""
    return account.partition("@")[0].endswith("$")


def local_name(account: str) -> str:
    return account.rpartition("@")[0] or account


def service_name(service: wire.Principal) -> str:
    """``cifs/fs01.corp.example``: without the domain that Windows adds."""
    return "/".join(service.parts[:2])


class _Stream(Messages):
    """What a direction holds of a message is handed on, too, where the
    capture lacks the rest."""

    def skip(self, missing: int, origin: Any) -> list[Piece]:
        return self._begun() + super().skip(missing, origin)

    def flush(self) -> list[Piece]:
        return self._begun()

    def _begun(self) -> list[Piece]:
        out = [Piece(bytes(self.buffer), True, self.key, self.origin)] if len(self.buffer) > 16 and self.size(self.buffer) else []
        self.buffer.clear()
        return out


def _span_of(row: Any, ts: Optional[float]) -> None:
    if ts is not None:
        row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
        row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)


def _add_up(row: Any, other: Any) -> None:
    for count in ("granted_count", "refused_count", "unanswered_count", "asked_count"):
        if hasattr(row, count):
            setattr(row, count, getattr(row, count) + getattr(other, count))
    row.reasons.update(other.reasons)
    _span_of(row, other.first_seen)
    _span_of(row, other.last_seen)


def _outcome(counts: Counter[str]) -> str:
    return ", ".join(f"{reason} ({count:,})" if count > 1 else reason for reason, count in counts.most_common(4))


class _Reader:
    def __init__(self) -> None:
        self.streams = {KDC_PORT: Directions(lambda: _Stream(wire.record_size)), PASSWORD_PORT: Directions(lambda: _Stream(wire.change_size))}
        self.pending: Dict[tuple, List[_Asked]] = defaultdict(list)
        self.changing: Dict[tuple, Deque[tuple]] = defaultdict(deque)  # by connection: the keys in ``pending`` of new passwords
        self.message_counts: Counter[str] = Counter()
        self.kdcs: Counter[str] = Counter()
        self.realms: Counter[str] = Counter()
        self.clocks: Dict[str, List[float]] = defaultdict(list)
        self.logons: Dict[tuple, KerberosLogon] = {}
        self.tickets: Dict[tuple, ServiceTicket] = {}
        self.uses: Dict[tuple, TicketUse] = {}
        self.exchanges: List[KerberosExchange] = []
        self.exchange_count = 0
        self.guessable: Dict[object, Guessable] = {}
        self.issued: Dict[bytes, _Issued] = {}
        self.known_as: Dict[Tuple[str, str], str] = {}  # (KDC, realm as a client writes it) -> as the KDC does
        self.tries: List[Try] = []
        self.written: Dict[str, str] = {}  # account in small letters -> as it was written first
        self.first_seen: Optional[float] = None
        self.last_seen: Optional[float] = None
        # Of the findings:
        self.names: Dict[str, Dict[str, Tuple[str, bool, _Origin, str]]] = defaultdict(dict)  # client -> name: as written, known to the KDC?
        self.unproven: List[Tuple[str, str, str, _Origin, bytes, bool]] = []  # answers to logons without a proof
        self.shown: Dict[bytes, Dict[str, List[Tuple[_Origin, bytes]]]] = defaultdict(lambda: defaultdict(list))  # ticket: by whom
        self.strange: List[Tuple[Tuple[str, str], int, str, str, _Origin]] = []  # ticket-granting tickets that nobody hands out in the capture
        self.sealed_with: Dict[Tuple[str, str], Counter[int]] = defaultdict(Counter)  # (realm, krbtgt of) -> encryption of what KDCs hand out
        self.weak: List[_Weak] = []
        self.taken: Dict[str, List[Tuple[str, str, _Origin]]] = defaultdict(list)  # client: tickets for services that people's accounts run
        self.downgraded: List[Tuple[str, str, str, _Origin, bool]] = []
        self.hinted: Dict[Tuple[str, str, str], tuple] = {}  # (client, KDC, name): the encryption that the KDC proposed, with the salts
        self.failed: Dict[str, Dict[str, Tuple[str, Counter[str], _Origin, str]]] = defaultdict(dict)  # client -> account: why refused
        self.no_aes: Dict[Tuple[str, str], Tuple[str, str, _Origin]] = {}  # (KDC, account): who it knows by RC4 or DES only
        self.outside: Dict[Tuple[str, str], List] = {}
        self.to_itself: List[Tuple[str, str, str, _Origin, Optional[_Issued]]] = []  # tickets of an account for that account

    # --- packets -------------------------------------------------------------------
    def feed(self, segment: tuple, origin: _Origin) -> None:
        is_tcp, src, dst, sport, dport, seq, flags, data, lost = segment
        port = dport if dport in _PORTS else sport
        key = (src, sport, dst, dport)
        streams = self.streams[port]
        if is_tcp:
            if flags & 0x02:
                self._read(port, streams.renews(key, seq) or [])
            elif data:
                self._read(port, streams.feed(key, seq, data, lost, origin))
        elif data:
            self._message(port, key, data, origin)

    def _read(self, port: int, pieces: Iterable[Piece]) -> None:
        for data, whole, key, origin in pieces:
            if whole and data:
                self._message(port, key, data[4:], origin)

    def _message(self, port: int, key: tuple, data: bytes, origin: _Origin) -> None:
        if port == PASSWORD_PORT:
            first, second = wire.read_change(data)
            if first is not None or second is not None:
                self._change(key, first, second, origin)
            return
        message = wire.read_message(data)
        if message is None or message.kind not in (AS_REQ, AS_REP, TGS_REQ, TGS_REP, KRB_ERROR):
            return
        self._seen(message.name, origin)
        src, sport, dst, dport = key
        if message.kind in (AS_REQ, TGS_REQ):
            waiting = self.pending[(src, sport, dst, dport)]
            sent_again = any(one.request and (one.request.number, one.request.kind) == (message.number, message.kind) for one in waiting)
            if not sent_again:
                waiting.append(_Asked(src, dst, message, origin))
            return
        self.kdcs[src] += 1
        waiting = self.pending.get((dst, dport, src, sport)) or []
        wanted = {AS_REP: AS_REQ, TGS_REP: TGS_REQ}.get(message.kind)
        found = next((one for one in waiting if wanted is None or one.request and one.request.kind == wanted), None)
        if found is not None:
            waiting.remove(found)
        else:
            found = _Asked(dst, src, None, origin)
        if message.clock is not None and origin.ts is not None:
            self.clocks[src].append(message.clock - origin.ts)
        found.reply = message
        self._settle(found, origin)

    def _seen(self, name: str, origin: _Origin) -> None:
        self.message_counts[name] += 1
        _span_of(self, origin.ts)

    # --- requests with their answers ---------------------------------------------------
    def _account(self, name: wire.Principal, realm: str, kdc: str) -> str:
        text = str(name)
        if not text:
            return ""
        if "@" in text and name.kind == 10:  # an address that stands for an account
            return text
        realm = self.known_as.get((kdc, realm.lower()), realm).upper()
        return f"{text}@{realm}" if realm else text

    def _settle(self, asked: _Asked, answered: Optional[_Origin] = None) -> None:
        request, reply = asked.request, asked.reply
        if request is not None and reply is not None and reply.realm and reply.kind != KRB_ERROR and request.kind == AS_REQ:
            self.known_as.setdefault((asked.kdc, request.realm.lower()), reply.realm)
        kind = request.kind if request is not None else {AS_REP: AS_REQ, TGS_REP: TGS_REQ}.get(reply.kind if reply else 0, 0)
        if reply is not None and reply.error == wire.TOO_BIG:
            return  # asked again over TCP
        if kind == AS_REQ:
            self._logon(asked)
        elif kind == TGS_REQ:
            self._ticket(asked)
        if reply is not None and reply.kind != KRB_ERROR:
            self._issue(asked, reply)
        elif reply is not None and request is not None and reply.service_realm.upper() not in ("", request.realm.upper()):
            self.realms[reply.service_realm.upper()] += 1  # the KDC's own, where the client asked for another
        if is_outside(asked.client, asked.kdc) and reply is not None:
            self.outside.setdefault((asked.client, asked.kdc), [0, asked.origin])[0] += 1

    def _issue(self, asked: _Asked, reply: Message) -> None:
        ticket = reply.ticket
        if ticket is None or ticket.sealed is None:
            return
        self.realms[ticket.realm.upper()] += 1
        request = asked.request
        forwarded = request is not None and wire.FORWARDED in request.options
        if ticket.mark:
            self.issued.setdefault(ticket.mark, _Issued(
                self._account(reply.client, reply.realm, asked.kdc), asked.client, ticket.service, forwarded,
                request.proof if request is not None and request.kind == AS_REQ else "", asked.origin.ts))
        if ticket.service.parts[:1] == ("krbtgt",):
            self.sealed_with[(ticket.realm.upper(), str(ticket.service).upper())][ticket.sealed.etype] += 1

    def _logon(self, asked: _Asked) -> None:
        request, reply = asked.request, asked.reply
        named = request if request is not None and request.client.parts else reply
        if named is None:
            return
        granted = reply if reply is not None and reply.kind == AS_REP else None
        account = self._account(granted.client, granted.realm, asked.kdc) if granted else self._account(named.client, named.realm, asked.kdc)
        proof = (request.proof or "none") if request is not None else ""
        sealed = (request.timestamp if request is not None else None) or (granted.sealed if granted else None)
        encryption = etype_name(sealed.etype) if sealed else ""
        row = self.logons.setdefault((account.lower(), asked.client, asked.kdc, proof, encryption),
                                     KerberosLogon(account, asked.client, asked.kdc, proof, encryption))
        outcome = self._count(row, asked, granted is not None)
        change = request is not None and request.service.parts[:2] == ("kadmin", "changepw")
        service = "" if named.service.parts[:1] == ("krbtgt",) else str(named.service)
        self._note(asked, PASSWORD if change else LOGON, account, service, proof, encryption, outcome)
        if request is None:
            return
        error = reply.error if reply is not None else None
        self._tried(asked, account, proof, granted is not None, error)
        if error in _ABOUT_ACCOUNTS and account:
            known = self.failed[asked.client].setdefault(account.lower(), (local_name(account), Counter(), asked.origin, asked.kdc))
            known[1][outcome.partition(": ")[2]] += 1
        who = (asked.client, asked.kdc, str(request.client).lower())
        if granted is not None and proof == "none" and account and not is_computer(account):
            mark = granted.ticket.mark if granted.ticket else b""
            self.unproven.append((account, asked.client, asked.kdc, asked.origin, mark, wire.only_weak(request.offered)))
            self._guess(asked, "reply", granted.sealed, granted.hints or self.hinted.get(who, ()), named, True)
        if request.timestamp is not None and error != wire.PREAUTH_REQUIRED:
            told = (granted.hints if granted else reply.hints if reply else ()) or self.hinted.get(who, ())
            self._guess(asked, "timestamp", request.timestamp, told, named, True if granted else None if error is None else False)
            proposed = wire.offers_aes(tuple(etype for etype, _salt in self.hinted.get(who, ())))
            if request.timestamp.etype in wire.WEAK and (proposed or wire.only_weak(request.offered)):
                self.downgraded.append((account, asked.client, asked.kdc, asked.origin, proposed))
        if reply is not None and reply.error == wire.PREAUTH_REQUIRED and reply.hints:
            self.hinted[who] = reply.hints
            if wire.offers_aes(request.offered) and all(etype in wire.WEAK for etype, _salt in reply.hints):
                self.no_aes.setdefault((asked.kdc, who[2]), (account, asked.client, asked.origin))

    def _tried(self, asked: _Asked, account: str, proof: str, granted: bool, error: Optional[int]) -> None:
        name = self.written.setdefault(local_name(account).lower(), local_name(account))
        if proof == "password":
            if granted or error is not None:
                self.tries.append(Try(asked.client, asked.kdc, granted, name, None, asked.origin.packet, asked.origin.ts))
        elif error in (wire.UNKNOWN_CLIENT, wire.REVOKED, wire.PREAUTH_REQUIRED) or granted:
            self.names[asked.client].setdefault(name.lower(), (name, error != wire.UNKNOWN_CLIENT, asked.origin, asked.kdc))

    def _guess(self, asked: _Asked, kind: str, sealed: Optional[wire.Sealed], hints: tuple, named: Message, accepted: Optional[bool]) -> None:
        account = self._account(named.client, named.realm, asked.kdc)
        if sealed is None or is_computer(account) or not named.client.parts:
            return
        realm = self.known_as.get((asked.kdc, named.realm.lower()), named.realm).upper()
        salt = next((salt for etype, salt in hints if etype == sealed.etype), "")
        if not salt and named.client.kind == 10 and sealed.etype != wire.RC4:
            return  # the salt has the account's own name, not the address that was given for it
        mode, line = (wire.timestamp_line if kind == "timestamp" else wire.reply_line)(sealed, "".join(named.client.parts), realm, salt)
        if line and len(self.guessable) < MAX_EXCHANGES:
            # Every logon that worked holds the same password: the first is enough. A refused one may hold another.
            key = (kind, account.lower(), asked.client, asked.kdc) if accepted else line
            self.guessable.setdefault(key, Guessable(account, asked.client, asked.kdc, kind, mode, line, *asked.origin, accepted))

    def _ticket(self, asked: _Asked) -> None:
        request, reply = asked.request, asked.reply
        shown = request.ticket if request is not None else None
        holder = self.issued.get(shown.mark) if shown is not None else None
        granted = reply if reply is not None and reply.kind == TGS_REP else None
        named = self._account(granted.client, granted.realm, asked.kdc) if granted else ""
        account = holder.account if holder else named
        behalf = named if named and named.lower() != account.lower() else request.for_user if request is not None else ""
        asked_for = granted.service if granted else request.service if request is not None else wire.Principal(0, ())
        to_a_user = request is not None and wire.TO_A_USER in request.options
        service = service_name(asked_for) + (" (user-to-user)" if to_a_user else "")
        etype = granted.ticket.sealed.etype if granted and granted.ticket and granted.ticket.sealed else None
        row = self.tickets.setdefault((account.lower(), asked.client, asked.kdc, service.lower(), etype, behalf.lower()),
                                      ServiceTicket(account, asked.client, asked.kdc, service, etype_name(etype), behalf))
        outcome = self._count(row, asked, granted is not None)
        self._note(asked, TICKET, account + (f" for {behalf}" if behalf else ""), str(asked_for), "", etype_name(etype), outcome)
        if shown is not None and shown.mark:
            self.shown[shown.mark][asked.client].append((asked.origin, request.shown_with.mark if request and request.shown_with else b""))
            if holder is None and shown.sealed is not None and shown.service.parts[:1] == ("krbtgt",):
                self.strange.append(((shown.realm.upper(), str(shown.service).upper()), shown.sealed.etype, asked.client, asked.kdc, asked.origin))
        # A ticket for another user (user-to-user) is sealed with a random key.
        if to_a_user and granted is not None and shown is not None and request is not None:
            itself = str(asked_for).partition("@")[0].lower() == local_name(account).lower() != ""
            if itself and shown.mark and [one.mark for one in request.others] == [shown.mark]:
                self.to_itself.append((account, asked.client, asked.kdc, asked.origin, holder))
        if granted is None or etype is None or to_a_user or not _run_by_people(granted.service, etype):
            return
        offered = request.offered if request is not None else ()
        self.taken[asked.client].append((account, service, asked.origin))
        by_name = len(granted.service.parts) == 1  # the account itself, not a service of it: as Impacket asks
        if etype in wire.WEAK or by_name:
            wants_weak = wire.only_weak(offered) or offered[:1] == (wire.RC4,)
            self.weak.append(_Weak(account, asked.client, asked.kdc, service, etype, wants_weak, by_name, asked.origin))

    @staticmethod
    def _count(row: Any, asked: _Asked, granted: bool) -> str:
        """Count the outcome of a request in its row; returns it in words."""
        _span_of(row, asked.origin.ts)
        if granted:
            row.granted_count += 1
            return "granted"
        if asked.reply is None:
            row.unanswered_count += 1
            return "no answer captured"
        if asked.reply.error in (wire.PREAUTH_REQUIRED, wire.GOES_ON) and isinstance(row, KerberosLogon):
            row.asked_count += 1
            return "asked to prove itself first"
        # A KDC of MIT says no more of a wrong password than that the proof does not decrypt.
        reason = "wrong password" if asked.reply.error == wire.BAD_INTEGRITY and isinstance(row, KerberosLogon) else asked.reply.reason
        row.refused_count += 1
        row.reasons[reason] += 1
        return f"refused: {reason}"

    def _note(self, asked: _Asked, kind: str, account: str, service: str, proof: str, encryption: str, outcome: str) -> None:
        self.exchange_count += 1
        if len(self.exchanges) < MAX_EXCHANGES:
            self.exchanges.append(KerberosExchange(*asked.origin, asked.client, asked.kdc, kind, account, service, proof, encryption, outcome))

    def _change(self, key: tuple, first: Optional[Message], second: Optional[Message], origin: _Origin) -> None:
        """A new password: whose it is tells the ticket, its text and the
        answer's are sealed."""
        src, sport, dst, dport = key
        if first is not None and first.kind == AP_REQ:
            holder = self.issued.get(first.ticket.mark) if first.ticket else None
            asked = _Asked(src, dst, first, origin)
            self._seen("password change", origin)
            where = (*key, PASSWORD, holder.account if holder else "")
            self.pending[where].append(asked)
            self.changing[key].append(where)
            return
        if not self.changing.get((dst, dport, src, sport)):
            return
        self._seen("password change", origin)
        where = self.changing[(dst, dport, src, sport)].popleft()
        asked = self.pending[where].pop(0)
        error = next((message for message in (first, second) if message is not None and message.kind == KRB_ERROR), None)
        self._note(asked, PASSWORD, where[5], "", "", "", f"refused: {error.reason}" if error else "answered (sealed)")

    # --- tickets in other protocols ------------------------------------------------------
    def use(self, logon: Logon) -> None:
        shown = logon.ticket.ticket if logon.ticket is not None else None
        if shown is None:
            return
        holder = self.issued.get(shown.mark)
        account, encryption = holder.account if holder else "", etype_name(shown.sealed.etype) if shown.sealed else ""
        service = service_name(shown.service)
        key = (account.lower(), logon.client, logon.server, logon.port, logon.carrier, service.lower(), encryption)
        row = self.uses.setdefault(key, TicketUse(account, logon.client, logon.server, logon.port, logon.carrier, service, encryption))
        origin = _Origin(logon.packet, logon.ts)
        self._seen("ticket shown", origin)
        _span_of(row, logon.ts)
        if logon.accepted:
            row.accepted_count += 1
        elif logon.accepted is None:
            row.unanswered_count += 1
        else:
            row.refused_count += 1
            row.reasons[logon.reason] += 1
        if shown.mark:
            with_ = logon.ticket.shown_with if logon.ticket is not None else None
            self.shown[shown.mark][logon.client].append((origin, with_.mark if with_ else b""))

    def finish(self) -> None:
        for port, streams in self.streams.items():
            self._read(port, streams.finish())
        for where, waiting in list(self.pending.items()):
            for asked in waiting:
                if where[4:5] == (PASSWORD,):
                    self._note(asked, PASSWORD, where[5], "", "", "", "no answer captured")
                else:
                    self._settle(asked)
        self.pending.clear()
        self.logons = self._joined(self.logons)
        self.tickets = self._joined(self.tickets)
        # That a client is told to prove itself first belongs to a logon; a row of its own has only who went no further.
        for key, row in list(self.logons.items()):
            if row.asked_count and not (row.granted_count or row.refused_count or row.unanswered_count):
                other = next((other for place, other in self.logons.items() if place[:3] == key[:3] and other is not row), None)
                if other is not None:
                    _add_up(other, row)
                    del self.logons[key]

    def _joined(self, rows: Dict[tuple, Any]) -> Dict[tuple, Any]:
        """The rows with one spelling for each account: what a client calls a
        realm ("CORP") the KDC may call CORP.EXAMPLE."""
        out: Dict[tuple, Any] = {}
        for key, row in rows.items():
            name, _at, realm = row.account.rpartition("@")
            known = self.known_as.get((row.kdc, realm.lower()), "")
            account = f"{name}@{known.upper()}" if known and name else row.account
            other = out.setdefault((account.lower(), *key[1:]), row)
            if other is row:
                row.account = account
                continue
            if row.granted_count and not other.granted_count:
                other.account = account  # as the KDC writes it
            _add_up(other, row)
        return out


def _run_by_people(service: wire.Principal, etype: int) -> bool:
    """Whether a ticket is for a service that runs under an account with a
    password that somebody chose. Computers have a long random one, and AES
    keys: a web service whose ticket is under RC4 runs under another account."""
    kind = service.parts[0].lower() if service.parts else ""
    if not kind or any(part.partition("@")[0].endswith("$") for part in service.parts):
        return False
    return kind not in _OF_COMPUTERS or kind == "http" and etype in wire.WEAK


# --- findings ------------------------------------------------------------------------
def _finding(
    severity: str, title: str, src: str, dst: str, origin: _Origin, details: str, attack: str = "", evidence: Iterable[str] = ()
) -> Dict[str, object]:
    item: Dict[str, object] = {
        "severity": severity, "summary": title, "details": details, "src": src, "dst": dst, "ts": origin.ts, "packet": origin.packet,
    }
    for key, value in (("attack", attack), ("evidence", list(evidence))):
        if value:
            item[key] = value
    return item


def _span(origins: Iterable[_Origin]) -> str:
    times = [origin.ts for origin in origins if origin.ts is not None]
    return f" within {format_duration(max(times) - min(times))}" if len(times) > 1 and max(times) > min(times) else ""


def _unproven(read: _Reader) -> Iterable[Dict[str, object]]:
    """Tickets handed out without a proof: whoever asks gets something sealed
    with the account's password. The owner goes on to use the ticket, which
    takes the password; who only collects them does not."""
    groups: Dict[Tuple[str, str], list] = defaultdict(list)
    for row in read.unproven:
        groups[(row[1], row[2])].append(row)
    for (client, kdc), rows in groups.items():
        accounts = list(dict.fromkeys(local_name(row[0]) for row in rows))
        idle = [local_name(row[0]) for row in rows if client not in read.shown.get(row[4], {})]
        weak = any(row[5] for row in rows)
        severity = "high" if len(set(idle)) > 1 or weak and idle else "warning" if idle else "low"
        text = f"{some(accounts, 4)}: the KDC doesn't ask for a proof of the password, and its answer lets it be guessed offline"
        text += "; only RC4 asked for" if weak else ""
        if len(set(idle)) == len(accounts):
            text += "; no use of the ticket captured" if len(accounts) == 1 else "; no use of the tickets captured"
        elif not idle:
            text += "; the ticket was used, so the client knew the password"
        yield _finding(severity, "Ticket issued without pre-authentication", client, kdc, rows[0][3], text, "T1558.004" if severity != "low" else "",
                       [f"{row[0]}, packet {row[3].packet:,}" for row in rows[:12]])


def _roasted(read: _Reader) -> Iterable[Dict[str, object]]:
    """Whoever is logged on gets a ticket for any service, sealed with the
    password of the account that runs it."""
    told = set()
    for client in sorted({*read.taken, *(row.client for row in read.weak)}):
        weak = [row for row in read.weak if row.client == client]
        services = list(dict.fromkeys(row.service for row in weak))
        if len(services) >= _ROASTED:
            told.add(client)
            how = "; asked for RC4 first" if any(row.asked_for_weak for row in weak) else ""
            how += "; asked for by the accounts' names, as no Windows does" if any(row.by_name for row in weak) else ""
            who = some(dict.fromkeys(local_name(row.account) or "?" for row in weak), 2)
            yield _finding("high", "Service tickets collected for guessing", client, weak[0].kdc, weak[0].origin,
                           f"{who} took {plural(len(services), 'ticket')} under {etype_name(weak[0].etype)} for services that run under people's "
                           f"accounts{_span(row.origin for row in weak)}: {some(services, 3)}{how}", "T1558.003",
                           [f"{row.service} as {row.account or '?'}, packet {row.origin.packet:,}" for row in weak[:12]])
            continue
        soon = _most_at_once(read.taken.get(client, []))
        names = list(dict.fromkeys(service for _account, service, _origin in soon))
        if len(names) >= _COLLECTED:
            yield _finding("warning", "Service tickets collected for guessing", client, next(iter(read.kdcs), ""), soon[0][2],
                           f"{local_name(soon[0][0]) or '?'} took {plural(len(names), 'ticket')} for services that run under people's accounts"
                           f"{_span(origin for _account, _service, origin in soon)}: {some(names, 3)}", "T1558.003",
                           [f"{service} as {account or '?'}, packet {origin.packet:,}" for account, service, origin in soon[:12]])
    left: Dict[Tuple[str, str], List[_Weak]] = defaultdict(list)
    for row in read.weak:
        if row.client not in told and row.etype in wire.WEAK:
            left[(row.client, row.kdc)].append(row)
    for (client, kdc), weak in left.items():
        services = list(dict.fromkeys(row.service for row in weak))
        yield _finding("low", "Service ticket under RC4 or DES", client, kdc, weak[0].origin,
                       f"{some(services, 3)}: under {etype_name(weak[0].etype)}, by which the password of the account that runs it is quickly "
                       "guessed",
                       evidence=[f"{row.service} as {row.account or '?'}, packet {row.origin.packet:,}" for row in weak[:12]])


def _most_at_once(rows: List[Tuple[str, str, _Origin]]) -> List[Tuple[str, str, _Origin]]:
    """The tickets of the minute in which a client took the most."""
    timed = sorted((row for row in rows if row[2].ts is not None), key=lambda row: row[2].ts or 0.0)
    best: List[Tuple[str, str, _Origin]] = []
    start = 0
    for stop, row in enumerate(timed, 1):
        while (row[2].ts or 0.0) - (timed[start][2].ts or 0.0) > _SOON:
            start += 1
        if stop - start > len(best):
            best = timed[start:stop]
    return best


def _tried_names(read: _Reader, guessers: set) -> Iterable[Dict[str, object]]:
    for client, names in read.names.items():
        rows = list(names.values())
        unknown = [name for name, known, _origin, _kdc in rows if not known]
        if client in guessers or len(unknown) < ACCOUNTS:
            continue
        there = [name for name, known, _origin, _kdc in rows if known]
        origins = [origin for _name, _known, origin, _kdc in rows]
        text = f"{plural(len(names), 'name')}{_span(origins)}: {len(unknown):,} unknown ({some(unknown, 3)})"
        text += f", {len(there):,} there ({some(there, 4)})" if there else ", none there"
        yield _finding("warning", "Account names tried over Kerberos", client, rows[0][3], min(origins), text, "T1087.002",
                       [f"{name}: {'there' if known else 'unknown'}, packet {origin.packet:,}" for name, known, origin, _kdc in rows[:20]])


def _refused(read: _Reader, guessers: set) -> Iterable[Dict[str, object]]:
    """Logons that failed, too few for a guesser."""
    for client, accounts in read.failed.items():
        if client not in guessers:
            told = [f"{name}: {_outcome(reasons)}" for name, reasons, _origin, _kdc in accounts.values()]
            _name, _reasons, origin, kdc = next(iter(accounts.values()))
            yield _finding("low", "Kerberos logon refused", client, kdc, origin, some(told, 4), evidence=told[4:16])


def _moved(read: _Reader) -> Iterable[Dict[str, object]]:
    """A ticket is of use only with the key that the KDC sent to its owner:
    shown by another host, both were taken from there."""
    for mark, holders in read.shown.items():
        issued = read.issued.get(mark)
        if issued is None or issued.forwarded:
            continue
        own = {used for _origin, used in holders.get(issued.client, [])}
        for host, times in holders.items():
            fresh = [origin for origin, used in times if not used or used not in own]  # the same authenticator: passed on by a proxy
            if host == issued.client or not fresh or ("." in host) != ("." in issued.client):  # nor one host by IPv4 and IPv6
                continue
            if not (is_unicast_host_ip(host) and is_unicast_host_ip(issued.client)):
                continue
            since = fresh[0].ts or 0.0
            later = any((origin.ts or 0.0) > since for origin, _used in holders.get(issued.client, []))
            yield _finding("high" if later else "warning", "Ticket used by another host", host, "", fresh[0],
                           f"the ticket of {issued.account} for {issued.service} was issued to {issued.client}"
                           + (", which goes on using it" if later else ""), "T1550.003", [f"packet {origin.packet:,}" for origin in fresh[:8]])


def _hash_by_certificate(read: _Reader) -> Iterable[Dict[str, object]]:
    """Who logs on with a certificate gets the account's NT hash as well, for
    the sake of services that know no Kerberos: it stands in the ticket's PAC,
    under the key of the logon (MS-PAC 2.6, MS-PKCA 3.1.5.2.1.4). A ticket that
    the account asks for itself, sealed with a key that it has, lets it read
    that: no program needs one but those that want the hash. With a password
    the hash is known anyway."""
    told = set()
    for account, client, kdc, origin, holder in read.to_itself:
        proof = holder.proof if holder else ""
        if proof in ("password", "armoured") or (account.lower(), client, bool(proof)) in told:
            continue
        told.add((account.lower(), client, bool(proof)))
        name = local_name(account)
        since = f"{format_duration(origin.ts - holder.ts)} later " if holder and holder.ts is not None and origin.ts is not None else ""
        if proof == "certificate":
            yield _finding("high", "NT hash asked for with a certificate", client, kdc, origin,
                           f"{name} logged on with a certificate and {since}took a ticket for itself (user-to-user), from which it can read the "
                           "account's NT hash: Certipy, Rubeus and PKINITtools do that", "T1649", [f"packet {origin.packet:,}: {account}"])
        else:
            yield _finding("warning", "Account took a ticket for itself", client, kdc, origin,
                           f"{name}, by user-to-user: after a logon with a certificate its NT hash can be read from that. How it logged on, the "
                           "capture lacks", "T1649", [f"packet {origin.packet:,}: {account}"])


def _forged(read: _Reader) -> Iterable[Dict[str, object]]:
    """A ticket-granting ticket under another encryption than the KDCs of the
    realm use for theirs: made by somebody who has the realm's key."""
    groups: Dict[Tuple[str, str], list] = defaultdict(list)
    for service, etype, client, kdc, origin in read.strange:
        own = read.sealed_with.get(service)
        if own and etype not in own:
            groups[(client, kdc)].append((service, etype, own, origin))
    for (client, kdc), rows in groups.items():
        (_realm, service), etype, own, origin = rows[0]
        yield _finding("high", "Forged ticket-granting ticket", client, kdc, origin,
                       f"a ticket for {service} under {etype_name(etype)}, while the KDC seals its own with {etype_name(own.most_common(1)[0][0])}; "
                       f"shown {plural(len(rows), 'time')}", "T1558.001", [f"packet {row[3].packet:,}" for row in rows[:12]])


def _downgraded(read: _Reader) -> Iterable[Dict[str, object]]:
    """The RC4 key is the password's NT hash: whoever stole that, and has no
    password, can prove himself with RC4 only."""
    groups: Dict[Tuple[str, str, bool], list] = defaultdict(list)
    for account, client, kdc, origin, offered in read.downgraded:
        groups[(client, kdc, offered)].append((account, origin))
    for (client, kdc, offered), rows in groups.items():
        accounts = some(dict.fromkeys(local_name(account) for account, _origin in rows), 4)
        if offered:
            yield _finding("high", "RC4 logon though the KDC offered AES", client, kdc, rows[0][1],
                           f"{accounts}: as with a stolen password hash, which is the RC4 key itself", "T1550.002",
                           [f"packet {origin.packet:,}" for _a, origin in rows[:12]])
        else:
            yield _finding("warning", "Logon that offers RC4 only", client, kdc, rows[0][1],
                           f"{accounts}: no Windows since Vista does, but tools that log on with a stolen password hash do", "T1550.002",
                           [f"packet {origin.packet:,}" for _a, origin in rows[:12]])


def _others(read: _Reader) -> Iterable[Dict[str, object]]:
    by_kdc: Dict[str, list] = defaultdict(list)
    for (kdc, _name), (account, client, origin) in read.no_aes.items():
        by_kdc[kdc].append((account, client, origin))
    for kdc, rows in by_kdc.items():
        names = some((local_name(account) for account, _client, _origin in rows), 4)
        yield _finding("low", "Account without AES keys", rows[0][1], kdc, rows[0][2],
                       f"{names}: the KDC takes RC4 only, though the client offers AES. Its password is older than the domain's AES keys, or the KDC "
                       "was tampered with (skeleton key)", evidence=[f"packet {origin.packet:,}" for _a, _c, origin in rows[:12]])
    for (client, kdc), (count, origin) in read.outside.items():
        yield _finding("warning", "KDC answers the internet", client, kdc, origin,
                       f"{plural(count, 'answer')} to a public address: names and passwords of the domain can be tried from anywhere")


def _findings(read: _Reader) -> List[Dict[str, object]]:
    tries = list(read.tries)
    proving = {one.client for one in tries}
    for client, names in read.names.items():
        if client in proving:  # a name that the KDC doesn't know gets no further: a refused try as well
            tries += [Try(client, kdc, False, name, None, *origin) for name, known, origin, kdc in names.values() if not known]
    tries.sort(key=lambda one: one.packet)
    guessed = guessing_findings("Kerberos", tries)
    for item in guessed:  # what was found out comes first: the end of a long line is cut
        text, found, won = str(item["details"]).partition("; let in as ")
        item["details"] = f"let in as {won}; {text}" if found else text
    guessers = {str(item["src"]) for item in guessed}
    names = list(_tried_names(read, guessers))
    guessers.update(str(item["src"]) for item in names)
    return [
        *guessed, *_unproven(read), *_roasted(read), *_moved(read), *_forged(read), *_hash_by_certificate(read), *_downgraded(read), *names,
        *_others(read),
        *_refused(read, guessers),
    ]


@memoize_analysis
def analyze_kerberos(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> KerberosAnalysis:
    read = _Reader()
    total = skipped = 0
    first_error = ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        if type(pkt) is LitePacket:
            ports = pkt.lite_ports()
            if ports is None or (ports is not UNSUPPORTED and _PORTS.isdisjoint((ports[1], ports[2]))):
                continue
        segment = transport_of(pkt)
        if segment is None or _PORTS.isdisjoint((segment[3], segment[4])):
            continue
        try:
            read.feed(segment, _Origin(frame_number(pkt, total), time_of(pkt)))
        except Exception as exc:  # noqa: BLE001 -- one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    read.finish()
    tokens = analyze_logon_tokens(path, show_status=False, packets=packets, meta=meta)
    for logon in tokens.logons:
        if logon.ticket is not None:
            read.use(logon)
    errors = [f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds."] if skipped else []
    if read.exchange_count > len(read.exchanges):
        errors.append(f"Of {read.exchange_count:,} requests only the first {MAX_EXCHANGES:,} are listed one by one (PCAPPER_MAX_KERBEROS_EXCHANGES).")
    counted = lambda row: (-(row.granted_count + row.refused_count), row.first_seen or 0.0, row.account)  # noqa: E731
    return KerberosAnalysis(
        path=path, total_packets=total, message_counts=read.message_counts, logons=sorted(read.logons.values(), key=counted),
        tickets=sorted(read.tickets.values(), key=counted), uses=sorted(read.uses.values(), key=lambda row: (row.first_seen or 0.0, row.account)),
        exchanges=sorted(read.exchanges, key=lambda row: row.packet), kdcs=read.kdcs,
        clocks=[KdcClock(kdc, fmean(times)) for kdc, times in read.clocks.items()], realms=read.realms,
        guessable=sorted(read.guessable.values(), key=lambda row: row.packet), detections=_findings(read), errors=[*errors, *tokens.errors],
        first_seen=read.first_seen, last_seen=read.last_seen, holders={mark.hex(): issued.account for mark, issued in read.issued.items()},
    )
