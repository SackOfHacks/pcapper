"""LDAP: who logged on to which directory, what was asked and how much came
back, what was changed, and what of it proves an attack.

The messages are read in the order they were sent, also those that Windows
signs; what is sealed or inside TLS is counted only. Who logged on with NTLM
or Kerberos stands in their tokens (:mod:`.logon_tokens`, :mod:`.kerberos`)."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

from .kerberos import analyze_kerberos
from .ldap_ber import Edit, LdapMessage, bind_refusal, message_size, read_message, result_name, unwrapped
from .lite import UNSUPPORTED, LitePacket
from .logon_tokens import analyze_logon_tokens
from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import Directions, Messages, Piece
from .utils import env_int, format_duration, is_outside, is_public_ip, memoize_analysis, plural, safe_float, some, text_of, transport_of

PORTS, TLS_PORTS = frozenset({389, 3268}), frozenset({636, 3269})
MAX_ROWS = env_int("PCAPPER_MAX_LDAP_ROWS", 20_000, minimum=100)
_NAMES = 5000  # of each kind that are kept of what a directory returned

CLEAR, SIGNED, SEALED, TLS = "in clear text", "signed", "sealed", "in TLS"
CLEAR_TEXT = "clear text"  # how a password was shown
_LOWER = {"critical": "high", "high": "warning", "warning": "low", "low": "low"}
_WITHOUT_LAYER = frozenset({CLEAR_TEXT, "anonymous", "no password", "PLAIN", "EXTERNAL", "NTLM", "before the capture"})


@dataclass
class LdapLogon:
    account: str  # "" for an anonymous one
    client: str
    server: str
    port: int
    how: str  # CLEAR_TEXT, "NTLM", "Kerberos", "SCRAM-SHA-512" ... of the mechanism
    accepted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class LdapSearch:
    client: str
    server: str
    account: str
    base: str
    scope: str
    filter: str
    attributes: str
    asked_count: int = 0
    entry_count: int = 0  # that came back
    failed_count: int = 0
    unanswered_count: int = 0
    reasons: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class LdapChange:
    ts: Optional[float]
    packet: int
    client: str
    server: str
    account: str
    what: str  # "Attribute written", "Entry added" ...
    target: str
    detail: str
    outcome: str = ""
    accepted: Optional[bool] = None


@dataclass(frozen=True)
class LdapSecret:
    """A password that crossed the wire in the clear."""

    kind: str  # "bind", "PLAIN bind", "returned", "written"
    account: str
    attribute: str
    secret: str
    client: str
    server: str
    port: int
    packet: int
    ts: Optional[float]
    accepted: Optional[bool]


@dataclass
class LdapAnalysis:
    path: Path
    total_packets: int = 0
    message_counts: Counter[str] = field(default_factory=Counter)
    connections: Counter[str] = field(default_factory=Counter)  # by how they are protected
    clients: Counter[str] = field(default_factory=Counter)  # messages of each
    servers: Counter[str] = field(default_factory=Counter)
    logons: List[LdapLogon] = field(default_factory=list)
    searches: List[LdapSearch] = field(default_factory=list)
    changes: List[LdapChange] = field(default_factory=list)
    entries: Dict[str, Counter[str]] = field(default_factory=dict)  # what came back: users, computers, groups, service names
    ping_count: int = 0  # searches over UDP, by which clients find their domain controller
    malformed_count: int = 0
    secrets: List[LdapSecret] = field(default_factory=list)
    detections: List[Dict[str, object]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


class _Origin(NamedTuple):
    packet: int
    ts: Optional[float]


@dataclass
class _Session:
    """What a client did from one logon to the next."""

    link: "_Link"
    origin: _Origin
    account: str = ""
    how: str = ""
    accepted: Optional[bool] = None
    code: Optional[int] = None  # of the answer
    reason: str = ""
    answered: int = 0  # packet
    secret: str = ""  # shown in the clear
    goes_on: bool = False  # this step's success is not yet that of the logon


class _Asked(NamedTuple):
    message: LdapMessage
    session: _Session
    origin: _Origin
    rows: tuple = ()  # that the answer completes


class _Link:
    """One connection."""

    def __init__(self, ends: Tuple[str, int, str, int], origin: _Origin) -> None:
        self.client, self.client_port, self.server, self.port = self.ends = ends
        self.session = _Session(self, origin)
        self.pending: Dict[int, _Asked] = {}
        self.binding: Optional[_Session] = None  # a logon of several steps
        self.protection = TLS if self.port in TLS_PORTS else CLEAR
        self.from_start = self.used = False


def _span(row: object, ts: Optional[float]) -> None:
    if ts is not None:
        first, last = row.first_seen, row.last_seen  # type: ignore[attr-defined]
        row.first_seen, row.last_seen = ts if first is None else min(first, ts), ts if last is None else max(last, ts)  # type: ignore[attr-defined]


# --- names and values ------------------------------------------------------------------
# What holds a password, or a key to one, and how it is called.
_SECRET_ATTRIBUTES = {
    "ms-mcs-admpwd": "LAPS password", "mslaps-password": "LAPS password", "mslaps-encryptedpassword": "sealed LAPS password",
    "mslaps-encryptedpasswordhistory": "sealed LAPS password", "mslaps-encrypteddsrmpassword": "sealed LAPS password",
    "msds-managedpassword": "password of a managed service account", "msfve-recoverypassword": "BitLocker recovery password",
    "userpassword": "password", "unicodepwd": "password", "unixuserpassword": "password", "sambantpassword": "password hash",
    "sambalmpassword": "password hash", "krbprincipalkey": "Kerberos keys", "supplementalcredentials": "password hashes",
}
_ONLY_FOR_ADMINS = frozenset({"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "mslaps-encryptedpasswordhistory",
                              "mslaps-encrypteddsrmpassword", "msds-managedpassword", "msfve-recoverypassword"})
_READABLE = frozenset({"ms-mcs-admpwd", "mslaps-password", "userpassword", "unicodepwd", "unixuserpassword", "sambantpassword", "sambalmpassword",
                       "msfve-recoverypassword"})
_FLAGS = {  # userAccountControl, MS-ADTS 2.2.16
    0x2: "disabled", 0x20: "needs no password", 0x1000: "computer", 0x2000: "domain controller", 0x10000: "password never expires",
    0x80000: "may act for anybody", 0x400000: "needs no pre-authentication", 0x1000000: "may act for others",
}
_TELLING = frozenset({"samaccountname", "uid", "dnshostname", "serviceprincipalname"})  # of a new entry
_ROLE_OF_CONTROLLERS = "e3514235-4b06-11d1-ab04-00c04fc2dcd2/"  # the service name by which domain controllers replicate (MS-DRSR 2.2.3.2)


def leaf(dn: str) -> str:
    """The name of an entry: "bob" of "CN=bob,OU=Sales,DC=corp"."""
    first = re.split(r"(?<!\\),", dn, maxsplit=1)[0]
    return first.partition("=")[2] or first


def domain_of(dn: str) -> str:
    """"corp.example" of "DC=corp,DC=example"; "" for an entry below it."""
    parts = [part.partition("=") for part in re.split(r"(?<!\\),", dn)] if dn else []
    return ".".join(value for _key, _eq, value in parts) if parts and all(key.strip().lower() == "dc" for key, _eq, _value in parts) else ""


def _printable(value: bytes) -> str:
    text = text_of(value)
    return text if text.isprintable() and text else f"{len(value):,} bytes"


def _shown(edit: Edit) -> str:
    """The new value of an attribute, a password by its name only."""
    name = edit.attribute.partition(";")[0].lower()
    if name in _SECRET_ATTRIBUTES:
        return f"{edit.attribute}: (a password)" if edit.values else edit.attribute
    if name == "useraccountcontrol" and len(edit.values) == 1 and edit.values[0].isdigit():
        number = int(edit.values[0])
        return f"{edit.attribute}: {number}" + (f" ({', '.join(told)})" if (told := [text for flag, text in _FLAGS.items() if number & flag]) else "")
    values = [_printable(value)[:120] for value in edit.values]
    return f"{edit.attribute}: {some(values, 3)}" if values else edit.attribute


def _itself(account: str, dn: str) -> bool:
    """Whether an account writes to its own entry."""
    name = leaf(account) if "=" in account else account.rpartition("\\")[2].partition("@")[0]
    return bool(name) and name.rstrip("$").lower() == leaf(dn).lower()


# --- what a change means ----------------------------------------------------------------
class _Act(NamedTuple):
    title: str
    severity: str
    attack: str


_KEY_ADDED = _Act("Shadow credentials added", "high", "T1098")
_ACTS_FOR_OTHERS = _Act("Account allowed to act for others", "high", "T1098")
_POLICY = _Act("Group policy changed over LDAP", "warning", "T1484.001")
_ROGUE = _Act("Rogue domain controller added", "high", "T1207")
_PASSWORD_SET = _Act("Password set over LDAP", "high", "T1098")
_TEMPLATE = _Act("Certificate template changed", "high", "T1649")
_IMPORTANT = re.compile(
    r"(?i)^(?:(?:domain|enterprise|schema|dns|group policy creator|enterprise key|key|hyper-v)? ?admin|administrators$|account operators|"
    r"backup operators|server operators|print operators|group policy creator owners|dnsadmins|remote desktop users|domain controllers|"
    r"cert publishers|exchange windows permissions|organization management)")
_ADMIN_GROUPS = frozenset({b"512", b"516", b"518", b"519", b"521"})  # primary groups: Domain Admins, Controllers, Schema and Enterprise Admins


def _judged(edit: Edit, dn: str, account: str) -> Optional[_Act]:
    """What an edit does to the security of the domain; None for the
    ordinary, and for what an account changes of itself."""
    name = edit.attribute.partition(";")[0].lower()
    values = [value.lower() for value in edit.values]
    if edit.how == "delete" or not values:
        return None
    if name == "serviceprincipalname":
        if any(value.startswith((_ROLE_OF_CONTROLLERS.encode(), b"gc/")) for value in values):
            return _ROGUE
        return None if _itself(account, dn) else _Act("Service name added to an account", "warning", "T1098")
    if name == "msds-keycredentiallink":
        return None if _itself(account, dn) else _KEY_ADDED
    if name in ("msds-allowedtoactonbehalfofotheridentity", "msds-allowedtodelegateto"):
        return _ACTS_FOR_OTHERS
    if name in ("member", "uniquemember", "memberuid"):
        return _Act("Member added to a group over LDAP", "high" if _IMPORTANT.match(leaf(dn)) else "warning", "T1098.007")
    if name in ("userpassword", "unicodepwd", "unixuserpassword", "sambantpassword"):
        return None if _itself(account, dn) else _PASSWORD_SET
    if name == "useraccountcontrol" and values[0].isdigit():
        flags = int(values[0])
        if flags & 0x400000:
            return _Act("Pre-authentication switched off", "high", "T1098")
        if flags & 0x2000:
            return _ROGUE
        return _ACTS_FOR_OTHERS if flags & (0x80000 | 0x1000000) else None
    if name == "primarygroupid" and values[0] in _ADMIN_GROUPS:
        return _Act("Member added to a group over LDAP", "high", "T1098.007")
    if name in ("scriptpath", "mstsinitialprogram"):
        return _Act("Logon script set for an account", "high", "T1037.003")
    if name == "sidhistory":
        return _Act("SID history written", "high", "T1134.005")
    if name == "altsecurityidentities":
        return _Act("Certificate tied to an account", "high", "T1098")
    if name == "ntsecuritydescriptor":
        return _Act("Permissions of an entry changed", "high" if leaf(dn).lower() == "adminsdholder" else "warning", "T1098")
    if name in ("gplink", "gpcfilesyspath", "gpcmachineextensionnames", "gpcuserextensionnames"):
        return _POLICY
    if name == "versionnumber" and ",cn=policies," in dn.lower():
        return _POLICY
    if ",cn=certificate templates," in dn.lower() and name.startswith(("mspki-", "pki")):
        return _TEMPLATE
    return None


def _judged_entry(message: LdapMessage) -> Tuple[str, Optional[_Act]]:
    """(what kind of entry is added, what that means)"""
    listed = [value for edit in message.edits if edit.attribute.lower() == "objectclass" for value in edit.values]
    classes, dn = {value.lower() for value in listed}, message.dn.lower()
    if b"server" in classes and ",cn=sites,cn=configuration," in dn or b"ntdsdsa" in classes:
        return "server of a site", _ROGUE
    if b"computer" in classes:
        return "computer", _Act("Computer added to the domain", "low", "")
    if classes & {b"user", b"inetorgperson", b"posixaccount", b"msds-managedserviceaccount", b"msds-groupmanagedserviceaccount"}:
        return "user", _Act("Account created over LDAP", "high", "T1136.002")
    if b"dnsnode" in classes:
        return "DNS record", _Act("DNS record added to the directory", "warning", "T1557")
    if b"grouppolicycontainer" in classes:
        return "group policy", _POLICY
    return listed[-1].decode("latin-1") if listed else "entry", None  # the last one is the most precise


# --- reading ------------------------------------------------------------------------------
_CLEAR_PORTS = PORTS
_LDAP_PORTS = PORTS | TLS_PORTS


@dataclass
class _Edited:
    """A change with what is needed to judge it, once it is known who made it."""

    change: LdapChange
    session: _Session
    edit: Optional[Edit] = None
    act: Optional[_Act] = None


class _Reader:
    def __init__(self) -> None:
        self.streams = Directions(lambda: Messages(message_size))
        self.links: Dict[Tuple[str, int, str, int], _Link] = {}
        self.found_ports: set[Tuple[str, int]] = set()  # servers on ports of their own
        self.sessions: List[_Session] = []
        self.searches: Dict[tuple, Tuple[LdapSearch, _Session, _Origin]] = {}
        self.changes: List[_Edited] = []
        self.secrets: List[Tuple[str, str, str, str, _Session, _Origin, bool]] = []
        self.counts: Counter[str] = Counter()
        self.clients: Counter[str] = Counter()
        self.servers: Counter[str] = Counter()
        self.connections: Counter[str] = Counter()
        self.entries: Dict[str, Counter[str]] = {name: Counter() for name in ("Users", "Computers", "Groups", "Service names")}
        self.read_secrets: Dict[Tuple[int, str], Tuple[_Session, _Origin, List[str]]] = {}  # by session and attribute: of which entries
        self.java: Dict[Tuple[str, str], List] = {}
        self.malformed: Dict[Tuple[str, str], List] = {}
        self.outside: Dict[Tuple[str, str], List] = {}
        self.open_to_all: Dict[Tuple[str, str], List] = {}
        self.pings = self.dropped = 0
        self.first_seen: Optional[float] = None
        self.last_seen: Optional[float] = None

    def wants(self, sport: int, dport: int) -> bool:
        return not _LDAP_PORTS.isdisjoint((sport, dport)) or any(port in (sport, dport) for _server, port in self.found_ports)

    def feed(self, segment: tuple, origin: _Origin) -> None:
        is_tcp, src, dst, sport, dport, seq, flags, data, lost = segment
        if is_tcp and _LDAP_PORTS.isdisjoint((sport, dport)) and (src, sport) not in self.found_ports and (dst, dport) not in self.found_ports:
            if not _opens(data):
                return
            self.found_ports.add((dst, dport))
        asks = (dst, dport) in self.found_ports or dport in _LDAP_PORTS and (src, sport) not in self.found_ports
        ends = (src, sport, dst, dport) if asks else (dst, dport, src, sport)
        if ends[1] < 1024 and ends not in self.links and data[:1] != b"\x30":
            return  # another service, and a client of it that happens to use the port
        if not is_tcp:
            if data and not _CLEAR_PORTS.isdisjoint((sport, dport)):
                self._datagram(ends, asks, data, origin)
            return
        key = (ends, asks)
        if flags & 0x02:
            if self.streams.opens(key, seq):
                self._read(self.streams.restart(key))
                if asks:
                    self._close(ends)
                    self.links[ends] = _Link(ends, origin)
                    self.links[ends].from_start = True
            return
        if not data:
            return
        link = self.links.get(ends)
        if link is None:
            link = self.links[ends] = _Link(ends, origin)
        link.used = True
        if link.protection == TLS or data[:2] == b"\x16\x03" and not self.streams.begun(key):
            link.protection = TLS
            _span(self, origin.ts)
            return
        self._read(self.streams.feed(key, seq, data, lost, origin))

    def _read(self, pieces: Iterable[Piece]) -> None:
        for data, whole, key, origin in pieces:
            if not data:
                continue
            ends, asks = key
            link = self.links.get(ends)
            if link is None:
                link = self.links[ends] = _Link(ends, origin)
            if not whole:
                if link.session.accepted and ":" not in link.session.how and link.session.how not in _WITHOUT_LAYER:
                    link.protection = SEALED  # by a mechanism that is not known here
                    self.counts["(sealed)"] += 1
                elif data[:1] == b"\x30" and asks:
                    self._malformed(link, data, origin)
                continue
            if data[:1] != b"\x30":
                data, link.protection = unwrapped(data[4:])
                if not data:
                    self.counts["(sealed)"] += 1
                    self._seen(link, origin)
                    continue
            at = 0
            while at < len(data):
                message, following = read_message(data, at)
                if message is None:
                    if asks:
                        self._malformed(link, data[at:], origin)
                else:
                    self._message(link, message, asks, origin)
                at = following

    def _seen(self, link: _Link, origin: _Origin) -> None:
        _span(self, origin.ts)
        self.clients[link.client] += 1
        self.servers[link.server] += 1

    def _malformed(self, link: _Link, data: bytes, origin: _Origin) -> None:
        self._seen(link, origin)
        self.counts["(malformed)"] += 1
        self.malformed.setdefault((link.client, link.server), [0, origin, link.port])[0] += 1

    def _datagram(self, ends: tuple, asks: bool, data: bytes, origin: _Origin) -> None:
        """LDAP over UDP: how clients find a domain controller (MS-ADTS 6.3)."""
        message = read_message(data)[0]
        if message is None:
            return
        _span(self, origin.ts)
        self.counts[message.op] += 1
        if asks:
            self.pings += message.op == "SearchRequest"
        elif is_outside(ends[0], ends[2]):
            self.outside.setdefault((ends[0], ends[2]), [0, origin, "UDP"])[0] += 1

    def _close(self, ends: tuple) -> None:
        link = self.links.pop(ends, None)
        if link is not None:
            self._end(link)

    def _end(self, link: _Link) -> None:
        if link.used:
            self.connections[link.protection] += 1
        for asked in link.pending.values():
            for row in asked.rows:
                if isinstance(row, LdapSearch):
                    row.unanswered_count += 1
                else:
                    row.outcome = "no answer captured"
        if link.binding is not None:
            self.sessions.append(link.binding)

    # --- one message ----------------------------------------------------------------------
    def _message(self, link: _Link, message: LdapMessage, asks: bool, origin: _Origin) -> None:
        self._seen(link, origin)
        self.counts[message.op] += 1
        op = message.op
        if asks != (op.endswith("Request")):
            return  # a request from a server is none
        if op == "BindRequest":
            self._bind(link, message, origin)
        elif op == "SearchRequest":
            self._search(link, message, origin)
        elif op in ("ModifyRequest", "AddRequest", "DelRequest", "ModifyDNRequest"):
            self._change(link, message, origin)
        elif op == "ExtendedRequest":
            link.pending[message.message_id] = _Asked(message, link.session, origin)
            if message.name == "PasswordModify" and message.password:
                self.secrets.append(("written", message.dn or "its own", "userPassword", message.password, link.session, origin, False))
        elif op == "SearchResultEntry":
            asked = link.pending.get(message.message_id)
            self._entry(link, message, asked, origin)
        elif message.result_code is not None:
            self._result(link, message, origin)

    def _bind(self, link: _Link, message: LdapMessage, origin: _Origin) -> None:
        if link.binding is None:
            link.binding = _Session(link, origin)
        session = link.binding
        kind, _colon, mechanism = message.auth.partition(":")
        if kind == "simple":
            session.how = CLEAR_TEXT if message.password else "no password" if message.dn else "anonymous"
            session.account = message.dn if message.password else ""
            if message.password:
                self.secrets.append(("bind", message.dn, "", message.password, session, origin, True))
        else:
            session.how = mechanism or message.auth
            session.account = message.sasl_user or session.account
            if message.password:
                self.secrets.append(("PLAIN bind", message.sasl_user, "", message.password, session, origin, True))
        session.secret, session.goes_on = message.password, message.auth in ("sicily:discovery", "sicily:negotiation")

    def _result(self, link: _Link, message: LdapMessage, origin: _Origin) -> None:
        code = message.result_code or 0
        if message.op == "BindResponse":
            session = link.binding
            if session is None:  # the capture begins in the middle of a logon
                link.session.how = link.session.how or "before the capture"
                return
            if code == 14 or not code and session.goes_on:
                return
            session.accepted, session.code, session.reason, session.answered = code == 0, code, bind_refusal(code, message.diagnostic), origin.packet
            self.sessions.append(session)
            link.binding = None
            if session.accepted:
                link.session = session
            return
        asked = link.pending.pop(message.message_id, None)
        if asked is None:
            return
        fine = code in (0, 5, 6)
        for row in asked.rows:
            if isinstance(row, LdapChange):
                row.accepted, row.outcome = fine, "accepted" if fine else f"refused ({result_name(code)})"
            elif not fine:
                row.failed_count += 1
                row.reasons[result_name(code)] += 1
        if message.op == "ExtendedResponse" and asked.message.name == "StartTLS" and fine:
            link.protection = TLS

    def _search(self, link: _Link, message: LdapMessage, origin: _Origin) -> None:
        attributes = ", ".join(message.attributes)
        key = (id(link.session), message.dn, message.scope, message.filter, attributes)
        known = self.searches.get(key)
        if known is None:
            if len(self.searches) >= MAX_ROWS:
                self.dropped += 1
                link.pending[message.message_id] = _Asked(message, link.session, origin)
                return
            row = LdapSearch(link.client, link.server, "", message.dn, message.scope, message.filter, attributes)
            known = self.searches[key] = (row, link.session, origin)
        known[0].asked_count += not message.goes_on
        _span(known[0], origin.ts)
        link.pending[message.message_id] = _Asked(message, link.session, origin, (known[0],))

    def _change(self, link: _Link, message: LdapMessage, origin: _Origin) -> None:
        found: List[_Edited] = []

        def tell(what: str, detail: str, edit: Optional[Edit] = None, act: Optional[_Act] = None) -> None:
            change = LdapChange(origin.ts, origin.packet, link.client, link.server, "", what, message.dn, detail)
            found.append(_Edited(change, link.session, edit, act))

        if message.op == "AddRequest":
            kind, act = _judged_entry(message)
            told = [_shown(edit) for edit in message.edits if edit.attribute.lower() in _TELLING]
            tell("Entry added", ", ".join([kind, *told]), act=act)
        elif message.op == "ModifyRequest":
            for edit in message.edits:
                tell("Attribute deleted" if edit.how == "delete" else "Attribute written", _shown(edit), edit)
        elif message.op == "DelRequest":
            tell("Entry deleted", "")
        else:
            tell("Entry renamed", " under ".join(message.attributes))
        for edit in message.edits:
            if edit.attribute.partition(";")[0].lower() in _READABLE and edit.how != "delete":
                self._passwords("written", message.dn, edit.attribute, edit.values, link.session, origin)
        kept = found[: max(0, MAX_ROWS - len(self.changes))]
        self.dropped += len(found) - len(kept)
        self.changes += kept
        link.pending[message.message_id] = _Asked(message, link.session, origin, tuple(item.change for item in kept))

    def _entry(self, link: _Link, message: LdapMessage, asked: Optional[_Asked], origin: _Origin) -> None:
        for row in asked.rows if asked is not None else ():
            row.entry_count += 1
        lowered = {name.partition(";")[0].lower(): values for name, values in message.values.items()}
        classes = {value.lower() for value in lowered.get("objectclass", [])}
        for value in lowered.get("samaccountname", [])[:1] or lowered.get("uid", [])[:1]:
            name = text_of(value)
            kind = "Computers" if b"computer" in classes or name.endswith("$") else "Groups" if b"group" in classes else "Users"
            self._name(kind, name)
        for value in lowered.get("serviceprincipalname", []):
            self._name("Service names", text_of(value))
        session = asked.session if asked is not None else link.session
        for attribute in lowered.keys() & _SECRET_ATTRIBUTES.keys():
            values = [value for value in lowered[attribute] if value]
            if values:
                self.read_secrets.setdefault((id(session), attribute), (session, origin, []))[2].append(message.dn)
                if attribute in _READABLE:
                    self._passwords("returned", message.dn, attribute, values, session, origin)
        if {"javaclassname", "javacodebase", "javafactory", "javaserializeddata"} & lowered.keys():
            told = self.java.setdefault((link.client, link.server), [0, origin, link.port, lowered])
            told[0] += 1
        if message.dn:
            nobody = not session.how and link.from_start and link.protection == CLEAR or session.how in ("anonymous", "no password")
            if nobody and asked is not None and asked.message.dn:
                self.open_to_all.setdefault((link.client, link.server), [0, origin])[0] += 1
            if is_outside(link.client, link.server):
                self.outside.setdefault((link.client, link.server), [0, origin, "TCP"])[0] += 1

    def _passwords(self, kind: str, dn: str, attribute: str, values: Iterable[bytes], session: _Session, origin: _Origin) -> None:
        self.secrets += [(kind, dn, attribute, _password_text(attribute, value), session, origin, False) for value in values]

    def _name(self, kind: str, name: str) -> None:
        names = self.entries[kind]
        if name in names or len(names) < _NAMES:
            names[name] += 1

    def finish(self) -> None:
        self._read(self.streams.finish())
        for ends in list(self.links):
            self._close(ends)


def _password_text(attribute: str, value: bytes) -> str:
    if attribute.lower() == "unicodepwd":  # UTF-16 between quotation marks (MS-ADTS 3.1.1.3.1.5.1)
        return value.decode("utf-16le", "replace").strip('"')
    return text_of(value)


def _opens(data: bytes) -> bool:
    """Whether a client begins to speak LDAP: a logon, or a search."""
    if data[:1] != b"\x30" or len(data) < 12:
        return False
    message = read_message(data)[0]
    if message is None or message.truncated:
        return False
    return message.op == "SearchRequest" or message.op == "BindRequest" and message.auth != "" and b"\x02\x01\x03" in data[:24]  # version 3


# --- findings --------------------------------------------------------------------------------
_NOT_THE_LOGON = frozenset({1, 2, 7, 8, 13, 51, 52, 80})  # results that say nothing about account or password
_NAME_ASKED = re.compile(r"\((samaccountname|cn|name|uid|mail|displayname|userprincipalname|dnshostname|anr)=([^()]*)\)", re.I)
_LISTED, _SOON, _FUZZED = 5, 60.0, 10  # names that make a list; seconds; malformed requests
_TILLS = frozenset({"pos", "reg", "cash", "lane", "store", "retail", "boh", "aloha", "micros", "term", "till", "checkout"})
_ADMINISTRATORS = frozenset({
    "administrator", "administrateur", "administrador", "amministratore", "administratör", "administrátor", "adminisztrátor", "administratorius",
    "järjestelmänvalvoja", "администратор", "адміністратор", "správca", "yönetici", "管理员", "管理員", "stjórnandi", "riarthóir",
    "hallintomies",
})
_UAC = r"useraccountcontrol:1\.2\.840\.113556\.1\.4\.803:="
_WEAK_SPOTS = (  # in a filter, in small letters: what is looked for
    (re.compile(r"\(serviceprincipalname=\*\)"), "accounts with a service name (for Kerberoasting)"),
    (re.compile(_UAC + r"4194304\)"), "accounts without pre-authentication (for AS-REP roasting)"),
    (re.compile(_UAC + r"(?:524288|16777216)\)|\(msds-allowedto(?:delegateto|actonbehalfofotheridentity)=\*\)"), "accounts that may act for others"),
    (re.compile(_UAC + r"32\)"), "accounts that need no password"),
    (re.compile(r"\(admincount=1\)"), "administrators"),
    (re.compile(r"\((?:ms-mcs-admpwd|mslaps-(?:encrypted)?password)=\*\)"), "computers with a LAPS password"),
    (re.compile(r"\((?:description|info|comment)=\*(?:pass|pwd)[^()]*\)"), "passwords in descriptions"),
)
_EVERYBODY = re.compile(
    r"\((?:objectcategory=(?:cn=)?(?:person|user)\b[^()]*|objectclass=(?:user|person|inetorgperson|posixaccount)|samaccounttype=805306368|"
    r"samaccountname=\*)\)")
_JAVA = {
    "javaserializeddata": "a serialized object", "javacodebase": "a class to load from elsewhere", "javafactory": "a factory class",
    "javaclassname": "a class",
}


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


def _short(account: str) -> str:
    return leaf(account) if "=" in account else account


def _by(account: str) -> str:
    return f" as {_short(account)}" if account else ""


def _entries(count: int) -> str:
    return plural(count, "entry", "entries")


def _tried(read: _Reader) -> Iterable[Dict[str, object]]:
    tries, failed = [], defaultdict(list)
    written: Dict[str, str] = {}  # account in small letters -> as it was written first
    for session in read.sessions:
        if session.account and session.accepted is not None and (session.accepted or session.code not in _NOT_THE_LOGON):
            account = written.setdefault(session.account.lower(), session.account)
            tries.append(Try(session.link.client, session.link.server, session.accepted, account, session.secret or None, *session.origin))
            if not session.accepted:
                failed[session.link.client].append(session)
    guessers = set()
    for item in guessing_findings("LDAP", tries):
        guessers.add(item["src"])
        text, found, won = str(item["details"]).partition("; let in as ")  # what was found out comes first
        yield {**item, "details": f"let in as {won}; {text}" if found else text}
    for client, sessions in failed.items():
        if client not in guessers:
            reasons: Counter[Tuple[str, str]] = Counter((session.account, session.reason) for session in sessions)
            told = [f"{_short(account)}: {why}{f' ({count:,})' if count > 1 else ''}" for (account, why), count in reasons.items()]
            yield _finding("low", "LDAP logon refused", client, sessions[0].link.server, sessions[0].origin, some(told, 4), evidence=told[4:16])


def _secrets_read(read: _Reader) -> Iterable[Dict[str, object]]:
    """Passwords that the directory keeps, handed to whoever asked."""
    got: Dict[Tuple[str, str], List] = defaultdict(list)
    for (_session, attribute), (session, origin, entries) in read.read_secrets.items():
        got[(session.link.client, session.link.server)].append((attribute, session, origin, entries))
    for (client, server), rows in got.items():
        entries = list(dict.fromkeys(name for _attribute, _session, _origin, names in rows for name in names))
        kinds = list(dict.fromkeys(_SECRET_ATTRIBUTES[attribute] for attribute, *_rest in rows))
        yield _finding("high" if len(entries) > 2 else "warning", "Passwords read from the directory", client, server, rows[0][2],
                       f"{some(kinds, 2)} of {_entries(len(entries))} ({some(map(leaf, entries), 3)}){_by(rows[0][1].account)}", "T1555",
                       [f"{attribute} of {some(names, 6)}, first in packet {origin.packet:,}" for attribute, _session, origin, names in rows])
    asked: Dict[Tuple[str, str], List] = defaultdict(list)
    for row, _session, origin in read.searches.values():
        wanted = {name.strip().lower() for name in row.attributes.split(",")} & _ONLY_FOR_ADMINS
        if wanted and (row.client, row.server) not in got:
            asked[(row.client, row.server)].append((wanted, row, origin))
    for (client, server), rows in asked.items():
        names = sorted({_SECRET_ATTRIBUTES[name] for wanted, _row, _origin in rows for name in wanted})
        yield _finding("low", "Passwords asked for in the directory", client, server, rows[0][2],
                       f"{some(names, 3)}{_by(rows[0][1].account)}: none came back",
                       evidence=[f"{row.filter}, packet {origin.packet:,}" for _wanted, row, origin in rows[:8]])


def _changed(read: _Reader) -> Iterable[Dict[str, object]]:
    groups: Dict[Tuple[str, str, _Act], List[_Edited]] = defaultdict(list)
    for item in read.changes:
        act = item.act or (_judged(item.edit, item.change.target, item.session.account) if item.edit is not None else None)
        if act is not None:
            groups[(item.change.client, item.change.server, act)].append(item)
    for (client, server, act), items in groups.items():
        changes = [item.change for item in items]
        refused = all(change.accepted is False for change in changes)
        first = changes[0]
        text = f"{leaf(first.target)}: {first.detail}{_by(first.account)}, {first.outcome}"
        text += (f"; {len(changes) - 1:,} more" if len(changes) > 1 else "") + (", as DCShadow does" if act is _ROGUE else "")
        title, severity, attack = (f"{act.title}, refused", _LOWER[act.severity], "") if refused else act
        yield _finding(severity, title, client, server, _Origin(first.packet, first.ts), text, attack,
                       [f"{change.target}: {change.detail}, {change.outcome}, packet {change.packet:,}" for change in changes[:12]])


def _searched(read: _Reader) -> Iterable[Dict[str, object]]:
    """Who looks for what attackers need: weak spots, all accounts, names from a list."""
    spots: Dict[Tuple[str, str], Dict[str, List]] = defaultdict(dict)
    everybody: Dict[Tuple[str, str], List] = defaultdict(list)
    lists: Dict[Tuple[str, str], Dict[str, List]] = defaultdict(dict)  # name asked for -> [searches, entries, first, last]
    for row, session, origin in read.searches.values():
        ends, text = (row.client, row.server), row.filter.lower()
        if row.scope == "base":
            continue
        looked = [what for pattern, what in _WEAK_SPOTS if pattern.search(text)]
        for what in looked:
            spots[ends].setdefault(what, []).append((row, session, origin))
        if "ntsecuritydescriptor" in row.attributes.lower() and not looked and _EVERYBODY.search(text):
            spots[ends].setdefault("the permissions of all accounts (as BloodHound does)", []).append((row, session, origin))
        names = [found[2] for found in _NAME_ASKED.finditer(text) if found[2] != "*"]
        if len(names) == 1:
            known = lists[ends].setdefault(names[0], [0, 0, origin, origin, session])
            known[0], known[1] = known[0] + row.asked_count, known[1] + row.entry_count
            known[2], known[3] = min(known[2], origin), max(known[3], origin)
        elif not names and not looked and _EVERYBODY.search(text):
            everybody[ends].append((row, session, origin))
    for (client, server), found in spots.items():
        rows = [entry for listed in found.values() for entry in listed]
        row, session, origin = min(rows, key=lambda entry: entry[2])
        yield _finding("warning", "Weak spots searched for in the directory", client, server, origin,
                       f"{some(found, 2)}{_by(session.account)}; {_entries(sum(entry[0].entry_count for entry in rows))} came back", "T1087.002",
                       [f"{entry[0].filter}, packet {entry[2].packet:,}" for entry in rows[:8]])
    for (client, server), rows in everybody.items():
        row, session, origin = min(rows, key=lambda entry: entry[2])
        entries = sum(entry[0].entry_count for entry in rows)
        severity, title, attack = ("warning", "Accounts listed over LDAP", "T1087.002") if entries else ("low", "Accounts asked for over LDAP", "")
        yield _finding(severity, title, client, server, origin,
                       f"{_entries(entries) if entries else 'nothing came back'} for {row.filter[:90]}{_by(session.account)}", attack,
                       [f"{entry[0].filter}, packet {entry[2].packet:,}" for entry in rows[:8]])
    for (client, server), names in lists.items():
        if read.malformed.get((client, server), [0])[0] >= _FUZZED:
            continue  # a fuzzer fills in anything
        patterns = [name for name in names if "*" in name]
        vain = [name for name, known in names.items() if not known[1]]
        times = [known[at].ts for known in names.values() for at in (2, 3) if known[at].ts is not None]
        quick = bool(times) and max(times) - min(times) <= _SOON
        if len(patterns) < _LISTED and not (len(names) >= _LISTED and quick and len(vain) * 5 >= len(names) * 4):
            continue
        listed = patterns if len(patterns) >= _LISTED else list(names)
        plain = {name.strip("*") for name in listed}
        tills, admins = len(plain & _TILLS) >= 4, len(plain & _ADMINISTRATORS) >= 4
        about = ": what systems at a point of sale are called, as TrickBot asks" if tills else ""
        about = ": the administrator in several languages, as TrickBot asks" if admins else about
        within = f" within {format_duration(max(times) - min(times))}" if quick and len(times) > 1 else ""
        first = min(names.values(), key=lambda known: known[2])
        yield _finding("high" if tills or admins else "warning", "Names tried in the directory", client, server, first[2],
                       f"{plural(len(listed), 'name')}{within}: {some(listed, 4)}{about}{_by(first[4].account)}; "
                       f"{_entries(sum(known[1] for known in names.values()))} came back", "T1087.002",
                       [f"{name}: {_entries(known[1])}, packet {known[2].packet:,}" for name, known in list(names.items())[:24]])


def _odd(read: _Reader) -> Iterable[Dict[str, object]]:
    for (client, server), (count, origin, port) in read.malformed.items():
        if count >= _FUZZED:
            yield _finding("high", "Malformed LDAP requests", client, server, origin,
                           f"{plural(count, 'request')} to port {port} that are no valid LDAP: as from a fuzzer, or an attack on the parser", "T1210")
    for (client, server), (count, origin, port, values) in read.java.items():
        kinds = [text for name, text in _JAVA.items() if name in values]
        away = is_public_ip(server) or port not in PORTS
        code = next((text_of(values[name][0]) for name in ("javacodebase", "javafactory", "javaclassname") if values.get(name)), "")
        what = kinds[0] + (f" ({code[:70]})" if code else "")
        yield _finding("high" if away else "warning", "Java object handed out by an LDAP server", server, client, origin,
                       f"port {port}: {what}; {plural(count, 'answer')}, as an attack through JNDI (Log4Shell) needs it", "T1203")
    for (client, server), (count, origin, carrier) in read.outside.items():
        text = f"{plural(count, 'answer')} over {carrier} to a public address"
        yield _finding("warning", "Directory answers the internet", client, server, origin,
                       text + (": small requests with a forged sender flood others" if carrier == "UDP" else ""))
    for (client, server), (count, origin) in read.open_to_all.items():
        if (client, server) not in read.outside and (client, server) not in read.java and not is_public_ip(server):
            yield _finding("low", "Directory open without a logon", client, server, origin,
                           f"{_entries(count)} returned to a client that had not logged on")


def _given_away(secrets: List[LdapSecret]) -> List[Dict[str, object]]:
    """What ``--creds`` makes of the passwords, told here under its name."""
    from .cred_sources import ldap_hit
    from .creds import judged_elsewhere

    return judged_elsewhere(map(ldap_hit, secrets))


# --- the analysis ------------------------------------------------------------------------------
def _name_accounts(read: _Reader, path: Path, packets: Optional[List[object]], meta: Optional[PcapMeta]) -> List[str]:
    """Who logged on with a token of NTLM or Kerberos."""
    tokens = analyze_logon_tokens(path, show_status=False, packets=packets, meta=meta)
    holders = analyze_kerberos(path, show_status=False, packets=packets, meta=meta).holders
    by_ends: Dict[tuple, List[Tuple[int, str, str]]] = defaultdict(list)
    for logon in tokens.logons:
        if logon.ticket is not None:
            shown = logon.ticket.ticket
            by_ends[logon.ends].append((logon.packet, holders.get(shown.mark.hex(), "") if shown else "", "Kerberos"))
        elif logon.proof is not None:
            by_ends[logon.ends].append((logon.packet, logon.proof.account, "NTLM"))
    for session in read.sessions:
        if session.how in ("NTLM", "GSSAPI", "GSS-SPNEGO", "GSS-SPNEGO "):
            last = session.answered or float("inf")
            own = [token for token in by_ends.get(session.link.ends, ()) if session.origin.packet <= token[0] <= last]
            if own:
                _packet, session.account, session.how = own[-1]
    return tokens.errors


@memoize_analysis
def analyze_ldap(
    path: Path,
    show_status: bool = True,
    packets: Optional[List[object]] = None,
    meta: Optional[PcapMeta] = None,
) -> LdapAnalysis:
    read = _Reader()
    total = skipped = 0
    first_error = ""
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total += 1
        if type(pkt) is LitePacket:
            ports = pkt.lite_ports()
            if ports is None:
                continue
            if ports is not UNSUPPORTED and not read.wants(ports[1], ports[2]):
                if not ports[0] or pkt.original[ports[7] : ports[7] + 1] != b"\x30":
                    continue
        segment = transport_of(pkt)
        if segment is None or not (read.wants(segment[3], segment[4]) or segment[0] and segment[7][:1] == b"\x30"):
            continue
        try:
            read.feed(segment, _Origin(frame_number(pkt, total), safe_float(getattr(pkt, "time", None))))
        except Exception as exc:  # noqa: BLE001 -- one malformed packet must not end the pass
            skipped += 1
            first_error = first_error or f"{type(exc).__name__}: {exc}"
    read.finish()
    errors = [f"{plural(skipped, 'packet')} skipped after a parse error (first: {first_error}); counts are lower bounds."] if skipped else []
    errors += _name_accounts(read, path, packets, meta)
    if read.dropped:
        dropped = plural(read.dropped, "search or change", "searches and changes")
        errors.append(f"{dropped} not listed: more than {MAX_ROWS:,} different ones (PCAPPER_MAX_LDAP_ROWS).")

    logons: Dict[tuple, LdapLogon] = {}
    for session in read.sessions:
        link = session.link
        row = logons.setdefault((session.account.lower(), link.client, link.server, link.port, session.how),
                                LdapLogon(session.account, link.client, link.server, link.port, session.how))
        _span(row, session.origin.ts)
        if session.accepted:
            row.accepted_count += 1
        elif session.accepted is None:
            row.unanswered_count += 1
        else:
            row.refused_count += 1
            row.reasons[session.reason] += 1
    searches: Dict[tuple, LdapSearch] = {}
    for row, session, _origin in read.searches.values():
        row.account = session.account
        key = (row.client, row.server, row.account.lower(), row.base.lower(), row.scope, row.filter.lower(), row.attributes.lower())
        other = searches.setdefault(key, row)
        if other is not row:
            for name in ("asked_count", "entry_count", "failed_count", "unanswered_count"):
                setattr(other, name, getattr(other, name) + getattr(row, name))
            other.reasons.update(row.reasons)
            _span(other, row.first_seen)
            _span(other, row.last_seen)
    for item in read.changes:
        item.change.account = item.session.account
    secrets = [
        LdapSecret(kind, account, attribute, value, session.link.client, session.link.server, session.link.port, *origin,
                   session.accepted if is_logon else None) for kind, account, attribute, value, session, origin, is_logon in read.secrets]
    return LdapAnalysis(
        path=path, total_packets=total, message_counts=read.counts, connections=read.connections, clients=read.clients, servers=read.servers,
        logons=sorted(logons.values(), key=lambda row: (row.account == "", -(row.accepted_count + row.refused_count), row.first_seen or 0.0)),
        searches=sorted(searches.values(), key=lambda row: (row.scope == "base", -row.asked_count, row.first_seen or 0.0)),
        changes=[item.change for item in read.changes], entries={name: names for name, names in read.entries.items() if names}, ping_count=read.pings,
        malformed_count=read.counts["(malformed)"], secrets=secrets,
        detections=[*_tried(read), *_secrets_read(read), *_changed(read), *_searched(read), *_odd(read), *_given_away(secrets)],
        errors=errors, first_seen=read.first_seen, last_seen=read.last_seen,
    )
