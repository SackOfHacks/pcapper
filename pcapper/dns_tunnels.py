"""Tunnels through DNS, known by the protocol that their tools speak inside the
names and answers, however little goes through:

* iodine carries IP packets. A client says which version it is, logs on, gets
  an address in the tunnel's network, and from then on sends packets in names;
  the answers bring those of the other side. Where the two reach each other
  directly, they leave DNS and only keep its port (doc/proto_00000502.txt of
  iodine).
* dnscat2 is a command channel. Every message has the number of its session,
  which the server's answer repeats (doc/protocol.md of dnscat2).
* CAV3RN is malware that asks by a name whether to fetch its orders through
  Google Apps Script or straight from its server (Kaspersky, "Project CAV3RN
  continues", August 2026).

Each of them is proven by what both sides say; a client that nobody answers as
it expects has tried."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

from . import dns_wire as wire
from .dns_lookups import Said
from .utils import ip_object
from .vendor_hosts import registered_domain

IODINE, DNSCAT2, CAV3RN = "iodine", "dnscat2", "CAV3RN"
OPENED, TRIED, REFUSED = "opened", "tried", "refused"  # how far it got, where no data went through
_MOST = 2000  # tunnels that are followed

# ---- iodine
_BASE32 = {letter: at for at, letter in enumerate("abcdefghijklmnopqrstuvwxyz012345")}
_VERSION = re.compile(r"vaaaak[a-h][a-z0-5]{4,5}\.(.{3,250})")  # 0x000005xx in its Base32, and a number against caches
_PRIVATE = 65399  # a record type that it asks for
_TEST = re.compile(r"y[tsuvrhijk][a-z][a-z0-9]{3,4}\.(.{3,250})")  # which types and letters get through: asked before it says its version, too
_MOST_TESTS = 40
_BITS = {"base32": 5, "base64": 6, "base64u": 6, "base128": 7}  # that a letter of a name carries
_DOWN_BITS = {"t": 5, "s": 6, "u": 6, "v": 7, "r": 8, "h": 5, "i": 6, "j": 6, "k": 7}  # by the first letter of an answer
_NO_ENTRY = {b"VNAK": "another version", b"VFUL": "no place left", b"LNAK": "wrong password"}
_ADDRESSES = re.compile(r"([\d.]{7,15})-([\d.]{7,15})-\d{2,5}-\d{1,2}")

# ---- dnscat2
_HEX_LABELS = re.compile(r"(?:[0-9a-f]{1,63}\.)*[0-9a-f]{1,63}(?=\.|$)")
_SYN, _MSG, _FIN, _ENC, _PING = 0, 1, 2, 3, 0xFF
_KINDS = frozenset({_SYN, _MSG, _FIN, _ENC, _PING})
_KEY_MESSAGE = 73  # bytes of the first message of an encrypted session, with a public key in it
_HEADS = {False: 9, True: 17}  # bytes in front of the data; the signature and a counter make the encrypted ones longer

# ---- CAV3RN: a nonce, for the first question with the state of the last try; the client's number in hex; which question.
_CAV3RN = re.compile(r"(?:[a-z0-9]{3,4}([0-3])\.((?:[0-9a-f]{2}){2,31})\.(m)|[a-z0-9]{5}\.((?:[0-9a-f]{2}){2,31})\.([pq]))\.((?:[a-z0-9_-]{1,63}\.){1,8}[a-z0-9-]{2,63})")
_CHANNELS = {120: "Google Apps Script", 130: "its own server"}  # by the last number of the address


@dataclass
class Tunnel:
    """What one client had to do with one server of such a tool."""

    tool: str
    client: str
    domain: str
    ts: Optional[float]
    packet: int
    servers: Counter[str] = field(default_factory=Counter)  # name servers that were asked
    kinds: Counter[str] = field(default_factory=Counter)  # of records
    lookups: int = 0
    up: int = 0  # bytes that went through, without what the tool adds
    down: int = 0
    state: str = TRIED
    why: str = ""  # it was refused
    addresses: tuple[str, str] = ("", "")  # iodine: the server's and the client's in the tunnel
    raw_packets: int = 0  # iodine: past DNS
    sessions: int = 0  # dnscat2
    is_encrypted: bool = False
    called: str = ""  # what a session of dnscat2 calls itself in clear, the number of a client of CAV3RN
    asked: dict[str, str] = field(default_factory=dict)  # CAV3RN: which questions, with the last answer
    sample: str = ""  # one of the names
    port: int = 53


@dataclass
class _Session:
    """One of dnscat2."""

    ts: Optional[float]
    packet: int
    opened: bool = False
    answered: int = 0  # messages that the server answered as one of the session
    asked: int = 0
    encrypted: bool = False
    ping: bool = False
    name: str = ""
    up: int = 0
    down: int = 0


class Tunnels:
    """Gets the lookups of a capture one by one, answered or not."""

    def __init__(self) -> None:
        self._iodine: dict[str, dict[str, Tunnel]] = {}  # client: domain
        self._bits: dict[tuple[str, str], int] = {}  # of iodine: how it writes in names, once agreed
        self._tests: dict[str, list[dict[str, Any]]] = {}  # client: what may be its tests, before it is known
        self._dnscat: dict[tuple[str, str], tuple[Tunnel, dict[bytes, _Session]]] = {}
        self._cavern: dict[tuple[str, str], Tunnel] = {}

    def lookup(self, row: dict[str, Any], said: Optional[Said]) -> None:
        name = row["name"]
        if name.startswith("vaaaak") and (found := _VERSION.fullmatch(name)):
            self._version(row, said, found[1])
            return
        for domain, tunnel in self._iodine.get(row["client"], {}).items():
            if name.endswith(f".{domain}"):
                self._packet(tunnel, row, said)
                return
        if name[:1] == "y" and _TEST.fullmatch(name) and len(self._tests) < _MOST:
            tests = self._tests.setdefault(row["client"], [])
            tests.append(row)
            del tests[:-_MOST_TESTS]
            return
        if found := _HEX_LABELS.match(name, 7 if name.startswith("dnscat.") else 0):
            self._message(row, said, found.group())
        if name[7:8] and (asked := _CAV3RN.fullmatch(name)):
            self._question(row, said, asked)

    def found(self) -> list[Tunnel]:
        out = [tunnel for by_domain in self._iodine.values() for tunnel in by_domain.values()]
        out += [tunnel for tunnel, sessions in self._dnscat.values() if self._speaks_dnscat(tunnel, sessions)]
        # One name that looks like this proves little; its server, or a second question with the same number, does.
        out += [tunnel for tunnel in self._cavern.values() if len(tunnel.asked) > 1 or len(tunnel.called) == 7 and tunnel.called.isalnum()]
        return sorted(out, key=lambda tunnel: tunnel.packet)

    def _begin(self, tool: str, row: dict[str, Any], domain: str) -> Tunnel:
        return Tunnel(tool, row["client"], domain, row["ts"], row["packet"], sample=row["name"], port=row["server_port"])

    @staticmethod
    def _count(tunnel: Tunnel, row: dict[str, Any]) -> None:
        tunnel.lookups += 1
        tunnel.servers[row["server"]] += 1
        tunnel.kinds[row["qtype"]] += 1

    # ---- iodine

    def _version(self, row: dict[str, Any], said: Optional[Said], domain: str) -> None:
        mine = self._iodine.setdefault(row["client"], {})
        tunnel = mine.get(domain)
        if tunnel is None:
            if len(mine) >= 64 or len(self._iodine) > _MOST:
                return
            tests = [one for one in self._tests.pop(row["client"], ()) if one["name"].endswith(f".{domain}")]
            tunnel = mine[domain] = self._begin(IODINE, tests[0] if tests else row, domain)
            for one in tests:
                self._count(tunnel, one)
        self._count(tunnel, row)
        self._bits.pop((row["client"], domain), None)
        told = _answer(said)
        if told[:4] in _NO_ENTRY:
            tunnel.state, tunnel.why = REFUSED, _NO_ENTRY[told[:4]]

    def _packet(self, tunnel: Tunnel, row: dict[str, Any], said: Optional[Said]) -> None:
        self._count(tunnel, row)
        head, told, place = row["name"][: -len(tunnel.domain) - 1], _answer(said), (tunnel.client, tunnel.domain)
        kind = head[0]
        if kind == "l":
            if told[:4] in _NO_ENTRY:
                tunnel.state, tunnel.why = REFUSED, _NO_ENTRY[told[:4]]
            elif found := _ADDRESSES.fullmatch(told.decode("latin-1")):
                tunnel.state, tunnel.why = OPENED, ""
                if ip_object(found[1]) is not None and ip_object(found[2]) is not None:
                    tunnel.addresses = found[1], found[2]
        elif kind == "s" and told.lower().decode("latin-1") in _BITS:
            self._bits[place] = _BITS[told.lower().decode("latin-1")]
        elif kind in "0123456789abcdefp":  # data, or a poll for it
            if kind != "p":
                sent = said.message.first_name if said and said.message.first_name else row["name"].encode()
                letters = len(sent[: -len(tunnel.domain) - 1].replace(b".", b"")) - 5  # whose packet, which part, and one against caches
                tunnel.up += max(0, letters) * self._bits.get(place, 5) // 8
                tunnel.sample = row["name"]
            tunnel.down += max(0, _size(said) - 2)

    def raw(self, client: str, server: str, data: bytes, by_client: bool, ts: Optional[float], packet: int) -> None:
        """A message of iodine that isn't DNS."""
        mine = self._iodine.setdefault(client, {})
        tunnel = next(reversed(mine.values()), None)
        if tunnel is None:
            tunnel = mine[server] = Tunnel(IODINE, client, "", ts, packet, state=OPENED)
        tunnel.servers[server] += not tunnel.raw_packets
        tunnel.raw_packets += 1
        if len(data) > 4 and data[3] >> 4 == 2:
            if by_client:
                tunnel.up += len(data) - 4
            else:
                tunnel.down += len(data) - 4

    # ---- dnscat2

    def _message(self, row: dict[str, Any], said: Optional[Said], labels: str) -> None:
        name = row["name"]
        tagged = name.startswith("dnscat.")
        held = "" if tagged else registered_domain(name)
        if not tagged:  # the domain may begin with letters that are hex, too
            labels = labels[: max(0, min(len(labels), len(name) - len(held) - 1))]
        asked = _from_hex(labels)
        if len(asked) < 5 or asked[2] not in _KINDS or tagged and len(labels) + 7 != len(name):
            return
        domain = "" if tagged else name[len(labels):].strip(".")
        place = (row["client"], domain or row["server"])
        known = self._dnscat.get(place)
        if known is None:
            if len(self._dnscat) >= _MOST:
                return
            known = self._dnscat[place] = (self._begin(DNSCAT2, row, domain), {})
        tunnel, sessions = known
        self._count(tunnel, row)
        number = asked[3:5]
        session = sessions.get(number)
        if session is None:
            if len(sessions) >= 1000:
                return
            session = sessions[number] = _Session(row["ts"], row["packet"])
        session.asked += 1
        kind, told = asked[2], _dnscat_answer(said, domain)
        opens = kind == _ENC and len(asked) == _KEY_MESSAGE and asked[5:9] == bytes(4) or kind == _SYN and len(asked) >= 9
        session.encrypted |= kind == _ENC and opens
        session.ping = kind == _PING
        if kind == _SYN and not session.encrypted and asked[8] & 1:
            text = asked[9:].partition(b"\0")[0]
            session.name = text.decode("latin-1") if text and all(32 <= letter < 127 for letter in text) else ""
        fits = len(told) >= 5 and told[3:5] == number and told[2] in ((kind, _FIN) if kind != _PING else (_PING,))
        if fits:
            session.answered += 1
            session.opened |= opens or kind == _PING and told[3:] == asked[3:]
        if kind == _MSG:
            session.up += max(0, len(asked) - _HEADS[session.encrypted])
            session.down += max(0, len(told) - _HEADS[session.encrypted]) if fits and told[2] == _MSG else 0
            if len(asked) > 20:
                tunnel.sample = name

    @staticmethod
    def _speaks_dnscat(tunnel: Tunnel, sessions: dict[bytes, _Session]) -> bool:
        proven = [one for one in sessions.values() if one.opened and one.answered or one.answered > 1]
        proven = [one for one in proven if not one.ping] or proven  # its client begins with one, and with a number of its own
        # A client alone: the same number in several names, the first with the zeros of a public key's message.
        tried = [one for one in sessions.values() if one.asked > 1 and one.encrypted]
        if not proven and not tried:
            return False
        first = min(proven or tried, key=lambda one: one.packet)
        tunnel.ts, tunnel.packet = first.ts, first.packet
        tunnel.sessions, tunnel.state = len(proven or tried), OPENED if proven else TRIED
        tunnel.up, tunnel.down = (sum(getattr(one, side) for one in proven) for side in ("up", "down"))
        tunnel.is_encrypted = any(one.encrypted for one in proven or tried)
        tunnel.called = next((one.name for one in proven or tried if one.name), "")
        return True

    # ---- CAV3RN

    def _question(self, row: dict[str, Any], said: Optional[Said], asked: re.Match[str]) -> None:
        number, which, domain = asked[2] or asked[4], asked[3] or asked[5], asked[6]
        tunnel = self._cavern.get((row["client"], domain))
        if tunnel is None:
            if len(self._cavern) >= _MOST:
                return
            tunnel = self._cavern[(row["client"], domain)] = self._begin(CAV3RN, row, domain)
            tunnel.called = bytes.fromhex(number).decode("latin-1")
            if not tunnel.called.isprintable():
                tunnel.called = number
        if number not in (tunnel.called, tunnel.called.encode("latin-1", "replace").hex()):
            return
        self._count(tunnel, row)
        led = next((record.value for record in said.message.records if record.kind == wire.A and record.value), "") if said else ""
        tunnel.asked[which] = led or tunnel.asked.get(which, "")
        tunnel.state = OPENED if led else tunnel.state

    @staticmethod
    def channel(address: str) -> str:
        """Which way the answer to its first question sends CAV3RN."""
        last = address.rpartition(".")[2]
        return "" if not last.isdigit() or address == "12.19.29.30" else _CHANNELS.get(int(last), "Google Apps Script" if int(last) != 140 else "")


# ---- what an answer holds


def _first(said: Optional[Said]) -> Optional[wire.Record]:
    return next((record for record in said.message.records if record.section == 1), None) if said else None


def _answer(said: Optional[Said]) -> bytes:
    """The data in an answer of iodine to the first messages, which it writes
    as it is, or in Base32."""
    record = _first(said)
    if record is None:
        return b""
    if record.kind in (wire.NULL, _PRIVATE):
        return record.data
    if record.kind == wire.TXT:
        text = b"".join(wire.texts(record.data))
        return text[1:] if text[:1] == b"r" else _from_base32(text[1:].decode("latin-1").lower()) if text[:1] in (b"t", b"T") else b""
    host = record.value.rpartition(" ")[2]
    return _from_base32(host[1:-3].replace(".", "")) if host[:1] == "h" else b""


def _size(said: Optional[Said]) -> int:
    """How many bytes an answer of iodine brings."""
    record = _first(said)
    if record is None:
        return 0
    if record.kind in (wire.NULL, _PRIVATE):
        return len(record.data)
    if record.kind == wire.TXT:
        text = b"".join(wire.texts(record.data))
        return (len(text) - 1) * _DOWN_BITS.get(text[:1].decode("latin-1").lower(), 0) // 8
    hosts = [one.value.rpartition(" ")[2] for one in said.message.records if one.section == 1]  # type: ignore[union-attr]
    return sum(max(0, len(host.replace(".", "")) - 3) * _DOWN_BITS.get(host[:1], 0) // 8 for host in hosts)


def _from_base32(text: str) -> bytes:
    """iodine's own: its letters count from a to z and on from 0 to 5."""
    number = size = 0
    for letter in text[:400]:
        value = _BASE32.get(letter)
        if value is None:
            break
        number, size = number << 5 | value, size + 5
    return (number >> size % 8).to_bytes(size // 8, "big") if size >= 8 else b""


def _from_hex(labels: str) -> bytes:
    text = labels.replace(".", "")
    return bytes.fromhex(text) if len(text) % 2 == 0 else b""


def _dnscat_answer(said: Optional[Said], domain: str) -> bytes:
    """The message in an answer of dnscat2. Addresses come in any order, each
    with its place in front and the length of all behind the first one's."""
    if said is None:
        return b""
    records = [record for record in said.message.records if record.section == 1]
    kinds = {record.kind for record in records}
    if kinds in ({wire.A}, {wire.AAAA}):
        parts = sorted(record.data for record in records)
        data = b"".join(part[1:] for part in parts)
        return data[1 : 1 + data[0]] if data else b""
    if not records:
        return b""
    first = records[0]
    if first.kind == wire.TXT:
        text = b"".join(wire.texts(first.data)).decode("latin-1").lower()
        return _from_hex(text) if re.fullmatch("[0-9a-f]+", text) else b""
    host = first.value.rpartition(" ")[2].removeprefix("dnscat.")
    labels = host.removesuffix(f".{domain}") if domain else host
    return _from_hex(labels) if _HEX_LABELS.fullmatch(labels) else b""
