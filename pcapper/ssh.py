"""SSH: what its handshake tells in clear text (the programs at both ends, the
server's key, the algorithms they agreed on) and what the sizes of the encrypted
messages give away: how many logons were refused and whether one was accepted.

RFC 4252 (logons) and 4253 (messages); the sizes are those of a message with no
more padding than it needs, as servers send them."""

from __future__ import annotations

import base64
import hashlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .logon_tries import Try, guessing_findings
from .pcap_cache import PcapMeta
from .talks import End, Origin, OtherService, Talk, finding, others_of, read_talks, seen
from .utils import env_int, is_outside, is_private_ip, is_public_ip, memoize_analysis, plural, some, text_of
from .utils import format_bytes_as_mb as size_of

SSH_PORTS = frozenset({22, 2222, 2200, 830})  # 830: NETCONF
_HOME = frozenset({22})
_CALL_HOME = 4334  # NETCONF Call Home (RFC 8071): there the device dials its manager
_MAX_SESSIONS = env_int("PCAPPER_MAX_SSH_SESSIONS", 50_000, minimum=1)
_LISTS = ("kex", "host_key", "cipher_out", "cipher_in", "mac_out", "mac_in", "compression_out", "compression_in")  # out: from the client
_KEXINIT, _NEWKEYS, _DISCONNECT = 20, 21, 1
_KEY_REPLIES = (31, 33)  # KEXDH_REPLY and ECDH_REPLY; GEX_REPLY
_SIGNED = 190  # bytes at least of a logon signed by the shortest kind of key (Ed25519), for an account without a name
_FOLLOWED = 400  # encrypted messages of a connection, for the logon
_BEFORE_VERSION = 1 << 14  # bytes that a server may say first

# Attacks on these are practical or near, and OpenSSH has given them up. Groups
# of 1024 bits, SHA-1 in signatures, MD5; CBC falls with the length field.
_WEAK = {
    "diffie-hellman-group1-sha1": "key exchange with 1,024 bits", "diffie-hellman-group-exchange-sha1": "key exchange with SHA-1",
    "gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==": "key exchange with 1,024 bits", "ssh-dss": "host key with 1,024 bits (DSA)",
    "ssh-rsa": "host key signed with SHA-1", "3des-cbc": "cipher 3DES", "blowfish-cbc": "cipher Blowfish", "cast128-cbc": "cipher CAST",
    "arcfour": "cipher RC4", "arcfour128": "cipher RC4", "arcfour256": "cipher RC4", "des-cbc": "cipher DES", "none": "no encryption",
    "hmac-md5": "MAC MD5", "hmac-md5-96": "MAC MD5", "hmac-md5-etm@openssh.com": "MAC MD5", "hmac-md5-96-etm@openssh.com": "MAC MD5",
}
_MAC_BYTES = (("96", 12), ("md5", 16), ("sha1", 20), ("sha2-256", 32), ("sha256", 32), ("sha2-512", 64), ("sha512", 64), ("ripemd160", 20),
              ("umac-64", 8), ("umac-128", 16))


@dataclass
class SshLogon:
    """The connections of one client to one server that went alike."""

    client: str
    server: str
    server_port: int
    logon: str  # accepted (, by key or , by password), refused, none, not readable
    session_count: int = 0
    refused_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    programs: Counter[str] = field(default_factory=Counter)  # of the client
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SshServer:
    address: str
    port: int
    software: str = ""
    protocol: str = ""  # 2.0, 1.5, 1.99
    session_count: int = 0
    kex: Counter[str] = field(default_factory=Counter)  # agreed on, as what follows
    ciphers: Counter[str] = field(default_factory=Counter)
    macs: Counter[str] = field(default_factory=Counter)
    signatures: Counter[str] = field(default_factory=Counter)
    hassh: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SshHostKey:
    server: str
    port: int
    kind: str
    bits: int  # 0: goes without saying
    fingerprint: str
    session_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SshClient:
    """A program, by what it offers."""

    hassh: str
    software: str
    session_count: int = 0
    clients: Counter[str] = field(default_factory=Counter)


@dataclass
class SshConnection:
    packet: int
    ts: Optional[float]
    client: str
    client_port: int
    server: str
    server_port: int
    logon: str
    refused_count: int
    client_bytes: int
    server_bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    dialled_out: bool = False  # by the server


@dataclass
class SshSummary:
    path: Path
    total_packets: int = 0
    ssh_packets: int = 0  # with something in them
    session_count: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    logons: List[SshLogon] = field(default_factory=list)
    servers: List[SshServer] = field(default_factory=list)
    host_keys: List[SshHostKey] = field(default_factory=list)
    clients: List[SshClient] = field(default_factory=list)
    connections: List[SshConnection] = field(default_factory=list)
    others: List[OtherService] = field(default_factory=list)
    client_counts: Counter[str] = field(default_factory=Counter)  # sessions
    server_counts: Counter[str] = field(default_factory=Counter)
    detections: List[dict] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# ---- the handshake --------------------------------------------------------


def _string(data: bytes, at: int) -> Tuple[bytes, int]:
    size = int.from_bytes(data[at:at + 4], "big")
    return data[at + 4:at + 4 + size], at + 4 + size


def _lists(payload: bytes) -> Dict[str, List[str]]:
    """The algorithms a KEXINIT names, the preferred ones first."""
    out, at = {}, 17  # behind the type and the cookie
    for name in _LISTS:
        value, at = _string(payload, at)
        out[name] = [item for item in value.decode("latin-1").split(",") if item]
    return out if at <= len(payload) else {}


def _agreed(client: Sequence[str], server: Sequence[str]) -> str:
    """The first of the client's that the server knows (RFC 4253, 7.1)."""
    return next((name for name in client if name in server), "")


def fingerprint(blob: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _host_key(payload: bytes) -> Optional[Tuple[str, int, str]]:
    """(kind, bits, fingerprint) of the key in a server's reply. With a group
    exchange message 31 brings a prime instead."""
    blob, _at = _string(payload, 1)
    kind, at = _string(blob, 0)
    name = kind.decode("latin-1")
    if not 0 < len(kind) < 60 or not name.isprintable() or not name.startswith(("ssh-", "ecdsa-", "sk-", "rsa-", "x509v3-", "pgp-")):
        return None
    bits = 0
    if name in ("ssh-rsa", "ssh-dss"):
        first, at = _string(blob, at)
        number = _string(blob, at)[0] if name == "ssh-rsa" else first  # the modulus; the prime
        bits = int.from_bytes(number, "big").bit_length()
    return name, bits, fingerprint(blob)


def _old_host_key(data: bytes) -> Optional[Tuple[str, int, str]]:
    """The host key in what a server says first in protocol 1: its public key
    message has a cookie, the server key, then the host key."""
    size = int.from_bytes(data[:4], "big")
    at = 4 + 8 - size % 8
    if len(data) < at + size or data[at:at + 1] != b"\x02":
        return None
    at += 9
    numbers = []
    for _key in range(2):
        at += 4
        for _number in range(2):  # exponent, modulus
            length = (int.from_bytes(data[at:at + 2], "big") + 7) // 8
            numbers.append(data[at + 2:at + 2 + length])
            at += 2 + length
    exponent, modulus = numbers[2:]
    return "RSA1", int.from_bytes(modulus, "big").bit_length(), fingerprint(modulus + exponent)


class _Sizes:
    """How long a message gets on the wire under a cipher and a MAC."""

    def __init__(self, cipher: str, mac: str) -> None:
        self.block = 16 if "aes" in cipher or "rijndael" in cipher or "camellia" in cipher or "serpent" in cipher or "twofish" in cipher else 8
        self.apart = True  # the length field is not part of the blocks
        if "gcm" in cipher:
            self.tag, self.clear = 16, True
        elif cipher.startswith("chacha20"):
            self.tag, self.clear = 16, False
        else:
            self.tag = next((size for name, size in _MAC_BYTES if name in mac.replace("-etm@openssh.com", "")), 0)
            self.clear = self.apart = "-etm@" in mac

    def of(self, payload: int) -> int:
        size = 1 + payload + (0 if self.apart else 4)
        padding = self.block - size % self.block
        return size + padding + (self.block if padding < 4 else 0) + (4 if self.apart else 0) + self.tag


class _Side:
    """What one end says before the encryption begins."""

    def __init__(self) -> None:
        self.buffer = bytearray()
        self.before = 0  # bytes of other lines, ahead of the version
        self.version = ""
        self.lists: Dict[str, List[str]] = {}
        self.sealed = False


class _Session(Talk):
    def __init__(self, client: End, server: End) -> None:
        super().__init__(client, server)
        self.sides: Dict[End, _Side] = {client: _Side(), server: _Side()}
        self.key: Optional[Tuple[str, int, str]] = None
        self.torn = False  # bytes of the handshake are missing
        self.messages: List[Tuple[End, int]] = []  # sizes of the encrypted ones
        self.turned = False
        self._sizes: Dict[End, Optional[_Sizes]] = {}

    @property
    def is_ssh(self) -> bool:
        return any(side.version for side in self.sides.values())

    def side(self, client: bool) -> _Side:
        return self.sides[(self.client, self.client_port) if client else (self.server, self.server_port)]

    def says(self, end: End, data: bytes, origin: Origin) -> None:
        side = self.sides[end]
        if not side.sealed:
            side.buffer += data
            self._read(end, side)
            data = bytes(side.buffer) if side.sealed else b""
            side.buffer.clear() if side.sealed else None
        if data and side.sealed and len(self.messages) < _FOLLOWED:
            self._sealed(end, side, data)

    def misses(self, end: End, count: int, origin: Origin) -> None:
        side = self.sides[end]
        side.buffer.clear()
        if not side.sealed or len(self.messages) < _FOLLOWED:
            self.torn = True
        side.sealed = True

    def _read(self, end: End, side: _Side) -> None:
        if not side.version:
            # The server may say something else first (RFC 4253, 4.2).
            at = 0
            while not side.version and (end_of_line := side.buffer.find(b"\n", at)) >= 0:
                if side.buffer.startswith(b"SSH-", at):
                    side.version = text_of(bytes(side.buffer[at:end_of_line]).rstrip(b"\r"))[:255]
                at = end_of_line + 1
            del side.buffer[:at]
            side.before += at
            if not side.version:
                if side.before + len(side.buffer) > _BEFORE_VERSION:
                    side.sealed = True
                return
        if self.old:
            if end == (self.server, self.server_port) and self.key is None and len(side.buffer) >= 4:
                self.key = _old_host_key(bytes(side.buffer))
                side.sealed = self.key is not None or len(side.buffer) > 4096
            return
        while len(side.buffer) > 5:
            size = int.from_bytes(side.buffer[:4], "big")
            if not 5 <= size <= 1 << 18 or side.buffer[4] >= size:
                side.sealed = self.torn = True
                return
            if len(side.buffer) < 4 + size:
                return
            payload = bytes(side.buffer[5:4 + size - side.buffer[4]])
            del side.buffer[:4 + size]
            kind = payload[0] if payload else 0
            if kind == _KEXINIT:
                side.lists = _lists(payload)
            elif kind in _KEY_REPLIES and self.key is None:
                self.key = _host_key(payload)
                if self.key and end != (self.server, self.server_port):  # only a server shows one
                    self.turn()
                    self.turned = True
            elif kind == _NEWKEYS:
                side.sealed = True
                return

    @property
    def old(self) -> bool:
        """One of them knows no other than protocol 1."""
        return any(side.version.startswith("SSH-1.") and not side.version.startswith("SSH-1.99") for side in self.sides.values())

    @property
    def in_protocol_1(self) -> bool:
        """And the other one knows it, too."""
        return self.old and all(side.version.startswith("SSH-1.") for side in self.sides.values())

    def agreed(self, name: str) -> str:
        return _agreed(self.side(True).lists.get(name, ()), self.side(False).lists.get(name, ()))

    # ---- the logon ---------------------------------------------------------

    def _sealed(self, end: End, side: _Side, data: bytes) -> None:
        """One message after the other where their length is in clear text;
        else each segment is taken for one."""
        if end not in self._sizes:
            way = "out" if self.by_client(end) else "in"
            known = self.side(True).lists and self.side(False).lists
            packed = self.agreed(f"compression_{way}") == "zlib"
            self._sizes[end] = _Sizes(self.agreed(f"cipher_{way}"), self.agreed(f"mac_{way}")) if known and not packed else None
        sizes = self._sizes[end]
        if sizes is None:
            return
        if not sizes.clear:
            self.messages.append((end, len(data)))
            return
        side.buffer += data
        while len(side.buffer) >= 4:
            size = 4 + int.from_bytes(side.buffer[:4], "big") + sizes.tag
            if size > 1 << 18:
                self.torn = True
                side.buffer.clear()
                return
            if len(side.buffer) < size:
                return
            self.messages.append((end, size))
            del side.buffer[:size]

    def logon(self) -> Tuple[str, int]:
        """How the logon went, and how many were refused, by the size of the
        server's answers: "accepted" is a message of one byte, and no other
        answer to a logon is that short; "refused" lists the methods, so it
        is always as long as the answer to the first question, which asks for
        that list."""
        server = (self.server, self.server_port)
        sizes = self._sizes.get(server)
        if self.old:
            return "not readable", 0
        if sizes is None or self.torn and not self.messages:
            return ("none" if not self.torn and not any(side.sealed for side in self.sides.values()) else "not readable"), 0
        begun = next((at for at, (end, size) in enumerate(self.messages) if end == server and size == sizes.of(17)), None)  # SERVICE_ACCEPT
        if begun is None:
            return "none" if len(self.messages) < 4 else "not readable", 0
        answers: List[List[int]] = [[]]  # what the server says between two messages of the client
        for at, (end, size) in enumerate(self.messages[begun + 1:], begun + 1):
            if end != server:
                if answers[-1]:
                    answers.append([])
                continue
            if size == sizes.of(1):
                return self._let_in(at), self._refusals(answers)
            answers[-1].append(size)
        refused = self._refusals(answers)
        given = [answer for answer in answers if answer]
        last = max((at for at, answer in enumerate(given) if answer[-1] == given[0][-1]), default=-1) if given else -1
        # A client that was refused can only ask again or leave.
        if sum(len(answer) for answer in given[last + 1:]) >= 4:
            return "accepted", refused
        return "refused" if refused else "none", refused

    def _let_in(self, at: int) -> str:
        """By what the server let the client in with the message at ``at``: a
        request that is signed with a key is longer than one with a password."""
        client = self._sizes.get((self.client, self.client_port))
        asked = 0
        while at and self.by_client(self.messages[at - 1][0]):
            at -= 1
            asked += self.messages[at][1]
        return "accepted" if client is None or not asked else "accepted, by key" if asked >= client.of(_SIGNED) else "accepted, by password"

    @staticmethod
    def _refusals(answers: Sequence[Sequence[int]]) -> int:
        given = [answer[-1] for answer in answers if answer]
        return max(0, given.count(given[0]) - 1) if given else 0


def _hassh(lists: Dict[str, List[str]], client: bool) -> str:
    """HASSH, by which the programs are known (github.com/salesforce/hassh)."""
    names = ("kex", *(f"{kind}_{'out' if client else 'in'}" for kind in ("cipher", "mac", "compression")))
    text = ";".join(",".join(lists.get(name, ())) for name in names)
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


# ---- what it amounts to ---------------------------------------------------


def _software(version: str) -> str:
    return version.split("-", 2)[2] if version.count("-") >= 2 else version


def _protocol(version: str) -> str:
    return version.split("-")[1] if version.count("-") >= 2 else ""


def _place(session: _Session) -> str:
    return session.server if session.server_port == 22 else f"{session.server}:{session.server_port}"


def _grouped(sessions: Sequence[_Session], *names: str) -> List[List[_Session]]:
    groups: Dict[tuple, List[_Session]] = {}
    for session in sessions:
        groups.setdefault(tuple(getattr(session, name) for name in names), []).append(session)
    return list(groups.values())


def _guessing(sessions: Sequence[_Session], logons: Dict[int, Tuple[str, int]]) -> List[dict]:
    """Many refusals in connections that never got in are guessing where they
    come thick: a job with an old key is refused once each time it runs."""
    out: List[dict] = []
    how = "read from the size of the server's answers"
    for group in _grouped(sessions, "client", "server", "server_port"):
        vain = [session for session in group if logons[id(session)][0] == "refused"]
        refused = sum(logons[id(session)][1] for session in vain)
        if refused < 10:
            continue
        begun = sorted(session.first for session in vain if session.first is not None)
        thick = any(logons[id(session)][1] > 2 for session in vain) or any(
            later - earlier < 300 for earlier, later in zip(begun, begun[9:]))
        if thick:
            tries = [Try(session.client, session.server, False, packet=session.packet, ts=session.first)
                     for session in vain for _refusal in range(logons[id(session)][1])]
            tries += [Try(session.client, session.server, True, packet=session.packet, ts=session.first)
                      for session in group if logons[id(session)][0].startswith("accepted")]
            out += guessing_findings("SSH", tries, "logon", f"{how}; {plural(len(vain), 'connection')} without a session")
        else:
            out.append(finding("warning", "SSH logons refused many times", vain,
                                f"{refused:,} in {plural(len(vain), 'connection')}, {how}: a wrong key or password", "T1110"))
    return out


def _keys(sessions: Sequence[_Session]) -> List[dict]:
    out = []
    shown = [session for session in sessions if session.key]
    for group in _grouped(shown, "server", "server_port"):
        kinds: Dict[str, Dict[str, List[_Session]]] = {}
        for session in group:
            assert session.key is not None
            kinds.setdefault(session.key[0], {}).setdefault(session.key[2], []).append(session)
        for kind, prints in kinds.items():
            if len(prints) > 1:
                later = list(prints.values())[1]
                out.append(finding(
                    "warning", "SSH host key changed", later, f"{_place(group[0])} showed {len(prints):,} different {kind} keys: it was set up again, "
                    "several hosts share the address, or somebody stands in between", "T1557",
                    [f"{print_}: {plural(len(some_), 'connection')}, first in packet {some_[0].packet:,}" for print_, some_ in prints.items()]))
    owners: Dict[str, List[_Session]] = {}
    for session in shown:
        if not is_public_ip(session.server):  # one service often has many public addresses
            assert session.key is not None
            owners.setdefault(session.key[2], []).append(session)
    for print_, group in owners.items():
        servers = Counter(session.server for session in group)
        if len(servers) > 1:
            item = finding("low", "One SSH host key on several servers", group,
                           f"{some(servers, 4)}: copies of one system, each can pose as the other", evidence=[print_])
            out.append({key: value for key, value in item.items() if key not in ("src", "top_sources")})
    return out


def _weaknesses(sessions: Sequence[_Session]) -> List[dict]:
    """Per server, by what was agreed on, not by what was offered."""
    out = []
    for group in _grouped(sessions, "server", "server_port"):
        old = [session for session in group if session.in_protocol_1]
        if old:
            out.append(finding("warning", "SSH protocol 1 in use", old, f"{plural(len(old), 'connection')} to {_place(old[0])}: whoever is on the way can "
                                "take the session over"))
        both = [session for session in group if session.side(False).version.startswith("SSH-1.99") and session not in old]
        if both:
            out.append(finding("low", "SSH protocol 1 still offered", both, f"{_place(both[0])} speaks 1.99, that is version 2 and the broken version 1"))
        weak: Counter[str] = Counter()
        where: List[_Session] = []
        open_: List[_Session] = []
        modes: Counter[str] = Counter()
        for session in group:
            named = {session.agreed(name) for name in ("kex", "host_key", "cipher_out", "cipher_in")}
            for way in ("out", "in"):
                cipher, mac = session.agreed(f"cipher_{way}"), session.agreed(f"mac_{way}")
                if "gcm" not in cipher and not cipher.startswith("chacha20"):
                    named.add(mac)
                if cipher.startswith("chacha20") or cipher.endswith("-cbc") and "-etm@" in mac:
                    if not (_strict(session, True) and _strict(session, False)):
                        modes[cipher] += 1
                        if not open_ or open_[-1] is not session:
                            open_.append(session)
            texts = {f"{_WEAK[name]} ({name})" for name in named if name in _WEAK}
            if session.key and session.key[0] == "ssh-rsa" and session.key[1] < 2048:
                texts.add(f"host key of {session.key[1]:,} bits")
            if texts:
                weak.update(texts)
                where.append(session)
        if weak:
            out.append(finding("low", "Weak SSH algorithms in use", where, f"{_place(where[0])} agreed on {some([name for name, _n in weak.most_common()])}"))
        if open_:
            out.append(finding("low", "SSH open to the Terrapin attack", open_,
                                f"{_place(open_[0])} uses {some(modes)} without strict key exchange (CVE-2023-48795): messages at the start can be cut out"))
    return out


def _strict(session: _Session, client: bool) -> bool:
    return f"kex-strict-{'c' if client else 's'}-v00@openssh.com" in session.side(client).lists.get("kex", ())


def _roles(sessions: Sequence[_Session], logons: Dict[int, Tuple[str, int]]) -> List[dict]:
    """Servers that dial out, that let the internet in, that hide elsewhere."""
    out = []
    dialled = [session for session in sessions if session.dialler == (session.server, session.server_port) and _CALL_HOME not in (
        session.server_port, session.client_port)]
    for group in _grouped(dialled, "server", "client"):
        first = group[0]
        outside = is_outside(first.client, first.server)
        item = finding(
            "high" if outside else "warning", "SSH server dialled out", group,
            f"{first.server} called {first.client}:{first.client_port} and let it log on, {plural(len(group), 'connection')}, "
            f"{size_of(sum(one.sent + one.received for one in group))}: a shell on this host for whoever listens there", "T1219",
            [f"server: {_software(first.side(False).version)}, client: {_software(first.side(True).version)}"])
        out.append({**item, "src": first.server, "dst": first.client})  # it was the server that came
    rest = [session for session in sessions if session not in dialled]
    for group in _grouped([session for session in rest if is_public_ip(session.client) and is_private_ip(session.server)
                           and logons[id(session)][0].startswith("accepted")], "client", "server"):
        out.append(finding("warning", "SSH logon from the internet", group, f"{plural(len(group), 'session')} at {_place(group[0])}, "
                            f"{size_of(sum(one.received for one in group))} read, {size_of(sum(one.sent for one in group))} sent in", "T1133"))
    for group in _grouped([session for session in rest if session.server_port not in SSH_PORTS], "client", "server", "server_port"):
        port, outside = group[0].server_port, is_outside(group[0].server, group[0].client) and not is_public_ip(group[0].client)
        borrowed = {80: "HTTP", 443: "HTTPS", 53: "DNS", 8080: "HTTP", 25: "SMTP", 21: "FTP", 110: "POP3", 143: "IMAP", 993: "IMAPS"}.get(port)
        if borrowed or outside:
            grave = borrowed and outside
            out.append(finding("warning" if grave else "low", "SSH on an unusual port", group,
                               f"port {port}" + (f", where {borrowed} belongs" if borrowed else "") + f"; {plural(len(group), 'connection')}, "
                               f"{size_of(sum(one.sent for one in group))} out, {size_of(sum(one.received for one in group))} in", "T1571" if grave else ""))
    return out


def _add(summary: SshSummary, sessions: Sequence[_Session], outcomes: Dict[int, Tuple[str, int]]) -> None:
    logons: Dict[tuple, SshLogon] = {}
    servers: Dict[tuple, SshServer] = {}
    keys: Dict[tuple, SshHostKey] = {}
    clients: Dict[tuple, SshClient] = {}
    for session in sessions:
        outcome, refused = outcomes[id(session)]
        asks, serves = session.side(True), session.side(False)
        place = (session.server, session.server_port)
        logon = logons.setdefault((session.client, *place, outcome), SshLogon(session.client, *place, outcome))
        logon.session_count += 1
        logon.refused_count += refused
        logon.client_bytes += session.sent
        logon.server_bytes += session.received
        if asks.version:
            logon.programs[_software(asks.version)] += 1
        server = servers.setdefault(place, SshServer(*place))
        server.session_count += 1
        if serves.version:
            server.software, server.protocol = server.software or _software(serves.version), server.protocol or _protocol(serves.version)
        for counter, name in ((server.kex, "kex"), (server.ciphers, "cipher_out"), (server.macs, "mac_out"), (server.signatures, "host_key")):
            if session.agreed(name) and not (name == "mac_out" and ("gcm" in session.agreed("cipher_out") or session.agreed("cipher_out").startswith("chacha"))):
                counter[session.agreed(name)] += 1
        if serves.lists:
            server.hassh[_hassh(serves.lists, False)] += 1
        rows = [logon, server, summary]
        if session.key:
            key = keys.setdefault((*place, *session.key), SshHostKey(*place, *session.key))
            key.session_count += 1
            rows.append(key)
        if asks.lists:
            print_ = _hassh(asks.lists, True)
            client = clients.setdefault((print_, _software(asks.version)), SshClient(print_, _software(asks.version)))
            client.session_count += 1
            client.clients[session.client] += 1
        for row in rows:
            seen(row, session.first, session.last)
        summary.client_counts[session.client] += 1
        summary.server_counts[session.server] += 1
        summary.ssh_packets += session.packets
        summary.client_bytes += session.sent
        summary.server_bytes += session.received
        summary.connections.append(SshConnection(
            session.packet, session.first, session.client, session.client_port, *place, outcome, refused, session.sent, session.received,
            session.first, session.last, session.dialler == place))
    summary.session_count = len(sessions)
    summary.logons = sorted(logons.values(), key=lambda row: (-row.client_bytes - row.server_bytes, row.client, row.server))
    summary.servers = sorted(servers.values(), key=lambda row: (-row.session_count, row.address))
    summary.host_keys = sorted(keys.values(), key=lambda row: (row.server, row.port, row.kind, row.first_seen or 0.0))
    summary.clients = sorted(clients.values(), key=lambda row: (-row.session_count, row.hassh))


def _opens(data: bytes, _sport: int, _dport: int) -> bool:
    return data.startswith(b"SSH-")


def _framed(data: bytes) -> bool:
    """A WebSocket message that starts as SSH does. The client's are masked,
    the server's are not (RFC 6455, 5.2)."""
    return data[:1] in (b"\x81", b"\x82") and (data[2:6] == b"SSH-" or data[4:8] == b"SSH-")


def _tunnels(inside: Dict[tuple, List[Tuple[tuple, bytes, Origin]]]) -> List[dict]:
    """SSH inside another connection: in a WebSocket, or behind the request to
    a proxy, where both sides then open it in clear text."""
    groups: Dict[tuple, List[Origin]] = {}
    for seen_ in inside.values():
        framed = next(((ends, origin) for ends, data, origin in seen_ if _framed(data)), None)
        plain = {ends: origin for ends, data, origin in reversed(seen_) if data.startswith(b"SSH-")}
        if framed:
            (server, _port, client, _client_port), origin = framed
            groups.setdefault((client, server, framed[0][1], "a WebSocket"), []).append(origin)
        elif len(plain) == 2:
            (one, port, other, other_port), origin = min(plain.items(), key=lambda item: item[1])
            ends = (one, other, other_port) if other_port < port else (other, one, port)
            groups.setdefault((*ends, "a proxy connection"), []).append(origin)
    return [{
        "severity": "warning" if "WebSocket" in carrier else "low", "summary": f"SSH inside {carrier}", "src": client, "dst": server,
        "details": f"port {port}, {plural(len(origins), 'connection')}: a firewall sees " + ("web traffic" if "WebSocket" in carrier else "only the proxy"),
        "ts": origins[0][1], "packet": origins[0][0], "evidence": [f"first in packet {packet:,}" for packet, _ts in origins[:4]],
        **({"attack": "T1572"} if "WebSocket" in carrier else {}),
    } for (client, server, port, carrier), origins in groups.items()]


@memoize_analysis
def analyze_ssh(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SshSummary:
    reading = read_talks(path, _Session, _HOME, _opens, limit=_MAX_SESSIONS, limit_name="PCAPPER_MAX_SSH_SESSIONS", name="SSH",
                         packets=packets, meta=meta, show_status=show_status, glimpse=lambda data: _opens(data, 0, 0) or _framed(data))
    summary = SshSummary(path, reading.total_packets, errors=reading.errors)
    sessions: List[_Session] = [talk for talk in reading.talks if talk.is_ssh]
    outcomes = {id(session): session.logon() for session in sessions}
    _add(summary, sessions, outcomes)
    summary.others, strange = others_of([talk for talk in reading.talks if not talk.is_ssh], 22, "SSH")
    summary.detections = (_guessing(sessions, outcomes) + _roles(sessions, outcomes) + _tunnels(reading.inside) + _keys(sessions)
                          + _weaknesses(sessions) + strange)
    return summary
