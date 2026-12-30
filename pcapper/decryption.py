"""TLS and SSH connections decrypted with logged keys (--decrypt).

tshark decrypts, with a key log as browsers and curl write it (SSLKEYLOGFILE),
or one with the secrets of SSH key exchanges. One run of it lists the
connections and what was said in the SSH ones, a second one hands over what
the TLS ones carried."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import struct
import subprocess
import tempfile
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator, Optional, Sequence

from .capture_parts import capture_parts, real_path
from .fifo_feed import FeedRegistry, FifoFeed, can_feed, start_part_feeds
from .pcap_cache import forget_part_hooks
from .utils import env_int, executable_path_warnings, find_program, format_ts, open_private, plural, restrict_dir_permissions

TSHARK_TIMEOUT = float(env_int("PCAPPER_TSHARK_TIMEOUT", 120, minimum=1))
PLAIN_CAPTURE = "decrypted.pcap"


@dataclass(frozen=True)
class DecryptConfig:
    enabled: bool
    tls_keylog: Optional[Path]
    ssh_keylog: Optional[Path]
    output_dir: Path
    limit: int


@dataclass(frozen=True)
class DecryptedConnection:
    """One TLS or SSH connection, and what came of it."""

    protocol: str  # "TLS", "SSH"
    number: str  # what tshark follows it by
    client: str  # address:port
    server: str
    name: str = ""  # the server that was asked for; the account of an SSH logon
    first_seen: Optional[float] = None
    packet: int = 0
    sent: int = 0  # bytes of content from the client
    received: int = 0
    holds: str = ""  # "HTTP/1.1"; what was done over SSH
    output: str = ""  # the file it was written to
    why_not: str = ""  # what kept it from being decrypted


@dataclass(frozen=True)
class DecryptSummary:
    path: Path
    output_dir: Path
    keylogs: dict[str, str] = field(default_factory=dict)  # by protocol
    connections: list[DecryptedConnection] = field(default_factory=list)
    plain_captures: list[str] = field(default_factory=list)  # what the TLS connections carried, as a capture
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# ---- tshark ----------------------------------------------------------------


def _tshark_path() -> Optional[str]:
    configured = os.environ.get("PCAPPER_TSHARK_BIN", "")
    if configured:
        path = Path(configured).expanduser()
        return str(path) if path.is_file() else None
    return find_program("tshark")


_FIELDS = (
    "frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "ipv6.src", "ipv6.dst",
    "tls.handshake.type", "tls.handshake.random", "tls.handshake.extensions_server_name", "ssh.cookie", "ssh.direction", "ssh.payload",
)
# The number tshark follows a TLS connection by. Before it had one of its own,
# that of the TCP connection was meant.
_TLS_NUMBER = "tls.stream"

# Listings started on a copy of the run's read (pcapper.fifo_feed), by capture,
# until the decryption takes its.
_LISTING_FEEDS = FeedRegistry()


def _preferences(keylogs: dict[str, Path]) -> list[str]:
    return [part for protocol, keylog in keylogs.items() for part in ("-o", f"{protocol.lower()}.keylog_file:{keylog}")]


def _listing_command(source: str, keylogs: dict[str, Path], fields: Sequence[str] = (*_FIELDS, _TLS_NUMBER)) -> list[str]:
    command = [_tshark_path() or "tshark", *_preferences(keylogs), "-r", source, "-Y", " or ".join(keylogs).lower(), "-T", "fields"]
    return command + [part for name in fields for part in ("-e", name)]


def _capture_key(path: Path) -> str:
    try:
        return str(real_path(path))
    except OSError:
        return str(path)


def _keylogs(config: DecryptConfig) -> dict[str, Path]:
    return {protocol: keylog for protocol, keylog in (("TLS", config.tls_keylog), ("SSH", config.ssh_keylog)) if keylog}


def start_decrypt_feeds(config: Optional[DecryptConfig], path: Path) -> int:
    """Start tshark's listing on a copy of the read that the run makes of
    ``path`` -- per part of a split capture, as tshark reads them, each started
    when the read nears its part (PCAPPER_TSHARK_FEED=0 turns it off) -- so
    that it needs none of its own. The number of listings per file."""
    if config is None or not config.enabled or os.environ.get("PCAPPER_TSHARK_FEED", "1") == "0":
        return 0
    keylogs = _keylogs(config)
    if not keylogs or not _tshark_path():
        return 0

    def start(file: Path) -> None:
        if not can_feed(file, stdin_ok=True):  # tshark reads ``-r -`` where there are no FIFOs
            return
        key = (_capture_key(file),)
        if key in _LISTING_FEEDS:
            return
        try:
            feed = FifoFeed(file, lambda source, _workdir: _listing_command(source, keylogs), timeout=TSHARK_TIMEOUT, name="tshark", stdin_ok=True)
        except Exception:  # noqa: BLE001 - the listing then reads the file itself
            return
        _LISTING_FEEDS.add(key, feed)

    start_part_feeds(path, start)
    return 1


def discard_decrypt_feeds(path: Optional[Path] = None) -> None:
    """Stop the listings that no decryption took (one capture's, or all)."""
    if path is None:
        _LISTING_FEEDS.discard()
        return
    for part in capture_parts(path):
        _LISTING_FEEDS.discard(_capture_key(part))
    forget_part_hooks(path)


def _fed_listing(path: Path) -> Optional[tuple[int, str, str]]:
    """(exit code, output, errors) of the listing made from a copy of the run's
    read; None where there is none, or the copy fell short."""
    feed = _LISTING_FEEDS.take((_capture_key(path),))
    if feed is None:
        return None
    try:
        fed = feed.result()
    except subprocess.TimeoutExpired:
        return None
    finally:
        feed.close()
    return None if fed is None else (fed[0], fed[1], fed[2])


def _listing(path: Path, keylogs: dict[str, Path], errors: list[str]) -> Iterator[list[str]]:
    """A row of _FIELDS and the number to follow it by for each packet of
    these protocols."""
    fields = (*_FIELDS, _TLS_NUMBER)
    result = _fed_listing(path)
    for _attempt in range(2):
        if result is None:
            try:
                # tshark writes UTF-8 whatever the locale.
                run = subprocess.run(_listing_command(str(path), keylogs, fields), capture_output=True, text=True, encoding="utf-8",
                                     errors="replace", timeout=TSHARK_TIMEOUT)
            except subprocess.TimeoutExpired:
                errors.append(f"tshark listed no connections of {path.name} within {TSHARK_TIMEOUT:.0f} s (PCAPPER_TSHARK_TIMEOUT)")
                return
            result = run.returncode, run.stdout, run.stderr
        code, output, complaint = result
        if code and _TLS_NUMBER in complaint and len(fields) > len(_FIELDS):
            fields, result = _FIELDS, None  # a tshark that doesn't number them
            continue
        break
    if code:
        errors.append(f"tshark: {' '.join(complaint.split()) or f'ended with code {code}'}"[:300])
    for line in output.split("\n"):
        # A field that a packet lacks is an empty column: never strip a row.
        row = line.split("\t")
        if len(row) >= len(fields) and row[2]:
            yield row if len(fields) > len(_FIELDS) else [*row, row[2]]


@dataclass
class _Piece:
    """What one end sent in one record."""

    packet: int
    ts: float
    peer: int
    data: bytes


def _follow(path: Path, keylog: Path, numbers: Sequence[str], last_packet: int, errors: list[str]) -> Iterator[tuple[int, str, Iterator[_Piece]]]:
    """For each of these TLS connections its place among ``numbers``, the
    address:port of peer 1, and what it carried, read as tshark writes it."""
    command = [_tshark_path() or "tshark", *_preferences({"TLS": keylog}), "-r", str(path), "-q", "-c", str(last_packet)]
    for number in numbers:
        command += ["-z", f"follow,tls,yaml,{number}"]
    with tempfile.TemporaryFile() as complaints:
        run = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=complaints, text=True, encoding="utf-8", errors="replace")
        late = threading.Event()

        def stop() -> None:
            late.set()
            run.kill()

        timer = threading.Timer(TSHARK_TIMEOUT, stop)
        timer.start()
        assert run.stdout is not None
        try:
            lines = _Lines(run.stdout)
            for place in range(len(numbers) - 1, -1, -1):  # the last one asked for comes first
                second = lines.second_peer()
                timer.cancel()  # tshark speaks once it has read the capture
                if second is None:
                    break
                yield place, second, lines.pieces()
        finally:
            timer.cancel()
            run.stdout.close()
            run.wait()
        if late.is_set():
            errors.append(f"tshark decrypted for {TSHARK_TIMEOUT:.0f} s and was stopped (PCAPPER_TSHARK_TIMEOUT)")
        elif run.returncode:
            complaints.seek(0)
            said = " ".join(complaints.read(4000).decode("utf-8", "replace").split())
            errors.append(f"tshark: {said or f'ended with code {run.returncode}'}"[:300])


class _Lines:
    """The YAML of ``tshark -z follow,tls,yaml,N``, connection by connection."""

    def __init__(self, source: Iterator[str]) -> None:
        self.source = source
        self.held: Optional[str] = None

    def next(self) -> Optional[str]:
        line, self.held = self.held, None
        return line if line is not None else next(self.source, None)

    def second_peer(self) -> Optional[str]:
        """Peer 1 of the next connection; None after the last one."""
        while (line := self.next()) is not None:
            if line.startswith("peers:"):
                break
        else:
            return None
        host = port = ""
        while (line := self.next()) is not None and not line.startswith("packets:"):
            key, _colon, value = line.strip().lstrip("- ").partition(":")
            if key == "host":
                host = value.strip()
            elif key == "port":
                port = value.strip()
        return f"{host}:{port}" if host else ""

    def pieces(self) -> Iterator[_Piece]:
        facts: dict[str, str] = {}
        data: list[str] = []

        def piece() -> Iterator[_Piece]:
            if data:
                try:
                    yield _Piece(int(facts.get("packet", 0)), float(facts.get("timestamp", 0)), int(facts.get("peer", 0)), base64.b64decode("".join(data)))
                except (ValueError, binascii.Error):
                    pass

        while (line := self.next()) is not None:
            if line.startswith("peers:"):
                self.held = line
                break
            text = line.strip()
            if text.startswith("- packet:"):
                yield from piece()
                facts, data = {"packet": text.partition(":")[2].strip()}, []
            elif text.startswith(("peer:", "index:", "timestamp:", "data:")):
                key, _colon, value = text.partition(":")
                facts[key] = value.strip()
            elif text:
                data.append(text)
        yield from piece()


# ---- key logs --------------------------------------------------------------


def read_keylog(path: Path) -> tuple[set[str], bool]:
    """The connections that a key log has secrets of, by what their first
    message holds (TLS: client random, SSH: cookie), in small letters; and
    whether it has others, which can't be told apart."""
    known: set[str] = set()
    others = False
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            words = line.split()
            if len(words) < 3 or line.startswith("#"):
                continue
            if words[1] in ("SHARED_SECRET", "PRIVATE_KEY"):
                known.add(words[0].lower())
            elif re.fullmatch(r"[0-9A-Fa-f]{64}", words[1]):
                known.add(words[1].lower())
            else:
                others = True  # "RSA ..." names no random
    return known, others


# ---- what is written -------------------------------------------------------


class _PlainCapture:
    """The content of decrypted connections as plain TCP, for every other
    report to read. Addresses, ports and times are the real ones; the
    handshakes and the numbering are made up."""

    def __init__(self) -> None:
        self.held: BinaryIO = tempfile.TemporaryFile()  # type: ignore[assignment]
        self.records: list[tuple[float, int, int]] = []  # time, place, size
        self.size = 0

    def add(self, ts: float, source: str, target: str, flags: int, seq: int, ack: int, data: bytes = b"") -> None:
        for start in range(0, max(len(data), 1), 60000):
            part = data[start : start + 60000]
            packet = _packet(source, target, flags, seq + start, ack, part)
            self.held.write(packet)
            self.records.append((ts, self.size, len(packet)))
            self.size += len(packet)

    def save(self, target: Path) -> None:
        with open_private(target, "wb") as out:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 101))  # 101: IP without a link layer
            for ts, place, size in sorted(self.records):
                self.held.seek(place)
                micro = round(ts * 1_000_000)
                out.write(struct.pack("<IIII", micro // 1_000_000, micro % 1_000_000, size, size) + self.held.read(size))

    def close(self) -> None:
        self.held.close()


def _sum16(data: bytes) -> int:
    total = sum(struct.unpack(f"!{(len(data) + 1) // 2}H", data + b"\0" * (len(data) % 2)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _packet(source: str, target: str, flags: int, seq: int, ack: int, data: bytes) -> bytes:
    (src, sport), (dst, dport) = (end.rpartition(":")[::2] for end in (source, target))
    a, b = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    size = 20 + len(data)
    tcp = struct.pack("!HHIIBBHHH", int(sport), int(dport), seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 65535, 0, 0) + data
    tcp = tcp[:16] + struct.pack("!H", _sum16(a + b + struct.pack("!II", size, 6) + tcp)) + tcp[18:]
    if len(a) == 16:
        return struct.pack("!IHBB", 0x60000000, size, 6, 64) + a + b + tcp
    head = struct.pack("!BBHHHBBH", 0x45, 0, 20 + size, 0, 0x4000, 64, 6, 0) + a + b
    return head[:10] + struct.pack("!H", _sum16(head)) + head[12:] + tcp


_NOT_TEXT_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _shown(data: bytes) -> str:
    """Text as it is, anything else by its size and first bytes."""
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
    strange = len(_NOT_TEXT_RE.findall(text)) + text.count("\ufffd")
    if strange * 20 <= len(text):
        return _NOT_TEXT_RE.sub(".", text)
    head = data[:64]
    return f"[{plural(len(data), 'byte')} that are no text: {head.hex(' ')}{' ...' if len(data) > len(head) else ''}]"


def _label(client: str, server: str) -> str:
    """The name of a file for the connection between two address:port."""
    name = "_to_".join(re.sub(r"[^A-Za-z0-9.]+", "_", end.rpartition(":")[0]).strip("_") + "-" + end.rpartition(":")[2] for end in (client, server))
    return name or "connection"


def _content_name(sent: bytes, received: bytes) -> str:
    if sent.startswith(b"PRI * HTTP/2"):
        return "HTTP/2"
    if found := re.match(rb"[A-Z]{3,12} \S{1,4096} HTTP/(1\.[01])\r?\n", sent) or re.match(rb"HTTP/(1\.[01]) \d{3}", received):
        return f"HTTP/{found[1].decode()}"
    text = sent or received
    if not text:
        return "nothing"
    return "text" if not _shown(text).startswith("[") else "binary data"


# ---- TLS -------------------------------------------------------------------


@dataclass
class _Seen:
    """A connection as the listing shows it."""

    protocol: str
    number: str
    client: str
    server: str
    ts: float
    packet: int
    last_packet: int = 0
    keys: set[str] = field(default_factory=set)  # its client random; the cookies of its key exchange
    name: str = ""
    messages: list[tuple[bool, int, float, bytes]] = field(default_factory=list)  # SSH: from the client, packet, time, message


def _first(cell: str) -> str:
    return cell.partition(",")[0]


def _last(cell: str) -> str:
    """The innermost address of a packet in a tunnel."""
    return cell.rpartition(",")[2]


def _seen(rows: Iterator[list[str]], protocols: set[str]) -> list[_Seen]:
    found: dict[str, _Seen] = {}
    for row in rows:
        (number, ts, stream, src, sport, dst, dport, src6, dst6, kind, random, name, cookie, direction, payload, follow) = row[:16]
        source, target = f"{_last(src) or _last(src6)}:{_first(sport)}", f"{_last(dst) or _last(dst6)}:{_first(dport)}"
        protocol = "SSH" if direction else "TLS"
        if protocol not in protocols:
            continue
        kinds = kind.split(",")
        from_server = _first(direction) in ("1", "True") if direction else kinds[0] in ("2", "11") or (
            kinds[0] != "1" and int(_first(sport) or 0) < int(_first(dport) or 0))
        seen = found.get(stream)
        if seen is None:
            client, server = (target, source) if from_server else (source, target)
            seen = found[stream] = _Seen(protocol, _first(follow) or stream, client, server, float(ts or 0), int(number))
        seen.last_packet = int(number)
        if cookie:
            seen.keys.update(re.sub("[^0-9a-f]", "", one) for one in cookie.lower().split(","))
        if kinds[0] == "1":  # a ClientHello settles who is who
            seen.client, seen.server = source, target
            seen.keys.add(re.sub("[^0-9a-f]", "", _first(random).lower()))
            seen.name = seen.name or _first(name)
        for message in payload.split(",") if payload else ():
            try:
                seen.messages.append((not from_server, int(number), float(ts or 0), bytes.fromhex(message.replace(":", ""))))
            except ValueError:
                pass
    return list(found.values())


class _Written:
    """What one run writes, counting against the limit."""

    def __init__(self, output_dir: Path, limit: int) -> None:
        self.output_dir, self.limit = output_dir, limit
        self.count: dict[str, int] = defaultdict(int)
        self.beyond: dict[str, int] = defaultdict(int)

    def folder(self, protocol: str) -> Path:
        folder = self.output_dir / protocol.lower()
        restrict_dir_permissions(folder)
        return folder

    def room(self, protocol: str) -> bool:
        if self.limit and self.count[protocol] >= self.limit:
            self.beyond[protocol] += 1
            return False
        self.count[protocol] += 1
        return True


def _why_not(seen: _Seen, known: set[str], others: bool) -> str:
    """Why a connection can't be decrypted with this log; "" if it may be."""
    if not seen.keys:
        return "its beginning is not in the capture"
    return "" if others or seen.keys & known else "no key for it in the log"


def _result(seen: _Seen, **more: object) -> DecryptedConnection:
    facts = {"name": seen.name, **more}
    return DecryptedConnection(seen.protocol, seen.number, seen.client, seen.server, first_seen=seen.ts, packet=seen.packet, **facts)  # type: ignore[arg-type]


# Connections decrypted in one run of tshark: each adds a few dozen bytes to
# its command line.
_AT_ONCE = 200


def _decrypt_tls(path: Path, tag: str, keylog: Path, wanted: list[_Seen], written: _Written, plain: _PlainCapture, errors: list[str]) -> Iterator[DecryptedConnection]:
    for start in range(0, len(wanted), _AT_ONCE):
        batch = wanted[start : start + _AT_ONCE]
        done: set[int] = set()
        for place, second, pieces in _follow(path, keylog, [seen.number for seen in batch], max(seen.last_packet for seen in batch), errors):
            seen = batch[place]
            if second and second.rpartition(":")[2] not in (seen.client.rpartition(":")[2], seen.server.rpartition(":")[2]):
                errors.append(f"tshark answered for {second} where {seen.client} was asked for: left out")
                continue
            done.add(place)
            yield _tls_connection(seen, tag, second, pieces, written, plain)
        yield from (_result(seen, why_not="tshark gave no answer") for place, seen in enumerate(batch) if place not in done)


def _tls_connection(seen: _Seen, tag: str, second: str, pieces: Iterator[_Piece], written: _Written, plain: _PlainCapture) -> DecryptedConnection:
    first = next(pieces, None)
    if first is None:
        return _result(seen, why_not="a key is there, but nothing came out: no data, or packets lost")
    ends = {True: seen.client, False: seen.server}
    from_client = second.rpartition(":")[2] == seen.client.rpartition(":")[2]  # what peer 1 sends
    passed, heads = {True: 0, False: 0}, {True: b"", False: b""}
    target = written.folder("TLS") / f"tls_{tag}{seen.number}_{_label(seen.client, seen.server)}.txt"
    for asks, flags in ((True, 0x02), (False, 0x12), (True, 0x10)):  # SYN, SYN ACK, ACK
        plain.add(first.ts, ends[asks], ends[not asks], flags, 0 if flags & 2 else 1, 0 if flags == 2 else 1)
    with open_private(target, "w", encoding="utf-8", errors="replace", newline="\n") as out:
        out.write(f"TLS {seen.client} -> {seen.server}{f' ({seen.name})' if seen.name else ''}, decrypted\n")
        for piece in _and_first(first, pieces):
            asks = (piece.peer == 1) == from_client
            out.write(f"\n{format_ts(piece.ts)}  packet {piece.packet:,}  {'client' if asks else 'server'}, {plural(len(piece.data), 'byte')}\n"
                      f"{_shown(piece.data).rstrip()}\n")
            plain.add(piece.ts, ends[asks], ends[not asks], 0x18, 1 + passed[asks], 1 + passed[not asks], piece.data)
            passed[asks] += len(piece.data)
            if len(heads[asks]) < 4096:
                heads[asks] += piece.data[:4096]
    return _result(seen, sent=passed[True], received=passed[False], holds=_content_name(heads[True], heads[False]), output=str(target))


def _and_first(first: _Piece, rest: Iterator[_Piece]) -> Iterator[_Piece]:
    yield first
    yield from rest


# ---- SSH -------------------------------------------------------------------


class _Reader:
    """The fields of one SSH message (RFC 4251 5)."""

    def __init__(self, data: bytes, at: int = 1) -> None:
        self.data, self.at = data, at

    def number(self) -> int:
        value = int.from_bytes(self.data[self.at : self.at + 4], "big")
        self.at += 4
        return value

    def flag(self) -> bool:
        self.at += 1
        return self.data[self.at - 1 : self.at] not in (b"", b"\0")

    def bytes(self) -> bytes:
        size = self.number()
        value = self.data[self.at : self.at + size]
        self.at += size
        return value

    def text(self) -> str:
        return self.bytes().decode("utf-8", errors="replace")


@dataclass
class _Channel:
    opened_by_client: bool
    what: str  # "session", "to 10.1.1.1:3389"
    command: str = ""
    status: str = ""
    refused: bool = False
    typed: list[bytes] = field(default_factory=list)
    shown: list[bytes] = field(default_factory=list)

    def told(self) -> str:
        what = self.command or self.what
        if self.refused:
            return f"{what}: refused"
        return f"{what}, {self.status}" if self.status else what


_LOGON_KINDS = {"password": "a password", "publickey": "a key", "keyboard-interactive": "answers to its questions", "gssapi-with-mic": "Kerberos",
                "hostbased": "its host's key"}


class SshStory:
    """Who logged on over a decrypted SSH connection, and what was done
    (RFC 4252, RFC 4254)."""

    def __init__(self, messages: Sequence[tuple[bool, int, float, bytes]]) -> None:
        self.account = ""
        self.logons: list[tuple[int, float, str]] = []  # packet, time, what came of it
        self.channels: list[_Channel] = []
        self.sent = self.received = 0
        self._asked: Optional[tuple[int, float, str, str, str]] = None  # packet, time, account, method, password
        self._by_number: dict[tuple[bool, int], _Channel] = {}  # (from the client, the number its receiver gave it)
        self._opening: dict[tuple[bool, int], _Channel] = {}
        for up, packet, ts, message in messages:
            if message:
                self._read(up, packet, ts, message[0], _Reader(message))

    def _read(self, up: bool, packet: int, ts: float, kind: int, body: _Reader) -> None:
        if kind == 50 and up:
            user, _service, how = body.text(), body.text(), body.text()
            offered = body.flag() if how in ("publickey", "password") else False
            if how == "publickey" and not offered:
                return  # only asks whether the key would do
            self._asked = packet, ts, user, how, body.text() if how == "password" else ""
        elif kind in (51, 52) and not up and self._asked:
            packet, ts, user, how, secret = self._asked
            self._asked = None
            if kind == 52:
                self.account = user
            if how != "none" or kind == 52:  # "none" asks what there is
                proof = "nothing to prove it" if how == "none" else f"{_LOGON_KINDS.get(how, how)}{f' {secret!r}' if secret else ''}"
                self.logons.append((packet, ts, f"logon as {user} with {proof}: {'accepted' if kind == 52 else 'refused'}"))
        elif kind == 80 and body.text() == "tcpip-forward":
            body.flag()
            host, port = body.text(), body.number()
            self.channels.append(_Channel(up, f"asks the {'server' if up else 'client'} to pass on what comes to {host or 'any address'}, port {port}"))
        elif kind == 90:
            what, number = body.text(), body.number()
            body.number(), body.number()
            if what in ("direct-tcpip", "forwarded-tcpip"):
                host, port = body.text(), body.number()
                what = f"connection to {host}:{port}" if what == "direct-tcpip" else f"connection from outside to {host}:{port}"
            channel = _Channel(up, what)
            self.channels.append(channel)
            self._opening[up, number] = channel
        elif kind in (91, 92) and (channel := self._opening.pop((not up, number := body.number()), None)):
            if kind == 92:
                channel.refused = True
                return
            self._by_number[not up, body.number()] = channel  # what its opener addresses
            self._by_number[up, number] = channel  # what the other end addresses
        elif kind in (94, 95, 98) and (channel := self._by_number.get((up, body.number()))):
            if kind == 98:
                self._asked_of(channel, body.text(), body)
                return
            if kind == 95:
                body.number()
            data = body.bytes()
            (channel.typed if up else channel.shown).append(data)
            if up:
                self.sent += len(data)
            else:
                self.received += len(data)

    @staticmethod
    def _asked_of(channel: _Channel, what: str, body: _Reader) -> None:
        body.flag()
        if what == "exec":
            channel.command = f'command "{body.text()}"'
        elif what == "subsystem":
            channel.command = {"sftp": "file transfer (SFTP)"}.get(name := body.text(), name)
        elif what == "shell":
            channel.command = "shell"
        elif what == "exit-status":
            channel.status = f"exit status {body.number()}"
        elif what == "exit-signal":
            channel.status = f"ended by signal {body.text()}"


# What a terminal obeys and doesn't show: colours, cursor, the window's title.
_TERMINAL_RE = re.compile(rb"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[ -/]+[0-~]|[0-Z\\^-~])")


def _screen(pieces: Sequence[bytes]) -> str:
    return _shown(_TERMINAL_RE.sub(b"", b"".join(pieces)).replace(b"\r\n", b"\n").replace(b"\r", b"\n"))


def _ssh_connection(seen: _Seen, tag: str, written: _Written) -> DecryptedConnection:
    story = SshStory(seen.messages)
    if not story.logons and not story.channels:
        return _result(seen, why_not="a key is there, but nothing came out: no data, or packets lost")
    target = written.folder("SSH") / f"ssh_{tag}{seen.number}_{_label(seen.client, seen.server)}.txt"
    with open_private(target, "w", encoding="utf-8", errors="replace", newline="\n") as out:
        out.write(f"SSH {seen.client} -> {seen.server}, decrypted\n\n")
        for packet, ts, what in story.logons:
            out.write(f"{format_ts(ts)}  packet {packet:,}  {what}\n")
        for number, channel in enumerate(story.channels, 1):
            out.write(f"\nChannel {number}: {channel.told()}\n")
            for title, pieces in (("client", channel.typed), ("server", channel.shown)):
                if pieces:
                    out.write(f"\n{title}, {plural(sum(map(len, pieces)), 'byte')}\n{_screen(pieces).rstrip()}\n")
    done = [channel.told() for channel in story.channels] or [story.logons[-1][2]]
    return _result(seen, name=story.account, sent=story.sent, received=story.received, holds="; ".join(done), output=str(target))


# ---- the whole -------------------------------------------------------------


def decrypt_capture(path: Path, config: DecryptConfig, output_dir: Path) -> DecryptSummary:
    keylogs = _keylogs(config)
    summary = DecryptSummary(path, output_dir, {protocol: str(keylog) for protocol, keylog in keylogs.items()})
    tool = _tshark_path()
    if not tool:
        summary.errors.append("tshark, which decrypts, was not found: install Wireshark, or name it in PCAPPER_TSHARK_BIN")
        return summary
    summary.errors.extend(f"tshark: {warning}" for warning in executable_path_warnings(Path(tool)))
    known: dict[str, tuple[set[str], bool]] = {}
    for protocol, keylog in list(keylogs.items()):
        try:
            known[protocol] = read_keylog(keylog)
        except OSError as exc:
            summary.errors.append(f"key log {keylog}: {exc.strerror or exc}")
            del keylogs[protocol]
            continue
        if not known[protocol][0] and not known[protocol][1]:
            summary.errors.append(f"key log {keylog}: no {protocol} key in it")
    if not keylogs:
        return summary
    written, plain = _Written(output_dir, config.limit), _PlainCapture()
    # tshark reads one file at a time: a split capture is decrypted part by
    # part, a connection that a border cuts as far as its first part has it.
    parts = capture_parts(path)
    try:
        for index, part in enumerate(parts):
            tag = f"p{index:03d}_" if len(parts) > 1 else ""
            wanted: list[_Seen] = []
            for seen in _seen(_listing(part, keylogs, summary.errors), set(keylogs)):
                if why_not := _why_not(seen, *known[seen.protocol]):
                    summary.connections.append(_result(seen, why_not=why_not))
                elif written.room(seen.protocol):
                    if seen.protocol == "SSH":
                        summary.connections.append(_ssh_connection(seen, tag, written))
                    else:
                        wanted.append(seen)
            summary.connections.extend(_decrypt_tls(part, tag, keylogs.get("TLS", Path()), wanted, written, plain, summary.errors))
        if plain.records:
            target = written.folder("TLS") / PLAIN_CAPTURE
            plain.save(target)
            summary.plain_captures.append(str(target))
    finally:
        plain.close()
    summary.connections.sort(key=lambda connection: (connection.first_seen or 0, connection.packet))
    for protocol, count in written.beyond.items():
        summary.notes.append(f"{plural(count, f'more {protocol} connection')} with a key left out (--decrypt-limit {config.limit})")
    return summary


def merge_decrypt_summaries(summaries: Sequence[DecryptSummary]) -> DecryptSummary:
    found = list(summaries)
    keylogs = {protocol: keylog for summary in found for protocol, keylog in summary.keylogs.items()}
    return DecryptSummary(
        Path("ALL_PCAPS"), found[0].output_dir if len(found) == 1 else found[0].output_dir.parent, keylogs,
        sorted((connection for summary in found for connection in summary.connections), key=lambda c: (c.first_seen or 0, c.packet)),
        [capture for summary in found for capture in summary.plain_captures],
        [error for summary in found for error in dict.fromkeys(summary.errors)],
        [note for summary in found for note in summary.notes],
    )
