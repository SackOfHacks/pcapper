"""Flags of capture-the-flag challenges ("flag{...}", "picoCTF{...}") wherever a
capture holds one: in clear in any layer, also in a frame's padding, a packet's
comment or a file that was carried; under Base64, hex, percent signs, ROT13 and
the like, several of them deep; and in pieces, over segments, datagrams, the
names of DNS queries or one header field of many packets."""

from __future__ import annotations

import base64
import binascii
import codecs
import io
import re
import urllib.parse
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, Optional

from .files import FileArtifact, _safe_decompress, analyze_files
from .lite import UNSUPPORTED, LitePacket, frame_bytes
from .pcap_cache import PcapMeta
from .payloads import Line, Payloads, TextLines
from .utils import fan_out, memoize_analysis, plural, time_of, transport_of

# The words of the common ones, whatever comes before "CTF"; and any name in
# capitals in front of what a flag is made of. Not a rule of a style sheet
# (".flag{color:red}").
FLAG_PATTERNS = (
    re.compile(r"(?<![.#])((?:(?<![A-Za-z0-9])[A-Za-z0-9_]{1,15})?ctf\{[^}\r\n\x00]{4,512}\}|(?<![.#])(?:flag|htb|thm)\{[^}\r\n\x00]{4,512}\})",
               re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9.#$\\])([A-Z]{3,12}[0-9]{0,4}\{(?=[^}]{0,120}[A-Za-z0-9]_[A-Za-z0-9])[A-Za-z0-9_!?@$.-]{8,120}\})"),
)
_STYLE_RE = re.compile(r"\{\s*[\w-]{3,30}\s*:[^}]*(?:;|\d(?:px|em|%)|#[0-9a-f]{3,6}|auto|none|bold|block|left|right|center)", re.IGNORECASE)
_CODE_SIGNS = frozenset(";:,(\"'<>[]#=")
_JOINED_RE = re.compile(r"[^ _]_[A-Za-z0-9]")
_WORD_RE = re.compile(r"[A-Za-z0-9%+/=_:.-]{10,}")
_PARAM_VALUE_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,40}=([^=].*)$")  # not the padding of Base64
_HINT_RE = re.compile(r"(?i)(?:^|[\\/])(?:flag|root|user|proof)\.txt$|(?<![a-z])(?:flag|ctf)(?![a-z])")
_NAMES = {"param": "", "url": "percent signs", "hex": "hex", "b64": "Base64", "b64url": "Base64", "b32": "Base32", "rot13": "ROT13",
          "reversed": "backwards"}
_DEEP = 3
_MOST_TOKENS = 2_000_000
_MOST_FLOWS, _MOST_FIELDS = 50_000, 1 << 20
_MOST_INSIDE = 64 << 20  # bytes read out of one archive
_MOST_READ = 256 << 20  # bytes searched of all files and what they pack


@dataclass
class FlagHit:
    flag: str
    how: str = "in clear"
    where: str = ""  # a file, or the part of the packets that held it
    count: int = 0
    src: str = ""
    src_port: int = 0
    dst: str = ""
    dst_port: int = 0
    protocol: str = ""
    packet: int = 0
    first_seen: Optional[float] = None
    capture: str = ""  # its file name: a packet number means nothing without it


@dataclass(frozen=True)
class CtfSummary:
    path: Path
    total_packets: int = 0
    flags: list[FlagHit] = field(default_factory=list)
    file_hints: list[str] = field(default_factory=list)  # files named like a challenge's
    sealed: Counter[str] = field(default_factory=Counter)  # what is encrypted, and so not searched
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


def _is_flag(text: str) -> bool:
    """Its word in one case, and more letters than signs in it. Several kinds of
    the signs that code is made of only where underscores join its words: neither
    a rule of a style sheet nor scrambled code is one."""
    word, _, inside = text.partition("{")
    regular = word[-3:].isupper() or word[-3:].islower()
    signs = {"(" if char == ")" else char for char in inside[:-1] if not (char.isalnum() or char in "_- ")}
    joined = " " not in inside and bool(_JOINED_RE.search(inside))
    return (regular and not _STYLE_RE.search(text) and (joined or len(signs & _CODE_SIGNS) < 2)
            and sum(not (char.isalnum() or char in "_- ") for char in inside[:-1]) * 3 <= len(inside))


def flags_in(text: str) -> list[str]:
    """The flags that a text holds in clear."""
    if "{" not in text:
        return []
    found = [flag for flag in FLAG_PATTERNS[0].findall(text) if _is_flag(flag)]
    return found + [flag for flag in FLAG_PATTERNS[1].findall(text) if not any(flag in known or known in flag for known in found)]


# --- Decoding ---------------------------------------------------------------


def _printable(data: bytes) -> str:
    """Text that may hold a flag, or be encoded once more."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("latin-1")
        return text if flags_in(text) else ""
    return text if text.isprintable() or flags_in(text) else "".join(char if char.isprintable() else " "
                                                                     for char in text) if text.strip().isprintable() else ""


def _layers(value: str) -> Iterator[tuple[str, str]]:
    """(name of the encoding, what is under it)."""
    param = _PARAM_VALUE_RE.match(value)
    if param:
        yield "param", param.group(1)
    if "%" in value:
        yield "url", urllib.parse.unquote(value)
    if len(value) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", value):
        yield "hex", _printable(binascii.unhexlify(value))
    if len(value) >= 8 and re.fullmatch(r"[A-Za-z0-9_+/-]+={0,2}", value) and len(value.rstrip("=")) % 4 != 1:
        text = value.rstrip("=")
        padded = text + "=" * (-len(text) % 4)
        for name, decode in (("b64", base64.b64decode), ("b64url", base64.urlsafe_b64decode)):
            if (name == "b64") == (not set("-_") & set(text)):
                yield name, _printable(decode(padded))
    if len(value) >= 16 and re.fullmatch(r"[A-Z2-7]+=*", value):
        try:
            text = value.rstrip("=")
            yield "b32", _printable(base64.b32decode(text + "=" * (-len(text) % 8)))
        except binascii.Error:
            pass


def _iter_decode_candidates(token: str, max_depth: int = _DEEP) -> list[tuple[str, str]]:
    """What a token can stand for, with the way there ("raw -> param -> b64")."""
    queue: list[tuple[str, str, int]] = [(token, "raw", 0)]
    seen, out = {token}, []
    while queue and len(out) < 24:
        value, chain, depth = queue.pop(0)
        out.append((value, chain))
        if depth < max_depth:
            for name, inner in _layers(value):
                if inner and inner not in seen:
                    seen.add(inner)
                    queue.append((inner, f"{chain} -> {name}", depth + 1))
    return out


def _way(chain: str) -> str:
    """The way to a flag in words, the outermost encoding last."""
    names = [_NAMES[name] for name in chain.split(" -> ")[1:] if _NAMES[name]]
    return " in ".join(reversed(names)) or "in clear"


def _turned(text: str) -> Iterator[tuple[str, str]]:
    """The same text by ROT13 and backwards, where that can make a flag."""
    if "{" in text and re.search(r"(?i)(?:synt|pgs|ugo|guz)\{", text):
        yield "ROT13", codecs.decode(text, "rot13")
    if "}" in text and re.search(r"(?i)\{(?:galf|ftc|bth|mht)", text):
        yield "backwards", text[::-1]


# --- Reading a capture ------------------------------------------------------


class _Lines(TextLines):
    names = True


class _Reader:
    def __init__(self) -> None:
        self.hits: dict[tuple[str, str, str], FlagHit] = {}
        self.known: set[str] = set()  # tokens that hold nothing
        self.outside: dict[str, FlagHit] = {}  # in a frame, whatever part of it
        self.fields: dict[tuple, dict[str, bytearray]] = {}  # what one field of many packets spells
        self.starts: dict[tuple, tuple[int, Optional[float]]] = {}
        self.labels: dict[tuple, list[str]] = defaultdict(list)  # the first label of DNS names, by the rest of them

    def add(self, flag: str, how: str, ends: tuple, packet: int, ts: Optional[float], where: str = "") -> None:
        row = self.hits.get((flag, how, where))
        if row is None:
            row = self.hits[flag, how, where] = FlagHit(flag, how, where, 0, *ends, packet, ts)
        row.count += 1

    def text(self, text: str, ends: tuple, packet: int, ts: Optional[float], where: str = "") -> None:
        """Look for flags in a text, as it is and under what it is encoded in."""
        for flag in flags_in(text):
            self.add(flag, "in clear", ends, packet, ts, where)
        for how, turned in _turned(text):
            for flag in flags_in(turned):
                self.add(flag, how, ends, packet, ts, where)
        tokens = _WORD_RE.findall(text)
        tokens += [part for token in tokens if "." in token for part in token.split(".") if len(part) >= 10]  # a label of a name
        for token in tokens:
            if token in self.known or len(token) > 1 << 16:
                continue
            nothing = True
            for value, chain in _iter_decode_candidates(token)[1:]:
                for flag in flags_in(value):
                    nothing = False
                    if flag not in text:
                        self.add(flag, _way(chain), ends, packet, ts, where)
            if nothing and len(self.known) < _MOST_TOKENS:
                self.known.add(token)

    def line(self, line: Line) -> None:
        self.text(line.text, line.ends, line.packet, line.ts)
        if 53 in (line.ends[1], line.ends[3]) and " " not in line.text and "." in line.text:
            first, _, rest = line.text.partition(".")
            said = self.labels[line.ends[0], line.ends[2], rest]
            if len(said) < 10_000 and (not said or said[-1] != first):
                said.append(first)
            self.starts.setdefault((line.ends[0], line.ends[2], rest), (line.packet, line.ts))

    def frame(self, pkt: object, number: int) -> None:
        """What stands outside of the payloads, and what a field of the headers
        spells from packet to packet."""
        data, linktype = frame_bytes(pkt, whole=True)
        for text in getattr(pkt, "comments", None) or ():
            said = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
            self.text(said, ("", 0, "", 0, ""), number, time_of(pkt), "packet comment")
        if b"{" in data and b"}" in data:
            for flag in flags_in(data.decode("latin-1")):
                if flag not in self.outside:
                    ts = time_of(pkt)
                    found = transport_of(pkt)
                    ends = (found[1], found[3], found[2], found[4], "TCP" if found[0] else "UDP") if found else ("", 0, "", 0, "")
                    self.outside[flag] = FlagHit(flag, "in clear", "outside of the payload", 1, *ends, number, ts)
        record = pkt if type(pkt) is LitePacket else LitePacket(data, linktype, ("us", 0, 0), len(data))
        l3, l4 = record.headers()[1:]
        if l3 in (None, UNSUPPORTED) or l3[0] != 4 or l4 is UNSUPPORTED:
            return
        at, ends = l3[1], record.lite_endpoints()
        protocol = "ICMP" if data[at - 3] == 1 else "TCP" if l4 and l4[0] else "UDP" if l4 else str(data[at - 3])
        key = (*ends, protocol)
        fields = self.fields.get(key)
        if fields is None:
            if len(self.fields) >= _MOST_FLOWS:
                return
            fields = self.fields[key] = defaultdict(bytearray)
            self.starts[key] = (number, time_of(pkt))
        said = {"IP identifier": data[at - 8 : at - 6], "TTL": data[at - 4 : at - 3]}
        if l4:
            said["source port"], said["destination port"] = l4[1].to_bytes(2, "big"), l4[2].to_bytes(2, "big")
            if not l4[0]:
                said["payload"] = record.wire_payload()[0]
        elif protocol == "ICMP":
            said["payload"], said["ICMP sequence number"] = data[at + 16 :], data[at + 14 : at + 16]
            said["length"] = min(len(data) - at - 16, 255).to_bytes(1, "big") if len(data) >= at + 16 else b""
        for name, part in said.items():
            row = fields[name]
            if len(row) < _MOST_FIELDS:
                row += part

    def finish(self) -> None:
        known = {flag for flag, _how, _where in self.hits}
        for flag, hit in self.outside.items():
            if not any(flag in other or other in flag for other in known):
                self.hits[flag, hit.how, hit.where] = hit
                known.add(flag)
        for key, fields in self.fields.items():
            packet, ts = self.starts[key]
            ends = (key[0], 0, key[1], 0, key[2])
            for name, said in fields.items():
                for part, text in self._spelled(name, bytes(said)):
                    before = len(self.hits)
                    if name == "payload":
                        self._pieces(text, ends, packet, ts, known, "payloads of several packets")
                    else:
                        for flag in flags_in(text):
                            self.add(flag, "one character a packet", ends, packet, ts, f"{part}{name}")
                    if len(self.hits) > before:
                        break
        for key, labels in self.labels.items():
            if len(labels) > 1:
                self._pieces("".join(labels), (key[0], 0, key[1], 53, "DNS"), *self.starts[key], known, f"names under {key[2]}")

    def _pieces(self, text: str, ends: tuple, packet: int, ts: Optional[float], known: set[str], where: str) -> None:
        """A text put together: only what isn't whole in one of its parts."""
        found = _Reader()
        found.text(text, ends, packet, ts, where)
        for key, hit in found.hits.items():
            if key[0] not in known:
                self.hits.setdefault(key, hit)

    @staticmethod
    def _spelled(name: str, said: bytes) -> Iterator[tuple[str, str]]:
        if name in ("payload", "TTL", "length"):
            yield "", said.decode("latin-1")
        elif b"{" in said:
            for part, text in (("", said), ("low byte of the ", said[1::2]), ("high byte of the ", said[::2])):
                yield part, text.decode("latin-1")


def _inside(name: str, content: bytes) -> Iterator[tuple[str, bytes]]:
    """A file's content, and that of what it packs."""
    yield name, content
    if content[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as archive:
                room = _MOST_INSIDE
                for member in archive.infolist():
                    if member.flag_bits & 1 or member.file_size > room or member.is_dir():
                        continue
                    room -= member.file_size
                    yield f"{name}: {member.filename}", archive.read(member)
        except Exception:  # noqa: BLE001 -- a damaged archive has no members
            return
    elif content[:2] == b"\x1f\x8b":
        yield f"{name}, unpacked", _safe_decompress(content, "gzip", _MOST_INSIDE)


def _in_files(read: _Reader, artifacts: Iterable[FileArtifact], errors: list[str]) -> list[str]:
    """Flags in what was carried, where the packets don't show them in clear;
    returns the files named like one of a challenge."""
    hints = []
    room = _MOST_READ
    for item in artifacts:
        ends = (item.src_ip, item.src_port or 0, item.dst_ip, item.dst_port or 0, item.protocol)
        if item.filename and _HINT_RE.search(item.filename):
            hints.append(f"{item.filename} {item.src_ip} -> {item.dst_ip} {item.protocol}")
        for name, content in _inside(item.filename or "file", item.payload or b"") if room > 0 else ():
            content = content[: max(0, room)]
            room -= len(content)
            found = _Reader()
            for text in (content.decode("latin-1"), content.decode("utf-16-le", "ignore") if content[1:2] == b"\0" or content[:2] == b"\xff\xfe"
                         else ""):
                found.text(text, ends, item.packet_index, item.ts, f"file {name}")
            known = {flag for flag, _how, _where in read.hits}
            for key, hit in found.hits.items():
                if key[0] not in known:
                    read.hits[key] = hit
    if room <= 0:
        errors.append(f"Files searched for flags up to {plural(_MOST_READ, 'byte')} of them all together, the rest only by name.")
    return list(dict.fromkeys(hints))


@fan_out
@memoize_analysis
def analyze_ctf(path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> CtfSummary:
    read, errors, hints = _Reader(), [], []
    payloads = Payloads(path, _Lines, packets=packets, meta=meta, show_status=show_status)
    payloads.also = read.frame
    try:
        for line in payloads:
            read.line(line)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    read.finish()
    try:
        # Asked for by name (any with an ending), files come with their content.
        hints = _in_files(read, analyze_files(path, show_status=False, hash_name=".", packets=packets, meta=meta).artifacts, errors)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"The files that were carried could not be searched: {type(exc).__name__}: {exc}")
    for hit in read.hits.values():
        hit.capture = path.name
    return CtfSummary(
        path=path, total_packets=payloads.packets, flags=sorted(read.hits.values(), key=lambda hit: (hit.packet, hit.flag, hit.how)),
        file_hints=hints, sealed=payloads.passed_over,
        errors=errors + payloads.errors, first_seen=payloads.first_seen, last_seen=payloads.last_seen,
    )
