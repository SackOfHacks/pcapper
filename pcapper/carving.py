"""Files cut out of the TCP streams by how they begin, whatever protocol carried
them: a tool for what ``--files`` can't read. Where a file ends is taken from
its own structure; one whose end isn't known, or that has a hole or a protocol's
own bytes in it, is said to be no whole file, for its hash is not the file's.
The one finding is a program sent over a protocol that ``--files`` doesn't know."""

from __future__ import annotations

import hashlib
import re
import zlib
from bisect import bisect_right
from copy import copy
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from .file_types import detect_file_type_bytes
from .files import analyze_files
from .pcap_cache import PcapMeta
from .payloads import Direction, Payloads
from .rollup import rollup_path
from .utils import env_int, format_bytes_as_mb, is_outside, memoize_analysis, plural, restrict_dir_permissions, safe_write_bytes

DEFAULT_STREAM_MAX = env_int("PCAPPER_CARVE_STREAM_MAX_BYTES", 8 * 1024 * 1024, minimum=1)
DEFAULT_CARVE_MAX = env_int("PCAPPER_CARVE_MAX_BYTES", 2 * 1024 * 1024, minimum=1)
DEFAULT_CARVE_LIMIT = env_int("PCAPPER_CARVE_LIMIT", 100, minimum=1)
MAX_HELD = env_int("PCAPPER_CARVE_TOTAL_MAX_BYTES", 512 * 1024 * 1024, minimum=1)  # of all streams at once
_MOST_UNPACKED = 64 * 1024 * 1024
_MOST_ZEROS = 256 * 1024 * 1024
# What the search of a stream may cost, in nanoseconds or so: for each of its bytes, and at least.
_WORK_BYTE, _WORK = 150, 20_000_000

SIGNATURES: tuple[tuple[str, bytes], ...] = (
    ("PDF", b"%PDF-"), ("ZIP", b"PK\x03\x04"), ("ELF", b"\x7fELF"), ("PNG", b"\x89PNG\r\n\x1a\n"), ("JPG", b"\xff\xd8\xff"), ("GIF", b"GIF87a"),
    ("GIF", b"GIF89a"), ("GZIP", b"\x1f\x8b\x08"), ("RAR", b"Rar!\x1a\x07"), ("EXE/DLL", b"MZ"), ("OLE2/Office", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("7Z", b"7z\xbc\xaf\x27\x1c"), ("CAB", b"MSCF\0\0\0\0"), ("RTF", b"{\\rtf1"), ("LNK", b"L\x00\x00\x00\x01\x14\x02\x00"),
)
_LABELS = {magic: label for label, magic in SIGNATURES}
# "MZ" begins a program only where the offset of its header, 60 bytes on, is a small number.
_SIGNATURE_RE = re.compile(b"|".join(re.escape(magic) + (rb"(?=.{60}\0\0)" if magic == b"MZ" else b"")
                                     for magic in sorted(_LABELS, key=len, reverse=True)), re.DOTALL)
_PROGRAMS = ("EXE/DLL", "ELF")
_CHUNKED_RE = re.compile(rb"(?i)\r\ntransfer-encoding:[ \t]*chunked")
_PACKED_RE = re.compile(rb"(?i)\r\ncontent-encoding:[ \t]*(?:x-)?gzip")  # HTTP's own compression, no file
_FILE_PROTOCOL_RE = re.compile(rb"HTTP/1\.[01]|[\xfe\xff]SMB")
_LENGTH_RE = re.compile(rb"(?i)\r\ncontent-length:[ \t]*(\d{1,12})\r\n")
_RANGE_RE = re.compile(rb"(?i)\r\ncontent-range:[ \t]*bytes (\d{1,12})-(\d{1,12})/(\d{1,12})")  # updaters fetch a file bit by bit
_CHUNK_RE = re.compile(rb"\r\n([0-9A-Fa-f]{1,8})(?:;[^\r\n]{0,80})?\r\n$")
_LINEARIZED_RE = re.compile(rb"/Linearized[^>]{0,200}?/L[ \t\r\n]+(\d{2,10})")
_SMB_RE = re.compile(rb"\xfeSMB\x40\0|\xffSMB[\x25\x2e\x2f\xa2]")


@dataclass(frozen=True)
class CarveHit:
    file_type: str
    length: int
    whole: bool  # its structure says where it ends, and nothing is missing or in between
    problem: str  # why it isn't
    src: str
    src_port: int
    dst: str
    dst_port: int
    from_server: Optional[bool]
    offset: int  # in what the sender sent
    packet: int  # in which it begins
    first_seen: Optional[float]
    sha256: str  # of the bytes that were cut out
    missing_bytes: int = 0
    saved_as: str = ""


@dataclass(frozen=True)
class CarveSummary:
    path: Path
    stream_count: int = 0  # directions that carried data
    hits: list[CarveHit] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# --- Where a file ends ------------------------------------------------------


class _Tangled(Exception):
    pass


class _Searched(bytes):
    """A stream, and what its search may still cost. It can be made of nothing
    but beginnings of files, each of which leads through all of the rest."""

    left = 0

    def spend(self, cost: int) -> None:
        self.left -= cost
        if self.left < 0:
            raise _Tangled


def _spend(data: bytes, cost: int) -> None:
    if type(data) is _Searched:
        data.spend(cost)


def _number(data: bytes, at: int, size: int, order: str = "little") -> int:
    if type(data) is _Searched:
        data.spend(400)
    if at < 0 or at + size > len(data):
        raise IndexError("cut short")
    return int.from_bytes(data[at : at + size], order)  # type: ignore[arg-type]


def _pe_end(data: bytes, at: int) -> Optional[int]:
    """Behind the last section of a Windows program and its signature; None when
    "MZ" is only two letters."""
    header = at + _number(data, at + 0x3C, 4)
    if not at + 0x40 <= header <= at + 4096 or data[header : header + 4] != b"PE\0\0":
        return None
    count, optional = _number(data, header + 6, 2), _number(data, header + 20, 2)
    if not 0 < count <= 96:
        return None
    table = header + 24 + optional
    end = table + 40 * count
    for entry in range(table, table + 40 * count, 40):
        size, start = _number(data, entry + 16, 4), _number(data, entry + 20, 4)
        end = max(end, at + start + size if size else 0)
    wide = _number(data, header + 24, 2) == 0x20B
    signature = header + 24 + (144 if wide else 128)  # the fifth data directory, whose place counts from the file's start
    if optional >= (152 if wide else 136):
        size, start = _number(data, signature + 4, 4), _number(data, signature, 4)
        if size and at + start >= end:
            end = at + start + size
    return end


def _elf_end(data: bytes, at: int) -> Optional[int]:
    """Behind the table of sections, which toolchains write last."""
    order = "little" if data[at + 5 : at + 6] == b"\x01" else "big"
    wide = data[at + 4 : at + 5] == b"\x02"
    start, size = _number(data, at + (0x28 if wide else 0x20), 8 if wide else 4, order), _number(data, at + (0x3A if wide else 0x2E), 2, order)
    return at + start + size * _number(data, at + (0x3C if wide else 0x30), 2, order) if start and size else None


def _pdf_end(data: bytes, at: int) -> Optional[int]:
    _spend(data, 5_000)
    length = _LINEARIZED_RE.search(data, at, at + 1024)
    if length:  # made to be read while it loads: it says its length, and has an end mark in its first part, too
        return at + int(length[1])
    another = data.find(b"%PDF-", at + 5)
    mark = data.rfind(b"%%EOF", at, another if another > 0 else len(data))
    if mark < 0:
        return None
    line = re.compile(rb"\r\n|\n|\r").match(data, mark + 5)
    return line.end() if line else mark + 5


def _png_end(data: bytes, at: int) -> Optional[int]:
    here = at + 8
    while True:
        size, kind = _number(data, here, 4, "big"), data[here + 4 : here + 8]
        if not kind.isalpha():
            return None
        here += 12 + size
        if kind == b"IEND":
            return here


def _jpg_end(data: bytes, at: int) -> Optional[int]:
    """Its end marker, not that of the small picture in its header."""
    here = at + 2
    while _number(data, here, 1) == 0xFF:
        kind = _number(data, here + 1, 1)
        if kind == 0xFF:
            here += 1
        elif kind == 0xDA:
            end = data.find(b"\xff\xd9", here)
            _spend(data, (end if end > 0 else len(data)) - here)
            if end < 0:
                raise IndexError("cut short")
            return end + 2
        elif 0xC0 <= kind <= 0xFE and not 0xD0 <= kind <= 0xD9:
            here += 2 + _number(data, here + 2, 2, "big")
        else:
            return None
    return None


def _gif_end(data: bytes, at: int) -> Optional[int]:
    def table(flags: int) -> int:
        return 3 << (flags & 7) + 1 if flags & 0x80 else 0

    here = at + 13 + table(_number(data, at + 10, 1))
    while True:
        kind = _number(data, here, 1)
        if kind == 0x3B:
            return here + 1
        if kind == 0x21:
            here += 2
        elif kind == 0x2C:
            here += 11 + table(_number(data, here + 9, 1))
        else:
            return None
        while size := _number(data, here, 1):
            here += 1 + size
        here += 1


def _zip_end(data: bytes, at: int) -> Optional[int]:
    """Behind the directory that starts where it says itself."""
    mark = data.find(b"PK\x05\x06", at)
    while mark >= 0:
        size, start = _number(data, mark + 12, 4), _number(data, mark + 16, 4)
        if at + start + size == mark:
            return mark + 22 + _number(data, mark + 20, 2)
        mark = data.find(b"PK\x05\x06", mark + 4)
    return None


def _gzip_end(data: bytes, at: int) -> Optional[int]:
    unpack, room = zlib.decompressobj(16 + zlib.MAX_WBITS), _MOST_UNPACKED
    try:
        for start in range(at, len(data), 65536):
            piece = data[start : start + 65536]
            while piece and room > 0:
                held = len(piece)
                out = len(unpack.decompress(piece, 1 << 20))
                room -= out
                piece = unpack.unconsumed_tail
                _spend(data, 3 * out + 10 * (held - len(piece)))
            if unpack.eof:
                return min(start + 65536, len(data)) - len(unpack.unused_data)
            if room <= 0:
                return None
    except zlib.error:
        return -1
    return None


def _7z_end(data: bytes, at: int) -> Optional[int]:
    return at + 32 + _number(data, at + 12, 8) + _number(data, at + 20, 8)


def _cab_end(data: bytes, at: int) -> Optional[int]:
    return at + _number(data, at + 8, 4)


def _rtf_end(data: bytes, at: int) -> Optional[int]:
    depth = 0
    for mark in re.compile(rb"\\.|[{}]", re.DOTALL).finditer(data, at):
        _spend(data, 300)
        depth += {b"{": 1, b"}": -1}.get(mark.group(), 0)
        if not depth and mark.group() == b"}":
            return mark.end()
    return None


_ENDS: dict[str, Callable[[bytes, int], Optional[int]]] = {
    "PDF": _pdf_end, "ZIP": _zip_end, "ELF": _elf_end, "PNG": _png_end, "JPG": _jpg_end, "GIF": _gif_end, "GZIP": _gzip_end, "EXE/DLL": _pe_end,
    "7Z": _7z_end, "CAB": _cab_end, "RTF": _rtf_end,
}


def file_end(data: bytes, at: int, label: str) -> tuple[Optional[int], str]:
    """(where the file that begins at ``at`` ends, what is wrong with that):
    nothing, "cut short", "end unknown" -- or "no file" at all."""
    find = _ENDS.get(label)
    if find is None:
        return None, "end unknown"
    try:
        end = find(data, at)
    except IndexError:
        whole_header = label != "EXE/DLL" or b"PE\0\0" in data[at + 0x40 : at + 4096]
        return None, "cut short" if whole_header else "no file"
    if end is None:
        # The others end with something of their own, a program may lack its table.
        return None, "no file" if label in ("EXE/DLL", "PNG", "JPG", "GIF") else "end unknown" if label == "ELF" else "cut short"
    return (None, "no file") if end <= at else (None, "cut short") if end > len(data) else (end, "")


def signatures_in(data: bytes) -> Iterator[tuple[int, str]]:
    """How files begin, wherever it stands in the data."""
    for found in _SIGNATURE_RE.finditer(data):
        yield found.start(), _LABELS[found.group()]


# --- Streams ----------------------------------------------------------------


class _Stream(Direction):
    """What one side sent, holes filled with zeros so that every place in it is
    true, up to a limit."""

    most = DEFAULT_STREAM_MAX
    held = 0  # by all of them
    zeros = 0  # that filled holes so far, in all of them: a packet of 60 bytes can ask for 8 MB

    def __init__(self, sealed: Optional[set[frozenset]] = None) -> None:
        super().__init__(sealed)
        self._clear()

    def _clear(self) -> None:
        self.data = bytearray()
        self.places: list[int] = []  # where each segment begins
        self.origins: list[tuple] = []
        self.holes: list[tuple[int, int]] = []
        self.cut = self.tangled = False

    def read(self, data: bytes, origin: Any) -> list:
        room = min(self.most - len(self.data), MAX_HELD - type(self).held)
        if len(data) > room:
            self.cut = True
            data = data[:room]
        if data:
            self.places.append(len(self.data))
            self.origins.append(origin)
            self.data += data
            type(self).held += len(data)
        return []

    def skip(self, missing: int, origin: Any) -> list:
        missing = min(missing, self.most - len(self.data), MAX_HELD - type(self).held, _MOST_ZEROS - type(self).zeros)
        if missing > 0 and self.data:
            self.holes.append((len(self.data), len(self.data) + missing))
            self.data += bytes(missing)
            type(self).held += missing
            type(self).zeros += missing
        return []

    def flush(self) -> list:
        type(self).held -= len(self.data)
        done = [copy(self)] if self.data else []
        self._clear()  # another connection may go on under the same ports
        return done

    def missing(self, start: int, end: int) -> int:
        return sum(max(0, min(end, upto) - max(start, since)) for since, upto in self.holes)

    def origin(self, place: int) -> tuple:
        return self.origins[max(0, bisect_right(self.places, place) - 1)]


def carved(stream: _Stream, most: int) -> Iterator[tuple[int, bytes, str, str, int]]:
    """(offset, bytes, type, what is wrong with it, missing bytes) of the files
    in a stream. What stands inside a whole one belongs to it, but for programs."""
    data = _Searched(stream.data)
    data.left = _WORK + _WORK_BYTE * len(data)
    try:
        yield from _found_in(stream, data, most)
    except _Tangled:
        stream.tangled = True


def _found_in(stream: _Stream, data: _Searched, most: int) -> Iterator[tuple[int, bytes, str, str, int]]:
    inside = archive = 0
    for at, label in signatures_in(data):
        if at < inside and label not in _PROGRAMS or at < archive and label == "ZIP":  # which begins each member anew
            continue
        end, problem = file_end(data, at, label)
        head = data[max(0, at - 4096) : at].rpartition(b"HTTP/1.")[2]
        if problem == "no file" or label == "GZIP" and _PACKED_RE.search(head) and head.endswith((b"\r\n\r\n", b"\r\n")):
            continue
        said = _LENGTH_RE.search(head) if head.endswith(b"\r\n\r\n") else None
        if said:  # HTTP's own word: a program may have more behind it than its sections
            end = at + int(said[1])
            end, problem = (end, "") if end <= len(data) else (None, "cut short")
            part = _RANGE_RE.search(head)
            if part and int(part[2]) + 1 - int(part[1]) < int(part[3]):
                problem = f"bytes {int(part[1]):,} to {int(part[2]):,} of {int(part[3]):,}"
        chunk = _CHUNK_RE.search(head)
        if chunk and end and 0 < end - at - int(chunk[1], 16) <= 2:
            end = at + int(chunk[1], 16)  # the line break behind it is the chunk's
        stop = min(end or len(data), at + most)
        data.spend(20_000 + 5 * (stop - at))
        blob = data[at:stop]
        missing = stream.missing(at, stop)
        if missing:
            problem = f"{plural(missing, 'byte')} missing"
        elif _CHUNKED_RE.search(head) and not (chunk and end and end - at <= int(chunk[1], 16)):
            problem = "HTTP's chunk lengths in it"
        elif _SMB_RE.search(blob, 16):
            problem = "SMB messages in it"
        elif end is not None and stop < end:
            problem = f"longer than {plural(most, 'byte')}"
        if label == "ZIP":
            archive = stop
        if not problem and at >= inside:
            inside = stop
        yield at, blob, detect_file_type_bytes(blob) or label, problem, missing


def _saved(folder: Path, hit: CarveHit, blob: bytes, errors: list[str]) -> str:
    ends = f"{hit.src}_{hit.src_port}-{hit.dst}_{hit.dst_port}"
    name = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"packet-{hit.packet}_{ends}_{hit.offset}_{hit.file_type}".lower())
    try:
        restrict_dir_permissions(folder)
        safe_write_bytes(folder / f"{name}.bin", blob)
    except OSError as exc:
        errors.append(f"{name}.bin could not be written: {exc}")
        return ""
    return str(folder / f"{name}.bin")


def _findings(programs: list[CarveHit], known: Callable[[], set[tuple[str, str, str]]]) -> list[dict[str, object]]:
    """Programs that came over no protocol for files: a tool loads its parts
    that way. ``known`` gives the files that ``--files`` has: hash, sender and
    receiver."""
    told = known() if programs else set()
    groups: dict[tuple, list[CarveHit]] = {}
    for hit in programs:
        if (hit.sha256, hit.src, hit.dst) not in told:
            groups.setdefault((hit.src, hit.dst, hit.src_port if hit.from_server else hit.dst_port), []).append(hit)
    out: list[dict[str, object]] = []
    for (src, dst, port), hits in groups.items():
        outside = is_outside(src, dst)
        sizes = ", ".join(format_bytes_as_mb(hit.length) for hit in hits[:3]) + (f" +{len(hits) - 3}" if len(hits) > 3 else "")
        out.append({
            "severity": "high" if outside else "warning", "summary": "Program sent over an unknown protocol", "src": src, "dst": dst,
            "ts": hits[0].first_seen, "packet": hits[0].packet, "attack": "T1105" if outside else "T1570",
            "details": f"{plural(len(hits), 'whole program')} ({sizes}) in a connection {'from' if hits[0].from_server else 'to'} port {port}, "
            "which carries no protocol for files: --carve cuts them out",
            "evidence": [f"packet {hit.packet:,}: {hit.file_type}, {hit.length:,} bytes, sha256 {hit.sha256}" for hit in hits[:20]],
        })
    return sorted(out, key=lambda row: (row["severity"] != "high", row["ts"] or 0.0))


@memoize_analysis
def analyze_carving(
    path: Path,
    show_status: bool = True,
    output_dir: Path | None = None,
    stream_max_bytes: int = DEFAULT_STREAM_MAX,
    carve_max_bytes: int = DEFAULT_CARVE_MAX,
    carve_limit: int = DEFAULT_CARVE_LIMIT,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> CarveSummary:
    class Limited(_Stream):
        most, held, zeros = stream_max_bytes, 0, 0

    payloads = Payloads(path, Limited, packets=packets, meta=meta, show_status=show_status)
    hits: list[CarveHit] = []
    programs: list[CarveHit] = []  # in streams of no protocol that is known for files
    errors: list[str] = []
    streams = cut = tangled = passed = 0
    try:
        for stream in payloads:
            if stream.key[4] != "TCP":
                continue
            streams += 1
            cut += stream.cut
            for at, blob, kind, problem, missing in carved(stream, carve_max_bytes):
                if len(hits) >= carve_limit and kind not in _PROGRAMS:
                    passed += 1
                    continue
                packet, ts = stream.origin(at)
                src, sport, dst, dport, _protocol = stream.key
                hit = CarveHit(
                    file_type=kind, length=len(blob), whole=not problem, problem=problem, src=src, src_port=sport, dst=dst, dst_port=dport,
                    from_server=payloads.from_server(stream.key), offset=at, packet=packet, first_seen=ts, sha256=hashlib.sha256(blob).hexdigest(),
                    missing_bytes=missing)
                if kind in _PROGRAMS and not problem and not _FILE_PROTOCOL_RE.search(stream.data, 0, 4096):
                    programs.append(hit)
                if len(hits) >= carve_limit:
                    passed += 1
                    continue
                hits.append(replace(hit, saved_as=_saved(output_dir, hit, blob, errors)) if output_dir else hit)
            tangled += stream.tangled
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    if passed:
        errors.append(f"More than {plural(carve_limit, 'file')}: {passed:,} later ones were not cut out (--carve-limit).")
    if tangled:
        errors.append(f"{plural(tangled, 'stream')} searched only in part: too many beginnings of files that lead through all of the rest.")
    if cut:
        errors.append(f"{plural(cut, 'stream')} searched only in part: up to {plural(stream_max_bytes, 'byte')} of each (--carve-stream-bytes), "
                      f"{MAX_HELD:,} of all at once (PCAPPER_CARVE_TOTAL_MAX_BYTES).")
    return CarveSummary(
        path=path, stream_count=streams, hits=sorted(hits, key=lambda hit: (hit.packet, hit.offset)), errors=errors + payloads.errors,
        detections=_findings(programs,
                             lambda: {(str(item.sha256), item.src_ip, item.dst_ip)
                                      for item in analyze_files(path, show_status=False, packets=packets, meta=meta).artifacts}),
        first_seen=payloads.first_seen, last_seen=payloads.last_seen,
    )


def merge_carve_summaries(summaries: Iterable[CarveSummary]) -> CarveSummary:
    items = list(summaries)
    return CarveSummary(
        path=rollup_path(len(items)), stream_count=sum(item.stream_count for item in items),
        hits=[replace(hit, packet=0) for item in items for hit in item.hits], detections=[row for item in items for row in item.detections],
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        first_seen=min((item.first_seen for item in items if item.first_seen is not None), default=None),
        last_seen=max((item.last_seen for item in items if item.last_seen is not None), default=None),
    )
