"""Every file that crossed the wire, for ``--files``: HTTP, FTP, TFTP, SMB, NFS,
mail and AIM transfers and the file services of OT protocols, each whole and
under its own name, with its type, its hashes and what speaks against it.

The capture is read once. :class:`_Wire` keeps the payload of its connections,
and one reader per protocol takes the files out of them. A file of which the
capture lacks a part says so in its note (:func:`is_partial_artifact`).
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import os
import re
import zlib
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import unquote, urlsplit

try:
    import pefile

    # It collects the garbage of the whole process with every file that it
    # closes: 50 ms for each program in a capture, and more the more is in memory.
    pefile.gc = SimpleNamespace(collect=lambda: 0)
except Exception:  # pragma: no cover
    pefile = None
try:
    from cryptography import x509 as _x509  # type: ignore
except Exception:  # pragma: no cover
    _x509 = None  # type: ignore

from . import http2_wire, mail_files
from .command_lines import commands_in
from .http2_wire import looks_like_http2 as _looks_like_http2
from .file_types import AMONG, EXECUTABLE_FILE_TYPES, IN_TRUTH, NO_SIGNATURE, PROGRAM_NAMES, SCRIPT_FILE_TYPES, SCRIPT_NAMES
from .file_types import decode_program, detect_file_type_bytes, disguise, extension, extension_for, extensions_of, program_flaw, what_runs
from .ftp_control import CONTROL_PORTS as FTP_CONTROL_PORTS, DATA_PORT as FTP_DATA_PORT, DataConnections, FtpSessions
from .ftp_control import speaker as ftp_speaker
from .hidden_text import Hidden, hidden_in
from .nfs import analyze_nfs
from .openvpn import iter_openvpn_tcp_control_payloads, openvpn_tcp_control_opcodes, openvpn_tcp_session_start
from .ot_file_transfers import OtFileTransfer, datagram_matters, extract_ot_file_transfers
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rollup import merge_records
from .smb import PROGRAM_EXTS, is_disk_admin_share
from .smb_transfers import SmbTransfer, join_channels, read_transfers
from .smb_wire import SMB1_MAGIC, SMB2_MAGIC, u32
from .tcp_order import FlowTable
from .tftp_transfers import TftpReader
from .utils import (
    REQUEST_TARGET,
    UNSEEN,
    env_int,
    fan_out,
    is_public_ip,
    is_public_name,
    memoize_analysis,
    plural,
    restrict_dir_permissions,
    safe_write_bytes,
    time_of,
    transport_of,
    whole_number,
)
from .vendor_hosts import anybodys_site, is_software_update_host
from .web_attacks import client_of, opens_shares

# A direction of a TCP connection as tcp_order.FlowTable names it: source,
# destination, their ports, and which of the connections on these ports it is.
Flow = Tuple[str, str, int, int, int]

try:
    MAX_DECOMPRESSED_BYTES = max(0, int(os.environ.get("PCAPPER_MAX_DECOMPRESSED_BYTES", str(10 * 1024 * 1024))))
except ValueError:
    MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024
FILES_TOTAL_STREAM_BYTES = env_int("PCAPPER_FILES_TOTAL_STREAM_BYTES", 512 * 1024 * 1024, minimum=1)
FILES_TOTAL_INFLATED_BYTES = env_int("PCAPPER_FILES_TOTAL_INFLATED_BYTES", 1024 * 1024 * 1024, minimum=1)
MAX_FILENAME_LENGTH = 200


@dataclass
class FileArtifact:
    """One file, on its way from ``src_ip`` to ``dst_ip``."""

    protocol: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    filename: str
    size_bytes: Optional[int]
    packet_index: int
    note: Optional[str]
    file_type: str = "UNKNOWN"
    payload: Optional[bytes] = None
    hostname: Optional[str] = None
    content_type: Optional[str] = None
    sha256: Optional[str] = None
    md5: Optional[str] = None
    to_server: Optional[bool] = None  # whether the client sent it; None: not known
    encoding: str = ""  # what hides a program: a XOR key, Base64
    decoded_sha256: str = ""  # of the program itself, as others know it
    ts: Optional[float] = None  # of its first packet
    attached: bool = False  # the server labelled it as something to save, and no page asked for it as a part of itself
    fetched_by: str = ""  # the program that asked for it, where its name says something
    proxied: bool = False  # the other side is a proxy, asked for a site of the internet
    runs: str = ""  # what it holds that can run: a macro, or a program in an archive by its name
    flaw: str = ""  # why a program doesn't run as it is
    code: List[Tuple[str, str]] = field(default_factory=list)  # what the lines of a script do, and how each begins
    hides: List[Hidden] = field(default_factory=list)  # what stands in its text behind an encoding

    def __post_init__(self) -> None:
        self.filename = _normalize_filename(self.filename)
        if self.payload and self.sha256 is None:
            self.sha256 = hashlib.sha256(self.payload).hexdigest()
            self.md5 = hashlib.md5(self.payload, usedforsecurity=False).hexdigest()
            if self.file_type in EXECUTABLE_FILE_TYPES and (decoded := decode_program(self.payload)):
                self.encoding, self.decoded_sha256 = decoded[0], hashlib.sha256(decoded[1]).hexdigest()
        if self.payload and self.file_type in SCRIPT_FILE_TYPES and not self.code:
            self.code = _code_of(self.payload)
        if self.payload and not self.encoding and not self.hides:
            self.hides = hidden_in(self.payload)
        if self.payload and not is_partial_artifact(self):
            self.runs = what_runs(self.payload, self.file_type, self.filename)
            self.flaw = program_flaw(self.payload) if self.file_type == "EXE/DLL" else ""


_MOST_CODE, _CODE_WIDTH = 20, 70  # lines, and characters of each


def _code_of(script: bytes) -> List[Tuple[str, str]]:
    """The lines of a script that :mod:`pcapper.command_lines` knows, by its
    name for what they do."""
    try:
        text = script[: 1 << 20].decode("utf-16" if script[:2] in (b"\xff\xfe", b"\xfe\xff") else "latin-1", errors="replace")
        return [(command.what, " ".join(command.text.split())[:_CODE_WIDTH]) for command in commands_in(text)[:_MOST_CODE]]
    except Exception:  # noqa: BLE001 - the file is there, whatever its code does
        return []


@dataclass
class FileTransferSummary:
    path: Path
    artifacts: List[FileArtifact] = field(default_factory=list)
    extracted: List[Path] = field(default_factory=list)
    views: List[Dict[str, Any]] = field(default_factory=list)
    detections: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    hashes: List[Dict[str, str]] = field(default_factory=list)


_NO_MATCH = "No file with content matches"


def merge_files_summaries(summaries: List[FileTransferSummary]) -> FileTransferSummary:
    errors = dict.fromkeys(error for summary in summaries for error in summary.errors)
    return FileTransferSummary(
        path=Path("ALL_PCAPS"),
        artifacts=[item for summary in summaries for item in summary.artifacts],
        extracted=[path for summary in summaries for path in summary.extracted],
        views=[view for summary in summaries for view in summary.views],
        detections=merge_records([summary.detections for summary in summaries]),
        errors=[
            error for error in errors  # another capture may hold the file that was asked for
            if not error.startswith(_NO_MATCH) or all(error in summary.errors for summary in summaries)
        ],
        hashes=[row for summary in summaries for row in summary.hashes],
    )


def is_partial_artifact(artifact: object) -> bool:
    """Whether the capture holds only part of the file: a transfer cut short
    (TRUNCATED) or one byte range of it (206 Partial Content). Its hash is no
    IOC."""
    note = str(getattr(artifact, "note", "") or (artifact.get("note", "") if isinstance(artifact, dict) else ""))
    return "TRUNCATED" in note or "Partial Content" in note


# --- names --------------------------------------------------------------------

# What no name keeps, in a report or on disk: control characters (terminal
# escapes, line breaks), the bidirectional overrides that make "exe.gpj" read
# "jpg.exe", and what Windows reserves. ":" is the one that matters there:
# "a.exe:b" writes the payload to a stream hidden behind an empty a.exe.
_UNSAFE_NAME_RE = re.compile(
    f"[\x00-\x1f\x7f-\x9f{UNSEEN}\ud800-\udfff<>:\"|?*]"
)
_MAX_SUFFIX_LENGTH = 20

# Windows treats these as device names in ANY directory, so writing to
# "out/CON" opens the console rather than creating a file.
_WINDOWS_DEVICE_NAMES = frozenset(
    ["con", "prn", "aux", "nul"]
    + ["conin$", "conout$"]
    + [f"{port}{i}" for port in ("com", "lpt") for i in "0123456789\u00b9\u00b2\u00b3"]
)
# File systems limit a name to 255 bytes; this leaves room for "_<n>".
_MAX_NAME_BYTES = 240


def _normalize_filename(name: str) -> str:
    """A name from the wire as reports show it: its last component (after
    either separator on every system, so a capture lists the same names
    wherever it is read), without what could act on a terminal."""
    clean = str(name).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    clean = _UNSAFE_NAME_RE.sub("_", clean).lstrip(" ").rstrip(" .")  # .htaccess keeps its dot
    if not clean:
        return "unknown_file"
    path = Path(clean)
    if path.stem.lower() in _WINDOWS_DEVICE_NAMES:
        clean = f"{path.stem}_{path.suffix}"
    if len(clean) > MAX_FILENAME_LENGTH:
        suffix = path.suffix[:_MAX_SUFFIX_LENGTH]
        clean = path.stem[: MAX_FILENAME_LENGTH - len(suffix)] + suffix
    return clean


def _local_filename(filename: str) -> Optional[str]:
    """Reduce a filename taken off the wire to a bare, local name.

    The name is attacker-controlled, so it is never used as a path: only its
    final component survives, and it is evaluated under *both* POSIX and
    Windows separator rules so a Windows-style name is neutralised on Linux and
    a POSIX-style one on Windows.

    Doing this before any filesystem access matters more than it looks.
    ``_unique_output_path`` calls ``Path.exists()``; on Windows a UNC name such
    as ``\\\\attacker\\share\\x`` turns that into a live SMB connection to a
    host named in the capture — a multi-second stall per artifact, and an
    outbound authentication attempt from the analyst's workstation to a server
    the adversary chose. Reducing the name to its last component first means
    nothing off the wire ever reaches the filesystem as a path.

    Returns ``None`` when nothing usable is left.
    """
    if not filename:
        return None
    name = filename.replace("\\", "/").split("/")[-1]
    # A drive-relative name ("C:evil.bin") keeps the drive in its final
    # component, so it survives the split above.
    if len(name) >= 2 and name[1] == ":":
        name = name[2:]
    name = name.replace("\x00", "").strip()
    if name in {"", ".", ".."}:
        return None
    # Windows silently drops trailing dots and spaces, so "evil.exe. " and
    # "evil.exe" are the same file there but not here.
    name = name.rstrip(". ")
    if not name:
        return None
    name = _UNSAFE_NAME_RE.sub("_", name)
    # A dotfile is hidden, and in a home or web directory it is configuration
    # that takes effect (.bashrc, .htaccess).
    if name.startswith(".") or name.split(".")[0].rstrip().lower() in _WINDOWS_DEVICE_NAMES:
        name = f"_{name}"
    if len(name.encode("utf-8", errors="replace")) > _MAX_NAME_BYTES:
        suffix = Path(name).suffix[:_MAX_SUFFIX_LENGTH]
        room = _MAX_NAME_BYTES - len(suffix.encode("utf-8", errors="replace"))
        name = name.encode("utf-8", errors="replace")[:room].decode("utf-8", errors="ignore").rstrip(". ") + suffix
    return name


def _safe_output_path(base_dir: Path, filename: str) -> Optional[Path]:
    local = _local_filename(filename)
    if local is None:
        return None
    candidate = _unique_output_path(base_dir, local)
    try:
        base_resolved = base_dir.resolve()
        candidate_resolved = candidate.resolve()
        candidate_resolved.relative_to(base_resolved)
    except Exception:
        return None
    return candidate

# The last number given out per (directory, name), so the ten-thousandth
# "index.html" does not look for the first 9,999 again.
_LAST_NAME_NUMBER: Dict[Tuple[str, str], int] = {}


def _unique_output_path(base_dir: Path, filename: str) -> Path:
    """A path in ``base_dir`` that no file has yet: an artifact never
    replaces another one."""
    candidate = base_dir / filename
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    key = (str(base_dir), filename)
    idx = _LAST_NAME_NUMBER.get(key, 0)
    while True:
        idx += 1
        alt = base_dir / f"{stem}_{idx}{suffix}"
        if not alt.exists():
            _LAST_NAME_NUMBER[key] = idx
            return alt


# --- what the capture carried ---------------------------------------------------


@dataclass
class _LaidOutStream:
    """One direction of a connection as the capture has it."""

    data: bytes = b""
    # (start, end, bytes missing there). Zeros stand for them between the two
    # offsets, so that what follows keeps its place; where they would be more
    # than what was captured they are left out, and the offsets are equal.
    holes: List[Tuple[int, int, int]] = field(default_factory=list)
    starts: List[Tuple[int, int]] = field(default_factory=list)  # (offset, packet) of each segment
    closed: bool = False  # it ended with a FIN

    @property
    def gaps(self) -> List[Tuple[int, int]]:
        return [(start, end) for start, end, _missing in self.holes]

    @property
    def lost(self) -> int:
        return sum(missing for _start, _end, missing in self.holes)

    @property
    def captured(self) -> int:
        """How many of its bytes the capture has: ``data`` without the zeros
        that stand for the others."""
        return len(self.data) - sum(end - start for start, end, _missing in self.holes)

    @property
    def cut_short(self) -> bool:
        """Its last bytes are not in the capture."""
        return bool(self.holes) and self.holes[-1][1] == len(self.data)

    def missing(self, start: int, end: int) -> bool:
        """Whether a byte between the two offsets is not in the capture."""
        return any(a < end and b > start or start <= a == b < end for a, b, _missing in self.holes)

    def end_of(self, start: int, size: int) -> int:
        """Where ``size`` bytes from ``start`` on end in ``data``: earlier by
        those that are missing with no zeros in their place."""
        end = start + size
        for a, b, missing in self.holes:
            if a >= start and a < end:
                end = max(b, end - (missing - (b - a)))
        return end

    def filled(self, start: int, end: int) -> int:
        """How many zeros between the two offsets stand for missing bytes."""
        return sum(max(0, min(b, end) - max(a, start)) for a, b, _missing in self.holes)

    def packet_at(self, offset: int) -> int:
        """The packet that holds the byte at ``offset``."""
        at = bisect.bisect_right(self.starts, (offset, 1 << 62)) - 1
        return self.starts[max(at, 0)][1] if self.starts else 0


_LARGEST_FILL = 1_000_000


def _lay_out_stream(
    chunks: Iterable[Tuple[int, bytes, int]], most: int = FILES_TOTAL_STREAM_BYTES, end: Optional[int] = None,
    closed: bool = False,
) -> _LaidOutStream:
    """The segments ``(position, payload, packet)`` of one direction in
    sequence, up to ``most`` bytes. ``end`` is the position behind the last
    byte that was sent, where that is known."""
    pieces: List[bytes] = []
    out = _LaidOutStream(closed=closed)
    size = zeros = 0
    expected: Optional[int] = None
    for position, payload, packet in sorted(chunks, key=lambda chunk: chunk[0]):
        if expected is None:
            expected = position
        if position > expected:
            missing = position - expected
            fill = missing if missing <= _LARGEST_FILL and zeros + missing <= size + _LARGEST_FILL else 0
            out.holes.append((size, size + fill, missing))
            pieces.append(bytes(fill))
            size += fill
            zeros += fill
            expected = position
        payload = payload[expected - position :]
        if not payload:
            continue  # sent again
        out.starts.append((size, packet))
        pieces.append(payload)
        size += len(payload)
        expected += len(payload)
        if size >= most:
            break
    else:
        if end is not None and expected is not None and end > expected:
            out.holes.append((size, size, end - expected))
    out.data = b"".join(pieces)
    return out


def _back(flow: Flow) -> Flow:
    """The other direction of a connection."""
    return flow[1], flow[0], flow[3], flow[2], flow[4]


class _Wire:
    """The payload of a capture: that of its TCP connections up to a budget,
    and the datagrams that carry files."""

    # What an encrypted connection sends first. The rest of it tells nothing.
    _ENCRYPTED = (b"\x16\x03", b"\x17\x03", b"SSH-")
    _KEPT_OF_ENCRYPTED = 1 << 17  # its certificates are at the start

    def __init__(self) -> None:
        self.tcp = FlowTable()
        self.tftp = TftpReader()
        self.datagrams: List[Tuple[str, str, int, int, bytes, int]] = []
        self.quic: Set[frozenset] = set()
        self.errors: List[str] = []
        self._held = 0
        self._encrypted: Dict[tuple, int] = {}
        self._numbers, self._times = array("Q"), array("d")  # of the packets with a payload

    @cached_property
    def room(self) -> _Room:
        return _Room(self._held)

    def time_of(self, packet: int) -> Optional[float]:
        at = bisect.bisect_right(self._numbers, packet) - 1
        return self._times[at] if at >= 0 else None

    def add(self, segment: tuple, packet: int, ts: Optional[float] = None) -> None:
        """What :func:`transport_of` says of a packet."""
        is_tcp, src, dst, sport, dport, seq, flags, payload, lost = segment
        if payload and ts is not None:
            self._numbers.append(packet)
            self._times.append(ts)
        if not is_tcp:
            if 443 in (sport, dport) and _is_quic(payload):
                self.quic.add(frozenset(((src, sport), (dst, dport))))
            elif self.tftp.feed(src, dst, sport, dport, payload, packet, lost):
                self._held += len(payload)
            elif datagram_matters(sport, dport, payload):
                payload, _over = self._keep(payload, packet)
                if payload:
                    self.datagrams.append((src, dst, sport, dport, payload, packet))
            return
        ends = (src, dst, sport, dport)
        if flags & 0x02:
            self._encrypted.pop(ends, None)
        elif payload:
            seen = self._encrypted.get(ends)
            if seen is None and payload.startswith(self._ENCRYPTED) and not self.tcp.knows(ends):
                seen = 0
            if seen is not None:
                self._encrypted[ends] = seen + len(payload)
                if seen > self._KEPT_OF_ENCRYPTED:
                    return
        if payload:
            payload, over = self._keep(payload, packet)
            lost += over
        self.tcp.add(src, dst, sport, dport, seq, flags, payload, packet, lost)

    def _keep(self, payload: bytes, packet: int) -> Tuple[bytes, int]:
        """As much of ``payload`` as the budget has room for, and how much it
        has not."""
        room = FILES_TOTAL_STREAM_BYTES - self._held
        if room >= len(payload):
            self._held += len(payload)
            return payload, 0
        if room > 0 or not self.errors:
            self.errors.append(
                f"Stream reconstruction budget of {plural(FILES_TOTAL_STREAM_BYTES, 'byte')} reached at packet {packet}: "
                "files after it are cut short or missing (PCAPPER_FILES_TOTAL_STREAM_BYTES)."
            )
        self._held = FILES_TOTAL_STREAM_BYTES
        return payload[: max(room, 0)], len(payload) - max(room, 0)

    def stream(self, flow: Flow) -> _LaidOutStream:
        table = self.tcp
        return _lay_out_stream(table.flows.get(flow, ()), end=table.ends.get(flow), closed=flow in table.closed)

    def head(self, flow: Flow) -> bytes:
        return _lay_out_stream(self.tcp.flows.get(flow, ()), most=4096).data


def _is_quic(payload: bytes) -> bool:
    """A long header (RFC 9000 17.2) with a version."""
    return len(payload) >= 6 and payload[0] & 0xC0 == 0xC0 and payload[1:5] != b"\0\0\0\0"


# --- which protocol a connection speaks -------------------------------------------

_HTTP_REQUEST_RE = re.compile(rf"[A-Z_]{{3,16}} {REQUEST_TARGET} HTTP/1\.[01]\r?\n".encode())
_SMTP_RE = re.compile(rb"(?i)(?:EHLO|HELO|LHLO)[ \t\r]|MAIL FROM:")
_IMAP_RE = re.compile(rb"(?i)\* (?:OK|PREAUTH|BYE)[ \r]|[A-Za-z0-9.]{1,12} (?:CAPABILITY|LOGIN|ID|AUTHENTICATE|SELECT|STARTTLS)[ \r]")
_PROTOCOL_OF_PORT = {
    80: "HTTP", 8000: "HTTP", 8080: "HTTP", 443: "HTTPS/SSL", 8443: "HTTPS/SSL", 22: "SSH", 25: "SMTP", 587: "SMTP",
    2525: "SMTP", 110: "POP3", 143: "IMAP", 465: "HTTPS/SSL", 989: "HTTPS/SSL", 990: "HTTPS/SSL", 993: "HTTPS/SSL",
    995: "HTTPS/SSL",
}


def _looks_like_tls(stream: bytes) -> bool:
    """A TLS record: its type, version and a length that one can have."""
    return (len(stream) >= 5 and stream[0] in (20, 21, 22, 23) and stream[1] == 3 and stream[2] <= 4
            and 0 < int.from_bytes(stream[3:5], "big") <= 18432)


def _detect_app_protocol_from_stream(stream: bytes, sport: int, dport: int, reverse: Optional[bytes] = None) -> str:
    """The protocol of a connection by the start of one direction, on any
    port, else by its ports. ``reverse`` is the start of the other direction,
    None when the capture holds none of it."""
    if openvpn_tcp_session_start(stream):
        return "OpenVPN"
    if _looks_like_http2(stream, reverse):
        return "HTTP2"
    if _HTTP_REQUEST_RE.match(stream) or stream.startswith(b"HTTP/1."):
        return "HTTP"
    if _looks_like_tls(stream):
        return "HTTPS/SSL"
    if stream.startswith(b"SSH-"):
        return "SSH"
    if stream.startswith(b"OFT2"):
        return "AIM"
    if _SMTP_RE.match(stream):
        return "SMTP"
    if stream.startswith(b"+OK"):
        return "POP3"
    if _IMAP_RE.match(stream):
        return "IMAP"
    if _begins_a_file(stream):
        return "UNKNOWN"  # and no other protocol's port says otherwise
    return next((_PROTOCOL_OF_PORT[port] for port in sorted((sport, dport)) if port in _PROTOCOL_OF_PORT), "UNKNOWN")


# --- HTTP/1 -------------------------------------------------------------------------


def _safe_decompress(data: bytes, encoding: str, max_output: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    return _decoded_body(data, encoding, max_output)[0]


def _decoded_body(data: bytes, encoding: str, most: int = MAX_DECOMPRESSED_BYTES) -> Tuple[bytes, bool]:
    """A body without its Content-Encoding, and whether that is all of it:
    not past ``most`` bytes, and not past a damaged place."""
    if not data or encoding not in ("gzip", "x-gzip", "deflate"):
        return data, True
    if most <= 0:
        return b"", False
    if encoding == "deflate":
        # RFC 9110 8.4.1.2: zlib's format, but some servers send bare deflate.
        wrapped = data[0] & 0x0F == 8 and int.from_bytes(data[:2], "big") % 31 == 0
        inflater = zlib.decompressobj(zlib.MAX_WBITS if wrapped else -zlib.MAX_WBITS)
    else:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out, size = [], 0
    for at in range(0, len(data), 65536):
        try:
            # Never more than is wanted: 1 MB of a gzip bomb is 1 GB of zeros.
            piece = inflater.decompress(data[at : at + 65536], most + 1 - size)
        except zlib.error:
            return (b"".join(out), False) if size else (data, True)  # not compressed at all
        out.append(piece)
        size += len(piece)
        if size > most:
            return b"".join(out)[:most], False
        if inflater.eof:
            break
    return b"".join(out), inflater.eof


class _Room:
    """What the bodies of a capture may inflate to, all of them together: a
    capture of 2 MB, made of small gzip bombs, took 2 GB of memory."""

    def __init__(self, held: int = 0) -> None:
        self.left = min(FILES_TOTAL_INFLATED_BYTES, max(1 << 27, 30 * held))
        self.cut = 0

    def decoded(self, body: bytes, encoding: str) -> Tuple[bytes, bool]:
        """:func:`_decoded_body`, but only how the body begins when there is no
        room left."""
        room = min(MAX_DECOMPRESSED_BYTES, max(self.left, 1 << 16))
        content, whole = _decoded_body(body, encoding, room)
        if content is not body:
            self.left -= len(content)
            self.cut += len(content) >= room < MAX_DECOMPRESSED_BYTES
        return content, whole


# RFC 9112 section 7.1: a chunk size is hex digits only. int() also takes a
# sign, and a size of -6 moved the cursor back onto its own line: one response
# of "-6\r\n" kept --files, and every report built on it, running for ever.
_CHUNK_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}")


def _decode_chunked(body: bytes, start: int = 0) -> tuple[bytes, int, bool]:
    """The chunked body at ``start``, the offset just past it (the end of
    ``body`` when no last chunk is found) and whether all chunks are there."""
    out = bytearray()
    idx = start
    while idx < len(body):
        line_end = body.find(b"\r\n", idx, idx + 4096)
        if line_end == -1:
            break
        size_line = body[idx:line_end].split(b";", 1)[0].strip()
        if not _CHUNK_SIZE_RE.fullmatch(size_line):
            break
        size_val = int(size_line, 16)
        if size_val == 0:
            # Trailer fields may follow the last chunk; an empty line ends them.
            message_end = body.find(b"\r\n\r\n", line_end)
            return bytes(out), len(body) if message_end == -1 else message_end + 4, True
        idx = line_end + 2
        if idx + size_val > len(body):
            out.extend(body[idx:])  # Partial
            break
        out.extend(body[idx : idx + size_val])
        idx += size_val + 2
    # No last chunk where one should be (a gap in the capture): resume after
    # the next one there is.
    terminator = body.find(b"0\r\n\r\n", max(start, min(idx, len(body))))
    return bytes(out), len(body) if terminator == -1 else terminator + 5, False

_HTTP_MESSAGE_RE = re.compile(rf"[A-Z_]{{3,16}} {REQUEST_TARGET} HTTP/1\.[01]\r?\n|HTTP/1\.[01] \d{{3}}".encode())
_LONGEST_HEADER = 1 << 17


def _parse_http_stream(
    stream: bytes, request_methods: Optional[List[str]] = None, laid_out: Optional[_LaidOutStream] = None, room: Optional[_Room] = None,
) -> List[Dict[str, Any]]:
    """The HTTP/1.x messages in one direction of a TCP stream. ``request_methods``
    are the other direction's requests, in order: HTTP/1.1 answers them in
    order, and a response to HEAD carries no body (RFC 9110 9.3.2).
    ``laid_out`` says which bytes of the stream the capture does not have."""
    laid_out, room = laid_out or _LaidOutStream(stream), room or _Room()
    messages: List[Dict[str, Any]] = []
    at = 0
    blank = -1  # where the next empty line is
    answered = 0  # final (not 1xx) responses so far
    # After one message the next begins; where the capture has a gap it is
    # searched for.
    while found := _HTTP_MESSAGE_RE.search(stream, at):
        start = found.start()
        if blank < start:
            blank = stream.find(b"\r\n\r\n", start)
        header_end = blank
        if header_end < 0:
            break
        if header_end > start + _LONGEST_HEADER - 4:
            at = found.end()
            continue
        start_line, *lines = stream[start:header_end].decode("latin-1").split("\r\n")
        headers = {name.strip().lower(): value.strip() for name, colon, value in (ln.partition(":") for ln in lines) if colon}
        is_request = not start_line.startswith("HTTP/1.")
        status = None if is_request else int(start_line[9:12])
        method = start_line.split(" ", 1)[0] if is_request else ""
        if status is not None and status >= 200:
            method = str((request_methods or [])[answered]).upper() if answered < len(request_methods or []) else ""
            answered += 1

        body_start = header_end + 4
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        # RFC 9112 6.3: Transfer-Encoding overrides Content-Length
        declared = None if chunked else whole_number(headers.get("content-length", "")[:18])
        # What never has a body, whatever its headers say.
        tunnel = status == 101 or method == "CONNECT" and (is_request or status is not None and status < 300)
        if tunnel or status is not None and (status < 200 or status in (204, 304) or method == "HEAD"):
            declared, chunked = 0, False

        whole = True
        if chunked:
            body, end, whole = _decode_chunked(stream, body_start)
        elif declared is not None:
            end = min(laid_out.end_of(body_start, declared), len(stream))
            body = stream[body_start:end]
        elif is_request:
            body, end = b"", body_start
        else:  # up to the end of the connection
            body, end = stream[body_start:], len(stream)
            whole = laid_out.closed or not laid_out.starts
        captured = end - body_start - laid_out.filled(body_start, end) if not chunked else len(body)
        if laid_out.missing(body_start, end) or declared is not None and captured < declared:
            whole = False
        elif declared is None and not chunked and not is_request:
            whole = whole and not laid_out.cut_short
        if chunked:
            captured -= laid_out.filled(body_start, end)
        content, decoded = room.decoded(body, headers.get("content-encoding", "").lower())
        messages.append({
            "is_request": is_request,
            "method": method,
            "start_line": start_line,
            "headers": headers,
            "body": content,
            "start": start,
            "end": end,
            "truncated": not whole,
            "undecoded": whole and not decoded,
            "captured": max(captured, 0),
            "declared_length": declared,
            "status_code": status,
        })
        if tunnel and not is_request:
            break  # what follows is another protocol's
        at = max(end, header_end + 4)
    return messages


def _http_body_note(message: Dict[str, Any], body: bytes) -> str:
    """What an HTTP body is. It names a truncated transfer, and a non-2xx
    status: a 403/404 error page is paired with the requested filename, so
    without the status it reads as if the requested file itself was
    transferred."""
    headers = message.get("headers") or {}
    status = message.get("status_code")
    if message.get("is_request"):
        note = f"HTTP {message.get('method')} Upload"
    elif isinstance(status, int) and not 200 <= status < 300:
        note = f"HTTP {status} Response Body (not the requested file)"
    elif status == 206:
        # A byte range (BITS, resumed and segmented downloads): one piece of
        # the file, whose type and hash are the piece's.
        span = str(headers.get("content-range", "")).strip()
        note = f"HTTP 206 Partial Content ({span})" if span else "HTTP 206 Partial Content"
    else:
        note = "HTTP Response Body"
    encoding = str(headers.get("content-encoding", "")).strip().lower()
    if encoding not in ("", "identity", "gzip", "x-gzip", "deflate"):
        note += f", {encoding}-encoded as sent"
    declared = message.get("declared_length")
    if message.get("undecoded"):
        note += f" (TRUNCATED: the first {plural(len(body), 'byte')} after decompression)"
    elif message.get("truncated"):
        if isinstance(declared, int) and declared > 0:
            return f"{note} (TRUNCATED: {message.get('captured', len(body)):,} of {plural(declared, 'byte')})"
        return f"{note} (TRUNCATED)"
    return note


def _extract_request_filename(
    start_line: str, host: Optional[str] = None
) -> Optional[str]:
    try:
        parts = start_line.split(" ")
        if len(parts) < 2:
            return None
        path_part = parts[1]

        if path_part.startswith("http://") or path_part.startswith("https://"):
            try:
                parsed = urlsplit(path_part)
                path_part = parsed.path or "/"
            except Exception:
                pass

        path_part = path_part.split("?")[0].split("#")[0]
        if path_part == "/":
            return None

        name = path_part.split("/")[-1]

        # Check query params in original
        if "?" in parts[1]:
            query = parts[1].split("?", 1)[1]
            for param in query.split("&"):
                if "=" in param:
                    key, val = param.split("=", 1)
                    if key.lower() in ("file", "filename", "download", "name"):
                        fval = unquote(val)
                        if fval and "." in fval:
                            return fval

        if name and "." in name:
            return name

        # Some malware delivery paths use extensionless high-entropy tokens.
        # Keep this conservative to avoid generic web endpoint noise.
        if (
            name
            and host
            and len(name) >= 24
            and re.fullmatch(r"[A-Za-z0-9_-]{16,}", name) is not None
        ):
            return name

        return None
    except Exception:
        return None


def is_for_a_proxy(target: str) -> bool:
    """Whether a request asks for a site of the internet by its whole address,
    as only a proxy is asked."""
    try:
        return target[:7].lower() == "http://" and is_public_name(urlsplit(target).hostname or "")
    except ValueError:
        return False


def _http_requests(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What the requests of one direction ask for, in order: every one, named
    or not, so that responses pair with them."""
    requests = []
    for message in messages:
        host = message["headers"].get("host", "").strip()
        target = message["start_line"].split(" ")[1]
        try:
            path = urlsplit(target).path
        except ValueError:
            path = target
        requests.append({
            "filename": _extract_request_filename(message["start_line"], host),
            "segment": unquote(path.rsplit("/", 1)[-1]),
            "hostname": (host[1:].split("]", 1)[0] if host.startswith("[") else host.split(":", 1)[0]) or None,
            "method": message["method"],
            "client": message["headers"].get("user-agent", ""),
            "proxied": is_for_a_proxy(target),
            # A page's own parts are asked for with its address, and as what they are, not as another page.
            "is_part": "referer" in message["headers"] and "text/html" not in message["headers"].get("accept", ""),
        })
    return requests


def _disposition_name(disposition: str) -> str:
    """The file name in a Content-Disposition header (RFC 6266, and RFC 7578 in a form)."""
    starred = re.search(r"filename\*\s*=\s*[\w-]*\'[\w-]*\'([^;\s]+)", disposition, re.IGNORECASE)
    if starred:
        return unquote(starred.group(1))
    plain = re.search(r'filename\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]+))', disposition, re.IGNORECASE)
    return (plain.group(1) or plain.group(2) or "").strip(" '") if plain else ""


def _http_given_name(message: Dict[str, Any], request: Dict[str, Any]) -> str:
    """The file name that the response's headers or else the URL give."""
    location = message["headers"].get("content-location", "").split("?", 1)[0].rstrip("/")
    return (_disposition_name(message["headers"].get("content-disposition", "")) or location.rsplit("/", 1)[-1]
            or str(request.get("filename") or ""))


def _with_extension(name: str, content_type: str, file_type: str) -> str:
    """``name`` with the extension its content type stands for, when it has
    none and the bytes do not say that it is something else; without a content
    type, with the one its bytes stand for. A script keeps the name that does
    not say what it is."""
    if not name or "." in Path(name).name or file_type in SCRIPT_FILE_TYPES:
        return name
    ext = extension_for(content_type) or ""
    if ext == "exe" and file_type not in EXECUTABLE_FILE_TYPES:
        return name
    if file_type not in NO_SIGNATURE and f".{ext}" not in extensions_of(file_type):
        return name if ext and ext != "bin" else name + next(iter(extensions_of(file_type)), "")
    return f"{name}.{ext}" if ext and ext != "bin" else name


# A page's own traffic: with no name for it in the URL or the headers, a body
# of these types is a file only when it is this large, or when it is labelled
# as something to save instead of to show.
_PAGE_TYPES = NO_SIGNATURE | {"HTML", "PNG", "JPG", "GIF", "WEBP", "ICO", "GZIP"}
_FORM_TYPES = NO_SIGNATURE | {"HTML", "GZIP"}
_LARGE_BODY_BYTES = 524_288
_PROGRAM_LABELS = "msdownload|msdos-program|dosexec|x-exe|portable-executable"
_PROGRAM_LABEL_RE = re.compile(_PROGRAM_LABELS, re.IGNORECASE)
_SAVED_LABEL_RE = re.compile(f"octet|download|{_PROGRAM_LABELS}", re.IGNORECASE)


def _page_traffic(file_type: str, content: bytes, content_type: str) -> bool:
    return file_type in _PAGE_TYPES and len(content) < _LARGE_BODY_BYTES and not _SAVED_LABEL_RE.search(content_type)


def _in_step(asked: List[int], answered: List[int]) -> List[int]:
    """The number of the request that each answer is for, by the packets of
    both. They come in the same order. Where there are more answers the capture
    lacks requests: an answer from before the next one that it has is for one
    of those, -1."""
    if len(answered) <= len(asked):
        return list(range(len(answered)))
    out, at = [], 0
    for packet in answered:
        fits = at < len(asked) and asked[at] <= packet
        out.append(at if fits else -1)
        at += fits
    return out


def _http_files(wire: _Wire, flow: Flow) -> List[FileArtifact]:
    """The files that a connection's HTTP requests and responses carried; a
    capture may lack one of its sides."""
    head = wire.head(flow)
    if head.startswith(b"HTTP/1.") or not _HTTP_REQUEST_RE.match(head) and _HTTP_REQUEST_RE.search(wire.head(_back(flow))):
        flow = _back(flow)
    asking, answering = wire.stream(flow), wire.stream(_back(flow))
    sent = [m for m in _parse_http_stream(asking.data, laid_out=asking, room=wire.room) if m["is_request"]]
    requests = _http_requests(sent)
    received = [m for m in _parse_http_stream(answering.data, [r["method"] for r in requests], answering, wire.room) if not m["is_request"]]
    final = [m for m in received if m["status_code"] >= 200]
    asked_at, answered_at = [asking.packet_at(m["start"]) for m in sent], [answering.packet_at(m["start"]) for m in final]
    pairs = _in_step(asked_at, answered_at)
    status = {number: message["status_code"] for number, message in zip(pairs, final)}
    files = []
    for number, (message, request) in enumerate(zip(sent, requests)):
        files += _http_uploads(message, request, asked_at[number], status.get(number), flow)
    for number, message, packet in zip(pairs, final, answered_at):
        files += _http_downloads(message, requests[number] if number >= 0 else {}, packet, _back(flow))
    if received and received[-1]["status_code"] == 101:
        files += _http2_files(wire, flow, len(asking.data) if not sent else sent[-1]["end"], received[-1]["end"])
    return files


def _http_downloads(message: Dict[str, Any], request: Dict[str, Any], packet: int, flow: Flow) -> List[FileArtifact]:
    """The file in a response: one that has a name, and without one what is
    more than a page's own traffic."""
    body, headers = message["body"], message["headers"]
    if not body:
        return []
    content_type = headers.get("content-type", "")
    name = _http_given_name(message, request)
    ranges = _parts(body, content_type) if message["status_code"] == 206 else []
    if ranges:  # several byte ranges in one answer (RFC 9110 14.6)
        files = []
        for part, content in ranges:
            piece = {"status_code": 206, "headers": part, "truncated": message["truncated"]}
            files.append(_http_file(flow, packet, name or str(request.get("segment") or "") or f"http_{packet}", content,
                                    _http_body_note(piece, content), request, part.get("content-type", ""), False))
        return files
    file_type = detect_file_type_bytes(body)
    if not name:
        attached = "attachment" in headers.get("content-disposition", "").lower()
        if _page_traffic(file_type, body, content_type) and not attached:
            return []
        name = str(request.get("segment") or "")
    name = _with_extension(name or f"http_{packet}", content_type, file_type)
    found = _http_file(flow, packet, name, body, _http_body_note(message, body), request, content_type, False)
    found.attached = "attachment" in headers.get("content-disposition", "").lower() and not request.get("is_part")
    return [found]


def _http_uploads(
    message: Dict[str, Any], request: Dict[str, Any], packet: int, status: Optional[int], flow: Flow
) -> List[FileArtifact]:
    """The files in a request: those of a form (RFC 7578), the body of a PUT,
    and any other body that is a file by its bytes."""
    body, headers = message["body"], message["headers"]
    if not body:
        return []
    note = _http_body_note(message, body)
    if status is not None and not 200 <= status < 400:
        note += f", refused with {status}"
    content_type = headers.get("content-type", "")
    if content_type.lower().startswith("multipart/"):
        return [
            _http_file(flow, packet, name, content, note, request, part.get("content-type", ""), True)
            for part, content in _parts(body, content_type)
            if content and (name := _disposition_name(part.get("content-disposition", "")))
        ]
    file_type = detect_file_type_bytes(body)
    name = _disposition_name(headers.get("content-disposition", "")) or headers.get("x-file-name", "")
    if not name and message["method"] == "PUT":
        name = str(request.get("segment") or "")
    if not name and file_type in _FORM_TYPES and len(body) < _LARGE_BODY_BYTES:
        return []
    name = _with_extension(unquote(name) or f"http_upload_{packet}", content_type, file_type)
    return [_http_file(flow, packet, name, body, note, request, content_type, True)]


def _http_file(
    flow: Flow, packet: int, name: str, content: bytes, note: str, request: Dict[str, Any], content_type: str,
    to_server: bool, protocol: str = "HTTP",
) -> FileArtifact:
    return FileArtifact(
        protocol=protocol, src_ip=flow[0], dst_ip=flow[1], src_port=flow[2], dst_port=flow[3], filename=name,
        size_bytes=len(content), packet_index=packet, note=note, file_type=detect_file_type_bytes(content),
        payload=content, hostname=request.get("hostname"), content_type=content_type, to_server=to_server, proxied=bool(request.get("proxied")),
        fetched_by="" if to_server else AS_SHARE if opens_shares(request.get("client", "")) else client_of(request.get("client", "")) or "",
    )


def _parts(body: bytes, content_type: str) -> List[Tuple[Dict[str, str], bytes]]:
    """The parts of a multipart body, each with its headers (RFC 2046 5.1)."""
    named = re.search(r'boundary\s*=\s*(?:"([^"]{1,200})"|([^\s;]{1,200}))', content_type, re.IGNORECASE)
    if not named:
        return []
    boundary = b"--" + (named.group(1) or named.group(2)).encode("latin-1", errors="replace")
    pieces = (b"\r\n" + body).split(b"\r\n" + boundary)
    parts = []
    for piece in pieces[1:]:
        if piece.startswith(b"--"):
            break
        head, blank, content = piece.partition(b"\r\n\r\n")
        if blank:
            fields = (line.partition(":") for line in head.decode("utf-8", errors="replace").split("\r\n"))
            parts.append(({name.strip().lower(): value.strip() for name, colon, value in fields if colon}, content))
    return parts


_HTTP_RANGE_RE = re.compile(r"206 Partial Content \(bytes (\d{1,18})-(\d{1,18})/(\d{1,18})\)$")


def _reassemble_http_ranges(artifacts: List[FileArtifact]) -> List[FileArtifact]:
    """One download's 206 ranges (BITS, segmented and resumed downloads) that
    cover the whole file become that file -- its real type and a hash worth
    looking up -- in place of its pieces. A set with a gap stays as its
    pieces, each one marked partial."""
    groups: Dict[tuple, List[Tuple[int, int, int]]] = defaultdict(list)
    for index, item in enumerate(artifacts):
        span = _HTTP_RANGE_RE.search(str(item.note or ""))
        if span and item.payload is not None:
            start, end, total = map(int, span.groups())
            groups[(item.protocol, item.src_ip, item.dst_ip, item.hostname, item.filename, total)].append((start, end, index))
    joined: Dict[int, Optional[FileArtifact]] = {}
    for key, ranges in groups.items():
        total = key[5]
        ranges.sort()
        data = bytearray()
        for start, end, index in ranges:
            if start > len(data):
                break  # a gap: the file is not all here
            data += (artifacts[index].payload or b"")[len(data) - start :] if end >= len(data) else b""
        if len(data) != total:
            continue
        first = artifacts[ranges[0][2]]
        content = bytes(data)
        joined.update(dict.fromkeys((index for _start, _end, index in ranges), None))
        joined[min(index for _start, _end, index in ranges)] = FileArtifact(
            protocol=first.protocol, src_ip=first.src_ip, dst_ip=first.dst_ip, src_port=first.src_port,
            dst_port=first.dst_port, filename=first.filename, size_bytes=total,
            packet_index=min(artifacts[index].packet_index for _start, _end, index in ranges),
            note=f"HTTP 206 ranges reassembled ({plural(len(ranges), 'range')}, {plural(total, 'byte')})",
            file_type=detect_file_type_bytes(content), payload=content, hostname=first.hostname,
            content_type=first.content_type, to_server=first.to_server, proxied=first.proxied,
            fetched_by=first.fetched_by, attached=first.attached,
        )
    return [kept for index, item in enumerate(artifacts) if (kept := joined.get(index, item)) is not None]


# --- HTTP/2 -------------------------------------------------------------------------


def _http2_files(wire: _Wire, flow: Flow, at: int = 0, answered_at: int = 0) -> List[FileArtifact]:
    """The files of a cleartext HTTP/2 connection. ``at`` and ``answered_at``
    are where it begins in the two directions after an HTTP/1.1 upgrade, whose
    request is the one of stream 1."""
    if not at and not wire.head(flow).startswith(http2_wire.PREFACE):
        flow = _back(flow)
    asking, answering = wire.stream(flow), wire.stream(_back(flow))
    at = max(asking.data.find(http2_wire.PREFACE, at), at)
    if asking.data.startswith(http2_wire.PREFACE, at):
        at += len(http2_wire.PREFACE)
    sent, _none = http2_wire.read_messages(asking.data, at, asking.missing, asking.end_of)
    received, promised = http2_wire.read_messages(answering.data, answered_at, answering.missing, answering.end_of)
    files = []
    for side, messages, carried, ends in (("Upload", sent, asking, flow), ("Response Body", received, answering, _back(flow))):
        for number, message in sorted(messages.items()):
            body = message.body
            if not body:
                continue
            asked = {**promised.get(number, {}), **(sent[number].headers if number in sent else {})}
            path = asked.get(":path", "")
            request = {
                "filename": _extract_request_filename(f"GET {path} HTTP/2", asked.get(":authority")) if path else None,
                "segment": unquote(path.split("?", 1)[0].rsplit("/", 1)[-1]),
                "hostname": asked.get(":authority", "").rsplit(":", 1)[0] or None,
            }
            status = message.headers.get(":status", "")
            content, decoded = wire.room.decoded(body, message.headers.get("content-encoding", "").lower())
            note = f"HTTP/2 {side}" if not status or status.startswith("2") else f"HTTP/2 {status} {side} (not the requested file)"
            if not message.whole or not message.ended or not decoded:
                note += " (TRUNCATED)"
            content_type = message.headers.get("content-type", "")
            packet = carried.packet_at(message.start)
            name = _http_given_name({"headers": message.headers}, request) if side != "Upload" else ""
            if not name and _page_traffic(detect_file_type_bytes(content), content, content_type) and (side == "Upload" or path):
                continue
            name = _with_extension(name or str(request["segment"] or "") or f"http2_stream_{number}_{packet}", content_type,
                                   detect_file_type_bytes(content))
            files.append(_http_file(ends, packet, name, content, note, request, content_type, side == "Upload", "HTTP2"))
    return files


# --- FTP and TFTP -------------------------------------------------------------------

_LISTING_RE = re.compile(rb"(?:[-dl][-rwxsStT]{9}|total \d|\d\d-\d\d-\d\d(?:\d\d)? +\d\d:\d\d)")


def _ftp_files(wire: _Wire) -> Tuple[List[FileArtifact], Set[Flow]]:
    """The files that FTP moved, each from its data connection under the name
    that the control connection gives it, and the connections that are FTP's."""
    flows = wire.tcp.flows
    control = {
        flow for flow, chunks in flows.items()
        if flow[2] in FTP_CONTROL_PORTS or flow[3] in FTP_CONTROL_PORTS or ftp_speaker(chunks[0][1])
    }
    by_number: Dict[int, FtpSessions] = defaultdict(FtpSessions)
    for packet, position, payload, flow in sorted(
        ((packet, position, payload, flow) for flow in control for position, payload, packet in flows[flow]),
        key=lambda segment: segment[0],
    ):
        by_number[flow[4]].feed(*flow[:4], position, payload, packet=packet)
    sessions = [session for _number, reader in sorted(by_number.items()) for session in reader.finish()]
    moves = [(session, move) for session in sessions for move in session.transfers]
    spoken = {frozenset(((s.client, s.client_port), (s.server, s.server_port))) for s in sessions}
    control = {flow for flow in control if frozenset(((flow[0], flow[2]), (flow[1], flow[3]))) in spoken}
    ports = {move.port for _session, move in moves} | {FTP_DATA_PORT}
    data = DataConnections(
        (flow, min(packet for _position, _payload, packet in chunks)) for flow, chunks in flows.items()
        if (flow[2] in ports or flow[3] in ports) and flow not in control
    )
    carried = [(move, data.of(session, move)) for session, move in moves]
    files = []
    for move, flow in [*carried, *((None, flow) for flow in data.unnamed())]:
        if flow is None:
            continue
        control |= {flow, _back(flow)}
        if move is not None and move.kind == "listing":
            continue
        laid_out = wire.stream(flow)
        content, packet = laid_out.data, laid_out.packet_at(0)
        if move is None:
            if len(content) <= 2000 or _LISTING_RE.match(content) or _looks_like_tls(content):
                continue
            name, note = f"ftp_data_{packet}.bin", "FTP data; the command for it is not in the capture"
        else:
            name, note = move.path, f"FTP {move.kind} {move.path}"
        size = max(laid_out.captured + laid_out.lost, (move.size or 0) - move.start if move else 0)
        if move and move.start:
            note += f" (TRUNCATED: resumed at byte {move.start:,})"
        elif laid_out.captured < size:
            note += f" (TRUNCATED: {laid_out.captured:,} of {plural(size, 'byte')})"
        elif move and move.result == "aborted":
            note += " (TRUNCATED: the server aborted the transfer)"
        elif not laid_out.closed and not (move and move.result):
            note += " (TRUNCATED: the capture ends before the transfer does)"
        files.append(_plain_file("FTP", flow, packet, name, content, note, to_server=move.kind == "upload" if move else None))
    return files, control


def _plain_file(
    protocol: str, flow: tuple, packet: int, name: str, content: bytes, note: str, content_type: str = "",
    to_server: Optional[bool] = None,
) -> FileArtifact:
    return FileArtifact(
        protocol=protocol, src_ip=flow[0], dst_ip=flow[1], src_port=flow[2], dst_port=flow[3], filename=name,
        size_bytes=len(content), packet_index=packet, note=note, file_type=detect_file_type_bytes(content), payload=content,
        content_type=content_type or None, to_server=to_server,
    )


def _tftp_files(reader: TftpReader) -> List[FileArtifact]:
    files = []
    for transfer in reader.transfers:
        content, problem = transfer.content()
        if not content:
            continue  # refused, or empty
        note = f"TFTP {'write' if transfer.write else 'read'} {transfer.name}"
        if transfer.mode != "octet":
            note += f" ({transfer.mode}: line ends as sent)"
        if problem:
            note += f" (TRUNCATED: {problem})"
        (src, sport), (dst, dport) = transfer.sender, transfer.receiver
        files.append(_plain_file("TFTP", (src, dst, sport, dport), transfer.packet, transfer.name, content, note,
                                 to_server=transfer.write))
    return files


# --- SMB and NFS --------------------------------------------------------------------


def _smb_client_side(head: bytes, sport: int, dport: int) -> Optional[bool]:
    """Whether a direction of a connection carries SMB requests: its first
    message says so on any port, else the port does. None: it is not SMB."""
    for at in (4, 0):
        magic = head[at : at + 4]
        if magic == SMB2_MAGIC and len(head) >= at + 20:
            return not u32(head, at + 16) & 1
        if magic == SMB1_MAGIC and len(head) >= at + 10:
            return not head[at + 9] & 0x80
    if sport in (139, 445) or dport in (139, 445):
        return sport not in (139, 445)
    return None


def _smb_files(wire: _Wire) -> Tuple[List[FileArtifact], Set[Flow]]:
    """The files that the SMB connections moved, each whole and under its own
    name, and those connections. Named pipes carry remote procedure calls
    (--rpc), not files."""
    pairs: Dict[Tuple[str, str], list] = defaultdict(list)
    origin: Dict[int, Tuple[int, int, int]] = {}  # transfer: ports, first packet
    spoken: Set[Flow] = set()
    for flow, chunks in wire.tcp.flows.items():
        side = _smb_client_side(min(chunks, key=lambda item: item[0])[1][:64], flow[2], flow[3])
        if side is None:
            continue
        spoken.add(flow)
        if not side:
            continue
        requests, replies = wire.stream(flow), wire.stream(_back(flow))
        transfers, opened = read_transfers(requests.data, replies.data, requests.gaps, replies.gaps)
        for transfer in transfers:
            origin[id(transfer)] = (flow[2], flow[3], requests.packet_at(transfer.at))
        pairs[flow[:2]].append((transfers, opened))

    files: List[FileArtifact] = []
    for (client, server), connections in pairs.items():
        moved: List[Tuple[SmbTransfer, bytes, int]] = []
        whole: Dict[Tuple[str, bool], bytes] = {}
        for transfer in join_channels(connections):
            if transfer.is_pipe:
                continue
            content, missing = transfer.content()
            if content:
                moved.append((transfer, content, missing))
                if not missing and transfer.name:
                    whole.setdefault((transfer.path, transfer.to_server), content)
        for transfer, content, missing in moved:
            up = transfer.to_server
            file = whole.get((transfer.path, up), b"")
            if missing and file and all(file[at : at + len(piece)] == piece for at, piece in transfer.pieces):
                continue  # a look into a file that the capture has whole
            sport, dport, packet = origin[id(transfer)]
            verb = "write" if up else "read"
            note = f"{transfer.protocol} {verb} " + (transfer.path or "(the file's open is not in the capture)")
            if missing:
                size = max(transfer.end, transfer.declared or 0, len(content))
                note += f" (TRUNCATED: {size - missing:,} of {plural(size, 'byte')})"
            ends = (client, server, sport, dport) if up else (server, client, dport, sport)
            files.append(_plain_file(transfer.protocol, ends, packet, transfer.name or f"smb_{verb}_{packet}.bin", content, note,
                                     to_server=up))
    return files, spoken


def _nfs_files(path: Path, packets: Any, meta: Any, errors: List[str]) -> List[FileArtifact]:
    """What NFS clients read, wrote and created, by name: --nfs has the rest
    of their work. The contents are not rebuilt."""
    try:
        summary = analyze_nfs(path, show_status=False, packets=packets, meta=meta)
    except Exception as exc:  # noqa: BLE001 - the other files are still listed
        errors.append(f"NFS analysis failed: {type(exc).__name__}: {exc}")
        return []
    errors += [f"NFS: {error}" for error in summary.errors if error]
    files = []
    for op in summary.files:
        if op.action not in ("read", "write", "create") or op.outcome.startswith(("refused", "failed")):
            continue
        ends = (op.server, op.client, 2049, None) if op.action == "read" else (op.client, op.server, None, 2049)
        files.append(FileArtifact("NFS", *ends, op.name, op.bytes or None, op.packet, f"NFS {op.action} (contents not rebuilt)",
                                  to_server=op.action != "read"))
    return files


# --- mail, AIM, and connections that are one file -------------------------------------


def _mail_attachments(wire: _Wire, flow: Flow, protocol: str, errors: List[str]) -> List[FileArtifact]:
    if protocol == "SMTP":
        client = bool(_SMTP_RE.match(wire.head(flow))) or flow[3] in (25, 465, 587, 2525)
    elif protocol == "POP3":
        client = not wire.head(flow).startswith(b"+OK") and flow[2] != 110
    else:
        client = not wire.head(flow).startswith(b"* ") and flow[2] != 143
    files = []
    for ends, from_client in ((flow, client), (_back(flow), not client)):
        laid_out = wire.stream(ends)
        for mail in mail_files.messages(protocol, laid_out.data, from_client):
            packet = laid_out.packet_at(mail.start)
            try:
                attached = mail_files.attachments(mail, laid_out.missing(mail.start, mail.end))
            except Exception as exc:  # noqa: BLE001 - a malformed message must not cost the others
                errors.append(f"{protocol} message at packet {packet} could not be read: {type(exc).__name__}: {exc}")
                continue
            for item in attached:
                note = f"{protocol} Attachment" + ("" if item.whole else " (TRUNCATED: part of it is not in the capture)")
                files.append(_plain_file(protocol, ends, packet, item.name, item.content, note, item.content_type, from_client))
    return files


def _aim_files(wire: _Wire, flow: Flow) -> List[FileArtifact]:
    """Files sent from one AIM user to another (OFT): a header with name and
    size, then the content, for each. The receiver answers with headers only."""
    files = []
    for ends in (flow, _back(flow)):
        laid_out = wire.stream(ends)
        data, at = laid_out.data, 0
        while data.startswith(b"OFT2", at) and len(data) >= at + 192:
            header, kind = int.from_bytes(data[at + 4 : at + 6], "big"), int.from_bytes(data[at + 6 : at + 8], "big")
            size = int.from_bytes(data[at + 32 : at + 36], "big")
            name = data[at + 192 : at + header].split(b"\0", 1)[0].decode("utf-8", errors="replace")
            start = at
            at += max(header, 192)
            if kind != 0x0101 or data.startswith(b"OFT2", at):  # not a sender's, or the sender goes on with another
                continue
            end = min(laid_out.end_of(at, size), len(data))
            content = data[at:end]
            if content:
                known = len(content) - laid_out.filled(at, end)
                note = f"AIM file transfer {name}" + (f" (TRUNCATED: {known:,} of {plural(size, 'byte')})" if known < size else "")
                files.append(_plain_file("AIM", ends, laid_out.packet_at(start), name, content, note))
            at = end
    return files


def _begins_a_file(data: bytes) -> bool:
    """Whether the bytes are the start of a file for certain, not just alike."""
    kind = detect_file_type_bytes(data)
    if kind == "EXE/DLL":
        at = int.from_bytes(data[60:64], "little")
        return data[at : at + 4] == b"PE\0\0"
    if kind == "GZIP":
        return data[2:3] == b"\x08" and len(data) > 18
    if kind == "JPG":
        return data[3:4] >= b"\xc0"  # another marker
    # A page is the middle of an HTTP answer; the others have two or three
    # telling bytes, which any protocol can begin with.
    return kind not in NO_SIGNATURE | {"HTML", "BMP", "ICO", "Flash"}


def _whole_streams(wire: _Wire, flow: Flow) -> List[FileArtifact]:
    """Connections that carry nothing but a file (netcat, a dropper's own
    protocol): one whose first bytes are those of a known type."""
    files = []
    for ends in (flow, _back(flow)):
        if not _begins_a_file(wire.head(ends)):
            continue
        laid_out = wire.stream(ends)
        packet, kind = laid_out.packet_at(0), detect_file_type_bytes(laid_out.data)
        note = "The whole of a TCP connection"
        if laid_out.lost:
            note += f" (TRUNCATED: {laid_out.captured:,} of {plural(laid_out.captured + laid_out.lost, 'byte')})"
        elif not laid_out.closed:
            note += " (TRUNCATED: the capture ends before the connection does)"
        name = f"tcp_stream_{packet}{next(iter(extensions_of(kind)), '.bin')}"
        files.append(_plain_file("TCP", ends, packet, name, laid_out.data, note))
    return files


# --- certificates -------------------------------------------------------------------


def _parse_tls_certificates(stream: bytes) -> List[bytes]:
    """The certificates (DER) in the handshake that opens a TLS stream. TLS
    1.3 encrypts them."""
    handshake, at = bytearray(), 0
    while _looks_like_tls(stream[at : at + 5]) and stream[at] == 22:
        end = at + 5 + int.from_bytes(stream[at + 3 : at + 5], "big")
        handshake += stream[at + 5 : end]
        at = end
    found, at = [], 0
    while at + 4 <= len(handshake):
        kind, end = handshake[at], at + 4 + int.from_bytes(handshake[at + 1 : at + 4], "big")
        if kind == 11:  # Certificate: a list, each with its length
            entry = at + 7
            while entry + 3 <= min(end, len(handshake)):
                size = int.from_bytes(handshake[entry : entry + 3], "big")
                der = bytes(handshake[entry + 3 : entry + 3 + size])
                entry += 3 + size
                if len(der) == size and _is_der_certificate(der):
                    found.append(der)
        at = end
    return found


def _is_der_certificate(blob: bytes) -> bool:
    """True only if ``blob`` is an actual DER-encoded X.509 certificate.

    The raw DER scanner keys on the ASN.1 SEQUENCE tag (0x30), which every
    BER/DER protocol shares — MMS (port 102), LDAP, SNMP, Kerberos, etc. — so
    without this gate their PDUs were carved as bogus "X509AF" certificates
    (e.g. an IEC-61850 MMS capture with zero TLS reported 31 certs). A real
    certificate is ``SEQUENCE { tbsCertificate SEQUENCE, ... }`` and is always
    several hundred bytes (the RSA/EC public key alone exceeds the small PDUs),
    so a cheap structural gate rejects almost everything before the definitive
    parse via the cryptography library.
    """
    if len(blob) < 256 or blob[0] != 0x30 or blob[1] != 0x82:
        return False
    # First element of the outer SEQUENCE must itself be a (long-form) SEQUENCE
    # — the tbsCertificate. Header is tag(1) + 0x82 + len(2) = 4 bytes.
    if blob[4] != 0x30:
        return False
    if _x509 is None:
        # cryptography unavailable: fall back to the structural gate alone.
        return True
    try:
        _x509.load_der_x509_certificate(blob)
        return True
    except Exception:
        return False

_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]{64,65536}?-----END CERTIFICATE-----")
_DER_RE = re.compile(rb"\x30\x82..\x30[\x81\x82]", re.DOTALL)


def _certificates(stream: bytes) -> List[Tuple[str, bytes]]:
    """The certificates in a stream, by the TLS handshake that opens it, as
    text, or as they are (after STARTTLS, in LDAP)."""
    found = [(".cer", der) for der in _parse_tls_certificates(stream)] + [(".pem", pem) for pem in _PEM_RE.findall(stream)]
    if not found:
        for start in _DER_RE.finditer(stream):
            der = stream[start.start() : start.start() + 4 + int.from_bytes(stream[start.start() + 2 : start.start() + 4], "big")]
            if _is_der_certificate(der):
                found.append((".cer", der))
    return found


def _openvpn_certificates(wire: _Wire, flow: Flow) -> List[bytes]:
    """The certificates that one side of an OpenVPN connection over TCP sent
    in its control channel, its own first."""
    chunks = wire.tcp.flows.get(flow, ())
    in_order = _lay_out_stream(chunks, most=wire._KEPT_OF_ENCRYPTED).data
    # Some captures have wrong sequence numbers: then in the order captured.
    for stream in (in_order, b"".join(payload for _position, payload, _packet in chunks)):
        if openvpn_tcp_control_opcodes(stream):
            messages: Dict[Optional[int], bytes] = {}
            for item in iter_openvpn_tcp_control_payloads(stream):
                if item.data:
                    messages.setdefault(item.packet_id, item.data)
            found = _parse_tls_certificates(b"".join(messages.values()))
            if found:
                return found
    return []


# --- one capture --------------------------------------------------------------------

# In a mail client's stream: TLS follows the command that asks for it.
_STARTTLS_RE = re.compile(rb"(?i)(?:STARTTLS|STLS)[ \t]*\r?\n\x16\x03")
_ENCRYPTED_NAMES = {989: "FTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 465: "SMTPS", 587: "SMTPS", 443: "HTTPS", 8443: "HTTPS"}


class _Findings:
    """What :func:`_read_files` finds in a capture."""

    def __init__(self) -> None:
        self.files: List[FileArtifact] = []
        self.device_work: List[Tuple[FileArtifact, OtFileTransfer]] = []
        self.encrypted: Counter[str] = Counter()  # connections
        self.vpn_certificates = 0
        self.errors: List[str] = []


def _read_files(wire: _Wire, certificates: bool, keep: Callable[[FileArtifact], bool]) -> _Findings:
    out = _Findings()
    out.errors += wire.errors

    def add(files: Iterable[FileArtifact]) -> bool:
        before = len(out.files)
        for item in files:
            if not keep(item):
                item.payload = None  # hashed: the bytes are not wanted
            out.files.append(item)
        return len(out.files) > before

    def attempt(what: str, read: Callable[[], Any], default: Any) -> Any:
        try:
            return read()
        except Exception as exc:  # noqa: BLE001 - one connection must not cost the others
            out.errors.append(f"{what} could not be read: {type(exc).__name__}: {exc}")
            return default

    done: Set[Flow] = set()
    for name, reader in (("FTP", _ftp_files), ("SMB", _smb_files)):
        files, flows = attempt(name, lambda reader=reader: reader(wire), ([], set()))
        add(files)
        done |= flows
    add(attempt("TFTP", lambda: _tftp_files(wire.tftp), []))
    transfers, errors = extract_ot_file_transfers(wire.tcp.flows, wire.datagrams)
    out.errors += errors
    out.device_work = [(_ot_transfer_artifact(transfer), transfer) for transfer in transfers]
    add(item for item, _transfer in out.device_work)

    seen: Set[str] = set()  # certificates
    for flow in list(wire.tcp.flows):
        if flow in done:
            continue
        back = _back(flow)
        done |= {flow, back}
        one, other = wire.head(flow), wire.head(back)
        protocol = _detect_app_protocol_from_stream(one, flow[2], flow[3], other if back in wire.tcp.flows else None)
        if other and protocol in ("UNKNOWN", *_PROTOCOL_OF_PORT.values()):
            answer = _detect_app_protocol_from_stream(other, 0, 0, one)
            protocol = answer if answer != "UNKNOWN" else protocol
        where = f"The connection {flow[0]}:{flow[2]} -> {flow[1]}:{flow[3]}"
        found = False
        if protocol == "HTTP":
            found = add(attempt(where, lambda: _http_files(wire, flow), []))
        elif protocol == "HTTP2":
            found = add(attempt(where, lambda: _http2_files(wire, flow), []))
        elif protocol in ("SMTP", "POP3", "IMAP"):
            found = add(attempt(where, lambda: _mail_attachments(wire, flow, protocol, out.errors), []))
            if _STARTTLS_RE.search(one) or _STARTTLS_RE.search(other):
                out.encrypted[f"{protocol} (STARTTLS)"] += 1
        elif protocol == "AIM":
            found = add(attempt(where, lambda: _aim_files(wire, flow), []))
        elif protocol == "UNKNOWN":
            found = add(attempt(where, lambda: _whole_streams(wire, flow), []))
        elif protocol == "OpenVPN":
            out.encrypted["OpenVPN"] += 1
            for ends in (flow, back):
                side = "client" if ends[3] < ends[2] else "server"
                for number, der in enumerate(attempt(where, lambda: _openvpn_certificates(wire, ends), [])):
                    if hashlib.sha256(der).hexdigest() not in seen:
                        seen.add(hashlib.sha256(der).hexdigest())
                        out.vpn_certificates += 1
                        packet = min(packet for _position, _payload, packet in wire.tcp.flows[ends])
                        found = add([_certificate(
                            "OpenVPN", ends, packet, ".cer", der, len(seen),
                            f"OpenVPN control-channel VPN {side} certificate" + (", its issuer's" if number else ""))])
        elif protocol == "SSH":
            out.encrypted["SSH"] += 1
        if protocol == "HTTPS/SSL" and _looks_like_tls(one or other):
            out.encrypted[next((_ENCRYPTED_NAMES[port] for port in flow[2:4] if port in _ENCRYPTED_NAMES), "TLS")] += 1
        if certificates and not found:
            for ends in (flow, back):
                laid_out = wire.stream(ends)
                for suffix, content in attempt(where, lambda: _certificates(laid_out.data), []):
                    digest = hashlib.sha256(content).hexdigest()
                    if digest not in seen:
                        seen.add(digest)
                        add([_certificate("X509", ends, laid_out.packet_at(0), suffix, content, len(seen), "X.509 certificate")])
    if wire.quic:
        out.encrypted["QUIC"] += len(wire.quic)
    if wire.room.cut:
        out.errors.append(f"HTTP bodies inflate to more than there is room for: {plural(wire.room.cut, 'body', 'bodies')} cut short "
                          "(PCAPPER_FILES_TOTAL_INFLATED_BYTES).")
    return out


def _certificate(protocol: str, flow: Flow, packet: int, suffix: str, content: bytes, number: int, note: str) -> FileArtifact:
    name = f"{'openvpn_server_cert' if protocol == 'OpenVPN' else 'x509'}_{packet}_{number}{suffix}"
    item = _plain_file(protocol, flow, packet, name, content, note, "application/pkix-cert" if suffix == ".cer" else "")
    item.file_type = "X509"
    return item


def _ot_transfer_artifact(transfer: OtFileTransfer) -> FileArtifact:
    """An OT protocol's file transfer as a file artifact. A transfer whose
    content could not be rebuilt has no payload (so no hashes) and its note
    says why."""
    payload = transfer.payload
    return FileArtifact(
        protocol=transfer.protocol, src_ip=transfer.src_ip, dst_ip=transfer.dst_ip, src_port=transfer.src_port,
        dst_port=transfer.dst_port, filename=transfer.name, size_bytes=transfer.size, packet_index=transfer.first_packet,
        note=transfer.detail, file_type=detect_file_type_bytes(payload) if payload else "UNKNOWN", payload=payload,
        to_server=transfer.to_device,
    )


# --- findings -----------------------------------------------------------------------

# Programs that are part of Windows, which intruders use and whose names they
# borrow: Windows never fetches them.
_WINDOWS_PROGRAMS = frozenset((
    "bitsadmin certutil cmd conhost cscript csrss dllhost explorer lsass msbuild mshta msiexec net net1 powershell pwsh"
    " regsvr32 rundll32 schtasks services smss spoolsv svchost taskhost taskhostw userinit wininit winlogon wmic wscript"
).split())
# Names of malware families and offensive tools with no harmless namesake;
# dual-use admin tools (psexec, procdump) are not among them.
_MALWARE_NAMES = (
    "wannacry", "wanacry", "wannacrypt", "wanacrypt", "wcry", "notpetya", "mimikatz", "mimilib", "mimidrv", "lazagne",
    "rubeus", "sharphound", "cobaltstrike", "beacon_x64", "meterpreter", "emotet", "trickbot", "ryuk", "lockbit",
    "qakbot", "qbot", "icedid", "njrat", "darkcomet", "remcos", "agenttesla",
)
# What runs when a user opens it, or a downloader does.
_SCRIPTS = frozenset(".ps1 .psm1 .vbs .vbe .jse .wsf .wsh .hta .bat .cmd .sh .py .jar .scr .sct .iqy .lnk .url .library-ms .msc .chm".split())
_WINDOWS_SCRIPTS = frozenset(("PowerShell script", "VBScript", "Batch file", "Script component"))
_SCRIPT_KINDS = {".jar": "Java archive", ".hta": "HTML application", ".iqy": "Excel web query", ".url": "Internet shortcut",
                 ".library-ms": "Windows library, which can lead to a share", ".msc": "management console file", ".chm": "compiled help file"}
_RUN_BY_NAME = SCRIPT_NAMES - {".cpl"}  # nobody hands these out in an archive but to have them opened
_MACRO_DOCUMENTS = frozenset(".docm .dotm .xlsm .xltm .xlsb .xlam .pptm .potm .ppsm .ppam".split())
_LURES = {"OLE2/Office": "legacy Office document, which may hold macros", "LNK": "Windows shortcut"}
_ARCHIVES = frozenset(("ZIP/Office", "RAR", "7Z", "CAB", "GZIP", "BZ2", "XZ", "TAR"))
# What engineering tools keep a controller's program in, and images for it.
_ENGINEERING_FILES = {
    **dict.fromkeys((".acd", ".l5k", ".l5x"), "Rockwell Logix project"),
    **dict.fromkeys((".mer", ".apa"), "Rockwell FactoryTalk View application"),
    **dict.fromkeys((".s7p", ".awl", ".scl"), "Siemens STEP 7 project"),
    **dict.fromkeys((f"{stem}{n}" for stem in (".ap", ".zap") for n in range(11, 22)), "Siemens TIA Portal project"),
    **dict.fromkeys((".stu", ".sta", ".xef", ".zef", ".xsy"), "Schneider Control Expert project"),
    **dict.fromkeys((".gxw", ".gx3"), "Mitsubishi GX Works project"),
    **dict.fromkeys((".cxp", ".cxt", ".smc2"), "Omron project"),
    ".projectarchive": "CODESYS project",
}
_FIRMWARE_EXTENSIONS = frozenset((".upd", ".dmk", ".fw", ".hex", ".s19", ".srec", ".mot"))
_FIRMWARE_NAME_RE = re.compile(r"(?i)(?:^|[^a-z])(?:firmware|fw|bootloader)(?![a-z])|firmware|fwupdate")
# Findings about files that attack: --malware weighs them.
_DISGUISED, _RECEIVED = "Executable disguised as another file type", "Executable received from a public host"
_MOVED, _SENT = "Executable moved between internal hosts", "Executable sent to a public host"
_STAGED = "Executable pulled over HTTP from an internal IP-addressed server"
_FROM_SHARE, AS_SHARE = "Program opened from a WebDAV share", "Windows as from a share"
_PACKED = "Archive with a program from a public host"
_LIKE_WINDOWS, _LIKE_MALWARE = (
    "Executable named after a Windows system program", "File named like known malware")
_ENCODED = "Executable hidden by encoding"
UNREADABLE_PROGRAM = "Unreadable download labelled as a program"
_DISGUISED_FILE = "File disguised as another type"
HIDDEN_SCRIPT = "Script received under a name that hides it"
SCRIPT_RECEIVED = "Script or macro received from a public host"
_STAGED_SCRIPT = "Script pulled over HTTP from an internal IP-addressed server"
_UPDATE = "Software update downloaded"
MALWARE_FINDINGS = frozenset((_DISGUISED, _ENCODED, UNREADABLE_PROGRAM, _RECEIVED, _MOVED, _SENT, _STAGED, _LIKE_WINDOWS,
                              _LIKE_MALWARE, _DISGUISED_FILE, HIDDEN_SCRIPT, SCRIPT_RECEIVED, _STAGED_SCRIPT, _UPDATE, _FROM_SHARE, _PACKED))
_IMAGE_EXTENSIONS = frozenset((".bin", ".img", ".rom", ".pkg", ".upg", ".zip", ".gz", ".tar", ".tgz"))
_OT_PROTOCOLS = frozenset(("DNP3", "MMS", "S7", "CIP", "BACnet"))


def from_the_internet(item: FileArtifact) -> bool:
    """Whether a public host sent the file: into a private network, or as the
    server that was asked for it. A proxy that fetched it, or a service where
    anybody puts files, stands for the internet whatever its address."""
    if item.to_server is False and (item.proxied or anybodys_site(item.hostname or "")) and not is_public_ip(str(item.src_ip or "")):
        return True
    if not is_public_ip(str(item.src_ip or "")):
        return False
    if not is_public_ip(str(item.dst_ip or "")):
        return True
    return not item.to_server if item.to_server is not None else (item.src_port or 0) < (item.dst_port or 0)


def to_the_internet(item: FileArtifact) -> bool:
    return is_public_ip(item.dst_ip) or bool(item.to_server and item.proxied)


def judge_program(item: FileArtifact) -> Tuple[str, str]:
    """How bad it is that a program crossed the wire, by one scale for every
    report, and what hides it: its encoding, or what it passes for ("" when
    nothing does)."""
    how = item.encoding or disguise(item.filename, item.file_type, item.content_type or "")
    outside = from_the_internet(item)
    if not how and is_software_update_host(str(item.hostname or "")):
        return "info", ""
    return ("warning", "high", "critical")[bool(how) + outside], how or ""


def _known_malware_name(name: str) -> Optional[str]:
    plain = re.sub(r"[^a-z0-9_]", "", str(name or "").lower())
    return next((token for token in _MALWARE_NAMES if token in plain), None)


def _is_ip_literal(value: Optional[str]) -> bool:
    try:
        ipaddress.ip_address(str(value or "").strip().strip("[]"))
        return True
    except ValueError:
        return False


def _file_text(item: FileArtifact, remark: str) -> str:
    """A file as a finding names it: what it is and how it went."""
    service = anybodys_site(item.hostname or "")
    about = [remark, item.protocol, (item.hostname or "") + (f", a free name of {service}" if service else ""),
             f"fetched by {item.fetched_by}" if item.fetched_by else "", "through a proxy" if item.proxied else "", "part of it" if is_partial_artifact(item) else ""]
    return f"{item.filename} ({', '.join(part for part in about if part)})"


def _file_proof(item: FileArtifact) -> str:
    """What a file can be looked up by; the hash of a part is none of that."""
    digest = f"{hash_text(item)}, " if item.sha256 and not is_partial_artifact(item) else ""
    return f"{item.filename}: {digest}packet {item.packet_index:,}"


def hash_text(item: FileArtifact) -> str:
    """The file's hash, and that of the program it hides."""
    return f"sha256 {item.sha256}" + (f", decoded sha256 {item.decoded_sha256}" if item.decoded_sha256 else "")


def _program_problem(item: FileArtifact) -> Tuple[str, str, str, str]:
    """(severity, title, technique, remark, check) of a program."""
    severity, how = judge_program(item)
    flaw = f", {item.flaw}" if item.flaw else ""
    kind = f"{item.file_type} program{flaw}"
    if item.encoding:
        return severity, _ENCODED, "T1027.013", f"EXE/DLL program, {how}"
    if how:
        return severity, _DISGUISED, "T1036.008", f"{item.file_type} program under {how}{flaw}"
    if severity == "info":
        return severity, _UPDATE, "", kind
    if item.filename.lower().rsplit(".", 1)[0] in _WINDOWS_PROGRAMS:
        return severity, _LIKE_WINDOWS, "T1036.005", kind
    if item.fetched_by == AS_SHARE:
        return severity, _FROM_SHARE, "T1105" if from_the_internet(item) else "T1570", kind
    if from_the_internet(item):
        return severity, _RECEIVED, "T1105", kind
    if to_the_internet(item):
        return severity, _SENT, "", kind
    return severity, _STAGED if _staged(item) else _MOVED, "T1570", kind


def _staged(item: FileArtifact) -> bool:
    """Whether an internal web server handed a program or a script for Windows
    out by its address: software is distributed by name, over SMB or by a
    tool, so that is how attackers stage theirs."""
    return (
        item.file_type in EXECUTABLE_FILE_TYPES | _WINDOWS_SCRIPTS and item.protocol == "HTTP" and not item.to_server
        and not is_public_ip(item.src_ip) and not is_public_ip(item.dst_ip)
        and (not item.hostname or _is_ip_literal(item.hostname))
    )


def _file_problems(artifacts: List[FileArtifact]) -> Iterator[Tuple[FileArtifact, Tuple[str, str, str, str]]]:
    """Each file with what speaks against it, once: the gravest reason first."""
    for item in artifacts:
        kind, note = item.file_type, str(item.note or "")
        if "not the requested file" in note or kind == "X509":
            continue
        ext = extension(item.filename)
        program = kind in EXECUTABLE_FILE_TYPES
        # A report about a malware family has its name too: only what can
        # hold the tool itself counts.
        armed = program or ext in _SCRIPTS or kind in _ARCHIVES | SCRIPT_FILE_TYPES | {"BINARY", "UNKNOWN", ""}
        malware = _known_malware_name(item.filename) if armed else None
        if malware and not (program and judge_program(item)[1]):
            yield item, ("high", _LIKE_MALWARE, "T1105" if from_the_internet(item) else "" if to_the_internet(item) else "T1570", malware)
        elif program:
            yield item, _program_problem(item)
        elif store := _credential_store(item):
            yield item, ("high", "Windows credential store transferred", "T1003", store)
        elif kind == "Memory dump":
            yield item, ("warning", "Process memory dump transferred", "", "it may hold secrets of the program")
        elif (kind == "BINARY" and "Partial Content" not in note and _PROGRAM_LABEL_RE.search(item.content_type or "")
              and from_the_internet(item)):
            yield item, ("warning", UNREADABLE_PROGRAM, "T1027.013", f"{item.content_type} label on data of no known type")
        elif from_the_internet(item) and (hiding := _hiding(item, ext)):
            yield item, ("high", HIDDEN_SCRIPT, "T1036.008", f"{kind} under {hiding}")
        elif kind == "ZIP/Office" and from_the_internet(item) and _brings_a_program(item):
            hiding = disguise(item.filename, kind)
            grave = hiding or anybodys_site(item.hostname or "") or item.runs.endswith(IN_TRUTH) or _name_inside(item) in _RUN_BY_NAME and AMONG not in item.runs
            yield item, ("high" if grave else "warning", _PACKED, "T1105", f"ZIP archive with {item.runs}" + (f", under {hiding}" if hiding else ""))
        elif disguise(item.filename, kind) and from_the_internet(item):
            yield item, ("warning", _DISGUISED_FILE, "T1036.008",
                         f"{kind} under {disguise(item.filename, kind)}")
        elif from_the_internet(item) and (
                kind in _LURES or kind in SCRIPT_FILE_TYPES or item.runs == "a macro" or kind == "ZIP/Office" and ext in _MACRO_DOCUMENTS
                or (ext in _SCRIPTS or ext == ".js" and item.attached) and kind in NO_SIGNATURE | {"ZIP/Office", "HTML"}):
            what = "Office document with macros" if item.runs == "a macro" else _LURES.get(kind) or (kind if kind in SCRIPT_FILE_TYPES else _SCRIPT_KINDS.get(ext)) or (
                "Office document with macros" if ext in _MACRO_DOCUMENTS else f"{ext} script")
            grave = anybodys_site(item.hostname or "") or item.fetched_by == AS_SHARE
            yield item, ("high" if grave else "warning", SCRIPT_RECEIVED, "T1105", what)
        elif _staged(item):
            yield item, ("warning", _STAGED_SCRIPT, "T1570", kind)
        elif item.protocol not in _OT_PROTOCOLS and (what := _engineering_file(item, ext)):
            leaves = to_the_internet(item) and not is_public_ip(item.src_ip)
            yield item, ("high" if leaves else "warning", "PLC project or firmware file transferred", "T0882" if leaves else "",
                         what)


def _name_inside(item: FileArtifact) -> str:
    """The extension of what an archive holds that can run."""
    return extension(item.runs.partition(AMONG)[0].partition(" (")[0])


def _brings_a_program(item: FileArtifact) -> bool:
    """Whether an archive holds a program, or as one of a few files a script:
    the software of websites comes in archives with many."""
    if item.runs in ("", "a macro") or is_software_update_host(item.hostname or ""):
        return False
    return AMONG not in item.runs or _name_inside(item) in PROGRAM_NAMES


def _hiding(item: FileArtifact, ext: str) -> str:
    """The name of a script for Windows that does not say what it is; an
    installer's does (install.ps1)."""
    if item.file_type not in _WINDOWS_SCRIPTS or ext in _SCRIPTS:
        return ""
    return disguise(item.filename, item.file_type) or (f"a {ext} name" if ext else "a name without an extension")


def _credential_store(item: FileArtifact) -> str:
    """Where Windows keeps password hashes. Tools that copy them (secretsdump)
    give the copies random names; a user's own hive roams with the profile."""
    stem = item.filename.lower().rsplit(".", 1)[0]
    if item.file_type == "Registry hive" and not stem.startswith(("ntuser", "usrclass")):
        return "registry hive"
    if item.file_type == "ESE database" and "ntds" in stem:
        return "Active Directory database"
    return "memory of LSASS" if item.file_type == "Memory dump" and "lsass" in stem else ""


def _engineering_file(item: FileArtifact, ext: str) -> str:
    """What a file is to a controller, by its name and as far as its bytes
    and its label do not say otherwise."""
    if item.file_type not in NO_SIGNATURE | {"ZIP/Office", "GZIP", "TAR", "OLE2/Office", "7Z"}:
        return ""
    if "html" in str(item.content_type or "").lower():
        return ""
    # On the Internet the short extensions stand for other things too.
    if (ext in _IMAGE_EXTENSIONS or ext in _FIRMWARE_EXTENSIONS) and _FIRMWARE_NAME_RE.search(item.filename) or (
            ext in _FIRMWARE_EXTENSIONS and not is_public_ip(item.src_ip) and not item.proxied):
        return "firmware image"
    return _ENGINEERING_FILES.get(ext, "")


def _device_problem(transfer: OtFileTransfer) -> Tuple[str, str, str]:
    """(severity, title, technique) of what an OT protocol did with the files
    and programs of a device. One that was refused weighs a level less."""
    operation, attack = transfer.operation, ""
    if transfer.protocol == "S7" and transfer.name.endswith(".mc7"):
        severity, done, tried = (
            ("high", "PLC program downloaded to a controller", "PLC program download refused by the controller")
            if transfer.to_device else
            ("warning", "PLC program uploaded from a controller", "PLC program upload refused by the controller"))
        attack = "T0843" if transfer.to_device else "T0845"
    elif "directory" in operation:
        severity, done, tried = "low", "File directory of an OT device listed", "File directory refused by an OT device"
    elif "delete" in operation:
        severity, done, tried = "high", "File deleted on an OT device", "File deletion refused by an OT device"
        attack = "T0809"
    elif "rename" in operation:
        severity, done, tried = "warning", "File renamed on an OT device", "File rename refused by an OT device"
        attack = "T0849"
    elif transfer.to_device:
        severity, done, tried, attack = "high", "File written to an OT device", "File write refused by an OT device", "T0867"
        if "(its firmware)" in transfer.detail:
            done, tried, attack = "Firmware written to a controller", "Firmware write refused by the controller", "T1693.001"
    else:
        severity, done, tried, attack = "warning", "File read from an OT device", "File read refused by an OT device", "T0893"
    if transfer.refused:
        return {"high": "warning", "warning": "low"}.get(severity, "info"), tried, ""
    return severity, done, attack


_MOST_EVIDENCE = 200


def _on_admin_share(note: str) -> bool:
    """Whether a file's note, "SMB2 write \\\\server\\ADMIN$\\a.exe", names an
    administrative share."""
    path = note[note.find("\\\\") + 2:].split("\\") if "\\\\" in note else []
    return len(path) > 2 and is_disk_admin_share(path[1])


def _judge(found: _Findings, artifacts: List[FileArtifact]) -> List[Dict[str, Any]]:
    """The findings, one for each reason and pair of hosts."""
    # (what is wrong, protocol, hosts): the files' texts and proofs
    groups: Dict[tuple, List[Tuple[str, str]]] = defaultdict(list)
    first: Dict[tuple, FileArtifact] = {}
    for item, (severity, title, attack, remark) in _file_problems(artifacts):
        # The SMB analysis raises a program written to an administrative share.
        told = title == _MOVED and item.to_server and item.filename.lower().endswith(PROGRAM_EXTS) and _on_admin_share(str(item.note or ""))
        key = (severity, title, attack, item.protocol, item.src_ip, item.dst_ip, "SMB" if told else "")
        groups[key].append((_file_text(item, remark), _file_proof(item)))
        first.setdefault(key, item)
    for item, transfer in found.device_work:
        key = (*_device_problem(transfer), item.protocol, item.src_ip, item.dst_ip, "")
        groups[key].append((transfer.detail, _file_proof(item) if item.sha256 else ""))
        first.setdefault(key, item)
    detections: List[Dict[str, Any]] = []
    for key, files in groups.items():
        severity, title, attack, protocol, src, dst, told = key
        texts = list(dict.fromkeys(text for text, _proof in files))
        proofs = [proof for proof in dict.fromkeys(proof for _text, proof in files) if proof]
        detections.append({
            "severity": severity,
            "summary": title,
            "details": "; ".join(texts[:3]) + (f"; +{len(texts) - 3} more" if len(texts) > 3 else ""),
            "source": "Files",
            "protocol": protocol,
            "src": src,
            "dst": dst,
            "packet": first[key].packet_index,
            **({"ts": first[key].ts} if first[key].ts is not None else {}),
            **({"attack": attack} if attack else {}),
            **({"evidence": proofs[:_MOST_EVIDENCE]} if proofs else {}),
            **({"proxy": dst if first[key].to_server else src} if first[key].proxied else {}),  # which only passed it on
            **({"from": told} if told else {}),  # --threats and --malware have it from there
        })
    if found.vpn_certificates:
        detections.append({
            "severity": "info",
            "summary": "OpenVPN control-channel certificate observed",
            "details": f"{plural(found.vpn_certificates, 'certificate')} inside OpenVPN control-channel TLS",
            "source": "Files",
        })
    if found.encrypted:
        detections.append({
            "severity": "info",
            "summary": "Encrypted channels hide the files they carry",
            "details": ", ".join(plural(count, f"{name} connection") for name, count in found.encrypted.most_common()),
            "source": "Files",
        })
    return detections


# --- filters ------------------------------------------------------------------------

# What -exe calls active content besides programs.
_ACTIVE_EXTENSIONS = frozenset((
    ".exe .dll .sys .scr .cpl .ocx .com .msi .elf .so .out .bin .ps1 .psm1 .bat .cmd .js .jse .vbs .vbe .wsf .wsh .hta"
    " .jar .php .asp .aspx .jsp .jspx .swf .sh .py .pl .rb .lnk"
).split())
_ACTIVE_CONTENT = ("x-dosexec", "x-msdownload", "x-msdos-program", "x-elf", "java-archive", "x-sh", "powershell", "javascript",
                   "ecmascript", "shockwave-flash")


def _is_active(item: FileArtifact) -> bool:
    """A program, a script, or a page's active content."""
    active = EXECUTABLE_FILE_TYPES | SCRIPT_FILE_TYPES | {"Java class", "Flash", "LNK"}
    if item.file_type in active or extension(item.filename) in _ACTIVE_EXTENSIONS:
        return True
    label = str(item.content_type or "").lower()
    return any(token in label for token in _ACTIVE_CONTENT) or bool(item.payload and item.payload.startswith(b"#!"))


def _matcher(
    filter_ip: Optional[str], hostname: Optional[str], port: Optional[int], search: Optional[str], executable_only: bool
) -> Callable[[FileArtifact], bool]:
    host_token, search_token = str(hostname or "").strip().lower(), str(search or "").strip().lower()

    def matches(item: FileArtifact) -> bool:
        if executable_only and not _is_active(item):
            return False
        if filter_ip and filter_ip not in (item.src_ip, item.dst_ip):
            return False
        if port and port not in (item.src_port, item.dst_port):
            return False
        ends = (item.hostname, item.filename, item.src_ip, item.dst_ip, item.note)
        if host_token and host_token not in " ".join(str(value or "") for value in ends).lower():
            return False
        rest = (item.protocol, item.src_port, item.dst_port, item.file_type, item.content_type, item.sha256, item.md5)
        return search_token in " ".join(str(value or "") for value in ends + rest).lower()

    return matches


def _hash_row(item: FileArtifact) -> Dict[str, str]:
    return {
        "filename": item.filename, "protocol": item.protocol, "src_ip": item.src_ip, "dst_ip": item.dst_ip,
        "packet_index": str(item.packet_index), "sha256": item.sha256 or "", "md5": item.md5 or "",
        "imphash": _compute_imphash(item.payload or b"") or "-",
    }


def _compute_imphash(payload: bytes) -> Optional[str]:
    if payload[:2] != b"MZ" or pefile is None:
        return None
    try:
        pe = pefile.PE(data=payload, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
            ]
        )
        value = pe.get_imphash()
        try:
            pe.close()
        except Exception:
            pass
        if value:
            return str(value).lower()
    except Exception:
        return None
    return None


def _extract(files: List[FileArtifact], folder: Path, errors: List[str]) -> List[Path]:
    restrict_dir_permissions(folder)
    written = []
    for item in files:
        target = _safe_output_path(folder, item.filename)
        if target is None:
            continue
        try:
            safe_write_bytes(target, item.payload or b"")
            written.append(target)
        except Exception as exc:  # noqa: BLE001 - the others are still written
            errors.append(f"Could not write {target.name}: {type(exc).__name__}: {exc}")
    return written


@fan_out
@memoize_analysis
def analyze_files(
    path: Path,
    extract_name: Optional[str] = None,
    output_dir: Optional[Path] = None,
    view_name: Optional[str] = None,
    view_raw: bool = False,
    show_status: bool = True,
    include_x509: bool = False,
    filter_ip: Optional[str] = None,
    hostname_query: Optional[str] = None,
    port_filter: Optional[int] = None,
    search_query: Optional[str] = None,
    executable_only: bool = False,
    hash_name: Optional[str] = None,
    packets: Optional[List[Any]] = None,
    meta: PcapMeta | None = None,
) -> FileTransferSummary:
    wire = _Wire()
    try:
        for position, pkt in enumerate(
            iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), start=1
        ):
            segment = transport_of(pkt)
            if segment is not None and (not filter_ip or filter_ip in segment[1:3]):
                wire.add(segment, frame_number(pkt, position), time_of(pkt))
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        wire.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")

    # The bytes of a file are kept only for who asked for them.
    wanted = {name: str(name).strip().lower() for name in (extract_name, view_name, hash_name) if name}

    def named(item: FileArtifact, name: Optional[str]) -> bool:
        return bool(name) and bool(item.payload) and wanted[name] in item.filename.lower()  # type: ignore[index]

    def keep(item: FileArtifact) -> bool:
        return (any(named(item, name) for name in wanted) or bool(_HTTP_RANGE_RE.search(str(item.note or "")))
                or executable_only and (item.payload or b"").startswith(b"#!"))

    found = _read_files(wire, include_x509, keep)
    errors = found.errors
    matches = _matcher(filter_ip, hostname_query, port_filter, search_query, executable_only)
    listed = _reassemble_http_ranges(found.files) + _nfs_files(path, packets, meta, errors)
    artifacts = sorted((item for item in listed if matches(item)), key=lambda item: item.packet_index)
    for item in [*artifacts, *(item for item, _transfer in found.device_work)]:
        item.ts = wire.time_of(item.packet_index)

    summary = FileTransferSummary(path=path, artifacts=artifacts, errors=errors)
    if extract_name and any(named(item, extract_name) for item in artifacts):
        folder = output_dir or Path.cwd() / "files"
        summary.extracted = _extract([item for item in artifacts if named(item, extract_name)], folder, errors)
    if view_name:
        summary.views = [
            {"filename": item.filename, "payload": item.payload, "size": len(item.payload or b""), "raw": view_raw}
            for item in artifacts if named(item, view_name)
        ]
    if hash_name:
        rows = [_hash_row(item) for item in artifacts if named(item, hash_name)]
        summary.hashes = list({tuple(row.values()): row for row in reversed(rows)}.values())[::-1]
    for option, name in (("-extract", extract_name), ("-view", view_name), ("-hash", hash_name)):
        if name and not any(named(item, name) for item in artifacts):
            errors.append(f"{_NO_MATCH} {option} {name}")
    if not wanted:
        for item in artifacts:
            item.payload = None
    found.device_work = [(item, transfer) for item, transfer in found.device_work if matches(item)]
    summary.detections = _judge(found, artifacts)
    return summary
