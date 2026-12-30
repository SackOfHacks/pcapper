from __future__ import annotations

import base64
import copy
import functools
import inspect
import io
import ipaddress
import math
import os
import re
import stat
import threading
import zlib
from collections import Counter, OrderedDict
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path, PurePath
from typing import Any, Iterable, NamedTuple, Optional, Union
from urllib.parse import parse_qsl

try:
    from scapy.layers.inet import IP  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore

try:
    from scapy.layers.inet6 import IPv6  # type: ignore
except Exception:  # pragma: no cover
    IPv6 = None  # type: ignore

try:
    from scapy.layers.l2 import ARP, Ether  # type: ignore
except Exception:  # pragma: no cover
    ARP = None  # type: ignore
    Ether = None  # type: ignore

try:
    from scapy.layers.inet import TCP, UDP  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    TCP = UDP = Raw = None  # type: ignore

from . import progress as _progress
from .capture_parts import real_path
from .coloring import ANSI_BLACK, BACKGROUNDS, PALETTE
from .file_types import detect_file_type_bytes
from .lite import UNSUPPORTED as _LITE_UNSUPPORTED
from .lite import LitePacket as _LitePacket
from .lite import frame_bytes
from .tunnels import frame_in

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

# Classic pcap magic numbers, both byte orders: microsecond, nanosecond and the
# Kuznetzov "modified pcap" variant (patched tcpdump on old Red Hat systems; the
# same 24-byte global header, but 24-byte record headers carrying ifindex,
# protocol and packet type). Anything else is not a capture this tool can read.
PCAP_MAGIC: dict[int, str] = {
    0xA1B2C3D4: ">",
    0xD4C3B2A1: "<",
    0xA1B23C4D: ">",
    0x4D3CB2A1: "<",
    0xA1B2CD34: ">",
    0x34CDB2A1: "<",
}

# The modified-pcap magic as it appears on disk, mapped to its byte order.
# Kept separate because only these need the extended record-header reader.
PCAP_MODIFIED_MAGIC_BYTES: dict[bytes, str] = {
    b"\xa1\xb2\xcd\x34": ">",
    b"\x34\xcd\xb2\xa1": "<",
}


def env_int(name: str, default: int, *, minimum: int | None = None) -> int:
    """Read an integer tuning knob from the environment.

    A malformed value falls back to the default instead of raising at import
    time — several modules read their limits at module load, so a stray
    ``PCAPPER_*=abc`` in a shell profile must not make ``import pcapper`` fail.
    """
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if minimum is not None and value < minimum:
        return minimum
    return value


_DECODE_CACHE: "OrderedDict[tuple[bytes, str, bool], str]" = OrderedDict()
_DECODE_CACHE_MAX_ITEMS = 2048
_DECODE_CACHE_MAX_BYTES = 4096
_MAX_COUNTER_KEYS = env_int("PCAPPER_MAX_COUNTER_KEYS", 100_000, minimum=1)  # so that a count by port has room for all
_MAX_SET_ITEMS = env_int("PCAPPER_MAX_SET_ITEMS", 50000, minimum=1)
_REDACT_OUTPUT = os.environ.get("PCAPPER_REDACT", "").strip().lower() in {
    "1", "true", "yes", "on",
}


def find_program(name: str) -> str | None:
    """The full path of a program in one of the PATH's folders. Never one of
    the current folder, where Windows looks first (``shutil.which`` and scapy,
    too): that is often a folder of evidence, whose files an attacker named."""
    windows = os.name == "nt"
    endings = [ending for ending in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if ending] if windows else [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):
            continue
        for ending in endings:
            found = os.path.join(folder, name + ending)
            if os.path.isfile(found) and os.access(found, os.X_OK):
                return found
    return None


def set_output_redaction(enabled: bool) -> None:
    """Toggle display/export redaction for the current process."""
    global _REDACT_OUTPUT
    _REDACT_OUTPUT = bool(enabled)


def output_redaction_enabled() -> bool:
    return _REDACT_OUTPUT


_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # key=value, key: value, and JSON "key": "value"
    re.compile(
        r"(?i)\b(password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|session(?:id)?|authorization)\b"
        r"([\"']?\s*[:=]\s*[\"']?)([^\s,;&\"']{1,})"
    ),
    re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}\.[A-Za-z0-9._-]{8,}\b"),
    # A key without its end is one as well.
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL),
)


_QUOTED_SECRET = re.compile(r"(?i)\b(password|passwd|pwd|secret|pin)(\s+)('[^']*'|\"[^\"]*\")")
_PASS_COMMAND = re.compile(r"\b(PASS)\s+(?!\[REDACTED\])(\S+)")


def redact_sensitive_text(value: object) -> str:
    """Best-effort redaction for terminal/export modes that should hide secrets."""
    text = str(value or "")
    if not text:
        return text

    def _kv_repl(match: re.Match[str]) -> str:
        return f"{match.group(1)}{match.group(2)}[REDACTED]"

    # Bearer/Basic first: the key=value rule would otherwise consume the word
    # "Basic" after "Authorization:" and leave the token itself in place.
    text = _SECRET_PATTERNS[1].sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = _SECRET_PATTERNS[0].sub(_kv_repl, text)
    # Analyzer evidence: password 'x' / password "x" (OT credential findings)
    text = _QUOTED_SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}'[REDACTED]'", text)
    # FTP/POP3 command form: PASS secret
    text = _PASS_COMMAND.sub(lambda m: f"{m.group(1)} [REDACTED]", text)
    text = _SECRET_PATTERNS[2].sub("[REDACTED_JWT]", text)
    text = _SECRET_PATTERNS[3].sub("[REDACTED_PRIVATE_KEY]", text)
    return text


_SGR = re.compile(r"\x1b\[[0-9;]*m")
# Characters that nobody sees but that change what is seen: marks that turn the
# direction of the text ("invoice_" + U+202E + "fdp.exe" looks like
# "invoice_exe.pdf"), separators of lines, characters without a width. Joiners
# (U+200C, U+200D) belong to Persian and to many an emoji.
UNSEEN = "\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\U000e0000-\U000e007f"
_UNSAFE_CONTROL = re.compile(rf"[\x00-\x08\x0b-\x1f\x7f-\x9f{UNSEEN}]")


def _escaped(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}"


def _escape_controls(text: str) -> str:
    return _UNSAFE_CONTROL.sub(_escaped, text)


def _own_colour(text: str, match: re.Match[str]) -> bool:
    """Whether an SGR sequence in a rendered report is one pcapper wrote."""
    sequence = match.group()
    if sequence == ANSI_BLACK:
        # Black is the text colour of the yellow badge and nothing else; on its
        # own it would hide what follows on a dark terminal.
        return text.endswith(BACKGROUNDS, 0, match.start())
    return sequence in PALETTE


def terminal_safe(text: str) -> str:
    """Neutralise terminal control sequences in a rendered report.

    Pcapper's own colours (``coloring.PALETTE``) are kept; every other control
    byte - an SGR sequence pcapper does not write (conceal, reverse video,
    blink, 256-colour and 24-bit colours), OSC title/hyperlink sequences,
    cursor movement, screen clears, BEL, lone ESC - is shown escaped. Applied
    to every rendered section, so a renderer that forgets ``display_safe`` on
    packet text (a variable name, a GOOSE dataset, a file name) cannot drive
    the terminal, and can colour text only the way pcapper itself does.
    """
    if not text:
        return text
    parts = []
    last = 0
    for match in _SGR.finditer(text):
        if not _own_colour(text, match):
            continue  # escaped with the text around it
        parts.append(_escape_controls(text[last:match.start()]))
        parts.append(match.group())
        last = match.end()
    parts.append(_escape_controls(text[last:]))
    return "".join(parts)


def display_safe(value: object, *, preserve_newlines: bool = True) -> str:
    """Escape terminal control bytes from capture-derived text.

    This is display safety, not forensic redaction: exports and hashes can still
    preserve original bytes, but terminal output must not honor ESC/OSC/control
    sequences supplied by a packet or filename.
    """
    text = _escape_controls(str(value or ""))
    return text if preserve_newlines else text.replace("\n", "\\x0a")


def egress_mode() -> str:
    raw = os.environ.get("PCAPPER_NETWORK", "enrichment").strip().lower()
    if raw in {"off", "none", "disabled"}:
        return "off"
    if raw in {"offline", "local"}:
        return "offline"
    return "enrichment"


def network_egress_allowed() -> bool:
    return egress_mode() == "enrichment"


def vt_api_key() -> str | None:
    """The VirusTotal API key: ``VT_API_KEY``, or ``PCAPPER_VT_KEY`` (the name
    the --ips reputation lookup read while every other lookup read the first)."""
    for name in ("VT_API_KEY", "PCAPPER_VT_KEY"):
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return None


def allow_plaintext_egress() -> bool:
    return os.environ.get("PCAPPER_ALLOW_PLAINTEXT_EGRESS", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def text_of(data: bytes) -> str:
    """Text whose encoding nobody names (a login, a file name, a comment):
    UTF-8 where the bytes are, else Latin-1, so that nothing gets lost."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def lines_of(text: str) -> list[str]:
    """The lines of a message. splitlines() ends them at ten more characters,
    byte 0x85 of a Latin-1 text among them: in the value of a header, what
    follows became a header that nobody sent."""
    lines = text.replace("\r\n", "\n").split("\n")
    return lines if lines[-1] else lines[:-1]


def form_fields(text: str, *, blank: bool = False, most: int = 500) -> list[tuple[str, str]]:
    """The first fields of a form or a query, each decoded for itself, from
    text that was read as Latin-1."""
    text = "&".join(text.split("&", most)[:most])
    return [(_from_latin(name), _from_latin(value)) for name, value in parse_qsl(text, keep_blank_values=blank, encoding="latin-1")]


def _from_latin(text: str) -> str:
    try:
        return text if text.isascii() else text_of(text.encode("latin-1"))
    except UnicodeEncodeError:  # was decoded before
        return text


def decode_payload(
    payload: bytes | None,
    *,
    encoding: str = "latin-1",
    lower: bool = False,
    limit: int | None = None,
    cache: bool = True,
) -> str:
    if not payload:
        return ""
    if isinstance(payload, bytearray):
        payload = bytes(payload)
    view = payload[:limit] if limit else payload
    use_cache = cache and len(view) <= _DECODE_CACHE_MAX_BYTES
    key = (view, encoding, lower)
    if use_cache:
        cached = _DECODE_CACHE.get(key)
        if cached is not None:
            try:
                _DECODE_CACHE.move_to_end(key)
            except KeyError:  # evicted by another thread (shared analysis pass)
                pass
            return cached
    try:
        text = view.decode(encoding, errors="ignore")
    except Exception:
        text = ""
    if lower:
        text = text.lower()
    if use_cache:
        _DECODE_CACHE[key] = text
        if len(_DECODE_CACHE) > _DECODE_CACHE_MAX_ITEMS:
            try:
                _DECODE_CACHE.popitem(last=False)
            except KeyError:
                pass
    return text


def record_error(errors: list[str] | None, context: str, exc: Exception) -> None:
    if errors is None:
        return
    errors.append(f"{context}: {type(exc).__name__}: {exc}")


def safe_read_text(
    path: Path,
    *,
    encoding: str = "utf-8",
    errors: str = "ignore",
    error_list: list[str] | None = None,
    context: str = "read_text",
) -> str:
    try:
        return path.read_text(encoding=encoding, errors=errors)
    except Exception as exc:
        record_error(error_list, context, exc)
        return ""


def restrict_permissions(path: Path) -> None:
    """Restrict a written artifact to owner-only access (0600, 0700 for a dir).

    pcapper deliberately does not redact recovered secrets (see
    reporting._redact_secret), so its outputs routinely contain cleartext
    credentials, session tokens and malware samples. Under a default umask
    those land world-readable, exposing them to every other local account on a
    shared analysis host.

    Best effort by design: POSIX mode bits are largely a no-op on Windows, and
    failing to tighten permissions must never abort an analysis run.
    """
    try:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            return
        mode = 0o700 if stat.S_ISDIR(st.st_mode) else 0o600
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            return
        try:
            os.chmod(path, mode, follow_symlinks=False)
        except (TypeError, NotImplementedError):
            # glibc before 2.32 and musl cannot chmod without following links
            # (a symlink was ruled out above); swallowed, that left every output
            # directory there at the umask's mode.
            path.chmod(mode)
    except Exception:
        pass


def restrict_dir_permissions(path: Path) -> None:
    """``mkdir(parents=True, exist_ok=True)`` plus an owner-only chmod.

    Only a directory this call actually creates is tightened; one the analyst
    already had keeps the mode they gave it, so pointing an output flag at an
    existing shared directory does not silently re-permission it. mkdir errors
    propagate exactly as a bare ``mkdir`` would — only the chmod is best effort.
    """
    created = not path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if created:
        restrict_permissions(path)


def open_private(
    path: Path,
    mode: str = "w",
    *,
    encoding: str | None = "utf-8",
    errors: str | None = None,
    newline: str | None = None,
):
    """Open an output file that is owner-only from the moment it exists.

    ``Path.write_text()`` followed by ``chmod`` leaves a window in which the
    file sits at the umask default — world-readable on most hosts — while it
    is being filled with recovered credentials or a carved sample. Creating
    it through ``os.open`` with mode ``0o600`` closes that window; the chmod
    afterwards still covers a pre-existing file, whose mode ``O_CREAT`` does
    not touch. Modes: ``w``, ``wb``, ``a``, ``ab``. Best effort on Windows,
    where POSIX mode bits are mostly ignored.
    """
    if mode not in {"w", "wb", "a", "ab"}:
        raise ValueError(f"open_private: unsupported mode {mode!r}")
    path = Path(path)
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode):
            raise OSError(f"refusing to write through symlink: {path}")
        if not stat.S_ISREG(existing.st_mode):
            raise OSError(f"refusing to write non-regular file: {path}")
        if getattr(existing, "st_nlink", 1) > 1:
            raise OSError(f"refusing to write hard-linked file: {path}")

    flags = os.O_WRONLY | os.O_CREAT
    flags |= os.O_APPEND if mode.startswith("a") else os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    if "b" in mode:
        flags |= getattr(os, "O_BINARY", 0)
        encoding = None
        errors = None
        newline = None
    fd = os.open(str(path), flags, 0o600)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise OSError(f"refusing to write non-regular file: {path}")
        try:
            os.fchmod(fd, 0o600)
        except Exception:
            pass
    except Exception:
        os.close(fd)
        raise
    try:
        handle = os.fdopen(fd, mode, encoding=encoding, errors=errors, newline=newline)
    except Exception:
        os.close(fd)
        raise
    restrict_permissions(path)
    return handle


def safe_write_text(
    path: Path,
    text: str,
    *,
    encoding: str = "utf-8",
    errors_list: list[str] | None = None,
    context: str = "write_text",
) -> None:
    try:
        with open_private(path, "w", encoding=encoding) as handle:
            handle.write(text)
    except Exception as exc:
        record_error(errors_list, context, exc)
        if errors_list is None:
            raise IOError(f"{context}: {type(exc).__name__}: {exc}") from exc


def safe_write_bytes(path: Path, data: bytes) -> None:
    """Write a recovered artifact owner-only; errors propagate to the caller."""
    with open_private(path, "wb") as handle:
        handle.write(data)


# Windows reports 0777 for every directory and executable, whatever the ACL
# says: warnings read from it called C:\\Program Files world-writable.
_HAVE_MODE_BITS = os.name == "posix"


def output_path_warnings(path: Path) -> list[str]:
    """Security notes for output locations that may leak names or allow races."""
    warnings: list[str] = []
    if not _HAVE_MODE_BITS:
        return warnings
    try:
        path_obj = Path(path)
        check = path_obj if path_obj.exists() else path_obj.parent
        st = check.stat()
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISDIR(st.st_mode) and mode & 0o077:
            warnings.append(
                f"Output directory is shared ({check}, mode {mode:04o}); "
                "file contents are owner-only, but names and creation times may be visible."
            )
        parent = check.parent
        if parent and parent.exists():
            pstat = parent.stat()
            pmode = stat.S_IMODE(pstat.st_mode)
            if stat.S_ISDIR(pstat.st_mode) and pmode & 0o002 and not pmode & 0o1000:
                warnings.append(
                    f"Parent directory is world-writable without sticky bit ({parent}, mode {pmode:04o})."
                )
    except Exception:
        pass
    return warnings


def executable_path_warnings(path: Path) -> list[str]:
    warnings: list[str] = []
    try:
        p = Path(path)
        if not p.is_absolute():
            warnings.append(f"Executable path is not absolute: {p}")
        if not _HAVE_MODE_BITS:
            return warnings
        for candidate in (p, p.parent):
            try:
                st = candidate.stat()
            except Exception:
                continue
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o022:
                warnings.append(
                    f"Executable trust boundary is writable by group/others: {candidate} mode {mode:04o}"
                )
    except Exception:
        pass
    return warnings


def counter_inc(
    counter: dict[object, int], key: object, inc: int = 1, max_keys: int | None = None
) -> None:
    limit = _MAX_COUNTER_KEYS if max_keys is None else max_keys
    if key in counter or len(counter) < limit:
        counter[key] = int(counter.get(key, 0)) + inc
    else:
        counter["others"] = int(counter.get("others", 0)) + inc


def limit_note(limit: int, what: str, variable: str, rest: str = "only the first are listed") -> str:
    """What a report says under "Errors" when it reached a limit."""
    return f"More than {limit:,} {what}: {rest} ({variable})."


def set_add_cap(
    target: set[object], value: object, *, max_size: int | None = None
) -> None:
    limit = _MAX_SET_ITEMS if max_size is None else max_size
    if len(target) >= limit:
        return
    target.add(value)


GZIP_MAGIC = b"\x1f\x8b"


def file_version(path: Path) -> Optional[tuple[str, int, int]]:
    """``(real path, size, mtime_ns)``: what a fact about a file's bytes is
    cached under (None when it cannot be stat'ed)."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    return (str(real_path(path)), st.st_size, st.st_mtime_ns)


# What reads of gzip files found wrong with them, by :func:`file_version`.
_GZIP_TROUBLE: dict[tuple[str, int, int], str] = {}
CUT_SHORT, DAMAGED, WRONG_CHECKSUM = (
    "the file is compressed and cut short", "the file is compressed and damaged", "the file is compressed and has a wrong checksum")


def gzip_trouble(path: Path) -> str:
    """What the reads of a gzip file so far found wrong with it."""
    version = file_version(path)
    return _GZIP_TROUBLE.get(version, "") if version is not None else ""


class Inflated(io.RawIOBase):
    """What a gzip file holds, as far as it can be read. Python's own reader
    ends with an error at the first damage and drops what it had inflated since
    the last full buffer: a small capture that was cut off half-way had no
    packet at all, and nothing said why. This one hands out what comes before
    the damage. ``about`` is the file's version, to remember the trouble under."""

    def __init__(self, file: Any, about: Optional[tuple[str, int, int]] = None, piece: int = 1 << 16) -> None:
        super().__init__()
        self._file, self._about, self._piece = file, about, piece
        self._begin()

    def _begin(self) -> None:
        self._unpack = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._held = b""  # was read, but is not inflated yet
        self._saved: Optional[memoryview] = None  # what came before the damage
        self._place, self._over = 0, False

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return bool(self._file.seekable())

    def tell(self) -> int:
        return self._place

    def readinto(self, buffer: Any) -> int:
        data = self._next(len(buffer))
        buffer[: len(data)] = data
        self._place += len(data)
        return len(data)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_END:
            raise io.UnsupportedOperation("nobody knows where compressed data ends")
        target = self._place + offset if whence == io.SEEK_CUR else offset
        if target < self._place:
            self._file.seek(0)
            self._begin()
        while self._place < target and (data := self._next(min(1 << 20, target - self._place))):
            self._place += len(data)
        return self._place

    def close(self) -> None:
        if not self.closed:
            try:
                self._file.close()
            finally:
                super().close()

    def _next(self, most: int) -> Any:
        while most and not self._over:
            if self._saved is not None:
                data, self._saved = self._saved[:most], self._saved[most:]
                self._over = not data
                return data
            if self._unpack.eof and not self._goes_on():
                break
            held = self._held or self._file.read(self._piece)
            before = self._unpack.copy()
            try:
                data = self._unpack.decompress(held, most)
            except zlib.error as exc:
                self._saved = memoryview(self._save(before, held))
                self._note(WRONG_CHECKSUM if "check" in str(exc) and "header" not in str(exc) else DAMAGED)
                continue
            self._held = self._unpack.unconsumed_tail
            if data:
                return data
            if not held and not self._unpack.eof:
                self._end(CUT_SHORT)
        return b""

    def _goes_on(self) -> bool:
        """Whether another member follows the one that ended; zeros may fill up
        the rest of a block."""
        self._held = self._unpack.unused_data.lstrip(b"\0")
        while not self._held:
            more = self._file.read(self._piece)
            if not more:
                self._end("")
                return False
            self._held = more.lstrip(b"\0")
        if len(self._held) == 1:
            self._held += self._file.read(self._piece)
        if self._held[:2] != GZIP_MAGIC:
            self._end("")  # something that somebody appended, which is no part of the capture
            return False
        self._unpack = zlib.decompressobj(16 + zlib.MAX_WBITS)
        return True

    @staticmethod
    def _save(unpack: Any, held: bytes) -> bytes:
        """What comes out of ``held`` before the byte that is wrong."""
        out, size = [], len(held)
        while held and size:
            trial = unpack.copy()
            try:
                out.append(trial.decompress(held[:size]))
            except zlib.error:
                size //= 2
                continue
            unpack, held = trial, held[size:]
        return b"".join(out)

    def _note(self, trouble: str) -> None:
        if self._about is not None:
            _GZIP_TROUBLE[self._about] = trouble

    def _end(self, trouble: str) -> None:
        self._over = True
        self._note(trouble)


def _inflate_start(version: tuple[str, int, int], size: int) -> bytes:
    """The first ``size`` inflated bytes of a gzip file, read 4 KiB at a time
    (the gzip module reads 128 KiB of compressed data for even a few bytes)."""
    with io.BufferedReader(Inflated(open(version[0], "rb", buffering=0), version, piece=4096), buffer_size=max(4096, size)) as handle:
        return handle.read(size)


@functools.lru_cache(maxsize=512)
def _capture_head(version: tuple[str, int, int]) -> tuple[bool, bytes]:
    """(gzip-compressed?, the first 64 bytes a reader sees) of one version of
    a file. Every analysis used to sniff the capture again -- two opens and a
    buffered 128 KB read each, 326 opens for one --overview -- for answers
    that only change when the file does."""
    path = version[0]
    with open(path, "rb", buffering=0) as handle:
        gz = handle.read(2) == GZIP_MAGIC
    if gz:
        return True, _inflate_start(version, 64)
    with open(path, "rb", buffering=0) as handle:
        return False, handle.read(64)


@functools.lru_cache(maxsize=64)
def _capture_prefix(version: tuple[str, int, int], size: int) -> bytes:
    path = version[0]
    with open(path, "rb", buffering=0) as handle:
        gz = handle.read(2) == GZIP_MAGIC
    if gz:
        return _inflate_start(version, size)
    with open(path, "rb", buffering=0) as handle:
        return handle.read(size)


def capture_prefix(path: Path, size: int = 1 << 16) -> bytes:
    """The first ``size`` bytes of a capture as its readers see them
    (inflated for ``.pcap.gz``), read with as little as that takes; for
    header checks that need more than :func:`capture_head` keeps."""
    version = file_version(path)
    if version is None:
        raise OSError(f"cannot stat {path}")
    return _capture_prefix(version, size)


def capture_head(path: Path) -> bytes:
    """The first 64 bytes of a capture as its readers see them (decompressed
    for ``.pcap.gz``); raises OSError when it cannot be read."""
    version = file_version(path)
    if version is None:
        raise OSError(f"cannot stat {path}")
    return _capture_head(version)[1]


def is_gzip_file(path: Path) -> bool:
    version = file_version(path)
    if version is None:
        return False
    try:
        with open(version[0], "rb", buffering=0) as handle:
            return handle.read(2) == GZIP_MAGIC
    except OSError:
        return False


def open_capture_file(path: Path, buffering: int = -1):  # type: ignore[no-untyped-def]
    """A capture's bytes for reading: decompressed for a gzip-compressed
    capture (``.pcap.gz``), as scapy's readers read it. Hashes are still taken
    over the file as given. A reader of a header passes a small ``buffering``:
    the default reads 128 KiB ahead, all of a small capture."""
    path = Path(path)
    if is_gzip_file(path):
        return io.BufferedReader(Inflated(open(path, "rb"), file_version(path)), buffer_size=1 << 17)
    return path.open("rb", buffering=buffering)


def detect_file_type(path: Path) -> str:
    """Classify a capture by magic number: ``pcapng``, ``pcap`` or ``unknown``
    (a gzip-compressed capture by the magic inside it).

    ``unknown`` used to be reported as ``pcap``; scapy then raised on open and
    the analyzers fell back to an empty reader, so a non-capture target
    produced a report of zero packets with no error. Callers that need a
    reader treat ``unknown`` as a hard error instead.
    """
    try:
        header = capture_head(path)[:4]
    except Exception:
        return "unknown"
    return capture_type_from_header(header)


def capture_type_from_header(header: bytes) -> str:
    """``pcapng``, ``pcap`` or ``unknown`` for the first four bytes of a file.

    Detection is by magic number only; the file name is never consulted, so a
    capture saved without an extension (rotating ``cap_<n>_<timestamp>``
    files from a capture appliance) is recognised like any other.
    """
    if header[:4] == PCAPNG_MAGIC:
        return "pcapng"
    if len(header) >= 4:
        little = int.from_bytes(header[:4], "little")
        big = int.from_bytes(header[:4], "big")
        if little in PCAP_MAGIC or big in PCAP_MAGIC:
            return "pcap"
    return "unknown"


# Captures that other tools write, by their first bytes, as editcap writes them.
_OTHER_CAPTURES = (
    (b"GMBU", "Microsoft Network Monitor"), (b"RTSS", "Microsoft Network Monitor"), (b"snoop\x00\x00\x00", "snoop"),
    (b"TRSNIFF data", "Sniffer"), (b"XCP\x00", "Sniffer"), (b"ObserverPktBuffe", "Observer"),
)


def why_not_a_capture(path: Path) -> str:
    """What a file is that is no pcap or pcapng, and what to do about it."""
    try:
        head = capture_head(path)
    except Exception:  # noqa: BLE001
        return "can't be read"
    if not head and gzip_trouble(path):
        return "is a damaged gzip file"
    for magic, tool in _OTHER_CAPTURES:
        if head.startswith(magic):
            return (f"is a {tool} capture, which pcapper does not read; convert it first: "
                    f'editcap -F pcapng "{path.name}" "{path.stem}.pcapng"')
    if detect_file_type_bytes(head) in ("ZIP/Office", "RAR", "7Z"):
        return "is an archive; extract the capture first"
    return "is not a pcap/pcapng capture (unrecognised file header)" if head else "is empty"


def ntlm_names(payload: bytes) -> Optional[tuple[str, str, str]]:
    """(user, domain, workstation) of the NTLM AUTHENTICATE message in
    ``payload``, None when it holds none. An empty user is an anonymous (null
    session) logon. MS-NLMP 2.2.1.3."""
    at = payload.find(b"NTLMSSP\x00")
    while at >= 0:
        message = payload[at:]
        if len(message) >= 52 and message[8:12] == b"\x03\x00\x00\x00":
            unicode = len(message) < 64 or bool(message[60] & 1)
            names = []
            for field in (36, 28, 44):
                size = int.from_bytes(message[field : field + 2], "little")
                start = int.from_bytes(message[field + 4 : field + 8], "little")
                raw = message[start : start + size]
                names.append(raw.decode("utf-16le" if unicode else "cp1252", errors="ignore").strip("\x00 "))
            return names[0], names[1], names[2]
        at = payload.find(b"NTLMSSP\x00", at + 8)
    return None


def cut_short(pkt: object) -> bool:
    """The capture's snaplen cut this packet: what it carried is not known in
    full. A frame without its checksum or padding, which some drivers leave
    out, still holds all that its headers announce."""
    segment = transport_of(pkt)
    if segment is not None:
        return segment[8] > 0
    try:
        wire = int(getattr(pkt, "wirelen", 0) or 0)
        return wire > len(getattr(pkt, "original", b"") or b"") > 0
    except (TypeError, ValueError):
        return False


def arp_ends(layer: object) -> tuple[str, str, str, str]:
    """(sender IP, sender MAC, target IP, target MAC) of an ARP layer. Scapy
    returns raw bytes when the header's address lengths are not 4 and 6 (a
    crafted or leaking frame); the address is still at the front of them."""
    out = []
    for name, size in (("psrc", 4), ("hwsrc", 6), ("pdst", 4), ("hwdst", 6)):
        value = getattr(layer, name, "")
        if isinstance(value, (bytes, bytearray)):
            head = bytes(value[:size])
            if len(head) < size:
                value = ""
            else:
                value = ".".join(map(str, head)) if size == 4 else ":".join(f"{b:02x}" for b in head)
        out.append(str(value or "").strip())
    return out[0], out[1], out[2], out[3]


def noun_for(n: object, noun: str) -> str:
    """``noun`` in the number ``n`` takes: 1 packet, 2 packets, 0 queries."""
    if str(n) == "1":
        return noun
    if noun.endswith("y") and noun[-2:-1] not in "aeiou":
        return noun[:-1] + "ies"
    if noun.endswith(("s", "x", "z", "ch", "sh")):
        return noun + "es"  # addresses, boxes
    return noun + "s"


def plural(n: object, noun: str, many: Optional[str] = None) -> str:
    """``1 address`` / ``3,120 addresses``: a count and its noun, the way
    every finding and report prints one. ``many`` is an irregular plural."""
    try:
        text = f"{int(n):,}"  # type: ignore[call-overload]
    except (TypeError, ValueError):
        text = str(n)
    return f"{text} {noun if text == '1' else (many or noun_for(text, noun))}"


def some(values: Iterable[object], most: int = 3) -> str:
    """``a, b, c +4``: the first few of a list, and how many it goes on with."""
    names = [str(value) for value in values]
    return ", ".join(names[:most]) + (f" +{len(names) - most:,}" if len(names) > most else "")


# The services an intruder moves between hosts with, and how many internal
# hosts a client reaches over them before it stands out.
LATERAL_PORTS: dict[int, str] = {
    135: "MSRPC",
    139: "NetBIOS-SSN",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM",
    5986: "WinRM TLS",
    22: "SSH",
    5900: "VNC",
    1433: "MSSQL",
}
LATERAL_HOSTS = 12


def lateral_reach(client: str, hosts_by_service: dict[str, set[str]]) -> str:
    """``10.0.0.5 reached 14 internal hosts: SMB (12), RDP (2)``."""
    services = sorted(hosts_by_service.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    hosts = {host for _service, reached in services for host in reached}
    return (f"{client} reached {plural(len(hosts), 'internal host')}: "
            + ", ".join(f"{service} ({len(reached)})" for service, reached in services))


def format_bytes_as_mb(size_bytes: int) -> str:
    """Human-readable byte count.

    The name is historical: it always rendered megabytes with two decimals,
    so every artifact, conversation and capture under about 5 KB was printed
    as ``0.00 MB`` — the size of a 1.5 KB PDF or a 900-byte credential file
    was invisible in the report. Values under 1 MB now carry their own unit;
    at and above 1 MB the output is unchanged.
    """
    try:
        value = float(size_bytes or 0)
    except (TypeError, ValueError):
        value = 0.0
    if value < 0:
        value = 0.0
    if value >= 1024 * 1024 * 1024:
        return f"{value / (1024 * 1024 * 1024):.2f} GB"
    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.2f} MB"
    if value >= 1024:
        return f"{value / 1024:.2f} KB"
    return f"{int(value)} B"


def format_ts(ts: Optional[float]) -> str:
    if ts is None:
        return "-"
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        # Garbage pcapng timestamps (year 31969 in the ICSC 2021 FINS/S7
        # captures) used to abort every renderer that prints a time window.
        return f"<out-of-range timestamp {ts:.0f}>"
    return dt.isoformat().replace("+00:00", "Z")


def format_duration(seconds: Optional[float]) -> str:
    """``134.9 ms``, ``5.2 s``, ``37m 57s``, ``3h 05m``, ``2d 04h``; whole ones
    without the zeros behind: ``10m``, ``8d``."""
    if seconds is None:
        return "-"
    if seconds < 1:
        return f"{seconds * 1000:.1f} ms" if seconds else "0 s"
    if round(seconds, 1) < 60:
        return f"{seconds:.1f} s"
    minutes, rest = divmod(round(seconds), 60)
    large, small, units = minutes, rest, "ms"
    if minutes >= 60:
        large, small, units = *divmod(minutes, 60), "hm"
        if large >= 48:
            large, small, units = *divmod(large, 24), "dh"
    return f"{large:,}{units[0]}" + (f" {small:02d}{units[1]}" if small else "")


def format_speed_bps(speed_bps: Optional[int]) -> str:
    if speed_bps is None:
        return "-"
    if speed_bps <= 0:
        return "-"
    if speed_bps >= 1_000_000_000:
        return f"{speed_bps / 1_000_000_000:.2f} Gbps"
    if speed_bps >= 1_000_000:
        return f"{speed_bps / 1_000_000:.2f} Mbps"
    if speed_bps >= 1_000:
        return f"{speed_bps / 1_000:.2f} Kbps"
    return f"{speed_bps} bps"


def transport_payload(layer: object) -> bytes:
    """Every byte above a TCP/UDP header, as captured. On a port scapy
    dissects (SMB, DNS, NetBIOS, SIP ...) ``pkt[Raw]`` holds only what the
    dissector left over; ``layer.payload.original`` is the bytes it was
    dissected from."""
    try:
        inner = layer.payload  # type: ignore[attr-defined]
    except Exception:
        return b""
    # An empty segment's payload is the frame's Ethernet padding, which
    # scapy hangs there: not data the segment carried.
    if type(inner).__name__ in ("NoPayload", "Padding"):
        return b""
    original = getattr(inner, "original", None)
    if original:
        return bytes(original)
    try:
        return bytes(inner)
    except Exception:
        return b""


def safe_float(value: object | None) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# --- Canonical IP classification ---------------------------------------------
# These replace ~35 near-duplicate per-module copies. "Public" means globally
# routable per IANA (ipaddress.is_global), which correctly excludes RFC1918,
# loopback, link-local, multicast, CGNAT (100.64/10) and reserved ranges — some
# old per-module copies used a looser "not private/loopback/multicast/link-local"
# test that misclassified CGNAT and reserved space as public. lru_cache keeps
# per-packet calls cheap.
#
# The IPv4 addresses that RFC 5737 sets aside for documentation are the one
# exception: no network has them, but in a capture that was made for a lesson,
# or whose addresses were replaced before it was passed on, they are the hosts
# of the internet. Nothing asks anybody about them (is_stand_in).


@lru_cache(maxsize=100000)
def ip_object(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse once, share across every predicate below (one cache, not four)."""
    try:
        return ipaddress.ip_address(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return None


def is_valid_ip(value: str) -> bool:
    return ip_object(value) is not None


# RFC 6762 (appendix G), RFC 8375, and "internal" as ICANN set it aside in 2024.
_PRIVATE_ENDINGS = frozenset({"local", "localdomain", "localhost", "internal", "intranet", "private", "corp", "home", "lan", "arpa"})


def is_public_name(name: str) -> bool:
    """Whether a site is one of the internet, by what it is called: an address
    must be a public one, a name have an ending that isn't kept for networks
    of their own."""
    name = name.strip("[].").lower()
    return is_public_ip(name) if ip_object(name) is not None else "." in name and name.rpartition(".")[2] not in _PRIVATE_ENDINGS


# The address in a request's first line. Attacks on cameras and routers leave
# blanks in it ("GET /shell?cd+/tmp;wget+ http://... HTTP/1.1"), and servers
# take it like that. However long it is: a limit would be a way to hide one.
REQUEST_TARGET = r"(?:[^\s]+|/[^\s]*(?:[ \t]+(?!HTTP/\d|[A-Z_]{3,16}[ \t]+/)[^\s]+){1,64})"  # up to the next request at most
_ASKS_A_PROXY = re.compile(rb"(?:CONNECT |[A-Z]{3,9} (?i:(http|https|ftp)://))(?:[^\s/@]{0,255}@)?(\[[0-9A-Fa-f:.]{2,45}\]|[^\s/:?#]{1,255})(?::(\d{1,5}))?[\s/?#]")
_PORT_OF = {b"": 443, b"http": 80, b"https": 443, b"ftp": 21}


def asked_of_a_proxy(request: bytes) -> tuple[str, int] | None:
    """The host, by name or address, and the port that a request of HTTP has a
    proxy go to; None for a request to the server itself. What a client is up
    to shows in these: every connection of its goes to the proxy."""
    found = _ASKS_A_PROXY.match(request)
    if found is None:
        return None
    port = int(found[3] or 0) or _PORT_OF[(found[1] or b"").lower()]
    return found[2].decode("latin-1").strip("[].").lower(), port


def site_answered(connects: bool, status: int) -> bool:
    """Whether the status that a proxy gives is a word of the site: it wants a
    logon for itself, or tells that it didn't reach the site. A CONNECT that
    went through is a 2xx."""
    return 200 <= status < 300 if connects else status not in (407, 502, 503, 504)


def is_outside(address: str, seen_from: str) -> bool:
    """Whether ``address`` is a public host outside the network of the other
    one (which may well use public addresses itself)."""
    if not is_public_ip(address):
        return False
    there, here = ip_object(address), ip_object(seen_from)
    if here is None or there is None or here.version != there.version:
        return True
    shared = 16 if here.version == 4 else 80  # a /16, or a /48
    return int(here) >> shared != int(there) >> shared


_DOCUMENTATION = frozenset(int(ipaddress.IPv4Address(net)) >> 8 for net in ("192.0.2.0", "198.51.100.0", "203.0.113.0"))


@lru_cache(maxsize=100000)
def is_stand_in(value: str) -> bool:
    """Whether an address is one of those for documentation, which stand for a
    host of the internet."""
    obj = ip_object(value)
    return isinstance(obj, ipaddress.IPv4Address) and int(obj) >> 8 in _DOCUMENTATION


@lru_cache(maxsize=100000)
def is_public_ip(value: str) -> bool:
    # "Public" means a routable internet UNICAST peer. Python reports
    # global-scope IPv6 multicast (e.g. ff0e::/16, and even link-local ff02::
    # solicited-node groups) as is_global=True, so multicast must be excluded or
    # benign IPv6 Neighbor Discovery / mDNS is mislabeled as public exposure.
    obj = ip_object(value)
    return obj is not None and (bool(obj.is_global) or is_stand_in(value)) and not obj.is_multicast


def gateway_macs(ip_mac_counts: dict) -> set[str]:
    """MACs that frames pair with two or more public IPv4 addresses: a
    router's. It forwards for every off-link address, so its MAC rides on all
    of their frames, while one host rarely holds two public IPv4 addresses.
    (IPv4 only: one host routinely holds several global IPv6 addresses.)"""
    public_v4: dict[str, set[str]] = {}
    for ip_value, counter in (ip_mac_counts or {}).items():
        if ":" in str(ip_value) or not is_public_ip(str(ip_value)):
            continue
        for mac in counter or ():
            mac_text = str(mac or "").strip().lower()
            if mac_text and mac_text != "00:00:00:00:00:00":
                public_v4.setdefault(mac_text, set()).add(str(ip_value))
    return {mac for mac, ips in public_v4.items() if len(ips) >= 2}


def is_private_ip(value: str) -> bool:
    obj = ip_object(value)
    return obj is not None and bool(obj.is_private) and not is_stand_in(value)


def is_unicast_host_ip(value: str) -> bool:
    """True only for a real unicast host address.

    Broadcast and multicast destinations (subnet .255 directed broadcast,
    255.255.255.255 limited broadcast, 224.0.0.0/4 multicast) are one-to-many
    announcement/discovery channels — NetBIOS Mailslot browse, LLMNR, mDNS,
    SSDP, NTP broadcast, OT multicast (GOOSE/SV) — NOT host targets or C2
    peers. Detections that count "targets"/"peers"/"beacon destinations" must
    exclude them or benign broadcast chatter reads as scanning/beaconing.
    """
    obj = ip_object(value)
    if obj is None:
        return False
    if obj.is_loopback:  # of IPv6, too, whose ::1 is of a reserved range
        return True
    if obj.is_multicast or obj.is_unspecified or obj.is_reserved:
        return False
    if isinstance(obj, ipaddress.IPv4Address):
        # Limited broadcast + the common /24 directed broadcast (host octet .255).
        if int(obj) & 0xFF == 0xFF:
            return False
    return True


def count_hosts(addresses: Iterable[str]) -> tuple[int, int]:
    """(internal, public): how many hosts ``addresses`` are. A broadcast or
    multicast group is none, nor is 0.0.0.0."""
    different = set(addresses)
    public = sum(1 for value in different if is_public_ip(value))
    return sum(1 for value in different if is_unicast_host_ip(value) and not is_public_ip(value)), public


def shannon_entropy(value: str | bytes) -> float:
    """Base-2 Shannon entropy of a string or byte buffer (bits per symbol)."""
    if not value:
        return 0.0
    freq = Counter(value)
    total = len(value)
    return -sum(
        (count / total) * math.log2(count / total) for count in freq.values()
    )


def read_ber_length(data: bytes, offset: int) -> tuple[int, int]:
    """Decode an ASN.1/BER length field at data[offset].

    Returns (length, next_offset). Short form (<0x80) is the value itself;
    long form encodes the byte-count in the low 7 bits followed by that many
    big-endian length octets. Returns (0, offset+1) on a malformed field.
    """
    if offset >= len(data):
        return 0, offset
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0 or offset + num_bytes > len(data):
        return 0, offset
    length = int.from_bytes(data[offset : offset + num_bytes], "big")
    return length, offset + num_bytes


def whole_number(text: Union[str, bytes], most: int = 18) -> Optional[int]:
    """The number that a text consists of, None for any other text. To
    isdigit() "²" is a digit, to int() it's an error, as is a number of more
    than 4,300 digits."""
    return int(text) if text.isascii() and text.isdigit() and len(text) <= most else None


def extract_packet_endpoints(
    pkt: object,
    *,
    include_arp: bool = True,
    outermost: bool = False,
) -> tuple[Optional[str], Optional[str]]:
    """Source/destination of the IP or ARP header that counts
    (:func:`innermost`); ``outermost``: of the first one, a tunnel's own.

    Lite packets answer from their headers; a scapy packet keeps the answer
    on itself, since a --threats run asks every packet ~40 times (packets are
    never modified once read, which the shared in-memory view relies on).
    """
    if type(pkt) is _LitePacket:
        answer = pkt.lite_endpoints(include_arp)  # type: ignore[attr-defined]
        if answer is not _LITE_UNSUPPORTED and (outermost or not pkt.may_be_tunnel()):  # type: ignore[attr-defined]
            return answer[0] or None, answer[1] or None
        pkt = pkt.materialize()  # type: ignore[attr-defined]
    store = getattr(pkt, "__dict__", None)
    cache_key = f"_pcapper_ep{'' if include_arp else '_noarp'}{'_outer' if outermost else ''}"
    if store is not None:
        cached = store.get(cache_key)
        if cached is not None:
            return cached
    result = _extract_packet_endpoints(pkt, include_arp=include_arp, outermost=outermost)
    if store is not None:
        store[cache_key] = result
    return result


def quotes_a_packet(pkt: object) -> bool:
    """Whether a packet is an ICMP error or redirect, which carries the start
    of the packet it is about: the other side sent that one, and it was
    counted when it went by. Its content is none of this packet's sender."""
    if type(pkt) is _LitePacket:
        _ether, l3, l4 = pkt.headers()  # type: ignore[attr-defined]
        if l3 is None or (l4 is not _LITE_UNSUPPORTED and l3 is not _LITE_UNSUPPORTED):
            return False
        if l3 is not _LITE_UNSUPPORTED and l3[0] == 4 and pkt.original[l3[1] - 3] == 1:  # type: ignore[attr-defined]
            quote = pkt.original[l3[1] + 16 :]  # type: ignore[attr-defined]
            return bool(quote) and quote[0] >> 4 == 4
        pkt = pkt.materialize()  # type: ignore[attr-defined]
    layer = pkt
    while layer:
        if type(layer).__name__ in ("IPerror", "IPerror6"):
            return True
        layer = getattr(layer, "payload", None)
    return False


def transport_of(pkt: object) -> Optional[tuple]:
    """``(is_tcp, src, dst, sport, dport, seq, flags, payload, lost)`` of a
    packet's innermost TCP or UDP layer, None without one. The payload is what
    was on the wire, whatever scapy dissects it into, without the frame's
    padding; ``lost`` bytes of it the capture's snaplen cut off. Inside a
    tunnel the addresses are the inner packet's. A scapy packet keeps the
    answer on itself, as with :func:`extract_packet_endpoints`. A fragment has
    none where another packet stands for its datagram (:mod:`.ip_fragments`)."""
    if type(pkt) is _LitePacket:
        found = pkt.transport  # type: ignore[attr-defined]
        if found is _LITE_UNSUPPORTED:
            found = pkt.transport = _lite_transport_of(pkt)  # type: ignore[attr-defined]
        return found
    store = getattr(pkt, "__dict__", None)
    if store is None:
        return _innermost_transport(pkt)
    if "_pcapper_l4" not in store:
        store["_pcapper_l4"] = _innermost_transport(pkt)
    return store["_pcapper_l4"]


def _lite_transport_of(pkt: Any) -> Optional[tuple]:
    l4 = pkt.lite_ports()
    if l4 is None:
        return None
    if l4 is not _LITE_UNSUPPORTED:
        ends = pkt.lite_endpoints()
        if ends is not _LITE_UNSUPPORTED:
            payload, lost = pkt.wire_payload()
            return (l4[0], ends[0], ends[1], l4[1], l4[2], l4[3] or 0, l4[4] or 0, payload, lost)
    return transport_of(pkt.materialize())


def time_of(pkt: object) -> Optional[float]:
    """When a packet was captured, in seconds; None where the file doesn't say."""
    return pkt.seconds if type(pkt) is _LitePacket else safe_float(getattr(pkt, "time", None))  # type: ignore[attr-defined]


class Inner(NamedTuple):
    """The headers of the packet that counts: in a tunnel, of the one inside."""

    ether: Any  # of its frame; None in a tunnel that carries packets without one
    net: Any  # IP, IPv6 or ARP
    transport: Any  # TCP or UDP


def innermost(pkt: object) -> Inner:
    """The headers of a scapy packet that say who sends what to whom, None for
    what it doesn't have. Those of a tunnel (GRE, VXLAN, IP in IP ...) name its
    ends, which ``--vpn`` tells of; what an ICMP error quotes was sent by
    somebody else. Kept on the packet."""
    store = getattr(pkt, "__dict__", None)
    if store is not None and "_pcapper_inner" in store:
        return store["_pcapper_inner"]
    ether = net = transport = frame = None
    layer: Any = pkt
    while layer:
        kind = type(layer)
        if kind is Ether:
            frame = layer
        elif kind is IP or kind is IPv6 or kind is ARP:
            ether, frame, net, transport = frame, None, layer, None
        elif kind is TCP or kind is UDP:
            transport = layer
        layer = getattr(layer, "payload", None)
    if frame is not None and net is not None and frame_in(*frame_bytes(pkt, whole=True)) is not None:
        ether, net, transport = frame, None, None  # a tunnel for whole frames, and one of another protocol in it
    found = Inner(ether, net, transport)
    if store is not None:
        store["_pcapper_inner"] = found
    return found


def _innermost_transport(pkt: object) -> Optional[tuple]:
    """What :func:`transport_of` says of a scapy packet."""
    _ether, ip, found = innermost(pkt)
    if found is None or type(ip) not in (IP, IPv6):
        return None
    is_tcp = type(found) is TCP
    header = 4 * int(found.dataofs) if is_tcp and found.dataofs else 20 if is_tcp else 8
    # Not the payload's own bytes: scapy cuts some off for a UDP length below 8.
    whole = bytes(getattr(found, "original", None) or b"")
    payload = whole[header:] if whole else bytes(found.payload)
    size = None
    try:
        if type(ip) is IP:
            if ip.ihl and int(ip.len or 0) >= 4 * int(ip.ihl):  # less: segmentation offload
                size = int(ip.len) - 4 * int(ip.ihl) - header
        elif ip.plen:
            extensions = 0 if ip.payload is found else len(ip.payload) - len(found)
            size = int(ip.plen) - extensions - header
        if not is_tcp and found.len and int(found.len) >= 8:
            size = int(found.len) - 8 if size is None else min(size, int(found.len) - 8)
    except (TypeError, ValueError):
        size = None
    lost = 0
    if size is not None:
        size = max(size, 0)
        payload, lost = payload[:size], max(0, size - len(payload))
    load = getattr(found.payload, "load", None) if type(found.payload) is Raw else None
    if load == payload:
        payload = load  # the bytes that the packet holds already, not a second copy of them
    return (is_tcp, str(ip.src), str(ip.dst), int(found.sport), int(found.dport), int(found.seq) if is_tcp else 0,
            int(found.flags) if is_tcp else 0, payload, lost)


def tcp_ack_of(pkt: object) -> Optional[int]:
    """The acknowledgement number of the TCP header :func:`transport_of` reads."""
    if type(pkt) is _LitePacket:
        l4 = pkt.lite_ports()  # type: ignore[attr-defined]
        if l4 is None:
            return None
        if l4 is not _LITE_UNSUPPORTED and pkt.lite_endpoints() is not _LITE_UNSUPPORTED:  # type: ignore[attr-defined]
            kind, source = pkt.headers()[1]  # type: ignore[attr-defined]
            start = source + (8 if kind == 4 else 32) + 8  # the TCP header follows both addresses
            return int.from_bytes(pkt.original[start : start + 4], "big") if l4[0] else None  # type: ignore[attr-defined]
        pkt = pkt.materialize()  # type: ignore[attr-defined]
    found = innermost(pkt).transport
    return int(found.ack or 0) if type(found) is TCP else None


def _extract_packet_endpoints(
    pkt: object,
    *,
    include_arp: bool = True,
    outermost: bool = False,
) -> tuple[Optional[str], Optional[str]]:
    getlayer = getattr(pkt, "getlayer", None)
    if not callable(getlayer):
        return None, None
    if not outermost:
        net = innermost(pkt).net
        if type(net) is ARP:
            src, _, dst, _ = arp_ends(net) if include_arp else (None, None, None, None)
            return (src or None), (dst or None)
        return (str(net.src).strip() or None, str(net.dst).strip() or None) if net is not None else (None, None)

    # Single layer walk per protocol (getlayer) instead of haslayer + index.
    try:
        if IP is not None:
            layer = getlayer(IP)
            if layer is not None:
                src = str(getattr(layer, "src", "")).strip()
                dst = str(getattr(layer, "dst", "")).strip()
                return (src or None), (dst or None)
    except Exception:
        pass

    try:
        if IPv6 is not None:
            layer = getlayer(IPv6)
            if layer is not None:
                src = str(getattr(layer, "src", "")).strip()
                dst = str(getattr(layer, "dst", "")).strip()
                return (src or None), (dst or None)
    except Exception:
        pass

    if not include_arp:
        return None, None

    try:
        if ARP is not None:
            layer = getlayer(ARP)
            if layer is not None:
                src, _, dst, _ = arp_ends(layer)
                return (src or None), (dst or None)
    except Exception:
        pass

    return None, None


_ANALYSIS_MEMO: "OrderedDict[tuple, Any]" = OrderedDict()
# --threats alone runs ~90 memoized analyzers; a cap of 24 evicted results
# before --overview/--ot-commands reused them (every OT analyzer ran twice).
_ANALYSIS_MEMO_MAX = 512
_MEMO_SCALARS = (str, int, float, bool, Path)
_MEMO_SKIP_KWARGS = {"show_status", "packets", "meta"}


class _MemoUnkeyable(Exception):
    pass


def _memo_key_value(value: object) -> str:
    if value is None or isinstance(value, _MEMO_SCALARS):
        return repr(value)
    if isinstance(value, PurePath):
        # An output directory or an indicator file: the same path asks for
        # the same result (its files do not change during a run).
        return f"<path {os.fspath(value)}>"
    if isinstance(value, (list, tuple)):
        inner = ",".join(_memo_key_value(item) for item in value)
        return f"[{inner}]"
    if isinstance(value, (set, frozenset)):
        try:
            items = sorted(value)  # type: ignore[type-var]
        except Exception:
            raise _MemoUnkeyable()
        inner = ",".join(_memo_key_value(item) for item in items)
        return f"{{{inner}}}"
    if callable(value):
        module = getattr(value, "__module__", None)
        qualname = getattr(value, "__qualname__", None)
        if module is None or qualname is None:
            raise _MemoUnkeyable()
        # id() keeps distinct closures/lambdas with the same qualname from
        # aliasing; module-level functions keep a stable id per process.
        return f"<fn {module}.{qualname}#{id(value)}>"
    raise _MemoUnkeyable()


def clear_analysis_memo() -> None:
    _ANALYSIS_MEMO.clear()


@lru_cache(maxsize=512)
def _call_accepts_kwarg(func: object, name: str) -> bool:
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return False
    return name in params


def call_with_packet_view(
    func,
    path: Path,
    *args,
    packets: list[object] | None = None,
    meta: object | None = None,
    **kwargs,
):
    """Invoke an analyzer with shared packet context when it supports it."""
    if (
        packets is not None
        and "packets" not in kwargs
        and _call_accepts_kwarg(func, "packets")
    ):
        kwargs["packets"] = packets
    if meta is not None and "meta" not in kwargs and _call_accepts_kwarg(func, "meta"):
        kwargs["meta"] = meta
    return func(path, *args, **kwargs)


def _analysis_context_key(path: Path) -> tuple:
    """Process-wide state that changes what an analyzer sees for ``path``:
    decode-as port overrides and split-capture joining."""
    try:
        from .capture_parts import capture_parts
        from .pcap_cache import get_capture_window
        from .port_overrides import generation

        window = get_capture_window(path)
        window_key = window.key() if window is not None else None  # type: ignore[attr-defined]
        return (generation(), len(capture_parts(path)), window_key)
    except Exception:
        return ()


@lru_cache(maxsize=None)
def _memo_positional_names(func) -> tuple[str, ...]:
    """Names of the parameters after the capture path that a call may fill
    positionally (empty when the signature cannot be read or takes *args)."""
    try:
        params = list(inspect.signature(func).parameters.values())[1:]
    except (TypeError, ValueError):
        return ()
    names = []
    for param in params:
        if param.kind not in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
            break
        if param.kind is inspect.Parameter.POSITIONAL_ONLY:
            return ()
        names.append(param.name)
    return tuple(names)


@lru_cache(maxsize=None)
def _memo_defaults(func) -> dict[str, object]:
    try:
        return {
            name: param.default
            for name, param in inspect.signature(func).parameters.items()
            if param.default is not inspect.Parameter.empty
        }
    except (TypeError, ValueError):
        return {}


# Shared analysis pass support (pcapper.sharedpass). While a pass runs,
# analyzers execute concurrently in threads: the memo is locked, a call whose
# twin is already being computed waits for it instead of reading the capture
# again (_COORDINATE), a dry run records every memoised call it makes
# (_MEMO_RECORDER), and fan-out orchestrators may prefetch their sub-analyses
# in one shared pass before computing (_FAN_OUT_HOOK).
_MEMO_LOCK = threading.RLock()
_IN_FLIGHT: dict[tuple, "_Flight"] = {}
_COORDINATE = False
_MEMO_RECORDER: Optional[list] = None
_FAN_OUT_HOOK: Optional[Any] = None
_BLOCK_HOOK: Optional[Any] = None
# Called with the key of every result computed and memoised in this process
# (--jobs: a worker sends it on to the others that wait for it). Never under
# _MEMO_LOCK: it may block.
_STORE_HOOK: Optional[Any] = None
_NO_HIT = object()


def planning() -> bool:
    """True while a shared pass makes its plan (sharedpass.discover): every
    analysis then runs over an empty packet view only to record the memoised
    calls it makes, so none may read the capture from disk meanwhile."""
    return _MEMO_RECORDER is not None


class _Flight:
    __slots__ = ("event",)

    def __init__(self) -> None:
        self.event = threading.Event()


def fan_out(func):
    """Decorate an orchestrator that runs many analyzers over one capture
    (--threats, --overview ...). On a capture too large to keep in memory its
    sub-analyses are first computed in one shared pass (pcapper.sharedpass),
    so the call below finds them in the memo instead of reading the capture
    once per analyzer. Place it above ``@memoize_analysis``."""

    @functools.wraps(func)
    def entry(path, *args, **kwargs):
        hook = _FAN_OUT_HOOK
        if hook is not None:
            try:
                hook(func, path, args, kwargs)
            except Exception:  # noqa: BLE001 - the plain run below still works
                pass
        return func(path, *args, **kwargs)

    entry._pcapper_fan_out = True
    return entry


def _memo_key(func, path, args: tuple, kwargs: dict) -> Optional[tuple]:
    """The memo key of a call, or None when the call cannot be memoised."""
    # A positional argument is the same request as the keyword it fills:
    # analyze_hostname(path, None) and analyze_hostname(path, target_ip=None)
    # made two cache entries, and --hosts computed host names twice. Done
    # before anything reads kwargs (packets= below).
    names = _memo_positional_names(func)
    if args and len(args) <= len(names) and not (set(names[: len(args)]) & set(kwargs)):
        kwargs = {**dict(zip(names, args)), **kwargs}
        args = ()
    try:
        try:
            key_path = real_path(path)
        except Exception:
            key_path = Path(path).expanduser().absolute()
        st = key_path.stat()
        file_key = (str(key_path), st.st_size, st.st_mtime_ns)
    except Exception:
        return None

    packets = kwargs.get("packets")
    forced_same = False
    if packets is not None:
        try:
            from .pcap_cache import forced_view

            forced_same = packets is forced_view(key_path)[0]
        except Exception:
            forced_same = False
    if packets is not None and not forced_same:
        view_key: tuple = ("packets", id(packets), len(packets))
    else:
        try:
            from .pcap_cache import forced_view

            forced, serial = forced_view(key_path)
        except Exception:
            forced = None
            serial = None
        if forced is not None:
            view_key = ("forced", serial, len(forced))
        else:
            view_key = ("disk",)

    # Arguments passed explicitly at their default value (vt_lookup=False,
    # port_filter=None ...) must not make a second cache entry.
    defaults = _memo_defaults(func)
    kwargs_for_key = {
        name: value
        for name, value in kwargs.items()
        if not (
            name in defaults
            and type(value) is type(defaults[name])
            and value == defaults[name]
        )
    }
    try:
        key_args = [_memo_key_value(value) for value in args]
        key_kwargs = [
            (name, _memo_key_value(kwargs_for_key[name]))
            for name in sorted(kwargs_for_key)
            if name not in _MEMO_SKIP_KWARGS
        ]
    except _MemoUnkeyable:
        return None
    return (
        func.__module__,
        func.__qualname__,
        file_key,
        view_key,
        _analysis_context_key(Path(path)),
        tuple(key_args),
        tuple(key_kwargs),
    )


def _memo_lookup(key: tuple, copy_results: bool) -> Any:
    with _MEMO_LOCK:
        cached = _ANALYSIS_MEMO.get(key)
        if cached is None:
            return _NO_HIT
        _ANALYSIS_MEMO.move_to_end(key)
    if not copy_results:
        return cached
    try:
        return copy.deepcopy(cached)
    except Exception:
        with _MEMO_LOCK:
            _ANALYSIS_MEMO.pop(key, None)
        return _NO_HIT


def _memo_store(key: tuple, result: Any, copy_results: bool) -> None:
    if copy_results:
        try:
            result = copy.deepcopy(result)
        except Exception:
            return
    with _MEMO_LOCK:
        _ANALYSIS_MEMO[key] = result
        while len(_ANALYSIS_MEMO) > _ANALYSIS_MEMO_MAX:
            _ANALYSIS_MEMO.popitem(last=False)


def _wait_for_flight(flight: _Flight) -> None:
    hook = _BLOCK_HOOK
    if hook is not None:
        hook(True)
    try:
        flight.event.wait()
    finally:
        if hook is not None:
            hook(False)


def memoize_analysis(func):
    """Memoize an analyze_* function per capture state and arguments.

    Several analyzers run more than once within a single invocation: --ips
    runs the hostname analyzer internally, --hostdetails and --overview fan
    out into analyzers that may also be requested as top-level steps, and
    --files runs the NFS analyzer. The capture data is immutable for the
    duration of a run, so an identical repeat call can return a deep copy of
    the first result instead of re-iterating every packet.

    The cache key includes the capture file identity (path, size, mtime) and
    a fingerprint of the packet view in effect (explicit packets= argument or
    the forced packet view registered for the path), so filtered and
    unfiltered analyses never alias. Calls with non-scalar extra arguments
    bypass the cache entirely. Set PCAPPER_ANALYSIS_MEMO=0 to disable.

    The stored object itself is handed out on every hit. Results are treated
    as immutable once returned: the builders that are post-processed in place
    are not memoized, and tests/test_review_guards.py pins in-place mutation
    of a memoized result at zero. Deep-copying on store and hit — the old
    behaviour, and the dominant cost of a hit on the large summaries — can be
    restored with PCAPPER_ANALYSIS_MEMO_COPY=1; the 920-run snapshot suite
    was byte-identical under both settings when the default changed.
    """

    @functools.wraps(func)
    def wrapper(path, *args, **kwargs):
        if os.environ.get("PCAPPER_ANALYSIS_MEMO", "1") == "0":
            return func(path, *args, **kwargs)
        copy_results = os.environ.get("PCAPPER_ANALYSIS_MEMO_COPY", "0") == "1"
        key = _memo_key(func, path, args, kwargs)
        if key is None:
            return func(path, *args, **kwargs)
        recorder = _MEMO_RECORDER
        if recorder is not None:
            # Discovery (pcapper.sharedpass): note the call and what it calls.
            token = recorder.enter(wrapper, path, args, dict(kwargs))
            try:
                return func(path, *args, **kwargs)
            finally:
                recorder.exit(token)
        hit = _memo_lookup(key, copy_results)
        if hit is not _NO_HIT:
            return hit
        flight = None
        if _COORDINATE:
            with _MEMO_LOCK:
                existing = _IN_FLIGHT.get(key)
                if existing is None:
                    flight = _IN_FLIGHT[key] = _Flight()
            if existing is not None:
                _wait_for_flight(existing)
                hit = _memo_lookup(key, copy_results)
                if hit is not _NO_HIT:
                    return hit
                # The twin computation failed: compute it here.
        try:
            result = func(path, *args, **kwargs)
            _memo_store(key, result, copy_results)
            _progress.subtask_done(module=func.__module__)  # a finished analysis moves the capture bar
            store_hook = _STORE_HOOK
            if store_hook is not None:
                store_hook(key)
            return result
        finally:
            if flight is not None:
                with _MEMO_LOCK:
                    if _IN_FLIGHT.get(key) is flight:
                        del _IN_FLIGHT[key]
                flight.event.set()

    return wrapper


def sparkline(values: list[int]) -> str:
    if not values:
        return ""
    levels = "▁▂▃▄▅▆▇█"
    max_val = max(values) if values else 0
    if max_val == 0:
        return "".join(levels[0] for _ in values)
    return "".join(
        levels[min(len(levels) - 1, int((val / max_val) * (len(levels) - 1)))]
        for val in values
    )


def hexdump(data: bytes, width: int = 16) -> str:
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:08x}  {hex_part:<{width * 3}}  {ascii_part}")
    return "\n".join(lines)


_SECRET_FIELD = re.compile(
    r"(?i)(^|_)(secret|secrets|password|passwords|passwd|pwd|token|tokens|api_?key|credential_value|password_counts|secret_counts)$"
)


def _is_secret_field(name: str) -> bool:
    """Export field names whose value is a credential (redacted by name)."""
    return bool(_SECRET_FIELD.search(name))


def to_serializable(value: Any, *, redact: bool = False) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        return redact_sensitive_text(value) if redact else value
    if isinstance(value, (int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        if redact:
            return {"_bytes_redacted": len(value)}
        return {"_bytes_b64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        if not redact:
            return {str(k): to_serializable(v) for k, v in value.items()}
        out: dict[str, Any] = {}
        for index, (k, v) in enumerate(value.items()):
            key = str(k)
            if _is_secret_field(key) and isinstance(v, (str, bytes)) and v:
                out[key] = "[REDACTED]"
                continue
            if _is_secret_field(key) and isinstance(v, dict):
                # A mapping *named* for secrets keys by them (password counters).
                out[key] = {f"[REDACTED#{i}]": to_serializable(cv, redact=True) for i, cv in enumerate(v.values())}
                continue
            out[redact_sensitive_text(key)] = to_serializable(v, redact=True)
        return out
    if isinstance(value, (set, frozenset)):  # Python lists them in another order in every run
        try:
            value = sorted(value)
        except TypeError:
            value = sorted(value, key=str)
    if isinstance(value, (list, tuple)):
        return [to_serializable(item, redact=redact) for item in value]
    if hasattr(value, "to_dict") and callable(getattr(value, "to_dict")):
        try:
            return to_serializable(value.to_dict(), redact=redact)
        except Exception:
            pass
    if is_dataclass(value) and not isinstance(value, type) and redact:
        try:
            return to_serializable(
                {f.name: getattr(value, f.name) for f in fields(value) if f.metadata.get("export", True)}, redact=True
            )
        except Exception:
            pass
    if is_dataclass(value) and not isinstance(value, type):
        # Field by field, not dataclasses.asdict(): asdict rebuilds every dict
        # subclass by passing it (key, value) pairs, and Counter(pairs) counts
        # the pairs - every Counter field was exported as {"('k', n)": 1}.
        try:
            return {
                f.name: to_serializable(getattr(value, f.name), redact=redact)
                for f in fields(value)
                # Merge-only data (digests -summarize counts distinct items
                # from) is not part of a report.
                if f.metadata.get("export", True)
            }
        except Exception:
            pass
    if hasattr(value, "__dict__"):
        try:
            return to_serializable(vars(value), redact=redact)
        except Exception:
            pass
    text = str(value)
    return redact_sensitive_text(text) if redact else text


def parse_time_arg(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return float(text)
    except Exception:
        pass
    try:
        if text.endswith("Z"):
            text = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def packet_length(pkt: object) -> int:
    """Length of the *captured* packet bytes without re-serializing.

    len(pkt) on a scapy Packet rebuilds the packet; for packets read from a
    capture, pkt.original holds the raw bytes and is authoritative. This is
    the caplen: on a snaplen-truncated capture it is shorter than what was on
    the wire — see :func:`packet_wirelen`.
    """
    if type(pkt) is _LitePacket:
        return len(pkt.frame)  # type: ignore[attr-defined]
    original = frame_bytes(pkt)[0] if getattr(pkt, "wirelen", None) is not None else getattr(pkt, "original", None)
    if isinstance(original, (bytes, bytearray)):
        return len(original)
    try:
        return int(len(pkt))  # type: ignore[arg-type]
    except Exception:
        return 0


def packet_wirelen(pkt: object) -> int:
    """Length of the packet as it was on the wire.

    scapy's pcap readers record the header's ``orig_len`` on ``pkt.wirelen``;
    when it is missing (a packet built in memory) the captured length is the
    best available answer. Byte totals reported as "traffic volume" should use
    this, and ``wirelen > caplen`` is the signature of a truncated capture.
    """
    wirelen = getattr(pkt, "wirelen", None)
    if isinstance(wirelen, int) and wirelen > 0:
        return wirelen
    return packet_length(pkt)


@functools.lru_cache(maxsize=32)
def _printable_runs(min_len: int) -> "re.Pattern[bytes]":
    return re.compile(rb"[\x20-\x7e]{%d,}" % min_len)


def extract_ascii_strings(
    data: bytes, min_len: int = 4, max_len: int = 200
) -> list[str]:
    """Extract printable-ASCII runs (>= min_len) from a byte buffer.

    Canonical implementation shared by the protocol modules. Runs are split on
    any non-printable byte and decoded latin-1; a run at the very end of the
    buffer is kept. One regex scan (the maximal runs a byte loop would flush)
    instead of a Python loop per byte: --threats spent 30 s here.
    """
    if not data:
        return []
    if min_len < 1:
        return _ascii_strings_loop(data, min_len, max_len)
    return [run.decode("latin-1")[:max_len] for run in _printable_runs(min_len).findall(data)]


def _ascii_strings_loop(data: bytes, min_len: int, max_len: int) -> list[str]:
    results: list[str] = []
    current = bytearray()
    for b in data:
        if 32 <= b <= 126:
            current.append(b)
        else:
            if len(current) >= min_len:
                results.append(current.decode("latin-1", errors="ignore")[:max_len])
            current = bytearray()
    if len(current) >= min_len:
        results.append(current.decode("latin-1", errors="ignore")[:max_len])
    return results


_TCP_FLAG_BITS: tuple[tuple[str, int], ...] = (
    ("F", 0x01), ("S", 0x02), ("R", 0x04), ("P", 0x08),
    ("A", 0x10), ("U", 0x20), ("E", 0x40), ("C", 0x80),
)


def tcp_segment_length(tcp_layer: object, ip_layer: object) -> Optional[int]:
    """Application data bytes of a TCP segment, from the IP/TCP header lengths.

    ``len(tcp_layer.payload)`` is wrong for small frames: scapy hangs the
    Ethernet padding (frames are padded to the 60-byte minimum) under TCP, so
    a data-less SYN/RST/probe reports up to 6 bytes of "payload". Header
    arithmetic is immune to padding. Returns None when the lengths are not
    available (no IP layer), so callers can fall back explicitly.
    """
    if ip_layer is None:
        return None
    try:
        tcp_hlen = int(getattr(tcp_layer, "dataofs", 0) or 0) * 4 or 20
        ihl = getattr(ip_layer, "ihl", None)
        if ihl:
            total = int(getattr(ip_layer, "len", 0) or 0)
            if total <= 0:
                return None
            return max(0, total - int(ihl) * 4 - tcp_hlen)
        plen = getattr(ip_layer, "plen", None)
        if plen is not None:
            return max(0, int(plen) - tcp_hlen)
    except Exception:
        return None
    return None


def tcp_flags_int(flags: object) -> int:
    """Normalize a scapy TCP flags value (FlagValue/str/int) to an int bitmask."""
    try:
        if isinstance(flags, str):
            value = 0
            for ch, bit in _TCP_FLAG_BITS:
                if ch in flags:
                    value |= bit
            return value
        return int(flags)  # type: ignore[arg-type]
    except Exception:
        return 0


def tcp_flags_text(flags: int) -> str:
    """Bitmask -> the usual letter form (``SA``, ``PA``, ``R``); ``-`` if none."""
    out = "".join(label for label, bit in _TCP_FLAG_BITS if flags & bit)
    return out or "-"


# Top-level domains a domain-shaped token in free text must end with to be
# counted as a domain: every delegated country code, the legacy generics,
# common new generics and the internal suffixes analysts meet. Without it
# HTML/JavaScript ("element.value", "n.push", "window.Document") filled the
# strings report's domain ranking.
KNOWN_TLDS = frozenset("""
ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo bq br bs bt bw by bz
ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm
fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it
je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn
mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps
pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj
tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw
com net org edu gov mil int arpa info biz name pro aero coop museum mobi asia tel travel jobs cat post xxx
app dev page cloud online site website store shop tech xyz top club live life news blog email world today
space fun icu buzz link click guru agency digital network systems services solutions support center company
group media zone one global host win bid loan work men vip ltd llc inc art design studio software tools wiki
academy social chat team ninja rocks cool cafe city download stream video tube photo photos pics games game
fit health care finance money bank insurance law legal capital ventures fund trade market exchange cash
credit deals sale gift lol wtf kim moe ooo ink help how pink red blue black green gold plus best mba
university college school education science bio eco energy earth farm garden pet surf golf run casino bet
hotel tours cars auto taxi rest bar pub wine beer pizza menu recipes cooking events party community church
house homes rent land estate realty properties directory guide reviews report review express direct
domains hosting webcam porn sex sexy adult dating date love xin wang ren top
google microsoft apple amazon azure windows bing office xbox youtube android chrome play search goog
local localdomain lan corp internal intranet home
""".split())


def plausible_domain(name: str) -> bool:
    """A domain-shaped token whose last label is a known top-level domain,
    written in one case (a mixed-case "hR" is a minified-JavaScript name)."""
    labels = str(name or "").strip().rstrip(".").split(".")
    if len(labels) < 2 or not all(labels):
        return False
    tld = labels[-1]
    return tld.lower() in KNOWN_TLDS and tld in (tld.lower(), tld.upper())


def ranked_slice(items: list, keep: int, tail: int = 10) -> list:
    """``items`` (ranked most to least frequent) cut to ``keep`` entries that
    still end with the true bottom ``tail``: what a report's top and bottom
    view needs from an analyzer that cannot keep everything."""
    items = list(items)
    if len(items) <= keep:
        return items
    tail = max(0, min(tail, keep))
    return items[: keep - tail] + (items[-tail:] if tail else [])


def x509_names(cert: object) -> tuple[str, str]:
    """(subject, issuer) as RFC 4514 strings, never raising.

    ``cryptography`` parses names lazily: a certificate that loads fine can
    still raise on ``cert.subject`` (invalid UTF-8 in a UTF8String CN), which
    used to abort --tls/--certificates/--threats on one hostile handshake.
    """
    names = []
    for attr in ("subject", "issuer"):
        try:
            names.append(getattr(cert, attr).rfc4514_string())
        except Exception:  # noqa: BLE001 - malformed name in an attacker cert
            names.append("<unparseable name>")
    return names[0], names[1]
