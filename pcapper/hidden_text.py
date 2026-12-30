"""What a text hides behind an encoding: programs, archives, script code,
commands and code that loads another page, written as Base64, as hexadecimal or
as the codes of characters. Such encodings are on many pages, for images, fonts
and settings; what counts is what comes out."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import zlib
from dataclasses import dataclass, replace
from typing import Callable, Iterator, Optional

from .command_lines import commands_in
from .file_types import decode_program, detect_file_type_bytes, is_text, script_type, what_runs

_MOST_FOUND, _LONGEST, _DEEPEST = 50, 1 << 26, 3  # things in one text, bytes of a text, encodings one inside the other
_LEAST, _SMALLEST_FILE = 24, 200  # bytes that come out
_MOST_UNPACKED = 1 << 27  # bytes that come out of everything packed in one text
_FILES = {"ZIP/Office": "a ZIP archive or Office document", "OLE2/Office": "an Office document", "OneNote": "a OneNote file", "RAR": "a RAR archive",
          "7Z": "a 7-Zip archive", "CAB": "a CAB archive", "ISO": "a disk image"}
_LOADS = re.compile(rb"<(iframe|script|object|embed|applet)\b", re.IGNORECASE)
_ADDRESS = re.compile(rb"https?://[\w.-]+(?::\d+)?[^\0-\x20\"'<>\\)]{0,200}", re.IGNORECASE)
# Addresses that name a format rather than a place: namespaces, the makers of
# Flash and Java, and what stands behind xmlns.
_NAMESPACE = re.compile(rb"(?i)//(?:www\.w3\.org|schemas\.|javafx\.com|ns\.adobe\.com|(?:www|download|fpdownload)\.(?:macromedia|adobe)\.com|java\.(?:sun|com))")


def _from_base64(token: bytes) -> bytes:
    bare = re.sub(rb"[\s=]", b"", token)
    return base64.b64decode(bare + b"=" * (-len(bare) % 4))


def _from_numbers(base: int, form: bytes) -> Callable[[bytes], bytes]:
    return lambda token: bytes(value for value in (int(number, base) for number in re.findall(form, token)) if value < 256)


# The name of the encoding, how its text looks, and what it stands for.
_ENCODINGS: tuple[tuple[str, re.Pattern[bytes], Callable[[bytes], bytes]], ...] = (
    # Only from where such characters begin: what is too short from there on is so from the next one, too.
    ("Base64", re.compile(rb"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{60,76}\r?\n)*[A-Za-z0-9+/]{32,}={0,2}"), _from_base64),
    ("hexadecimal", re.compile(rb"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){24,}(?![0-9A-Fa-f])"), binascii.unhexlify),
    ("hexadecimal", re.compile(rb"(?:\\x[0-9A-Fa-f]{2}){24,}"), _from_numbers(16, rb"x(..)")),
    ("percent codes", re.compile(rb"(?:%[0-9A-Fa-f]{2}){24,}"), _from_numbers(16, rb"%(..)")),
    ("character codes", re.compile(rb"(?:\\u00[0-9A-Fa-f]{2}){24,}"), _from_numbers(16, rb"u(....)")),
    ("character codes", re.compile(rb"(?:&#\d{2,3};){24,}"), _from_numbers(10, rb"\d+")),
    ("character codes", re.compile(rb"(?:\d{2,3}[ \t]*,[ \t\r\n]*){23,}\d{2,3}"), _from_numbers(10, rb"\d+")),
)


@dataclass(frozen=True)
class Hidden:
    kind: str  # "Executable", "Script", "Command", "File" (an archive or a document), "Page code"
    what: str  # "a VBScript", "a ZIP archive with invoice.exe", "code that loads an <iframe>"
    runs: bool  # by itself, or something in it does
    encoding: str
    size_bytes: int  # that came out
    sha256: str
    address: str = ""  # the first in it that names a place


def _judge(data: bytes) -> Optional[tuple[str, str, bool]]:
    """What some bytes are, if that is worth hiding."""
    if data[:2] == b"MZ" and (at := int.from_bytes(data[60:64], "little")) < 0x1000 and data[at : at + 2] == b"PE":
        return "Executable", "a Windows program", True
    program = decode_program(data)
    if program:
        return "Executable", f"a Windows program, itself under {program[0]}", True
    script = script_type(data)
    if script:
        return "Script", f"a {script if script.endswith('Script') or script[0] == 'P' else script.lower()}", True
    if is_text(data[:4096]):
        commands = commands_in(data[:65536].decode("latin-1"))
        if commands:
            return "Command", f"a command line ({commands[0].what})", True
        tag = _LOADS.search(data)
        return ("Page code", f"code that loads an <{tag.group(1).decode().lower()}>", False) if tag else None
    kind = detect_file_type_bytes(data)
    if kind not in _FILES or len(data) < _SMALLEST_FILE:
        return None
    inside = what_runs(data, kind)
    whole = _FILES[kind] if not inside or kind != "ZIP/Office" else "an Office document" if inside == "a macro" else "a ZIP archive"
    return "File", f"{whole} with {inside}" if inside else whole, bool(inside)


_LONG_RUN = re.compile(rb"[A-Za-z0-9+/]{32}")
# What a text must have how often before it is worth looking for each of them: counting is quick.
_NEEDS = (None, None, (b"\\x", 24), (b"%", 24), (b"\\u00", 24), (b"&#", 24), (b",", 23))


def _encodings_in(text: bytes) -> Iterator[tuple[str, re.Pattern[bytes], Callable[[bytes], bytes]]]:
    run = _LONG_RUN.search(text) is not None
    for encoding, needs in zip(_ENCODINGS, _NEEDS):
        if run if needs is None else text.count(needs[0]) >= needs[1]:
            yield encoding


def _address_in(data: bytes) -> str:
    found = (match for match in _ADDRESS.finditer(data) if b"xmlns" not in data[max(0, match.start() - 20) : match.start()])
    return next((match.group().decode("latin-1") for match in found if not _NAMESPACE.search(match.group())), "")


def _plain(data: bytes, room: Optional[list[int]] = None) -> tuple[bytes, str]:
    """What is packed with GZIP or written with two bytes for each character,
    as PowerShell takes its commands. ``room`` holds how many bytes may still
    come out of what the whole text packs."""
    if data[:3] == b"\x1f\x8b\x08":
        room = room or [_MOST_UNPACKED]
        try:
            plain = zlib.decompressobj(31).decompress(data, max(1 << 16, min(1 << 24, room[0])))
            room[0] -= len(plain)
            return plain, "GZIP in "
        except zlib.error:
            return data, ""
    if data[1:400:2].count(0) > len(data[:400]) // 3 and is_text(data[:400:2]):
        return data.decode("utf-16-le", "replace").lstrip("\ufeff").encode("utf-8", "replace"), ""
    return data, ""


def hidden_in(text: bytes, depth: int = _DEEPEST, room: Optional[list[int]] = None) -> list[Hidden]:
    """What a text hides, each thing once."""
    if len(text) > _LONGEST:
        return []
    room = room or [_MOST_UNPACKED]
    if text[:2] == b"\xff\xfe":
        text = _plain(text)[0]
    if not is_text(text[:4096]):
        return []
    found: dict[str, Hidden] = {}
    for encoding, looks, decode in _encodings_in(text):
        for token in looks.finditer(text):
            if len(found) >= _MOST_FOUND:
                break
            try:
                data, packed = _plain(decode(token.group()), room)
            except (ValueError, binascii.Error):
                continue
            if len(data) < _LEAST:
                continue
            judged = _judge(data)
            if judged:
                digest = hashlib.sha256(data).hexdigest()
                found.setdefault(digest, Hidden(*judged, packed + encoding, len(data), digest, "" if judged[0] in ("File", "Executable") else _address_in(data)))
            elif depth > 1:
                for more in hidden_in(data, depth - 1, room):
                    found.setdefault(more.sha256, replace(more, encoding=f"{more.encoding} in {packed}{encoding}"))
    return list(found.values())
