"""One text tried against the usual encodings, several of them deep, and with a
key against XOR, AES and RSA. What comes out readable leads; the rest is only
listed, for nearly every encoding makes something of any text."""

from __future__ import annotations

import base64
import binascii
import bz2
import html
import lzma
import quopri
import re
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterator, Optional, Union
from urllib.parse import unquote_to_bytes

from .ctf import flags_in
from .file_types import NO_SIGNATURE, detect_file_type_bytes
from .secrets import web_token
from .strings import reads
from .utils import plural

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.serialization import load_der_private_key, load_pem_private_key
except Exception:  # pragma: no cover
    hashes = rsa_padding = RSAPrivateKey = Cipher = algorithms = modes = None  # type: ignore[assignment,misc]
    load_der_private_key = load_pem_private_key = None  # type: ignore[assignment]

# A kilobyte of input can unpack to gigabytes.
MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
_DEEP = 4
_SHOWN = 2000  # characters of a result
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_HEX_RE = re.compile(r"(?:(?:0x|\\x)?[0-9A-Fa-f]{2}[\s:,;-]*)+")
_ENGLISH = {letter: share for letter, share in zip(
    "etaoinshrdlcumwfgypbvkjxqz", (12.7, 9.1, 8.2, 7.5, 7.0, 6.7, 6.3, 6.1, 6.0, 4.3, 4.0, 2.8, 2.8, 2.4, 2.4, 2.2, 2.0, 2.0, 1.9, 1.5, 1.0, 0.8, 0.2,
                                   0.2, 0.1, 0.1))}
# Backwards English has vowels in the right places, too: only its words tell.
_WORDS = frozenset("""
    a about access account after again all also am an and another answer any anyone are as ask at attack away back bank be because been before
    being between both but by bye call can change check click close code come command could data day dear delete did do does done door down each
    email end even every execute few file find first flag for found free friend from full get give go going good got great had hand has have he
    hello help her here hi him his home house how i if in information inside into is it its just keep key kind know last left less life like line
    link little live local log login long look made make man manager many may me meet meeting message might money more morning most move much must
    my name need network never new next night no not nothing now number of off office old on once one only open or order other our out over own
    page part party password pay people phone place plan please point problem program public put question read right room run same say second
    secret security see send sent server service set she should show side since small so some something soon start state station still stop such
    system take tell than thank that the their them then there these they thing think this those three through time to today tomorrow tonight too
    transfer turn two under until up update us use used user using very wait want was way we week welcome well went were what when where which
    while who why will windows with without work world would write wrong year yes yet you your admin root shell test cmd powershell http https www
    com net org
""".split())
_LONG_WORD_RE = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_NAMED_RE = re.compile(r"(?i)\b(?:https?|ftp)://\w|\bwww\.\w|\w\.(?:com|net|org|exe|dll|ps1|bat|txt|php|html?)\b")


@dataclass(frozen=True)
class DecodeResult:
    encoding: str  # "Base64 in hex": the outermost last
    text: str  # in hex where it is none
    readable: bool
    file_type: str = ""  # of what begins as a file does
    size: int = 0  # its bytes


@dataclass(frozen=True)
class DecodeSummary:
    source: str
    reads: bool = False  # as it is
    results: list[DecodeResult] = field(default_factory=list)  # the readable ones first, then files
    errors: list[str] = field(default_factory=list)


# --- Bytes and text ---------------------------------------------------------


def _bounded_zlib(data: bytes, wbits: int) -> bytes:
    unpack = zlib.decompressobj(wbits)
    out = unpack.decompress(data, MAX_DECOMPRESSED_BYTES)
    if unpack.unconsumed_tail:
        raise ValueError(f"unpacks to more than {plural(MAX_DECOMPRESSED_BYTES, 'byte')}")
    return out


def _unpacked(data: bytes) -> tuple[bytes, str]:
    """What a compressed text holds, and how it was compressed."""
    try:
        if data[:2] == b"\x1f\x8b":
            return _bounded_zlib(data, 16 + zlib.MAX_WBITS), "gzip"
        if data[:1] == b"\x78" and len(data) > 2 and int.from_bytes(data[:2], "big") % 31 == 0:
            return _bounded_zlib(data, zlib.MAX_WBITS), "zlib"
        if data[:3] == b"BZh":
            return bz2.BZ2Decompressor().decompress(data, MAX_DECOMPRESSED_BYTES), "bzip2"
        if data[:6] == b"\xfd7zXZ\0" or data[:3] == b"\x5d\0\0":
            return lzma.LZMADecompressor().decompress(data, MAX_DECOMPRESSED_BYTES), "xz"
    except (OSError, ValueError, EOFError, zlib.error, lzma.LZMAError):
        pass
    return data, ""


def _plain(text: str) -> bool:
    return bool(text) and sum(char.isprintable() or char in "\r\n\t" for char in text) >= 0.95 * len(text)


def _text(data: bytes) -> str:
    """Bytes as text, in the alphabet that fits; nothing where none does."""
    wide = len(data) >= 4 and not len(data) % 2
    order = "utf-16-le" if wide and not any(data[1:40:2]) else "utf-16-be" if wide and not any(data[:40:2]) else ""
    for alphabet in filter(None, (order, "utf-8")):
        try:
            text = data.decode(alphabet)
        except UnicodeDecodeError:
            continue
        if _plain(text):
            return text
    return ""


def _as_text(data: bytes) -> str:
    """What bytes hold: text, with the few of it that are none in hex; or hex."""
    shown = sum(0x20 <= byte < 0x7F for byte in data)
    return _text(data) or ("".join(chr(byte) if 0x20 <= byte < 0x7F else f"\\x{byte:02x}" for byte in data) if shown * 4 >= len(data) * 3
                           else data.hex(" "))


def _known(text: str, least: int = 1) -> int:
    """How many of its letters belong to common words."""
    return sum(len(word) for word in re.split(r"[\s=&,;:/_.!?'\"()-]+", text.lower()) if len(word) >= least and word in _WORDS)


def _speaks(text: str) -> bool:
    """Whether a text stands the right way round: common words make up a quarter
    of it, or it holds a link, the name of a file or a flag."""
    return _plain(text) and (_known(text) * 4 >= len(text) - text.count(" ") or _known(text, 4) >= 8
                             or bool(flags_in(text) or _NAMED_RE.search(text)))


def _tells(text: str) -> bool:
    return _speaks(text) or _plain(text) and (reads(text) or bool(re.search(r"[{\[]\s*\"|\w+=\w|\w+://\w|\{\w{4,}\}", text)))


# --- Encodings --------------------------------------------------------------


def _percent(text: str) -> bytes:
    spaces = "%20" not in text and re.search(r"\w\+\w", text)  # a form writes "+" for them
    return unquote_to_bytes(text.replace("+", " ") if spaces else text)


def _base64(text: str) -> bytes:
    text = "".join(text.split()).rstrip("=").replace("-", "+").replace("_", "/")
    if len(text) < 2 or len(text) % 4 == 1:
        raise ValueError("no Base64")
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def _base32(text: str) -> bytes:
    text = "".join(text.split()).rstrip("=")
    return base64.b32decode(text + "=" * (-len(text) % 8), casefold=True)


def _base58(text: str) -> bytes:
    number = 0
    for char in text.strip():
        number = number * 58 + _BASE58.index(char)
    zeros = len(text.strip()) - len(text.strip().lstrip("1"))
    return bytes(zeros) + number.to_bytes((number.bit_length() + 7) // 8, "big")


def _hex(text: str) -> bytes:
    if not _HEX_RE.fullmatch(text.strip()):
        raise ValueError("no hex")
    return bytes.fromhex(re.sub(r"0x|\\x|[\s:,;-]", "", text))


def _numbers(base: int, digits: str) -> Callable[[str], bytes]:
    def decode(text: str) -> bytes:
        parts = re.split(r"[\s,;:|]+", text.strip())
        if len(parts) == 1 and base == 2 and len(text.strip()) % 8 == 0:
            parts = re.findall(".{8}", text.strip())
        if not all(re.fullmatch(digits, part) for part in parts):
            raise ValueError("no such numbers")
        return bytes(int(part, base) for part in parts)

    return decode


def _shifted(text: str, by: int) -> str:
    return "".join(chr((ord(char) - start + by) % 26 + start) if char.isascii() and char.isalpha() else char
                   for char in text for start in (97 if char.islower() else 65,))


def _likeness(text: str) -> float:
    """How far the letters of a text are from those of English: less is nearer."""
    counts = Counter(char for char in text.lower() if char in _ENGLISH)
    total = sum(counts.values()) or 1
    return sum((100 * counts[letter] / total - share) ** 2 / share for letter, share in _ENGLISH.items())


def _caesar(text: str) -> tuple[int, str]:
    return max(((by, _shifted(text, -by)) for by in range(1, 26)), key=lambda row: (_known(row[1]), -_likeness(row[1])))


def _rot47(text: str) -> str:
    return "".join(chr(33 + (ord(char) - 33 + 47) % 94) if 33 <= ord(char) <= 126 else char for char in text)


def _atbash(text: str) -> str:
    return "".join(chr(219 - ord(char)) if "a" <= char <= "z" else chr(155 - ord(char)) if "A" <= char <= "Z" else char for char in text)


# (name, what the text must look like, how it is undone)
_ENCODINGS: tuple[tuple[str, "re.Pattern[str]", Callable[[str], Union[bytes, str]]], ...] = tuple((name, re.compile(shape, re.DOTALL), undo) for name,
                                                                                                  shape, undo in (
    ("percent signs", r".*%[0-9A-Fa-f]{2}.*", _percent),
    ("HTML entities", r".*&(?:#\d+|#x[0-9A-Fa-f]+|\w{2,8});.*", html.unescape),
    ("quoted-printable", r".*=[0-9A-F]{2}.*", lambda text: quopri.decodestring(text.encode("latin-1", "ignore"))),
    ("escapes", r".*\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|[0-7]{3}).*",
     lambda text: text.encode("latin-1", "backslashreplace").decode("unicode_escape")),
    ("binary numbers", r"[01\s,;:|]{8,}", _numbers(2, "[01]{7,8}")),
    ("decimal numbers", r"\d{2,3}(?:[\s,;:|]+\d{2,3})+", _numbers(10, r"\d{1,3}")),
    ("octal numbers", r"[0-7]{2,3}(?:[\s,;:|]+[0-7]{2,3})+", _numbers(8, "[0-7]{2,3}")),
    ("hex", r"[\s0-9A-Fa-fx\\:,;-]{4,}", _hex),
    ("Base32", r"[A-Za-z2-7\s]{8,}(?:=+\s*)?", _base32),
    ("Base64", r"[A-Za-z0-9+/_\s-]{4,}(?:={1,2}\s*)?", _base64),
    ("Base58", rf"\s*[{_BASE58}]{{8,}}\s*", _base58),
    ("Base85", r"\s*[!-~]{5,}\s*", lambda text: base64.b85decode(text.strip())),
    ("Ascii85", r"\s*[!-~]{5,}\s*", lambda text: base64.a85decode(text.strip(), adobe=text.strip().startswith("<~"))),
    ("Punycode", r"\s*(?:[\w-]+\.)*xn--[\w-]+(?:\.[\w-]+)*\s*", lambda text: text.strip().encode("ascii").decode("idna")),
))


def _undone(text: str) -> Iterator[tuple[str, Union[str, bytes]]]:
    """(name, result) of every encoding that a text can be read as; what is no
    text comes in bytes."""
    for name, shape, undo in _ENCODINGS:
        if not shape.fullmatch(text):
            continue
        try:
            data = undo(text)
        except (ValueError, IndexError, OverflowError, UnicodeError, binascii.Error):
            continue
        if isinstance(data, bytes):
            data, packed = _unpacked(data)
            name = f"{packed} in {name}" if packed else name
            data = _text(data) or data
        if data and data != text:
            yield name, data


def _in_words(text: str) -> Iterator[tuple[str, str]]:
    """What single words of a text hold, such as the command behind "-enc"."""
    for word in _LONG_WORD_RE.findall(text):
        if word != text.strip() and not reads(word):
            for name, result in _undone(word):
                if name.endswith(("Base64", "hex")) and isinstance(result, str) and _tells(result):
                    yield f"{name}, one word", result


def _turned(text: str) -> Iterator[tuple[str, str]]:
    """Ciphers that only move letters."""
    if len(text.strip()) < 4:
        return
    if sum(char.isalpha() for char in text) >= 4:
        yield "ROT13", _shifted(text, 13)
        by, best = _caesar(text)
        if by != 13:
            yield f"Caesar, {plural(by, 'letter')} on", best
        yield "Atbash", _atbash(text)
    yield "ROT47", _rot47(text)
    yield "backwards", text[::-1]


def _worth(byte: int) -> float:
    """How much a byte speaks for a text in English."""
    char = chr(byte)
    if char == " ":
        return 13.0
    if char.lower() in _ENGLISH:
        return _ENGLISH[char.lower()] / (1 if char in _ENGLISH else 2)
    return 0.0 if char.isprintable() or char in "\r\n\t" else -20.0


def _one_byte(text: str) -> Iterator[tuple[str, str]]:
    """XOR with a single byte, found by trying each of them."""
    for name, undo in (("hex", _hex), ("Base64", _base64)):
        try:
            data = undo(text)
        except (ValueError, binascii.Error):
            continue
        if len(data) < 8:
            continue
        best = max(range(1, 256), key=lambda key: sum(_worth(byte ^ key) for byte in data))
        found = _text(bytes(byte ^ best for byte in data))
        if _speaks(found) and not _tells(_text(data)):
            yield f"XOR with 0x{best:02x} in {name}", found


# --- With a key -------------------------------------------------------------


def _forms(text: str) -> dict[bytes, str]:
    """The bytes that a text can stand for, and the encoding they were in."""
    out = {text.encode("utf-8", "surrogateescape"): ""}
    for name, undo in (("hex", _hex), ("Base64", _base64)):
        try:
            out.setdefault(undo(text), name)
        except (ValueError, binascii.Error):
            continue
    return out


def _with_xor(source: str, key: str) -> Iterator[tuple[str, str]]:
    keys = [key.encode()] + ([_hex(key)] if key.lower().startswith("0x") else [])
    for data, form in _forms(source).items():
        for one in keys:
            yield "XOR" + (f" in {form}" if form else ""), _as_text(bytes(byte ^ one[at % len(one)] for at, byte in enumerate(data)))


def _with_aes(source: str, key: str) -> Iterator[tuple[str, str]]:
    keys = [one for one in _forms(key) if len(one) in (16, 24, 32)]
    if not keys:
        raise ValueError("an AES key has 16, 24 or 32 bytes, as text, hex or Base64")
    for data, form in _forms(source).items():
        if len(data) < 16 or len(data) % 16:
            continue
        for one in keys:
            for name, mode, body in (("ECB", modes.ECB(), data), ("CBC, no start value", modes.CBC(bytes(16)), data),
                                     ("CBC, start value in front", modes.CBC(data[:16]), data[16:])):
                if not body:
                    continue
                undo = Cipher(algorithms.AES(one), mode).decryptor()
                plain = undo.update(body) + undo.finalize()
                pad = plain[-1]
                if 1 <= pad <= 16 and plain.endswith(bytes([pad]) * pad):
                    plain = plain[:-pad]
                yield f"AES ({name})" + (f" in {form}" if form else ""), _as_text(plain)


def _with_rsa(source: str, key: str) -> Iterator[tuple[str, str]]:
    text = Path(key[1:]).expanduser().read_text(encoding="utf-8", errors="replace") if key.startswith("@") else key
    private = None
    for data in _forms(text.strip()):
        for load in (load_pem_private_key, load_der_private_key):
            try:
                private = private or load(data, password=None)
            except Exception:  # noqa: BLE001 -- not in this form
                continue
    if not isinstance(private, RSAPrivateKey):
        raise ValueError("no RSA private key in PEM or DER, without a passphrase")
    ways = [("PKCS #1", rsa_padding.PKCS1v15())] + [
        (f"OAEP, {name}", rsa_padding.OAEP(mgf=rsa_padding.MGF1(algorithm=kind()), algorithm=kind(), label=None)) for name,
        kind in (("SHA-1", hashes.SHA1), ("SHA-256", hashes.SHA256))]
    for data, form in _forms(source).items():
        if len(data) != private.key_size // 8:
            continue
        for name, way in ways:
            try:
                yield f"RSA ({name})" + (f" in {form}" if form else ""), _as_text(private.decrypt(data, way))
            except ValueError:
                continue


# --- All together -----------------------------------------------------------


def _json_token(text: str) -> Iterator[tuple[str, str]]:
    token = web_token(text.strip())
    if token is not None and not token.encrypted:
        head, claims = (_as_text(_base64(part)) for part in text.strip().split(".")[:2])
        yield "JSON web token", f"{head} {claims}"


def analyze_decode(source: str, xor_key: Optional[str] = None, aes_key: Optional[str] = None, rsa_key: Optional[str] = None) -> DecodeSummary:
    text = str(source or "").replace("\r\n", "\n")
    found: dict[str, tuple[str, int]] = {}  # text: (its encoding, how deep)
    errors: list[str] = []
    for key, way, name in ((xor_key, _with_xor, "XOR"), (aes_key, _with_aes, "AES"), (rsa_key, _with_rsa, "RSA")):
        if not key:
            continue
        if Cipher is None and way is not _with_xor:
            errors.append(f"{name} needs the package cryptography.")
            continue
        try:
            before = len(found)
            for encoding, result in way(text, str(key)):
                found.setdefault(result, (encoding, 1))
            if len(found) == before:
                errors.append(f"The input has no length that {name} makes.")
        except Exception as exc:  # noqa: BLE001 -- said, and the rest goes on
            errors.append(f"{name}: {exc or type(exc).__name__}.")
    for encoding, result in (*_json_token(text), *_one_byte(text)):
        found.setdefault(result, (encoding, 1))
    queue = [(text, "", 0)]
    turned: set[str] = set()
    files: dict[str, tuple[str, int]] = {}
    while queue and len(found) < 500:
        value, way, depth = queue.pop(0)
        for name, result in (*_undone(value), *_in_words(value)):
            encoding = f"{name} in {way}" if way else name
            if isinstance(result, bytes):
                file_type = detect_file_type_bytes(result)
                result, size = _as_text(result) if file_type in NO_SIGNATURE else result.hex(" "), len(result)
                if file_type not in NO_SIGNATURE:
                    files.setdefault(result, (file_type, size))
            elif result not in found and result != text and depth + 1 < _DEEP and len(result) >= 4:
                queue.append((result, encoding, depth + 1))
            if result != text:
                found.setdefault(result, (encoding, depth + 1))
        if not _speaks(value):
            for name, result in _turned(value):
                if (_speaks(result) or not way) and result not in found and result != text:
                    found[result] = (f"{name} in {way}" if way else name, depth + _DEEP)
                    turned.add(result)
    rows = [((not good, result not in files, depth), DecodeResult(encoding, result[:_SHOWN], good, *files.get(result, ("", 0))))
            for result, (encoding, depth) in found.items() for good in (_speaks(result) if result in turned else _tells(result),)]
    return DecodeSummary(source=text, reads=_speaks(text), results=[row for _order, row in sorted(rows, key=lambda row: row[0])], errors=errors)
