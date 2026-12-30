"""Values that were only encoded, and what they hold: JSON web tokens (who
issued them for whom, how they are signed, until when they are good), private
keys, and text in Base64, hex or needless percent signs. What such a value opens
a door with isn't printed here: logons and tokens as credentials are ``--creds``'
to show, encoded programs and commands ``--obfuscation``'s."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional
from urllib.parse import unquote_to_bytes

from .command_lines import commands_in
from .files import _safe_decompress
from .pcap_cache import PcapMeta
from .payloads import Line, Payloads, TextLines
from .rollup import rollup_path
from .strings import reads, words_in
from .utils import env_int, memoize_analysis, redact_sensitive_text
from .webrequests import WebReader, _Request

MAX_VALUES = env_int("PCAPPER_MAX_SECRETS", 20_000, minimum=1)
_LONGEST = 8192  # characters of an encoded value; a longer one is a file or a program
_MOST_TEXT = 1 << 16  # that a compressed value may grow to
_LAYERS = 4

_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])e[yw][A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"
                       r"(?:\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?(?![A-Za-z0-9_-])")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=_-])|[A-Za-z0-9_-]{16,}={0,2}(?![A-Za-z0-9+/=_-]))")
_HEX_RE = re.compile(r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z])")
_PERCENT_RE = re.compile(r"(?:[\w.~+/=&?:@-]|%[0-9A-Fa-f]{2}){4,}")
_NEEDLESS_RE = re.compile(r"%(?:3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa])")  # letters and digits, which no address has to encode
_WHOLE_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{56,}={0,2}")
_KEY_RE = re.compile(r"-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP|SSH2 ENCRYPTED) )?"
                     r"PRIVATE KEY(?: BLOCK)?-----(?:(?:\\r)?\\n([A-Za-z0-9+/]{40,}))?")
_KEY_BODY_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_LOGON_RE = re.compile(r"(?i)(?:proxy-)?authorization: *(?:basic|ntlm|negotiate|digest) "
                       r"|AUTH(?:ENTICATE)? (?:PLAIN|LOGIN|NTLM|CRAM-MD5|XOAUTH2|GSSAPI)\b")
_PAIR_RE = re.compile(r"([\w.@\\-]{1,64}):(\S{3,})")
_NAMED_RE = re.compile(r"(?:^|[&;,\s{\"'])[A-Za-z_][\w.\[\]-]{1,40}[\"']?\s*[=:]\s*[^\s=&;:]")
_FIELDS_RE = re.compile(r"[\w.\[\]-]{2,40}=[^=]")
_LINK_RE = re.compile(r"[a-z][a-z0-9+.-]{1,15}://[^\s/]{3,}")

# How mail headers write other alphabets (RFC 2047), and pages their pictures.
_USUAL_RE = re.compile(r"(?i)(?:=\?[\w-]+\?B\?|data:(?:image|font|application/(?:x-)?font)[\w./;=+-]*;base64,)$")

# Where a value stands, by the text in front of it.
_HEADER_RE = re.compile(r"([A-Za-z][\w-]{1,40}): ")
_NAME_RE = re.compile(r"(?:^|[?&;,\s])([\w.\[\]-]{1,60})=\"?$")
_JSON_NAME_RE = re.compile(r"\\?[\"']([\w.$-]{1,60})\\?[\"']\s*:\s*\\?[\"']$")
_XML_NAME_RE = re.compile(r"<([\w:.-]{1,60})(?:\s[^<>]*)?>\s*$")

_WHO = ("preferred_username", "upn", "unique_name", "email", "username", "user", "name", "sub")
_REFUSED = frozenset({401, 403})


@dataclass
class _Sent:
    """Who sent it to whom, where it stood, and how often."""

    count: int = 0
    place: str = ""
    src: str = ""
    src_port: int = 0
    dst: str = ""
    dst_port: int = 0
    protocol: str = ""
    from_server: Optional[bool] = None
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    @property
    def ends(self) -> tuple:
        return self.src, self.src_port, self.dst, self.dst_port, self.protocol


@dataclass
class WebToken(_Sent):
    """A JSON web token (RFC 7519), told apart by its digest."""

    digest: str = ""
    algorithm: str = ""  # that it is signed with; "none": it isn't
    issuer: str = ""
    subject: str = ""
    audience: str = ""
    issued: Optional[float] = None
    not_before: Optional[float] = None
    expires: Optional[float] = None
    key_id: str = ""
    claims: list[str] = field(default_factory=list)  # their names
    encrypted: bool = False
    answers: Counter[int] = field(default_factory=Counter)  # to the web requests it came with
    # What makes two tokens the same one, changed: not for the reader.
    identity: tuple = field(default=(), metadata={"export": False})
    signature: str = field(default="", metadata={"export": False})
    values: dict[str, str] = field(default_factory=dict, metadata={"export": False})

    @property
    def signed(self) -> bool:
        return self.algorithm.lower() != "none" and (self.encrypted or bool(self.signature))


@dataclass
class DecodedValue(_Sent):
    encoding: str = ""  # "Base64 in hex": the outermost last
    text: str = ""  # what it says, secrets in it masked
    size: int = 0  # characters of the encoded value


@dataclass
class PrivateKey(_Sent):
    kind: str = ""
    protected: bool = False  # by a passphrase


@dataclass(frozen=True)
class SecretsSummary:
    path: Path
    total_packets: int = 0
    tokens: list[WebToken] = field(default_factory=list)
    values: list[DecodedValue] = field(default_factory=list)
    keys: list[PrivateKey] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    sealed: Counter[str] = field(default_factory=Counter)  # what is encrypted, and so not read
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# --- Decoding ---------------------------------------------------------------


def _is_name(value: str) -> bool:
    """A name in CamelCase, or a path: made of the letters of Base64 as well."""
    return sum(map(len, words_in(value))) * 3 >= len(value) * 2


def _from_base64(text: str) -> bytes:
    text = text.rstrip("=").replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True) if len(text) % 4 != 1 else b""
    except ValueError:
        return b""


def _as_text(data: bytes) -> str:
    """The bytes as text; "" when they are none, down to the last one."""
    if data[:2] == b"\x1f\x8b" or data[:1] == b"\x78" and int.from_bytes(data[:2], "big") % 31 == 0:
        data = _safe_decompress(data, "gzip" if data[0] == 0x1F else "deflate", _MOST_TEXT)
    wide = len(data) > 7 and not len(data) % 2 and not any(data[1:16:2])
    try:
        text = data.decode("utf-16-le" if wide else "utf-8").rstrip("\0")
    except UnicodeDecodeError:
        return ""
    return text if text.replace("\t", "").replace("\r", "").replace("\n", "").isprintable() else ""


def _layer(value: str) -> tuple[str, str]:
    """(encoding, text) of what a value encodes; empty when it is no encoded text."""
    if _HEX_RE.fullmatch(value):
        text = _as_text(bytes.fromhex(value))
        if text:
            return "hex", text
    if len(value) >= 16 and _BASE64_RE.fullmatch(value) and not value.isdigit() and not _is_name(value):
        data = _from_base64(value)
        text = _as_text(data)
        if text:
            packed = data[:2] == b"\x1f\x8b" or data[:1] == b"\x78" and len(text) > len(data)
            return "Base64 of a compressed text" if packed else "Base64", text
    if len(_NEEDLESS_RE.findall(value)) >= 4:
        text = _as_text(unquote_to_bytes(value))
        if text:
            return "percent signs", text
    return "", ""


def tells(text: str) -> bool:
    """Whether a decoded text says something: a structure, a link, words."""
    text = text.strip()
    if len(text) < 6 or len(set(text)) < 4:
        return False
    if text[0] in "{[" and text[-1] in "}]" and ('"' in text or "'" in text) or _LINK_RE.match(text) or _PAIR_RE.fullmatch(text) and reads(text):
        return True
    return bool(_NAMED_RE.search(text)) and reads(text) or " " in text and reads(text)


def decoded(value: str) -> tuple[str, str]:
    """(encodings, text) of a value, through several layers; empty when what
    comes out says nothing."""
    names: list[str] = []
    text = value
    while len(names) < _LAYERS:
        name, inner = _layer(text.strip())
        if not name:
            break
        names.append(name)
        text = inner
    return (" in ".join(reversed(names)), text) if names and tells(text) else ("", "")


def masked(text: str) -> str:
    """A decoded text without the secrets in it."""
    text = " ".join(text.split())
    pair = _PAIR_RE.fullmatch(text)
    if pair and "://" not in text:
        return f"{pair[1]}:[REDACTED]"
    return redact_sensitive_text(text)


def _json_part(part: str) -> dict[str, Any]:
    try:
        found = json.loads(_from_base64(part).decode("utf-8"))
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def _said(value: object) -> str:
    return ", ".join(map(str, value)) if isinstance(value, list) else "" if value is None else str(value)


def _time(value: object) -> Optional[float]:
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 1e11 else None


def web_token(text: str) -> Optional[WebToken]:
    """The JSON web token in its compact form (RFC 7515, 7516), or None."""
    parts = text.split(".")
    head = _json_part(parts[0])
    if not isinstance(head.get("alg"), str):
        return None
    encrypted = len(parts) == 5
    body = {} if encrypted else _json_part(parts[1])
    if not encrypted and not body:
        return None
    issued = _time(body.get("iat"))
    identity = tuple(str(body[name]) for name in ("jti",) if name in body) or (
        (_said(body.get("iss")), _said(body.get("sub")), issued) if issued and "sub" in body else ())
    return WebToken(
        digest=hashlib.sha256(text.encode()).hexdigest()[:16], algorithm=head["alg"][:40], issuer=_said(body.get("iss"))[:200],
        subject=next((_said(body[name])[:200] for name in _WHO if body.get(name)), ""), audience=_said(body.get("aud"))[:200], issued=issued,
        not_before=_time(body.get("nbf")), expires=_time(body.get("exp")), key_id=_said(head.get("kid"))[:80], claims=sorted(map(str, body))[:60],
        encrypted=encrypted, identity=identity, signature="" if encrypted else hashlib.sha256(parts[2].encode()).hexdigest()[:16] if parts[2] else "",
        values={str(name): hashlib.sha256(repr(value).encode()).hexdigest()[:16] for name, value in list(body.items())[:60]},
    )


def place_of(line: str, at: int) -> str:
    """Where in a message a value stands: the header, cookie or field that has
    it, "" when that can't be told."""
    before = line[max(0, at - 300) : at]
    header = _HEADER_RE.match(line)
    named = _NAME_RE.search(before)
    if header and header.end() <= at:
        if header[1].lower() in ("cookie", "set-cookie"):
            return f"cookie {named[1]}" if named else "cookie"
        return f"{header[1]} header"
    for kind, found in (("field", _JSON_NAME_RE.search(before)), ("element", _XML_NAME_RE.search(before)), ("parameter", named)):
        if found:
            return f"{kind} {found[1]}"
    return "address" if re.match(r"[A-Z]{3,10} \S*$", before) else ""


# --- Reading a capture ------------------------------------------------------


_SHORTEST = 16  # characters of a line that can hold any


class _Lines(TextLines):
    runs = re.compile(rb"[\t\x20-\x7e]{%d,}" % _SHORTEST)


class _Reader:
    def __init__(self, from_server: Callable[[tuple], Optional[bool]]) -> None:
        self.from_server = from_server
        self.tokens: dict[tuple, WebToken] = {}
        self.values: dict[tuple, DecodedValue] = {}
        self.keys: dict[tuple, PrivateKey] = {}
        self.known: dict[str, Optional[WebToken]] = {}
        self.answers: dict[tuple[str, str, str], Counter[int]] = {}
        self.passed = 0  # values beyond the limit
        self._held: dict[tuple, Line] = {}  # a line of Base64, until the next one tells whether it is part of a file
        self._files: set[tuple] = set()  # directions in the middle of one
        self._key: dict[tuple, tuple[Line, str, bool]] = {}  # a private key's first line
        self._asked: set[tuple] = set()  # connections in which a server asked for a logon

    def _add(self, rows: dict, key: tuple, line: Line, place: str, make: Callable[[], Any]) -> None:
        row = rows.get(key)
        if row is None:
            if len(rows) >= MAX_VALUES:
                self.passed += 1
                return
            src, sport, dst, dport, protocol = line.ends
            row = rows[key] = make()
            row.place, row.src, row.src_port, row.dst, row.dst_port, row.protocol = place, src, sport, dst, dport, protocol
            row.from_server, row.packet, row.first_seen, row.last_seen = self.from_server(line.ends), line.packet, line.ts, line.ts
        row.count += 1
        if line.ts is not None:
            row.first_seen = line.ts if row.first_seen is None else min(row.first_seen, line.ts)
            row.last_seen = line.ts if row.last_seen is None else max(row.last_seen, line.ts)

    def line(self, line: Line) -> None:
        ends, text = line.ends, line.text
        if ends in self._key:
            self._key_goes_on(line)
        # What a mail server asks for with "334" or "+", and gets in Base64, is a logon.
        if text.startswith(("334 ", "+ ")):
            self._asked.add((ends[2], ends[3], ends[0], ends[1]))
            return
        if ends[:4] in self._asked:
            self._asked.discard(ends[:4])
            return
        held = self._held.pop(ends, None)
        if len(text) >= 56 and _WHOLE_BASE64_RE.fullmatch(text) and len(text) < _LONGEST:
            if held is not None or ends in self._files:
                self._files.add(ends)
            else:
                self._held[ends] = line
            return
        if ends in self._files:
            self._files.discard(ends)
            if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text):  # its last line
                return
        if held is not None:
            self._read(held)
        self._read(line)

    def _read(self, line: Line) -> None:
        text = line.text
        if len(text) < _SHORTEST or _LOGON_RE.match(text):
            return
        begins = _KEY_RE.search(text) if "PRIVATE KEY" in text else None
        if begins:
            kind = (begins[1] or "").replace("SSH2 ", "")
            if begins[2]:
                self._private_key(line, kind, begins[1] == "ENCRYPTED")
            else:
                self._key[line.ends] = (line, kind, begins[1] == "ENCRYPTED")
            return
        if ".e" in text:
            for found in _TOKEN_RE.finditer(text):
                self._token(line, found)
            text = _TOKEN_RE.sub(lambda found: " " * len(found.group()), text)
        for pattern in (_BASE64_RE, _HEX_RE, _PERCENT_RE):
            if pattern is _PERCENT_RE and "%" not in text:
                continue
            for found in pattern.finditer(text):
                value = found.group()
                if len(value) > _LONGEST or _USUAL_RE.search(text, max(0, found.start() - 60), found.start()):
                    continue
                encoding, said = decoded(value)
                if encoding and not commands_in(said) and (pattern is not _HEX_RE or not encoding.startswith("Base64")):
                    said = masked(said)
                    self._add(self.values, (said, encoding, line.ends[0], line.ends[2]), line, place_of(line.text, found.start()),
                              lambda encoding=encoding, said=said, value=value: DecodedValue(encoding=encoding, text=said[:500],
                                                                                             size=len(value)))  # type: ignore[misc]

    def _token(self, line: Line, found: "re.Match[str]") -> None:
        text = found.group()
        token = self.known.get(text)
        if token is None:
            token = web_token(text)
            if token is None:
                return
            if len(self.known) < MAX_VALUES:
                self.known[text] = token
        self._add(self.tokens, (token.digest, line.ends[0], line.ends[2]), line, place_of(line.text, found.start()),
                  lambda: replace(token, answers=Counter()))

    def _key_goes_on(self, line: Line) -> None:
        first, kind, protected = self._key.pop(line.ends)
        text = line.text.strip()
        if re.match(r"(?:Proc-Type|DEK-Info|Version|Comment|Subject): ", text):
            self._key[line.ends] = (first, kind, protected or "ENCRYPTED" in text)
        elif _KEY_BODY_RE.fullmatch(text):
            self._private_key(first, kind, protected)

    def _private_key(self, line: Line, kind: str, protected: bool) -> None:
        self._add(self.keys, (kind, protected, line.ends[0], line.ends[2]), line, place_of(line.text, line.text.index("-----")),
                  lambda: PrivateKey(kind="" if kind == "ENCRYPTED" else kind, protected=protected))

    def answered(self, request: _Request) -> None:
        """How a web request that carried a token was answered."""
        if request.answer is None:
            return
        message = request.message
        said = [str(message["uri"]), *message["headers"].values(), *request.body]  # type: ignore[union-attr,attr-defined]
        for text in said:
            for found in _TOKEN_RE.finditer(text) if ".e" in text else ():
                digest = hashlib.sha256(found.group().encode()).hexdigest()[:16]
                self.answers.setdefault((digest, request.source[0], request.target[0]), Counter())[request.answer.code] += 1

    def finish(self) -> None:
        for line in self._held.values():
            self._read(line)
        for (digest, src, dst), codes in self.answers.items():
            token = self.tokens.get((digest, src, dst))
            if token is not None:
                token.answers.update(codes)


# --- Findings ---------------------------------------------------------------


def _answered(codes: Counter[int]) -> str:
    if not codes:
        return "no answer captured"
    return "answered with " + ", ".join(f"{code}" + (f" ({count:,} times)" if count > 1 else "") for code, count in codes.most_common(3))


def findings_of(tokens: Iterable[WebToken], keys: Iterable[PrivateKey]) -> list[dict[str, object]]:
    tokens = list(tokens)
    out: list[dict[str, object]] = []
    real: dict[tuple, WebToken] = {}  # the signed one of each identity: the server's, else the first
    for token in sorted(tokens, key=lambda row: (row.from_server is not True, row.first_seen or 0.0, row.packet)):
        if token.identity and token.signed:
            real.setdefault(token.identity, token)
    for token in tokens:
        known = real.get(token.identity) if token.identity else None
        whose = f'for "{token.subject}"' if token.subject else "that names nobody"
        finding: dict[str, object] = {"severity": "warning", "summary": "", "src": token.src, "dst": token.dst, "ts": token.first_seen,
                                      "packet": token.packet}
        if known is not None and known.digest != token.digest and token.from_server is not True and (not token.signed
            or token.signature == known.signature):
            changed = sorted(name for name in {*token.values, *known.values} if token.values.get(name) != known.values.get(name))
            refused = bool(token.answers) and set(token.answers) <= _REFUSED
            finding["summary"] = "Web token forged" + (" refused" if refused else "")
            finding["details"] = (
                f"the token {whose} came back ({_answered(token.answers)}) " + ("without its signature" if not token.signed
                                                                                else "with the old signature")
                + (f" and with {'another' if len(changed) == 1 else 'other'} {', '.join(changed[:4])}" if changed else "")
                + f", made from the {known.algorithm} one in packet {known.packet:,}")
            if not refused:
                finding["severity"] = "high"
            finding["attack"] = "T1606"
        elif not token.signed:
            finding["summary"] = "Web token without a signature"
            finding["details"] = (
                f"a token {whose}" + (f" from {token.issuer}" if token.issuer else "") + (f" in the {token.place}" if token.place else "")
                + ", which anybody can write himself" + ("" if token.from_server else f" ({_answered(token.answers)})"))
        if finding["summary"]:
            out.append(finding)
    for key in keys:
        kind = f"{key.kind} key" if key.kind else "key"
        out.append({
            "severity": "warning" if key.protected else "high", "summary": "Private key in clear text", "src": key.src, "dst": key.dst,
            "ts": key.first_seen,
            "packet": key.packet, "details": f"{'an' if kind[0] in 'EO' or kind.startswith('RSA') else 'a'} {kind}, "
            + ("protected by a passphrase" if key.protected else "without a passphrase: whoever listens can use it"),
        })
    return out


def _ranked(rows: Iterable[Any]) -> list[Any]:
    return sorted(rows, key=lambda row: (row.first_seen or 0.0, row.packet))


def _telling(rows: Iterable[DecodedValue]) -> list[DecodedValue]:
    """What names things first, then the longest."""
    return sorted(rows, key=lambda row: (row.text[:1] not in ("{", "[") and not _LINK_RE.match(row.text) and not _FIELDS_RE.match(row.text),
                                         -row.size,
                                         row.first_seen or 0.0, row.packet))


@memoize_analysis
def analyze_secrets(path: Path, *, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None) -> SecretsSummary:
    errors: list[str] = []
    payloads = Payloads(path, _Lines, packets=packets, meta=meta, show_status=show_status)
    read = _Reader(payloads.from_server)
    web = WebReader(read.answered)
    payloads.also = web.feed
    try:
        for line in payloads:
            read.line(line)
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    web.close()
    read.finish()
    if read.passed:
        errors.append(f"More than {MAX_VALUES:,} encoded values: {read.passed:,} later ones are not listed (PCAPPER_MAX_SECRETS).")
    tokens, keys = _ranked(read.tokens.values()), _ranked(read.keys.values())
    return SecretsSummary(
        path=path, total_packets=payloads.packets, tokens=tokens, values=_telling(read.values.values()), keys=keys,
        detections=findings_of(tokens, keys), sealed=payloads.passed_over, errors=errors + payloads.errors, first_seen=payloads.first_seen,
        last_seen=payloads.last_seen,
    )


def _together(rows: Iterable[Any], key: Callable[[Any], tuple]) -> Iterator[Any]:
    """Rows of several captures, equal ones as one."""
    found: dict[tuple, Any] = {}
    for row in rows:
        same = found.get(key(row))
        if same is None:
            found[key(row)] = replace(row, packet=0)
            continue
        same.count += row.count
        same.first_seen = min((ts for ts in (same.first_seen, row.first_seen) if ts is not None), default=None)
        same.last_seen = max((ts for ts in (same.last_seen, row.last_seen) if ts is not None), default=None)
        if isinstance(same, WebToken):
            same.answers = same.answers + row.answers
    return iter(_ranked(found.values()))


def merge_secrets_summaries(summaries: Iterable[SecretsSummary]) -> SecretsSummary:
    items = list(summaries)
    return SecretsSummary(
        path=rollup_path(len(items)), total_packets=sum(item.total_packets for item in items),
        tokens=list(_together((row for item in items for row in item.tokens), lambda row: (row.digest, row.src, row.dst))),
        values=_telling(_together((row for item in items for row in item.values), lambda row: (row.text, row.encoding, row.src, row.dst))),
        keys=list(_together((row for item in items for row in item.keys), lambda row: (row.kind, row.protected, row.src, row.dst))),
        detections=[row for item in items for row in item.detections], sealed=sum((item.sealed for item in items), Counter()),
        errors=list(dict.fromkeys(error for item in items for error in item.errors)),
        first_seen=min((item.first_seen for item in items if item.first_seen is not None), default=None),
        last_seen=max((item.last_seen for item in items if item.last_seen is not None), default=None),
    )
