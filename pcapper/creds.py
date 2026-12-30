"""The credentials a capture gives away, each with the server's answer to it.

HTTP requests, FTP and mail sessions are read whole, from the segments in the
order they were sent (:mod:`pcapper.webrequests`, :mod:`pcapper.ftp_control`,
:mod:`pcapper.mail_logins`); other protocols packet by packet. What the hits
amount to is said by :func:`logins_of` (who logged on where, with what) and by
the findings made of it, which ``--threats`` and ``--overview`` share.
"""

from __future__ import annotations

import base64
import json
import quopri
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from functools import partial
from html import unescape
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterable, Iterator, Optional

from . import ads, authproto, bsap, c1222, cred_sources, dlms, rocplus
from .cip_names import TAG_WRITES
from .cip_wire import requests_in
from .ftp_control import FtpSessions
from .lite import WLAN_LINKTYPES, LitePacket
from .mail_logins import MailLogin, MailSessions
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .rollup import rollup_path
from .services import COMMON_PORTS, ip_protocol_name
from .sharedpass import side_by_side
from .small_segments import WholeSegments
from .tunnels import innermost_frame
from .utils import (
    REQUEST_TARGET,
    asked_of_a_proxy,
    extract_packet_endpoints,
    form_fields,
    innermost,
    is_public_ip,
    is_public_name,
    lines_of,
    memoize_analysis,
    plural,
    quotes_a_packet,
    tcp_ack_of,
    text_of,
    time_of,
    transport_of,
)
from .webrequests import WebReader, _Request

try:
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    Raw = None  # type: ignore

# Logons the OT analyses recover, recovered here with their own parsers so
# --creds reports what --overview and --threats do: a TwinCAT AddRoute's
# Windows password, a C12.22 security password, a DLMS low-level-security
# secret, a ROC Plus login, a security code of BSAP.
_OT_LOGON_SOURCES = tuple((module.PROTOCOL_NAME, module.credentials) for module in (ads, bsap, c1222, dlms, rocplus))
# These raise the finding themselves.
_TOLD_ELSEWHERE = {ads.PROTOCOL_NAME: "ADS"}
# The reports of these tell of guessed passwords.
_TELLS_OF_GUESSING = {"HTTP": "HTTP", "LDAP": "LDAP", "FTP": "FTP", "S7": "S7", "ACSE (MMS/ICCP)": "MMS", "BACnet": "BACnet", "OPC UA": "OPC UA",
                      "MELSEC": "MELSEC", "MQTT": "MQTT", "C12.22": "C12.22", "DLMS/COSEM": "DLMS/COSEM", "ROC Plus": "ROC Plus", "BSAP": "BSAP", "Telnet": "Telnet", "VNC": "VNC"}

Cred = tuple[str, Optional[str], Optional[str], str]  # kind, account, secret, evidence

USER_KEYS = (
    "user",
    "username",
    "userid",
    "login",
    "loginid",
    "email",
    "account",
    "accountname",
    "principal",
    "samaccountname",
    "upn",
    "owner",
    "operator",
)
PASS_KEYS = (
    "pass",
    "password",
    "passwd",
    "pwd",
    "passcode",
    "pin",
    "pincode",
)
TOKEN_KEYS = (
    "token",
    "usertoken",
    "user_token",
    "ftusertoken",
    "ft_user_token",
    "apikey",
    "api_key",
    "api-key",
    "access_token",
    "refresh_token",
    "id_token",
    "sessionid",
    "session_token",
    "secret",
    "secret_key",
    "client_secret",
    "private_key",
    "ssh_key",
    "bearer",
)

USER_KEY_PATTERN = (
    r"(?:user(?:name|id)?|user[_-]?id|login(?:id)?|email|account(?:name)?|principal|"
    r"samaccountname|upn|owner|operator)"
)
PASS_KEY_PATTERN = r"(?:pass(?:word)?|passwd|pwd|passcode|pin(?:code)?)"
TOKEN_KEY_PATTERN = (
    r"(?:token|user[_-]?token|ft[_-]?user[_-]?token|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|"
    r"secret(?:[_-]?key)?|client[_-]?secret|session(?:[_-]?(?:id|token))?|"
    r"private[_-]?key|ssh[_-]?key|bearer)"
)

XML_USER_RE = re.compile(
    rf"(?is)<\s*(?:[\w.-]+:)?({USER_KEY_PATTERN})\b[^>]*>\s*([^<]{{1,1024}}?)\s*<\s*/\s*(?:[\w.-]+:)?(?:{USER_KEY_PATTERN})\s*>"
)
XML_SECRET_RE = re.compile(
    rf"(?is)<\s*(?:[\w.-]+:)?({PASS_KEY_PATTERN}|{TOKEN_KEY_PATTERN})\b[^>]*>\s*([^<]{{1,4096}}?)\s*<\s*/\s*(?:[\w.-]+:)?(?:{PASS_KEY_PATTERN}|{TOKEN_KEY_PATTERN})\s*>"
)
OT_VALUE_TOKEN_BYTES_RE = re.compile(rb"[A-Za-z0-9._~!$%&*+=:@/-]{3,96}")
_SNMP_PORTS = {161, 162}
_CIP_PORT = 44818
# Web pages, Telnet screens, SIP's ";user=phone" and RADIUS' audit-session-id.
_READ_ELSEWHERE = {80, 8000, 8008, 8080, 8081, 8443, 8888, 23, 2323, 5060, 5061, 1645, 1646, 1812, 1813}
_HTTP_START_RE = re.compile(rf"HTTP/\d|[A-Z_]{{3,12}} {REQUEST_TARGET} HTTP/\d", re.ASCII)  # to Latin-1, byte 0xA0 is white space
OT_USERNAME_NOISE = {
    "factorytalk",
    "service",
    "message",
    "router",
    "logical",
    "class",
    "attribute",
    "token",
    "auditeventlogentry",
    "newdataset",
    "diffgram",
    "table",
    "addlogentry",
    "soap",
    "envelope",
    "body",
    "comments",
    "datetimelogged",
    "transactionid",
    "attachmentcount",
    "mtkappclt120",
    "operatorinterfacecomponent",
    "operatorinterface",
    "component",
    "file",
    "directory",
    "revision",
    "checksum",
    "encoding",
    "timeout",
    "upload",
    "download",
    "transfer",
    "servicecode",
    "messagerouter",
    "status",
    "request",
    "response",
}
# Form-control / submit-button values and JS literals that a `login=`/`user=`
# field match reports as a username (e.g. an HTML submit button "Login=Login").
_FORM_CONTROL_NOISE = {
    "login", "logon", "log_in", "signin", "sign_in", "signon", "logout",
    "submit", "ok", "cancel", "yes", "no", "none", "null", "undefined",
    "true", "false", "function", "object", "default",
}
# Weekday / month words that appear in login banners ("Last login: Sat Nov 27
# ...") and get mis-captured as usernames by the generic `login:` key match.
_DATE_WORD_NOISE = {
    "mon", "tue", "tues", "wed", "thu", "thur", "thurs", "fri", "sat", "sun",
    "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "sept",
    "oct", "nov", "dec",
    "january", "february", "march", "april", "june", "july", "august",
    "september", "october", "november", "december",
}
OT_DROP_TOKENS = {
    "class",
    "instance",
    "attribute",
    "service",
    "symbol",
    "readtag",
    "writetag",
    "set_attribute_single",
    "get_attribute_single",
}

# These run per candidate token / per line of every payload; compile once.
_HEX16_RE = re.compile(r"[0-9a-f]{16,}")
_HEX_GUID_RE = re.compile(r"[0-9a-f-]{32,}")
_BASE64_24_RE = re.compile(r"[A-Za-z0-9+/=]{24,}")
_BASE64_20_RE = re.compile(r"[A-Za-z0-9+/=]{20,}")
_HEX_ANY16_RE = re.compile(r"[0-9a-fA-F]{16,}")
_VISITOR_ID_RE = re.compile(r"\d{10}|^(?=.*\d)[0-9a-f]{12,}$|^\d+\.\d+\.\d+\.\d+")  # a time, a number, an address
_ID_RE, _CAMEL_RE = re.compile(r"[\w@+/=-]+"), re.compile(r"[a-z][A-Z]")
RECOVERED = "Recovered Password List"  # the kind of hit in the output of a password recovery tool
_USERNAME_SHAPE_RE = re.compile(r"[A-Za-z0-9._@\\-]{3,96}")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")
# Hits kept for the report and the findings. The report caps its own tables;
# this bounds memory on a capture with a credential in every packet.
MAX_STORED_HITS = 50000
OFFLINE_GUESSABLE = cred_sources.OFFLINE_GUESSABLE

# A line that belongs to the mail protocol itself rather than to a message.
_MAIL_PROTOCOL_LINE_RE = re.compile(
    r"(?i)^(?:\d{3}[ -]|\+OK|-ERR|\* |[A-Za-z0-9.]+ (?:OK|NO|BAD)\b|"
    r"(?:EHLO|HELO|AUTH|MAIL FROM|RCPT TO|DATA|QUIT|RSET|NOOP|USER|PASS|APOP|RETR|LIST|"
    r"STAT|UIDL|TOP|DELE|CAPA|STLS|STARTTLS|VRFY|EXPN)\b|"
    r"[A-Za-z0-9.]+ (?:LOGIN|AUTHENTICATE|SELECT|EXAMINE|FETCH|UID|CAPABILITY|LOGOUT|LIST|STATUS|NOOP|IDLE)\b)"
)
_MAIL_BODY_START_RE = re.compile(r"(?i)^(?:\+OK\b|\* \d+ FETCH\b)")


@dataclass(frozen=True)
class CredentialHit:
    packet_number: int
    ts: Optional[float]
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: str
    kind: str
    username: Optional[str]
    secret: Optional[str]
    evidence: str
    # What the server answered: "ok", "failed", "HTTP <code>", or "" when no
    # reply said (UDP, a capture that ends first, a protocol without one).
    outcome: str = ""
    count: int = 1  # how often it was sent, where a protocol sends it with every message
    site: str = ""  # that it was for, where the server is a proxy


@dataclass(frozen=True)
class CredentialSummary:
    path: Path
    total_packets: int
    matches: int  # with every repetition
    hits: list[CredentialHit]
    truncated: bool
    kind_counts: Counter[str]
    user_counts: Counter[str]
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _frame_endpoints(raw: bytes, linktype: int) -> tuple[str, str]:
    if linktype == 1 and len(raw) >= 12:
        return ":".join(f"{b:02x}" for b in raw[6:12]), ":".join(f"{b:02x}" for b in raw[0:6])
    return "-", "-"


def _service_name(sport: Optional[int], dport: Optional[int], proto: str) -> str:
    if sport is not None and sport in COMMON_PORTS:
        return COMMON_PORTS[sport]
    if dport is not None and dport in COMMON_PORTS:
        return COMMON_PORTS[dport]
    ports = [port for port in (sport, dport) if port is not None]
    if ports and proto in ("TCP", "UDP"):
        # Neither port is a known service: the server's is the lower one. The
        # source port was named, and a client's is ephemeral.
        return f"{proto}/{min(ports)}"
    return proto


_REPLY_CODE_RE = re.compile(r"^(\d{3})[ -]")
_TAGGED_RE = re.compile(r"^[A-Za-z0-9.]+ (OK|NO|BAD)\b", re.I)
_HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)? (\d{3})")
_RADIUS_PORTS, _MQTT_PORT = {1812, 1645}, 1883


def _auth_outcome(payload: bytes, text: str, sport: Optional[int] = None) -> str:
    """Whether a login worked, from the server's reply to it: "ok", "failed",
    "HTTP <code>" (a status, not a verdict), or "" when this reply does not
    say (an FTP 331, a Telnet echo)."""
    if sport in _RADIUS_PORTS and len(payload) >= 20:
        return {2: "ok", 3: "failed"}.get(payload[0], "")
    if sport == _MQTT_PORT and payload[:1] == b"\x20" and len(payload) >= 4:  # CONNACK
        return "ok" if payload[3] == 0 else "failed" if payload[3] in (4, 5, 0x86, 0x87) else ""
    head = text.lstrip("\r\n")[:400]
    code = _REPLY_CODE_RE.match(head)
    if code:  # FTP and SMTP
        if code.group(1) in ("230", "232", "235"):
            return "ok"
        if code.group(1) in ("530", "535", "534", "454"):
            return "failed"
        return ""
    upper = head.upper()
    if upper.startswith("+OK"):
        return "ok"
    if upper.startswith("-ERR"):
        return "failed"
    status = _HTTP_STATUS_RE.match(head)
    if status:
        return f"HTTP {status.group(1)}"
    for line in lines_of(head):
        tagged = _TAGGED_RE.match(line.strip())
        if tagged and not line.startswith("*"):
            return "ok" if tagged.group(1).upper() == "OK" else "failed"
    low = head.lower()
    if "login incorrect" in low or "authentication failed" in low or "access denied" in low:
        return "failed"
    if "last login" in low:
        return "ok"
    return ""


def _other_payload(pkt: object) -> tuple[str, bytes]:
    """What carries a packet without TCP or UDP, and its data (an ICMP tunnel's,
    say): none where it quotes a packet that went by itself."""
    if type(pkt) is LitePacket:
        if pkt.linktype in WLAN_LINKTYPES and pkt.headers() == (None, None, None):
            return "", b""  # a beacon and the like, or encrypted: a Wi-Fi frame's own logons are read from its bytes
        pkt = pkt.materialize()  # type: ignore[attr-defined]
    raw = pkt.getlayer(Raw) if Raw is not None else None  # type: ignore[attr-defined]
    if raw is None or quotes_a_packet(pkt):
        return "", b""
    return _ip_protocol_name(pkt), bytes(raw)


def _ip_protocol_name(pkt: object) -> str:
    """What carries a packet that is neither TCP nor UDP: "ICMP", "GRE" ..."""
    ip = innermost(pkt).net
    if type(ip).__name__ in ("IP", "IPv6"):
        return ip_protocol_name(int(getattr(ip, "proto", getattr(ip, "nh", 0)) or 0))
    return "non-IP frame"


def _distinct(found: Iterable[Cred]) -> list[Cred]:
    """The credentials of one message, each once: an account named beside its
    own secret is the same one."""
    found = list(dict.fromkeys(found))
    paired = {user for _kind, user, secret, _evidence in found if user and secret}
    known: set[tuple[Optional[str], str]] = set()
    out: list[Cred] = []
    for item in found:
        _kind, user, secret, evidence = item
        if secret:
            if (user, secret) in known or (user is None and any(secret == other for _user, other in known)):
                continue
            known.add((user, secret))
        elif user in paired and OFFLINE_GUESSABLE not in evidence:
            continue
        out.append(item)
    return out


def _padding_only(payload: bytes) -> bool:
    """A payload of NUL bytes only: the Ethernet padding scapy hangs behind an
    empty segment (``bytes(transport.payload)``), the payload of most packets
    in a scan-heavy capture. Scanning it finds nothing and changes no state
    (checked for every port the scan tells apart, TCP and UDP, 1-64 bytes,
    and inside an SMTP AUTH LOGIN exchange: tests/test_lite_it_paths.py)."""
    return not payload.strip(b"\x00")


def _decode_base64(token: str) -> Optional[str]:
    if not token:
        return None
    try:
        padded = token + ("=" * (-len(token) % 4))
        return text_of(base64.b64decode(padded, validate=False))
    except Exception:
        return None


def _decode_bytes_variants(decoded: bytes) -> list[str]:
    variants: list[str] = []
    for encoding in ("utf-8", "utf-16le", "latin-1"):
        try:
            text = decoded.decode(encoding, errors="ignore")
        except Exception:
            continue
        text = "".join(ch if ch.isprintable() else " " for ch in text)
        text = " ".join(text.split())
        if len(text) >= 4:
            variants.append(text)
    return list(dict.fromkeys(variants))


def _decode_base64_variants(token: str) -> list[str]:
    if not token:
        return []
    try:
        padded = token + ("=" * (-len(token) % 4))
        decoded = base64.b64decode(padded, validate=False)
    except Exception:
        return []
    return _decode_bytes_variants(decoded)


def _clean_value(
    value: str, *, allow_spaces: bool = False, max_len: int = 256
) -> Optional[str]:
    candidate = unescape(value).strip().strip("\"'").strip()
    # Trim common code punctuation wrappers (for example: Password"; or 'abc',).
    while candidate and candidate[-1] in ";,)]}":
        candidate = candidate[:-1].strip()
    while candidate and candidate[:1] in "([{":
        candidate = candidate[1:].strip()
    candidate = candidate.strip("\"'").strip()
    if not candidate:
        return None
    if "<" in candidate or ">" in candidate:
        return None
    if not allow_spaces and any(ch.isspace() for ch in candidate):
        return None
    if candidate.endswith(":") and len(candidate) <= 48:
        return None
    if len(candidate) > max_len:
        candidate = candidate[:max_len]
    return candidate


def _is_likely_username(value: str) -> bool:
    if not value:
        return False
    token = value.strip().strip("\"'").strip()
    if not token or len(token) < 3 or len(token) > 96:
        return False
    if " " in token:
        return False
    lower = token.lower()
    if (
        lower in OT_USERNAME_NOISE
        or lower in _DATE_WORD_NOISE
        or lower in _FORM_CONTROL_NOISE
    ):
        return False
    if lower.startswith("0x"):
        return False
    if _HEX16_RE.fullmatch(lower):
        return False
    if _HEX_GUID_RE.search(lower) or _VISITOR_ID_RE.search(lower) or _is_random_id(token):
        return False
    if _BASE64_24_RE.fullmatch(token):
        return False
    if not _USERNAME_SHAPE_RE.fullmatch(token):
        return False
    return any(ch.isalpha() for ch in token)


def _is_random_id(token: str) -> bool:
    """20 characters and more with digits, large and small letters among each
    other, or that change from small to large at least four times."""
    if len(token) < 20:
        return False
    if any(char.isdecimal() for char in token) and re.search("[A-Z]", token) and re.search("[a-z]", token) and _ID_RE.fullmatch(token):
        return True
    behind = [match.end() for match in _CAMEL_RE.finditer(token)][3:]
    last = max((end for end in behind if end < len(token)), default=0)
    return bool(last) and _ID_RE.fullmatch(token, last) is not None


def _is_likely_secret(value: str) -> bool:
    token = value.strip().strip("\"'").strip()
    if len(token) < 6:
        return False
    if _BASE64_20_RE.fullmatch(token):
        return True
    if _HEX_ANY16_RE.fullmatch(token):
        return True
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    has_digit = any(ch.isdigit() for ch in token)
    has_symbol = any(not ch.isalnum() for ch in token)
    if has_symbol and len(token) >= 8:
        return True
    # Password-like mixed complexity.
    if has_upper and has_lower and has_digit and len(token) >= 8:
        return True
    return False


# --- logins written out in text ------------------------------------------------
_EQUALS = r"[ \t]*(?:=(?!=)|:)[ \t]*"
_TEXT_ACCOUNT_RE = re.compile(rf"(?i)\b({USER_KEY_PATTERN})\b{_EQUALS}([^\s&'\";]+)")
_TEXT_PASSWORD_RE = re.compile(rf"(?i)\b{PASS_KEY_PATTERN}\b{_EQUALS}([^\s&'\";]+)")
_TEXT_TOKEN_RE = re.compile(rf"(?i)(?<!audit-)\b{TOKEN_KEY_PATTERN}\b{_EQUALS}([A-Za-z0-9._~+/=-]{{6,}})")
_JSON_ACCOUNT_RE = re.compile(rf"(?i)\"({USER_KEY_PATTERN})\"\s*:\s*\"([^\"]{{1,128}})\"")
_JSON_PASSWORD_RE = re.compile(rf"(?i)\"{PASS_KEY_PATTERN}\"\s*:\s*\"([^\"]{{1,128}})\"")
_JSON_TOKEN_RE = re.compile(rf"(?i)\"{TOKEN_KEY_PATTERN}\"\s*:\s*\"([^\"]{{6,256}})\"")
# One of these stands in every text with a login. Every payload is asked for them, most are encrypted: as plain words that takes a tenth of the time.
_LOGIN_SIGNS = ("pass", "pwd", "token", "secret", "session", "apikey", "api_key", "api-key", "private", "ssh", "bearer", "login", "user")
_PIN_RE = re.compile(r"\bpin")
_NEAR = 300  # characters between an account and its password
# "Email:", "Owner=" and the like stand in every whois answer and directory.
_LOGIN_WORDS = ("login", "user")
# What stands for a value in a program or a masked form: %s, %PASS%, ${PASS}, {0}, ****
_STAND_IN_RE = re.compile(r"%[-#0-9.]*l*[sdux]|%\w+%|\$?\{\w*\}?|[*\u2022]+")
_PATH_RE = re.compile(r"/|[A-Za-z]:[\\/]")
# The lists that NirSoft's password recovery tools write, which many stealers carry.
_RECOVERED_RE = re.compile(r"(?<!=)={20,}\r?\n(?:[A-Z][A-Za-z ]+: [^\r\n]*\r?\n){3,}")


def _is_text(value: str) -> bool:
    """Whether a value is text and no piece of ciphertext: no control
    characters, and if it was read as Latin-1 only a few accented letters."""
    if any(char < " " or char == "\x7f" for char in value):
        return False
    if any("\x7f" < char < "\xa0" for char in value):
        return False
    return any(char > "\xff" for char in value) or sum(char > "\x7f" for char in value) * 3 <= len(value)


def _extract_kv_creds(text: str, *, kind_prefix: str = "") -> list[Cred]:
    """``user=bob password=x``, ``Login: bob``, ``"token": "..."``: what the
    names of the values say. Account names and tokens must look like some;
    a password may be anything."""
    hits: list[Cred] = []
    for form, account_re, password_re, token_re in (
        ("", _TEXT_ACCOUNT_RE, _TEXT_PASSWORD_RE, _TEXT_TOKEN_RE),
        ("JSON ", _JSON_ACCOUNT_RE, _JSON_PASSWORD_RE, _JSON_TOKEN_RE),
    ):
        field_kind = f"{kind_prefix}{form}Credential" + ("" if form else " Field")
        accounts = [(match.start(), user, match.group(0)) for match in account_re.finditer(text)
                    if (user := _clean_value(match.group(2), allow_spaces=False, max_len=128)) and _is_likely_username(user)
                    and _is_text(user)]
        paired: set[int] = set()
        for match in password_re.finditer(text):
            secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
            if not secret or not _is_text(secret) or _STAND_IN_RE.fullmatch(secret):
                continue
            if match.group(0)[:3].lower() == "pwd" and _PATH_RE.match(secret):  # sudo's log: the working directory
                continue
            # Whose it is: the account named last before it, else the next one.
            at = match.start()
            near = [account for account in accounts if at - _NEAR < account[0] < at][-1:] or [
                account for account in accounts if at < account[0] < at + _NEAR][:1]
            paired.update(account[0] for account in near)
            hits.append((field_kind, near[0][1] if near else None, secret, " ".join([*(account[2] for account in near), match.group(0)])))
        hits += [(field_kind, user, None, evidence) for start, user, evidence in accounts if start not in paired]
        for match in token_re.finditer(text):
            token = _clean_value(match.group(1), allow_spaces=False, max_len=512)
            if token and _is_likely_secret(token):
                hits.append((f"{kind_prefix}{form}Token" + ("" if form else " Field"), None, token, match.group(0)))
    return hits


def _worth_reading(text: str) -> bool:
    text = text.lower()
    return any(sign in text for sign in _LOGIN_SIGNS) or "pin" in text and _PIN_RE.search(text) is not None


def _text_logins(text: str) -> list[Cred]:
    """Logins written out in the text of a protocol without a reader of its
    own. Without a password beside it, an account counts only where the text
    calls it a login or a user."""
    if not _worth_reading(text):
        return []
    found = [*_extract_kv_creds(text), *_extract_xml_creds(text)]
    found = [hit for hit in found if (hit[2] or "").upper() not in ("YES", "NO")]  # MySQL: "(using password: YES)"
    if found and _RECOVERED_RE.search(text) and "Password" in text:
        return [(RECOVERED, *hit[1:]) for hit in found]
    if any(secret and "Token" not in kind for kind, _user, secret, _evidence in found):
        return found
    return [hit for hit in found if hit[2] or hit[3].lower().lstrip('"<').startswith(_LOGIN_WORDS)]


def _extract_xml_creds(text: str, *, kind_prefix: str = "") -> list[Cred]:
    if "</" not in text:
        return []
    hits: list[Cred] = []
    for match in XML_USER_RE.finditer(text):
        user = _clean_value(match.group(2), allow_spaces=True, max_len=256)
        if user:
            hits.append((f"{kind_prefix}XML Credential", user, None, match.group(0)[:180]))
    for match in XML_SECRET_RE.finditer(text):
        secret = _clean_value(match.group(2), allow_spaces=False, max_len=512)
        if not secret:
            continue
        what = "Credential" if re.fullmatch(PASS_KEY_PATTERN, match.group(1), re.I) else "Token"
        hits.append((f"{kind_prefix}XML {what}", None, secret, match.group(0)[:180]))
        for decoded in _decode_base64_variants(secret):
            hits += [(kind, user, value, f"decoded-base64: {evidence}")
                     for kind, user, value, evidence in _extract_kv_creds(decoded, kind_prefix=kind_prefix)]
    return hits


def _mail_content_creds(text: str, head: list[str]) -> list[Cred]:
    """"user=... password=..." written in a message (SMTP DATA, a POP3 RETR or
    IMAP FETCH body), not the mail login itself. A body says "Password: has
    been reset" often enough that a colon-written value must look like a
    password (a digit or a symbol); usernames count only beside a password."""
    if not head:
        return []
    body = text
    if _MAIL_BODY_START_RE.match(head[0]):
        _first, _sep, body = text.partition("\n")
    elif _MAIL_PROTOCOL_LINE_RE.match(head[0]):
        return []
    if "=3D" in body:  # quoted-printable
        body = quopri.decodestring(body.encode("latin-1", "replace")).decode("latin-1")
    secrets: list[Cred] = []
    users: list[Cred] = []
    for kind, user, secret, evidence in _extract_kv_creds(body, kind_prefix="Mail Body "):
        if "Token" in kind:
            continue
        if secret:
            written_with_equals = "=" in evidence.rpartition(secret)[0][-4:]
            looks_like_password = len(secret) >= 4 and any(not c.isalpha() for c in secret)
            if written_with_equals or looks_like_password:
                secrets.append((kind, user, secret, evidence))
        elif user:
            users.append((kind, user, secret, evidence))
    return secrets + users if secrets else []


# A field's last word says what it holds: ctl00$Main$txtPassword, user[password],
# j_password, UserPass.
_FIELD_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
_PASSWORD_WORDS = frozenset({"password", "passwd", "passw", "pwd", "passphrase", "passcode", "passwort", "kennwort", "senha",
                             "contrasena", "wachtwoord"})
_SHORT_PASSWORD_WORDS = frozenset({"pass", "pw", "pin", "pincode"})  # words of their own: only beside an account
_ACCOUNT_WORDS = frozenset({"user", "username", "userid", "login", "loginid", "loginname", "email", "account", "accountname",
                            "uname", "uid", "usr", "principal", "samaccountname", "upn"})
_NAME_WORDS = frozenset({"name", "id", "u", "log", "mail", "nick", "nickname", "member", "customer"})  # only beside a password
# "forgot_password=1", "show_password=false": about a password, not one.
_ABOUT_WORDS = frozenset({"forgot", "forgotten", "reset", "lost", "show", "remember", "has", "hint", "save", "no", "without"})
_TOKEN_FIELD_RE = re.compile(rf"(?i)(?:.*[^a-z0-9])?{TOKEN_KEY_PATTERN}")
_THIRD_PARTY_RE = re.compile(r"(?i)(?:partner|external|ext|cm)[_-]")  # an advertising network's number for a visitor
_COOKIE_ACCOUNTS = frozenset({"user", "username", "userid", "login", "loginid", "email", "account"})
_COOKIE_SECRETS = frozenset({"token", "usertoken", "ftusertoken", "apikey", "accesstoken", "refreshtoken", "idtoken", "sessionid",
                             "sessiontoken", "secret", "secretkey", "clientsecret", "privatekey", "sshkey", "bearer", "password",
                             "passwd", "passcode", "pwd"})
_JSON_FIELD_RE = re.compile(r'"([^"\\]{1,80})"\s*:\s*"((?:[^"\\]|\\.){1,512})"')
_FORM_PART_RE = re.compile(r'(?i)content-disposition:\s*form-data;\s*name="([^"\r\n]{1,80})"\r?\n(?:[^\r\n]{1,1000}\r?\n){0,20}\r?\n([^\r\n]{1,512})\r?\n--')
_LOGIN_BODY = 256 * 1024  # of a request's body read for logins; an upload is no login


def _field_kind(name: str) -> str:
    """What a field holds by its name: "password", "pass" (a word that means
    one beside an account), "account", "name" (an account beside a password),
    "token" or nothing of the kind."""
    words = [word.lower() for word in _FIELD_WORD_RE.findall(name)]
    if not words:
        return ""
    ends = {words[-1], "".join(words[-2:])}
    if ends & _PASSWORD_WORDS:
        return "" if _ABOUT_WORDS & set(words) else "password"
    if ends & _SHORT_PASSWORD_WORDS:
        return "" if _ABOUT_WORDS & set(words) else "pass"
    if ends & _ACCOUNT_WORDS:
        return "account"
    if _TOKEN_FIELD_RE.fullmatch(name):
        return "" if _ABOUT_WORDS & set(words) else "token"
    return "name" if words[-1] in _NAME_WORDS else ""


def _logins_in(fields: Iterator[tuple[str, str]] | list[tuple[str, str]], where: str) -> list[Cred]:
    """The logins and tokens among the named values of a request, account and
    password of one login together."""
    kinds: dict[str, list[tuple[str, str]]] = {}
    for name, value in fields:
        if value.strip():
            kinds.setdefault(_field_kind(name), []).append((name.strip(), value.strip()))
    secrets = kinds.get("password", [])
    accounts = kinds.get("account", [])
    if accounts:
        secrets = secrets + kinds.get("pass", [])
    elif secrets:
        accounts = kinds.get("name", [])
    found: list[Cred] = []
    for name, value in secrets:
        shown = [f"{accounts[0][0]}={accounts[0][1]}"] if accounts else []
        found.append((f"HTTP {where} Credential", accounts[0][1][:128] if accounts else None, value[:256],
                      "&".join([*shown, f"{name}={value}"])[:240]))
    if not secrets:
        found += [(f"HTTP {where} Username", value, None, f"{name}={value}")
                  for name, value in accounts if _is_likely_username(value) and not _THIRD_PARTY_RE.match(name)]
    found += [(f"HTTP {where} Token", None, value[:512], f"{name}={value}"[:240])
              for name, value in kinds.get("token", []) if _is_likely_secret(value) and "://" not in value]
    return found


def _json_fields(text: str) -> Iterator[list[tuple[str, str]]]:
    """The named values of each object of a JSON document."""
    try:
        nodes = [json.loads(text)]
    except (ValueError, RecursionError):  # cut, or not JSON after all
        yield _JSON_FIELD_RE.findall(text)
        return
    read = 0
    while nodes and read < 2000:
        node = nodes.pop()
        read += 1
        if isinstance(node, dict):
            yield [(str(key), str(value)) for key, value in node.items() if isinstance(value, (str, int)) and not isinstance(value, bool)]
            nodes.extend(value for value in node.values() if isinstance(value, (dict, list)))
        elif isinstance(node, list):
            nodes.extend(value for value in node[:1000] if isinstance(value, (dict, list)))


def _header_logins(headers: dict[str, str]) -> list[Cred]:
    """The logons, tokens and account names in the headers of a request."""
    found: list[Cred] = []
    for name in ("authorization", "proxy-authorization"):
        scheme, _, value = headers.get(name, "").strip().partition(" ")
        value = value.strip()
        evidence = f"{name.title()}: {scheme} {value}"[:240]
        kind = scheme.lower()
        if not value:
            continue
        if kind == "basic":
            decoded = _decode_base64(value)
            if decoded and ":" in decoded:
                user, _, secret = decoded.partition(":")
                found.append(("HTTP Basic Auth", user, secret, evidence))
        elif kind == "digest":
            match = re.search(r'\busername="([^"]{1,128})"', value)
            if match:
                found.append(("HTTP Digest Auth", match.group(1), None, f"{OFFLINE_GUESSABLE} response to the server's challenge; {evidence}"))
        elif kind == "bearer" and len(value) >= 6:
            found.append(("HTTP Bearer Token", None, value[:512], evidence))
        elif _TOKEN_FIELD_RE.fullmatch(scheme) and len(value) >= 6:
            found.append(("HTTP Token Auth", None, value[:512], evidence))
    for item in headers.get("cookie", "").split(";"):
        name, _, value = item.partition("=")
        name = name.strip()
        plain = name.lower().replace("-", "").replace("_", "")
        cleaned = _clean_value(value, allow_spaces=False, max_len=256)
        if cleaned and plain in _COOKIE_ACCOUNTS and _is_likely_username(cleaned):
            found.append(("HTTP Cookie Username", cleaned, None, f"Cookie: {name}={value.strip()}"))
        elif cleaned and plain in _COOKIE_SECRETS:
            what = "Password" if plain in _PASSWORD_WORDS else "Token"
            found.append((f"HTTP Cookie {what}", None, cleaned, f"Cookie: {name}={value.strip()}"))
    found += [("HTTP Header Token", None, value[:512], f"{name.title()}: {value}"[:240]) for name, value in headers.items()
              if name != "cookie" and _TOKEN_FIELD_RE.fullmatch(name) and _is_likely_secret(value)]
    return found


def _request_logins(request: _Request) -> list[Cred]:
    """What an HTTP request gives away: logon headers and cookies, and the
    accounts, passwords and tokens in its URL and body."""
    message = request.message
    headers: dict[str, str] = message["headers"]  # type: ignore[assignment]
    params: list[tuple[str, str]] = message["params"]  # type: ignore[assignment]
    found = _header_logins(headers) + _logins_in(params, "URL")
    # A bot's check-in names the account it runs under: guid=ADMINISTRATOR!HOST!...
    for name, value in params:
        pieces = re.split(r"[!|;,]+", value) if not _field_kind(name) else []
        found += [("HTTP URL Privileged Username", piece, None, f"{name}={value}"[:240])
                  for piece in pieces if len(pieces) > 1 and piece.lower() in ("admin", "administrator", "root")]
    body = "".join(request.body)
    if not body or len(body) > _LOGIN_BODY:
        return found
    kind = headers.get("content-type", "").lower()
    if "multipart" in kind:
        return found + _logins_in(_FORM_PART_RE.findall(body), "Form")
    text = body.encode("latin-1", "replace").decode("utf-8", "replace")
    if "json" in kind or text.lstrip()[:1] in ("{", "["):
        for fields in _json_fields(text):
            found += _logins_in(fields, "JSON")
    elif "xml" in kind or text.lstrip()[:1] == "<":
        found += _extract_xml_creds(text, kind_prefix="HTTP ")
    elif "urlencoded" in kind or not kind:
        found += _logins_in(form_fields(body), "Form")
    return found


def _web_outcome(kind: str, code: Optional[int], challenged: bool) -> str:
    """How the server answered a login: "failed" or "ok" where HTTP itself
    says so, else its status ("HTTP 302"), which is no verdict."""
    if code is None:
        return ""
    if kind == "HTTP Basic Auth":
        if code in (401, 407):
            return "failed"
        if challenged and code < 400:
            return "ok"
    return f"HTTP {code}"


def _http2_gate(_sport: Optional[int], _dport: Optional[int], payload: bytes) -> bool:
    return b"PRI * HTTP/2.0\r\n" in payload or (b"h2c" in payload and b"HTTP/1.1" in payload)


def _http2_logins(path: Path, packets: Optional[list], meta: object) -> Iterator[cred_sources.SourcedHit]:
    """The logons of HTTP/2 in clear text, gRPC among it, read as those of HTTP/1.1."""
    from .http2 import read_http2

    for asked in read_http2(path, show_status=False, packets=packets, meta=meta).requests:  # type: ignore[arg-type]
        params = form_fields(asked.path.partition("?")[2])
        request = SimpleNamespace(message={"headers": asked.headers, "params": params}, body=[asked.body])
        for kind, user, secret, evidence in _request_logins(request):  # type: ignore[arg-type]
            yield cred_sources.SourcedHit(
                protocol="HTTP/2", kind=kind, user=user, secret=secret, evidence=evidence, src_ip=asked.client, dst_ip=asked.server,
                dst_port=asked.port, packet_number=asked.packet, ts=asked.first_seen,
                outcome="failed" if asked.grpc_status == "16" else _web_outcome(kind, asked.status, False),
            )


_SOURCES = (*cred_sources.ANALYZER_SOURCES, cred_sources.AnalyzerSource("HTTP/2", _http2_gate, None, _http2_logins))


def _ber_len(data: bytes, off: int) -> tuple[int, int]:
    """Read a BER/DER length at ``off``. Returns (length, bytes_after_length).
    Returns (-1, off) on malformed input."""
    if off >= len(data):
        return -1, off
    first = data[off]
    off += 1
    if first < 0x80:
        return first, off
    num = first & 0x7F
    if num == 0 or num > 4 or off + num > len(data):
        return -1, off
    length = int.from_bytes(data[off : off + num], "big")
    return length, off + num


def _tokenize_identifier(value: str) -> list[str]:
    if not value:
        return []
    split_camel = _CAMEL_SPLIT_RE.sub(r"\1 \2", value)
    cleaned = _NON_ALNUM_RE.sub(" ", split_camel).lower()
    return [part for part in cleaned.split() if part]


def _classify_ot_tag(tag_name: str) -> Optional[str]:
    parts = _tokenize_identifier(tag_name)
    if not parts:
        return None
    for part in parts:
        if part in USER_KEYS:
            return "user"
    for part in parts:
        if part in PASS_KEYS or part in TOKEN_KEYS:
            return "secret"
    if "credential" in parts or "auth" in parts:
        return "secret"
    return None


# --- SNMP ----------------------------------------------------------------------
_SNMP_ANSWER = 0xA2
_SNMP_VERSIONS = {0: "SNMPv1", 1: "SNMPv2c"}


def _snmp_community(payload: bytes) -> Optional[tuple[str, str, int]]:
    """(version, community, PDU tag) of an SNMPv1 or v2c message: SEQUENCE {
    version INTEGER, community OCTET STRING, pdu }. The community is the
    password to the device, and every message carries it."""
    if payload[:1] != b"\x30":
        return None
    size, at = _ber_len(payload, 1)
    if size <= 0 or payload[at : at + 1] != b"\x02":
        return None
    size, start = _ber_len(payload, at + 1)
    if size <= 0 or start + size >= len(payload):
        return None
    version = _SNMP_VERSIONS.get(int.from_bytes(payload[start : start + size], "big"))
    at = start + size
    if version is None or payload[at : at + 1] != b"\x04":
        return None
    size, start = _ber_len(payload, at + 1)
    if size < 0 or start + size >= len(payload):
        return None
    community = payload[start : start + size].decode("latin-1").strip()
    if not community or not community.isprintable():
        return None
    return version, community, payload[start + size]


# --- EtherNet/IP ---------------------------------------------------------------
def _cip_tag_logon(payload: bytes) -> list[Cred]:
    """A value written to a controller tag that is named for an account or a
    password (HMI logins are often built so)."""
    found: list[Cred] = []
    for request in requests_in(payload):
        role = _classify_ot_tag(request.path.tag) if request.service in TAG_WRITES else ""
        value = _written_text(request.data) if role else None
        if value:
            account, secret = (value, None) if role == "user" else (None, value)
            found.append(("CIP Credential Tag", account, secret, f"written to the tag {request.path.tag}"))
    return found


def _written_text(data: bytes) -> Optional[str]:
    """The first word in the data of a tag write."""
    for match in OT_VALUE_TOKEN_BYTES_RE.finditer(data[:160]):
        word = match.group(0).decode("ascii").strip("\"'")
        if word and word.lower() not in OT_DROP_TOKENS:
            return word
    return None


# --- mail and FTP sessions -----------------------------------------------------
_RESULTS = {True: "ok", False: "failed", None: ""}
_ANONYMOUS = {"anonymous", "ftp"}  # FTP's guests: what they give as a password is none


def _mail_logon(protocol: str, login: MailLogin) -> Optional[Cred]:
    """What a mail login gives away, by its mechanism."""
    kind = f"{protocol} {login.mechanism}"
    said = f"{login.mechanism}: {login.reply or 'its answer is not in the capture'}"
    mechanism = login.mechanism.rpartition(" ")[2]
    if mechanism == "NTLM":
        return None  # read with the NTLM logons of all protocols
    if mechanism == "CRAM-MD5":
        if not login.challenge:
            return (f"{kind} User", login.user, None, said)
        encoded = (base64.b64encode(part.encode("utf-8", "replace")).decode() for part in (login.challenge, f"{login.user} {login.secret}"))
        return (f"{kind} Hash", login.user, "$cram_md5$" + "$".join(encoded), "offline-crackable: hashcat -m 10200")
    if mechanism == "APOP":
        if not login.challenge:
            return (f"{kind} User", login.user, None, said)
        return (f"{kind} Hash", login.user, f"{login.secret}:{login.challenge}", "offline-crackable: hashcat -m 20")
    if mechanism in ("XOAUTH2", "OAUTHBEARER"):
        return (f"{kind} Token", login.user, login.secret, said)
    return (kind, login.user or None, login.secret or None, said)


# --- what the hits amount to -----------------------------------------------------
def credential_material(hit: object) -> str:
    """What a credential hit gives away: ``offline-guessable`` (a hash or
    challenge response), ``cleartext`` (the password), ``session token`` (it
    stands for a login that was made), or ``account name``."""
    kind, evidence = str(getattr(hit, "kind", "")), str(getattr(hit, "evidence", "") or "")
    if ("hashcat -m" in evidence or "Hash" in kind or "challenge response" in kind.lower()
            or OFFLINE_GUESSABLE in evidence):
        return "offline-guessable"
    if not getattr(hit, "secret", None):
        return "account name"
    return "session token" if "Token" in kind or "Key" in kind else "cleartext"


@dataclass
class Login:
    """What one host logged on with at one server: account and secret, also
    where the session sent them apart."""

    account: str
    secret: str
    material: str  # as credential_material() names it
    protocol: str
    client: str
    server: str
    port: Optional[int]
    kind: str  # of its first hit
    evidence: str
    count: int = 0
    packets: set[int] = field(default_factory=set)
    first: Optional[float] = None
    # How the server answered -> how often: "ok", "failed", "HTTP <code>", or
    # empty when no reply said.
    outcomes: Counter[str] = field(default_factory=Counter)
    site: str = ""  # that it was for, where the server is a proxy

    @property
    def place(self) -> str:
        """Who was to take it."""
        return self.site or self.server

    @property
    def accepted(self) -> bool:
        return bool(self.outcomes.get("ok"))

    @property
    def refused(self) -> bool:
        return set(self.outcomes) == {"failed"}


def logins_of(hits: Iterable[CredentialHit]) -> list[Login]:
    """Who logged on where, and with what. The same credential sent again is
    one login; an account named without a secret is listed only where none
    was seen for it between the two hosts."""
    found: dict[tuple, Login] = {}
    named: dict[tuple, str] = {}  # connection -> the account it named last
    bare: dict[tuple, CredentialHit] = {}
    for hit in sorted(hits, key=lambda hit: hit.packet_number):
        user, secret = (hit.username or "").strip(), (hit.secret or "").strip()
        material = credential_material(hit)
        flow = (hit.src_ip, hit.src_port, hit.dst_ip, hit.dst_port)
        ends = (hit.protocol, hit.src_ip, hit.dst_ip, hit.dst_port, hit.site)
        if material == "account name":
            if user:
                named[flow] = user
                bare.setdefault((user, *ends), hit)
            continue
        if material != "session token":
            user = user or named.get(flow, "")
        key = ("" if material == "session token" else user, secret if material != "offline-guessable" else "", material, *ends)
        login = found.get(key)
        if login is None:
            login = found[key] = Login(user, secret, material, hit.protocol, hit.src_ip, hit.dst_ip, hit.dst_port, hit.kind, hit.evidence, first=hit.ts,
                                       site=hit.site)
        login.account = login.account or user
        login.count += hit.count
        login.outcomes[hit.outcome] += hit.count
        if hit.packet_number:  # 0: from a session read as a whole
            login.packets.add(hit.packet_number)
    known = {(login.account, login.client, login.server) for login in found.values()}
    for (user, *_ends), hit in bare.items():
        if (user, hit.src_ip, hit.dst_ip) not in known:
            found[(user, "", "account name", *_ends)] = Login(
                user, "", "account name", hit.protocol, hit.src_ip, hit.dst_ip, hit.dst_port, hit.kind, hit.evidence,
                hit.count, {hit.packet_number} - {0}, hit.ts, Counter({hit.outcome: hit.count}), hit.site)
    return list(found.values())


_ADMINS = {"admin", "administrator", "root", "krbtgt", "sa", "sysadmin", "dbadmin", "enable", "domain admin"}
_ADMIN_PARTS = re.compile(r"(?:^|[._-])(?:adm|admin|administrator|root)(?:$|[._-])|^svc[._-]|^sys(?:tem)?admin")


def is_privileged(account: str) -> bool:
    """Whether an account's name says that it may do much: administrators,
    root, service accounts."""
    name = account.strip().lower().rpartition("\\")[2].partition("@")[0]
    if "=" in name:  # cn=admin,dc=example,dc=com
        name = name.partition(",")[0].partition("=")[2]
    return name in _ADMINS or bool(_ADMIN_PARTS.search(name))


_NAMED_FIELD_RE = re.compile(r"(?i)(cookie: )?([^\s:=][^:=]{0,59}?)\s*[:=]")


def token_name(login: Login) -> str:
    """What a token was called where it was sent ("cookie SID", "apikey"), or
    what kind it is where it had no name."""
    match = _NAMED_FIELD_RE.match(login.evidence)
    if match is None or not re.match(r"HTTP (?:URL|Form|JSON|Cookie|Header) |Token Field|JSON Token", login.kind):
        return login.kind
    return ("cookie " if match.group(1) else "header " if "Header" in login.kind else "") + match.group(2)


_NEW_EACH_TIME = 4  # logons with an account of their own
_MADE_UP_RE = re.compile(r"[a-z]\d|\d[A-Za-z]|[a-z][A-Z]")


def _invented(logins: Iterable[Login]) -> list[list[Login]]:
    """The HTTP logons of each client that come with a new account and
    password each time though no server asked for any: a program made them up."""
    clients: dict[str, list[Login]] = defaultdict(list)
    for login in logins:
        if login.kind == "HTTP Basic Auth":
            clients[login.client].append(login)
    return [
        group for group in clients.values()
        if len({login.account for login in group}) >= _NEW_EACH_TIME
        and len({login.secret for login in group}) == len(group)
        and not any(login.accepted or login.refused for login in group)
        and sum(bool(_MADE_UP_RE.search(login.account)) for login in group) * 3 >= len(group) * 2
    ]


_SPRAYED_ACCOUNTS, _GUESSES, _REUSED = 5, 10, 3
_SNIFFED = "T1040 Network Sniffing"
_DEFAULT_COMMUNITIES = {"public", "private"}
_NAMES = 4


def _listed(items: Iterable[str], most: int = _NAMES) -> str:
    names = list(dict.fromkeys(items))
    return ", ".join(names[:most]) + (f" and {len(names) - most:,} more" if len(names) > most else "")


def _judge(login: Login) -> Optional[tuple[str, str, str]]:
    """(severity, title, technique) of what a login gives away."""
    if login.kind == RECOVERED:
        return "high", "Output of a password recovery tool", "T1555 Credentials from Password Stores"
    outside = is_public_name(login.place)
    public = outside + is_public_ip(login.client)
    ntlm = login.kind.startswith(("NetNTLM", "NTLM"))
    if login.material == "cleartext" and login.protocol == "SNMP":
        return "warning" if login.accepted else "low", "SNMP community in clear text", _SNIFFED
    if login.kind.endswith(cred_sources.BETWEEN_ROUTERS):  # it doesn't leave the segment, whatever the addresses
        return "warning", "Routing password in clear text", _SNIFFED
    if login.material == "cleartext":
        if login.refused:
            return "warning", "Refused password in clear text", _SNIFFED
        if public == 1:
            return "critical", "Password in clear text over the internet", _SNIFFED
        if is_privileged(login.account):
            return "critical", "Privileged password in clear text", _SNIFFED
        if login.accepted:
            return "high", "Working password in clear text", _SNIFFED
        if public:  # over the internet, or in a network numbered in public space
            return "high", "Password in clear text, public addresses", _SNIFFED
        return "warning", "Password in clear text", _SNIFFED
    if login.material == "offline-guessable":
        if login.kind == "Password Hash Dump Line":
            return "high", "Password hashes of a dump in clear text", "T1003 OS Credential Dumping"
        if ntlm and outside and not is_public_ip(login.client):
            return "high", "NTLM logon sent to a public host", "T1187 Forced Authentication"
        if login.kind == "NetNTLMv1 Hash" and not login.refused:
            return "warning", "NTLMv1 logon gives the password hash away", _SNIFFED
        if is_privileged(login.account) and login.protocol not in ("Wi-Fi", "Kerberos"):  # there it is the network's name; with Kerberos every logon can be
            return "warning", "Privileged logon, guessable offline", _SNIFFED
        return "low", "Logon that can be guessed offline", ""
    if login.material == "session token":
        if login.kind == "SRTP Master Key":
            return "warning", "Encryption key in clear text", _SNIFFED
        # A cookie or a value in a URL may stand for a login or for nothing;
        # these headers and signed tokens are made to open a door.
        if re.search(r"Bearer|Web Token|Token Auth|Header Token|OAUTH|Access Key|Access Token", login.kind):
            return "warning", "Access token in clear text", _SNIFFED
        return "low", "Session identifier in clear text", ""
    return "low", "Account name in clear text", ""


def _finding(severity: str, title: str, attack: str, logins: list[Login], details: str) -> dict[str, object]:
    clients, servers = Counter(login.client for login in logins), Counter(login.server for login in logins)
    item: dict[str, object] = {
        "source": "Creds", "severity": severity, "summary": title, "details": details,
        "src": logins[0].client, "dst": logins[0].server,
        "ts": min((login.first for login in logins if login.first is not None), default=None),
        "evidence": [f"{login.client} -> {login.server}{f':{login.port}' if login.port else ''} {login.account or '-'} by {login.kind}"
                     + (f" for {login.site}" if login.site else "")
                     + (f", packet {min(login.packets):,}" if login.packets else "") for login in logins[:12]],
    }
    if len(clients) > 1:
        item["top_sources"] = clients.most_common(5)
    if len(servers) > 1:
        item["top_destinations"] = servers.most_common(5)
    if attack and severity != "low":
        item["attack"] = attack
    if any(login.site for login in logins):
        item["proxy"] = logins[0].server
    owners = {_TOLD_ELSEWHERE.get(login.protocol) for login in logins}
    if len(owners) == 1 and None not in owners:
        item["from"] = owners.pop()
    return item


def findings_of(logins: Iterable[Login]) -> list[dict[str, object]]:
    """The findings: guessed passwords by who guessed, then what the logins
    gave away by client and protocol, then passwords that open several doors."""
    logins = list(logins)
    found: list[dict[str, object]] = []
    guessed: set[int] = set()
    tried: dict[tuple[str, str, str], list[Login]] = defaultdict(list)
    for login in logins:
        if login.material == "cleartext":
            tried[(login.protocol, login.client, login.place)].append(login)
    for (protocol, _client, _server), tries in tried.items():
        refused = [login for login in tries if login.refused]
        open_ones = [login for login in tries if not login.accepted]
        most = max(Counter(login.account.lower() for login in open_ones).values(), default=0)
        spray = len({login.account.lower() for login in refused}) >= _SPRAYED_ACCOUNTS
        if not spray and most < _GUESSES:
            continue
        wrong = refused if spray else open_ones
        won = [login for login in tries if login.accepted]
        title = f"{protocol} password {'spraying' if spray else 'guessing'}" + (", one accepted" if won else "")
        text = f"{plural(len(wrong), 'password')} for {_listed(login.account or '(no account)' for login in wrong)}"
        if won:
            text += f"; accepted as {_listed(login.account for login in won)}"
        item = _finding("critical" if won else "high", title, "T1110.003 Password Spraying" if spray else "T1110.001 Password Guessing",
                        won[:1] + wrong, text)
        if protocol in _TELLS_OF_GUESSING:
            item["from"] = _TELLS_OF_GUESSING[protocol]
        found.append(item)
        guessed |= {id(login) for login in wrong}
    for group in _invented(logins):
        found.append(_finding(
            "high", "Program with a new account for each logon", "T1071.001 Web Protocols", group,
            f"{plural(len(group), 'account')} nobody asked for, as Dridex does: {_listed((login.account for login in group), 2)}"))
        guessed |= {id(login) for login in group}
    given: dict[tuple, list[Login]] = defaultdict(list)
    for login in logins:
        if id(login) in guessed or (login.protocol == "FTP" and login.account.lower() in _ANONYMOUS):
            continue
        judged = _judge(login)
        if judged is not None:
            given[(*judged, login.protocol, login.client)].append(login)
    for (severity, title, attack, protocol, _client), group in given.items():
        names = [login.account for login in group if login.account]
        text = f"{_listed(names)} by {protocol}" if names else f"by {protocol}"
        servers = {login.place for login in group}
        if group[0].material == "session token" and not names:
            text = f"{_listed(token_name(login) for login in group)} by {protocol}"
        elif protocol == "SNMP" and not names:
            default = sorted({login.secret for login in group} & _DEFAULT_COMMUNITIES)
            text = f"the default community {' and '.join(default)}" if default else plural(len({login.secret for login in group}), "community", "communities")
            text += " taken by" if group[0].accepted else ", no answer seen from"
            text += f" {plural(len(servers), 'device')}"
        elif len(servers) > 1:
            text += f" to {plural(len(servers), 'server')}"
        packets = sorted(packet for login in group for packet in login.packets)
        if packets:
            text += f", packet {packets[0]:,}" + (f" and {len(packets) - 1:,} more" if len(packets) > 1 else "")
        found.append(_finding(severity, title, attack, group, text))
    doors: dict[str, list[Login]] = defaultdict(list)
    for login in logins:
        # Devices share a community, and routers a key, on purpose.
        shared = login.protocol == "SNMP" or login.kind.endswith(cred_sources.BETWEEN_ROUTERS)
        if login.material == "cleartext" and not login.refused and not shared and login.protocol not in _TOLD_ELSEWHERE and len(login.secret) >= 4:
            doors[login.secret].append(login)
    for group in doors.values():
        servers = {login.place for login in group}
        if len(servers) >= _REUSED:
            found.append(_finding("warning", "One password used on several servers", "T1078 Valid Accounts", group,
                                  f"{_listed(login.account or '(no account)' for login in group)} on {_listed(sorted(servers))}"))
    order = {"critical": 0, "high": 1, "warning": 2, "low": 3}
    return sorted(found, key=lambda item: (order[str(item["severity"])], item["ts"] or 0))


def judged_elsewhere(found: Iterable[cred_sources.SourcedHit]) -> list[dict[str, object]]:
    """What the logons that an analysis found amount to, for its own report:
    the same findings that ``--creds`` raises, marked as its."""
    hits = [CredentialHit(item.packet_number, item.ts, item.src_ip, item.dst_ip, item.src_port, item.dst_port, item.protocol, item.kind, item.user, item.secret,
                          item.evidence, item.outcome) for item in found]
    return [{**item, "from": "Creds"} for item in findings_of(logins_of(hits)) if not item.get("from")]


@memoize_analysis
def analyze_creds(
    path: Path,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    max_hits: int | None = None,
) -> CredentialSummary:
    # Resolved here, not as a default argument, so a test can lower the cap by
    # setting creds.MAX_STORED_HITS and have it take effect.
    if max_hits is None:
        max_hits = MAX_STORED_HITS

    matches = dropped = 0
    hits: list[CredentialHit] = []
    errors: list[str] = []
    skipped_packets = 0
    first_skip_error: str | None = None
    kind_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    sent_before: dict[tuple, int] = {}  # what a protocol sends with every message -> its hit

    def _record(
        kind: str, user: Optional[str], secret: Optional[str], evidence: str, *, packet_number: int, ts: Optional[float],
        src_ip: str, dst_ip: str, src_port: Optional[int], dst_port: Optional[int], protocol: str, outcome: str = "",
        repeats: bool = False, site: str = "",
    ) -> Optional[int]:
        """Take down a hit; returns its index, None once there are too many.
        With ``repeats`` the same one between the same hosts is counted, not
        listed again."""
        nonlocal matches, dropped
        matches += 1
        kind_counts[kind] += 1
        if user:
            user_counts[user] += 1
        key = (kind, user, secret, src_ip, dst_ip, dst_port, outcome, site)
        if repeats:
            index = sent_before.get(key)
            if index is not None:
                hits[index] = replace(hits[index], count=hits[index].count + 1)
                return index
        if len(hits) >= max_hits:  # type: ignore[operator]
            dropped += 1
            return None
        hits.append(CredentialHit(packet_number, ts, src_ip, dst_ip, src_port, dst_port, protocol, kind, user, secret, evidence, outcome, site=site))
        if repeats:
            sent_before[key] = len(hits) - 1
        return len(hits) - 1

    tacacs_state = authproto.TacacsState()
    pending_sources = list(_SOURCES)
    fired_sources: set[str] = set()

    def _scan_frame(pkt: object, packet_number: int) -> None:
        """A frame without TCP/UDP: wake the analyzers whose traffic it is
        (OSPF, VRRP, IS-IS, 802.11) and read PPP/EAP logins in it."""
        raw, linktype = innermost_frame(pkt)
        if not raw:
            return
        for source in list(pending_sources):
            if source.frame_gate is not None and source.frame_gate(raw, linktype):
                fired_sources.add(source.name)
                pending_sources.remove(source)
        if not authproto.frame_may_carry_credentials(raw, linktype):
            return
        found = authproto.frame_credentials(raw, linktype)
        if not found:
            return
        src, dst = _frame_endpoints(raw, linktype)
        when = time_of(pkt)
        for kind, user, secret, evidence in dict.fromkeys(found):
            _record(
                kind, user, secret, evidence, packet_number=packet_number, ts=when, src_ip=src, dst_ip=dst, src_port=None,
                dst_port=None, protocol=kind.split()[0], repeats=True,
            )

    challenged: set[tuple[str, str, str]] = set()  # who was asked for a password by which site

    def _web_request(request: _Request) -> None:
        """Take down what a whole HTTP request, with its answer known, gives away."""
        answer = request.answer
        code = answer.code if answer is not None else None
        (src_ip, src_port), (dst_ip, dst_port) = request.source, request.target
        site = (src_ip, dst_ip, str(request.message["host"]))
        asked = asked_of_a_proxy(f"{request.message['method']} {request.message['uri']} ".encode("latin-1", "replace"))
        there = asked[0] if asked and asked[0] != dst_ip else ""
        found = _request_logins(request)
        for kind, user, secret, evidence in _distinct(found):
            _record(
                kind, user, secret, evidence, packet_number=request.stamp[0], ts=request.stamp[1], src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port, protocol="HTTP", repeats=True,
                outcome=_web_outcome(kind, code, site in challenged) if secret else "",
                site="" if evidence.startswith("Proxy-") else there,  # else the proxy itself wants it
            )
        if answer is None:
            return
        if code in (401, 407):
            challenged.add(site)

    web, ftp, mail = WebReader(_web_request), FtpSessions(), MailSessions()
    # A secret waits for the server's reply: it says whether it worked.
    # reverse flow -> [hit indices, replies read]
    awaiting_reply: dict[tuple[object, ...], list] = {}

    # Read from disk, records come lite: most packets of a large capture carry
    # no payload, and only those that do (or that the lite parser cannot read)
    # are worth dissecting.
    segments = WholeSegments(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True))
    for pkt in segments:
        number = frame_number(pkt, segments.position)
        try:
            ts = time_of(pkt)
            segment = transport_of(pkt)
            is_web = is_ftp = False
            mail_session = None
            if segment is not None:
                is_tcp, src_ip, dst_ip, src_port, dst_port, seq, flags, payload, lost = segment
                proto = "TCP" if is_tcp else "UDP"
                if is_tcp and (payload or flags & 0x02):
                    is_web = web.feed(pkt, number)
                    ends = (src_ip, dst_ip, src_port, dst_port, seq, payload)
                    if ftp.waiting and flags & 0x10:
                        ftp.acknowledged(src_ip, dst_ip, src_port, dst_port, tcp_ack_of(pkt) or 0)
                    session = ftp.feed(*ends, lost=lost, flags=flags, packet=number, ts=ts)
                    is_ftp = session is not None and session.proven
                    mail_session = mail.feed(*ends, lost=lost, flags=flags, packet=number, ts=ts)
            else:
                src_port = dst_port = None
                _scan_frame(pkt, number)
                proto, payload = _other_payload(pkt)
                if payload:
                    src_ip, dst_ip = (end or "-" for end in extract_packet_endpoints(pkt))  # type: ignore[arg-type]
            if not payload or _padding_only(payload):
                continue

            service = _service_name(src_port, dst_port, proto)
            text = payload.decode("latin-1")
            # Each credential with its protocol, in the order found: a set would
            # list them by the process's hash seed.
            found: dict[Cred, str] = {}
            # A reply belongs to the credential sent on its connection; many
            # RADIUS and SNMP exchanges share one, told apart by this.
            exchange: tuple = (payload[1],) if proto == "UDP" and {src_port, dst_port} & _RADIUS_PORTS and len(payload) > 1 else ()

            if mail_session is not None:
                head = [line.strip() for line in lines_of(text)[:40] if line.strip()][:12]
                found.update(dict.fromkeys(_mail_content_creds(text, head), mail_session.protocol or service))
            elif not (is_web or is_ftp or src_port in _READ_ELSEWHERE or dst_port in _READ_ELSEWHERE or _HTTP_START_RE.match(text)):
                found.update(dict.fromkeys(_text_logins(text if payload.isascii() else text_of(payload)), service))
            if src_port in _SNMP_PORTS or dst_port in _SNMP_PORTS:
                community = _snmp_community(payload)
                if community:
                    exchange = (community[1],)
                if community and community[2] == _SNMP_ANSWER:
                    _settle(awaiting_reply, (src_ip, src_port, dst_ip, dst_port, *exchange), "ok", hits)
                elif community:
                    found[("SNMP Community String", None, community[1], f"{community[0]} community={community[1]}")] = "SNMP"
            if dst_port == _CIP_PORT:
                found.update(dict.fromkeys(_cip_tag_logon(payload), "EtherNet/IP"))
            for protocol, reader in (*_OT_LOGON_SOURCES, *cred_sources.PAYLOAD_READERS):
                found.update(dict.fromkeys(reader(payload), protocol))
            for item in cred_sources.text_credentials(text):
                found[item] = "RDP" if item[0].startswith("RDP") else "HTTP" if is_web else service
            if proto == "UDP":
                found.update(dict.fromkeys(cred_sources.ike_aggressive_identity(payload, src_port, dst_port), "IKE"))
            for item in authproto.credentials(src_port, dst_port, payload, tcp=proto == "TCP", src=src_ip, dst=dst_ip, tacacs=tacacs_state):
                found[item] = item[0].split()[0]
            for source in list(pending_sources):
                if source.payload_gate is not None and source.payload_gate(src_port, dst_port, payload):
                    fired_sources.add(source.name)
                    pending_sources.remove(source)

            recorded: list[int] = []
            for item in _distinct(found):
                kind, user, secret, evidence = item
                index = _record(
                    kind, user, secret, evidence, packet_number=number, ts=ts, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=dst_port, protocol=found[item], repeats=proto != "TCP",
                )
                if index is not None and (secret or OFFLINE_GUESSABLE in evidence):
                    recorded.append(index)
            if recorded:
                awaiting_reply[(dst_ip, dst_port, src_ip, src_port, *exchange)] = [recorded, 0]
            elif not found and (src_ip, src_port, dst_ip, dst_port, *exchange) in awaiting_reply:
                _settle(awaiting_reply, (src_ip, src_port, dst_ip, dst_port, *exchange), _auth_outcome(payload, text, src_port), hits)
        except Exception as exc:  # noqa: BLE001 — one malformed payload must not end the scan
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    web.close()
    errors.extend(web.errors)
    if skipped_packets:
        errors.append(
            f"{plural(skipped_packets, 'packet')} skipped after a decode error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )
    if ftp.full or mail.full:
        errors.append("More FTP or mail sessions than are read; the logins of the later ones are missing.")

    for session in ftp.finish():
        for login in session.logins:
            guest = (login.user or "").lower() in _ANONYMOUS
            _record(
                "FTP Login", login.user or None, None if guest else login.password or None,
                "anonymous login" if guest else "USER and PASS" if login.password is not None else "USER",
                packet_number=login.packet, ts=login.ts, src_ip=session.client, dst_ip=session.server, src_port=session.client_port,
                dst_port=session.server_port, protocol="FTP", outcome=_RESULTS[login.accepted],
            )
    for mailbox in mail.finish():
        for entry in mailbox.logins:
            logon = _mail_logon(mailbox.protocol, entry)
            if logon:
                _record(
                    *logon, packet_number=entry.packet, ts=entry.ts, src_ip=mailbox.client, dst_ip=mailbox.server,
                    src_port=mailbox.client_port, dst_port=mailbox.server_port, protocol=mailbox.protocol,
                    outcome=_RESULTS[entry.accepted],
                )

    from .r_services import SERVICES

    telnet, sourced, failures = _read_elsewhere(path, fired_sources, packets, meta)
    errors += failures
    for typed in telnet:
        if typed.account or typed.secret:
            service = SERVICES.get(typed.server_port, "Telnet")
            _record(
                f"{service} Login", typed.account or None, typed.secret or None,
                "sent with the command" if typed.about == "rexec" else
                "typed at the password prompt" + (f" of {typed.about}" if typed.about else "") if typed.secret else "typed at the account prompt",
                packet_number=typed.packet, ts=typed.ts, src_ip=typed.client, dst_ip=typed.server, src_port=typed.client_port,
                dst_port=typed.server_port, protocol=service, outcome=_RESULTS[typed.accepted],
            )
    sourced_seen: set[tuple[object, ...]] = set()
    for item in sourced:
        key = (item.kind, item.user, item.secret, item.src_ip, item.dst_ip)
        if key in sourced_seen:
            continue
        sourced_seen.add(key)
        _record(
            item.kind, item.user, item.secret, item.evidence, packet_number=item.packet_number, ts=item.ts, src_ip=item.src_ip,
            dst_ip=item.dst_ip, src_port=item.src_port, dst_port=item.dst_port, protocol=item.protocol, outcome=item.outcome,
        )

    # Requests and sessions count when they are over: back into the capture's order.
    hits.sort(key=lambda hit: hit.packet_number)
    return CredentialSummary(
        path=path, total_packets=segments.count, matches=matches, hits=hits, truncated=bool(dropped), kind_counts=kind_counts,
        user_counts=user_counts, detections=findings_of(logins_of(hits)), errors=errors,
    )


def _read_elsewhere(path: Path, seen: set[str], packets: list[object] | None,
                    meta: PcapMeta | None) -> tuple[list, list[cred_sources.SourcedHit], list[str]]:
    """The logins that analyses of single protocols read out of their own
    state (cred_sources.py), each only where its traffic was ``seen``, and
    those at Telnet, where a password comes one key per packet between options
    and echoes; also what went wrong."""
    found: dict[str, list] = {}
    failures: dict[str, str] = {}

    def telnet() -> list:
        from .telnet import analyze_telnet

        return analyze_telnet(path, show_status=False, packets=packets, meta=meta).logins

    def asking(name: str, ask: Callable[[], Iterable[Any]]) -> Callable[[], None]:
        def call() -> None:
            found[name] = []
            try:
                found[name] += ask()
            except Exception as exc:  # noqa: BLE001 - one analysis must not end --creds
                failures[name] = f"{name} credential mining error: {type(exc).__name__}: {exc}"

        return call

    asked: list[tuple[str, Callable[[], Iterable[Any]]]] = [("Telnet", telnet)]
    asked += [(source.name, partial(source.collect, path, packets, meta)) for source in _SOURCES if source.name in seen]
    side_by_side(path, [(name, asking(name, ask)) for name, ask in asked])
    names = [name for name, _ask in asked]
    return found.get("Telnet", []), [item for name in names[1:] for item in found.get(name, [])], [failures[name] for name in names if name in failures]


def _settle(waiting: dict[tuple[object, ...], list], flow: tuple, outcome: str, hits: list[CredentialHit]) -> None:
    """Note a server's reply on the credentials that wait for one."""
    held = waiting.get(flow)
    if held is None:
        return
    held[1] += 1
    if outcome:
        for index in held[0]:
            hits[index] = replace(hits[index], outcome=outcome)
    if outcome or held[1] >= 8:  # what tells may come after a few other replies
        del waiting[flow]


def merge_creds_summaries(summaries: Iterable[CredentialSummary]) -> CredentialSummary:
    """Several captures as one: what the logins amount to is judged over all
    of them."""
    listed = list(summaries)
    hits: list[CredentialHit] = []
    kind_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    errors: dict[str, None] = {}
    for summary in listed:
        kind_counts.update(summary.kind_counts)
        user_counts.update(summary.user_counts)
        errors.update(dict.fromkeys(summary.errors))
        hits += summary.hits
    hits = list(dict.fromkeys(hits))  # captures that overlap
    return CredentialSummary(
        path=rollup_path(len(listed)), total_packets=sum(item.total_packets for item in listed),
        matches=sum(item.matches for item in listed), hits=hits, truncated=any(item.truncated for item in listed), kind_counts=kind_counts,
        user_counts=user_counts, detections=findings_of(logins_of(hits)), errors=list(errors),
    )
