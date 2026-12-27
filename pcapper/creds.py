from __future__ import annotations

import base64
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from html import unescape
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from . import ads, authproto, c1222, cred_sources, dlms, rocplus
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .ldap_ber import iter_ldap_messages
from .services import COMMON_PORTS
from .utils import (
    decode_payload,
    extract_packet_endpoints,
    is_public_ip,
    memoize_analysis,
    safe_float,
)

try:
    from .cip import (
        CIP_SECURITY_CLASS_IDS,
        CIP_SECURITY_PORT,
        CIP_SERVICE_NAMES,
        CIP_TCP_PORT,
        CIP_UDP_PORT,
        ENIP_COMMANDS,
        WRITE_SERVICE_CODES,
        _extract_symbol,
        _parse_cip_message,
        _parse_enip_details,
    )
except Exception:  # pragma: no cover
    CIP_TCP_PORT = 44818
    CIP_UDP_PORT = 2222
    CIP_SECURITY_PORT = 2221
    CIP_SECURITY_CLASS_IDS = set()
    CIP_SERVICE_NAMES = {}
    ENIP_COMMANDS = {}
    WRITE_SERVICE_CODES = set()
    _extract_symbol = None  # type: ignore[assignment]
    _parse_cip_message = None  # type: ignore[assignment]
    _parse_enip_details = None  # type: ignore[assignment]

try:
    from scapy.layers.inet import IP, TCP, UDP  # type: ignore
    from scapy.packet import Packet, Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = TCP = UDP = Raw = None  # type: ignore
    Packet = object  # type: ignore

# Logons the OT analyses recover, recovered here with their own parsers so
# --creds reports what --overview and --threats do: a TwinCAT AddRoute's
# Windows logon was a HIGH finding there while --creds found no credentials.
# Each parse is its protocol's signature, so a source matches on any port its
# analysis would, moved ports included.
_OT_LOGON_SOURCES = tuple((module.PROTOCOL_NAME, module.credentials) for module in (ads, c1222, dlms, rocplus))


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

USER_RE = re.compile(rf"(?i)\b{USER_KEY_PATTERN}\b\s*[:=]\s*([^\s&'\";]+)")
PASS_RE = re.compile(rf"(?i)\b{PASS_KEY_PATTERN}\b\s*[:=]\s*([^\s&'\";]+)")
TOKEN_RE = re.compile(
    rf"(?i)\b{TOKEN_KEY_PATTERN}\b\s*[:=]\s*([A-Za-z0-9._~+/=-]{{6,}})"
)
URL_USER_RE = re.compile(rf"(?i)(?:^|[?&]){USER_KEY_PATTERN}=([^&\s]+)")
URL_PASS_RE = re.compile(rf"(?i)(?:^|[?&]){PASS_KEY_PATTERN}=([^&\s]+)")
URL_TOKEN_RE = re.compile(rf"(?i)(?:^|[?&]){TOKEN_KEY_PATTERN}=([^&\s]+)")
JSON_USER_RE = re.compile(rf"(?i)\"{USER_KEY_PATTERN}\"\s*:\s*\"([^\"]{{1,128}})\"")
JSON_PASS_RE = re.compile(rf"(?i)\"{PASS_KEY_PATTERN}\"\s*:\s*\"([^\"]{{1,128}})\"")
JSON_TOKEN_RE = re.compile(rf"(?i)\"{TOKEN_KEY_PATTERN}\"\s*:\s*\"([^\"]{{6,256}})\"")
PROMPT_USER_RE = re.compile(rf"(?i)\b{USER_KEY_PATTERN}\b\s*[:=]\s*([^\s]+)")
PROMPT_SECRET_RE = re.compile(
    rf"(?i)\b(?:{PASS_KEY_PATTERN}|{TOKEN_KEY_PATTERN})\b\s*[:=]\s*([^\s]+)"
)
XML_USER_RE = re.compile(
    rf"(?is)<\s*(?:[\w.-]+:)?({USER_KEY_PATTERN})\b[^>]*>\s*([^<]{{1,1024}}?)\s*<\s*/\s*(?:[\w.-]+:)?(?:{USER_KEY_PATTERN})\s*>"
)
XML_SECRET_RE = re.compile(
    rf"(?is)<\s*(?:[\w.-]+:)?(?:{PASS_KEY_PATTERN}|{TOKEN_KEY_PATTERN})\b[^>]*>\s*([^<]{{1,4096}}?)\s*<\s*/\s*(?:[\w.-]+:)?(?:{PASS_KEY_PATTERN}|{TOKEN_KEY_PATTERN})\s*>"
)

HTTP_BASIC_RE = re.compile(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]+)")
HTTP_PROXY_BASIC_RE = re.compile(
    r"(?i)proxy-authorization:\s*basic\s+([A-Za-z0-9+/=]+)"
)
HTTP_BEARER_RE = re.compile(r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._~+/=-]{6,})")
HTTP_TOKEN_AUTH_RE = re.compile(
    r"(?i)authorization:\s*(?:token|api[_-]?key)\s+([A-Za-z0-9._~+/=-]{6,})"
)
HTTP_DIGEST_USER_RE = re.compile(
    r"(?i)authorization:\s*digest[^\r\n]{0,2048}?\busername=\"([^\"]+)\""
)
HTTP_COOKIE_RE = re.compile(r"(?i)\bcookie:\s*([^\r\n]+)")
HTTP_NTLM_RE = re.compile(r"(?i)authorization:\s*ntlm\s+([A-Za-z0-9+/=]+)")
# NTLM rides two HTTP auth schemes. "NTLM <b64>" is the raw message; "Negotiate
# <b64>" (WinRM, IIS, modern Exchange) wraps it in a SPNEGO token, so the
# NTLMSSP signature sits a few bytes into the decoded blob. Both the request
# (Authorization) and the challenge (WWW-Authenticate) carry a message.
HTTP_NTLM_SPNEGO_RE = re.compile(
    r"(?i)(?:authorization|www-authenticate|proxy-authorization|proxy-authenticate):\s*"
    r"(?:ntlm|negotiate)\s+([A-Za-z0-9+/=]+)"
)
HTTP_REQUEST_LINE_RE = re.compile(
    # NB: tolerate the trailing CR of real CRLF request lines — anchoring with a
    # bare `$` silently failed to match `...HTTP/1.1\r\n`, which broke request
    # detection (and request-URI credential extraction) on real-world traffic.
    # Embedded HTTP stacks send odd versions ("HTTP/1.0.8", "HTTP/1.1 "); a
    # request is a request whatever its version string says, so accept any
    # dotted version and trailing blanks rather than skip its credentials.
    r"(?im)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+([^\s]+)\s+HTTP/\d+(?:\.\d+)*[ \t]*\r?$"
)
HTTP_HOST_RE = re.compile(r"(?im)^Host:\s*([^\s:\r\n]+)(?::\d+)?\s*$")

FTP_USER_RE = re.compile(r"(?im)^USER\s+([^\r\n]{1,160})\s*$")
FTP_PASS_RE = re.compile(r"(?im)^PASS\s+([^\r\n]{1,160})\s*$")
POP_USER_RE = re.compile(r"(?im)^USER\s+([^\r\n]{1,160})\s*$")
POP_PASS_RE = re.compile(r"(?im)^PASS\s+([^\r\n]{1,160})\s*$")
IMAP_LOGIN_RE = re.compile(r"(?i)^\w+\s+LOGIN\s+(\"?[^\"\s]+\"?)\s+(\"?[^\"\s]+\"?)")
SMTP_AUTH_PLAIN_RE = re.compile(r"(?i)^AUTH\s+PLAIN\s+([A-Za-z0-9+/=]+)$")
SMTP_AUTH_LOGIN_RE = re.compile(r"(?i)^AUTH\s+LOGIN\s*([A-Za-z0-9+/=]+)?$")
PRIV_USER_RE = re.compile(
    r"(?i)\b(admin|administrator|root|svc_|service|backup|dbadmin|domain\\admin|krbtgt)\b"
)
PLACEHOLDER_SECRETS = {
    "admin",
    "password",
    "test",
    "123456",
    "changeme",
    "default",
    "qwerty",
}
PROMPT_LABEL_SECRET_NOISE = {
    "password",
    "passwd",
    "passcode",
    "pass phrase",
    "passphrase",
    "token",
    "secret",
    "api key",
    "username",
    "user name",
    "user id",
    "login",
}
OT_VALUE_TOKEN_BYTES_RE = re.compile(rb"[A-Za-z0-9._~!$%&*+=:@/-]{3,96}")
HTTP_METHOD_PREFIXES = (
    "GET ",
    "POST ",
    "PUT ",
    "PATCH ",
    "DELETE ",
    "HEAD ",
    "OPTIONS ",
    "TRACE ",
    "CONNECT ",
    "HTTP/1.",
    "HTTP/2",
    "PRI * HTTP/2.0",
)
HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 8443}
FTP_PORTS = {20, 21, 2121}
POP3_PORTS = {110}
IMAP_PORTS = {143}
SMTP_PORTS = {25, 465, 587, 2525}
TELNET_PORTS = {23, 2323}
TFTP_PORTS = {69}
SMB_PORTS = {445, 139}
NETBIOS_PORTS = {137, 138, 139}
NTLM_SIGNATURE = b"NTLMSSP\x00"
SMB1_MAGIC = b"\xffSMB"
SMB2_MAGIC = b"\xfeSMB"
NTLM_UNICODE_FLAG = 0x00000001
USERNAME_TOKEN_RE = re.compile(r"[A-Za-z0-9._@\\-]{3,96}")
ASCII_STRINGS_RE = re.compile(rb"[ -~]{4,96}")
UTF16LE_STRINGS_RE = re.compile(rb"(?:[ -~]\x00){4,96}")
CIP_STRING_TYPE = 0xD0
CIP_STRING2_TYPE = 0xD5
CIP_STRINGN_TYPE = 0xD9
CIP_SHORT_STRING_TYPE = 0xDA
CIP_STRING_TYPES = {
    CIP_STRING_TYPE,
    CIP_STRING2_TYPE,
    CIP_STRINGN_TYPE,
    CIP_SHORT_STRING_TYPE,
}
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
OT_WRITE_SERVICE_CODES = set(WRITE_SERVICE_CODES) | {0x0F, 0x4C, 0x4E, 0x4F}

# These run per candidate token / per line of every payload; compile once.
_HEX16_RE = re.compile(r"[0-9a-f]{16,}")
_HEX_GUID_RE = re.compile(r"[0-9a-f-]{32,}")
_BASE64_24_RE = re.compile(r"[A-Za-z0-9+/=]{24,}")
_BASE64_20_RE = re.compile(r"[A-Za-z0-9+/=]{20,}")
_BASE64_8_RE = re.compile(r"[A-Za-z0-9+/=]{8,}")
_HEX_ANY16_RE = re.compile(r"[0-9a-fA-F]{16,}")
_USERNAME_SHAPE_RE = re.compile(r"[A-Za-z0-9._@\\-]{3,96}")
_FTP_CMD_RE = re.compile(r"(?i)^(USER|PASS|ACCT|AUTH|SYST|FEAT|CWD|PWD|TYPE|PASV|PORT|RETR|STOR)\b")
_POP_CMD_RE = re.compile(r"(?i)^(USER|PASS|APOP|AUTH)\b")
_IMAP_CMD_RE = re.compile(r"(?i)^\w+\s+LOGIN\s+")
_SMTP_CMD_RE = re.compile(r"(?i)^(EHLO|HELO|AUTH|MAIL FROM|RCPT TO|DATA)\b")
_NUMERIC_REPLY_RE = re.compile(r"^\d{3}[ -]")
_NUMERIC_CODE_RE = re.compile(r"^\d{3}\b")
_TELNET_USER_RE = re.compile(r"(?im)\b(?:login|username)\s*[:=]\s*([^\r\n]{1,96})")
_TELNET_PASS_RE = re.compile(r"(?im)\b(?:password|passwd|passcode)\s*[:=]\s*([^\r\n]{1,160})")
_VALUE_SPLIT_RE = re.compile(r"[!,:;|/\\]+")
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")
# Request URLs remembered to attribute URL-mined credentials to a packet.
_MAX_URL_OBSERVATIONS = 20000
# Hits kept for the report and the exposure analysis. The display caps its own
# tables; this bounds memory on a capture with a credential in every packet.
# (It was 200, which let a brute-force run push the privileged account it
# targeted out of the privileged-exposure check.)
MAX_STORED_HITS = 50000
OFFLINE_GUESSABLE = cred_sources.OFFLINE_GUESSABLE

_FTP_CLIENT_COMMANDS = {"USER", "PASS", "AUTH", "FEAT", "SYST", "OPTS"}
_SMTP_CLIENT_COMMANDS = {"EHLO", "HELO", "STARTTLS", "MAIL"}
_POP3_CLIENT_COMMANDS = {"USER", "PASS", "APOP", "AUTH", "CAPA", "STLS"}
_IMAP_CLIENT_COMMANDS = {"LOGIN", "AUTHENTICATE", "CAPABILITY", "STARTTLS", "ID"}
_MAX_TEXT_FLOWS = 200000
_BARE_USER_RE = re.compile(r"(?i)^USER\s+(\S{1,128})$")

# A line that belongs to the mail protocol itself rather than to a message.
_MAIL_PROTOCOL_LINE_RE = re.compile(
    r"(?i)^(?:\d{3}[ -]|\+OK|-ERR|\* |[A-Za-z0-9.]+ (?:OK|NO|BAD)\b|"
    r"(?:EHLO|HELO|AUTH|MAIL FROM|RCPT TO|DATA|QUIT|RSET|NOOP|USER|PASS|APOP|RETR|LIST|"
    r"STAT|UIDL|TOP|DELE|CAPA|STLS|STARTTLS|VRFY|EXPN)\b|"
    r"[A-Za-z0-9.]+ (?:LOGIN|AUTHENTICATE|SELECT|EXAMINE|FETCH|UID|CAPABILITY|LOGOUT|LIST|STATUS|NOOP|IDLE)\b)"
)
_MAIL_BODY_START_RE = re.compile(r"(?i)^(?:\+OK\b|\* \d+ FETCH\b)")


class _TextFlows:
    """Which TCP flows speak FTP, SMTP, POP3 or IMAP, learnt from the dialogue
    (the server's greeting, then the client's first command) rather than the
    port, so a login on a port the per-packet sniffers do not know (FTP on
    443, POP3 on 8110) is still read. A capture that starts after the greeting
    is caught by its "USER x" / "331" (FTP) or "+OK" (POP3) exchange."""

    def __init__(self) -> None:
        self.protocol: dict[tuple[object, ...], str] = {}
        self.greeting: dict[tuple[object, ...], tuple[str, tuple[str, object]]] = {}
        self.pending_user: dict[tuple[object, ...], tuple[tuple[str, object], tuple[object, ...]]] = {}

    def observe(
        self,
        flow: tuple[object, ...],
        sender: tuple[str, object],
        first_line: str,
        packet: tuple[object, ...],
    ) -> tuple[Optional[str], Optional[tuple[object, ...]]]:
        """(protocol of the flow or None, the record of a USER packet that
        this packet's reply just showed to be a login, or None)."""
        known = self.protocol.get(flow)
        if known is not None:
            return known, None
        room = len(self.greeting) + len(self.pending_user) < _MAX_TEXT_FLOWS
        pending = self.pending_user.get(flow)
        if pending is not None and pending[0] != sender:
            protocol = "FTP" if first_line.startswith(("331", "230", "530")) else (
                "POP3" if first_line.startswith(("+OK", "-ERR")) else None
            )
            del self.pending_user[flow]
            if protocol:
                self.protocol[flow] = protocol
                return protocol, pending[1]
            return None, None
        greeting = self.greeting.get(flow)
        if greeting is None:
            if first_line.startswith(("220 ", "220-")):
                kind = "220"
            elif first_line.startswith("+OK"):
                kind = "+OK"
            elif first_line.startswith("* OK"):
                kind = "* OK"
            else:
                if room and _BARE_USER_RE.match(first_line):
                    self.pending_user[flow] = (sender, packet)
                return None, None
            if room:
                self.greeting[flow] = (kind, sender)
            return None, None
        kind, server = greeting
        if sender == server:
            return None, None
        words = first_line.split()
        protocol: Optional[str] = None
        if words and kind == "220":
            command = words[0].upper()
            if command in _FTP_CLIENT_COMMANDS:
                protocol = "FTP"
            elif command in _SMTP_CLIENT_COMMANDS:
                protocol = "SMTP"
        elif words and kind == "+OK":
            protocol = "POP3" if words[0].upper() in _POP3_CLIENT_COMMANDS else None
        elif len(words) >= 2:
            protocol = "IMAP" if words[1].upper() in _IMAP_CLIENT_COMMANDS else None
        del self.greeting[flow]
        if protocol:
            self.protocol[flow] = protocol
        return protocol, None


def _flow_key(src_ip: str, sport: Optional[int], dst_ip: str, dport: Optional[int]) -> tuple[object, ...]:
    side_a, side_b = (src_ip, sport or 0), (dst_ip, dport or 0)
    return (side_a, side_b) if side_a <= side_b else (side_b, side_a)


def _mail_content_creds(
    text: str, head: list[str]
) -> list[tuple[str, Optional[str], Optional[str], str]]:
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
    secrets: list[tuple[str, Optional[str], Optional[str], str]] = []
    users: list[tuple[str, Optional[str], Optional[str], str]] = []
    for kind, user, secret, evidence in _extract_kv_creds(body, kind_prefix="Mail Body "):
        if "Token" in kind:
            continue
        if secret:
            written_with_equals = "=" in evidence.split(secret, 1)[0][-4:]
            looks_like_password = len(secret) >= 4 and any(not c.isalpha() for c in secret)
            if written_with_equals or looks_like_password:
                secrets.append((kind, user, secret, evidence))
        elif user:
            users.append((kind, user, secret, evidence))
    return secrets + users if secrets else []


def _frame_bytes(pkt: object) -> tuple[bytes, int]:
    """Raw bytes and link type of a frame that carries no TCP/UDP."""
    if type(pkt) is LitePacket:
        return pkt.original, pkt.linktype
    raw = getattr(pkt, "original", None)
    try:
        data = bytes(raw) if isinstance(raw, (bytes, bytearray)) and raw else bytes(pkt)  # type: ignore[arg-type]
    except Exception:
        return b"", -1
    linktype = {
        "Ether": 1, "CookedLinux": 113, "CookedLinuxV2": 276, "RadioTap": 127,
        "Dot11": 105, "PPP": 9, "HDLC": 50, "IP": 101, "IPv6": 101,
    }.get(type(pkt).__name__, 1)
    return data, linktype


def _frame_endpoints(raw: bytes, linktype: int) -> tuple[str, str]:
    if linktype == 1 and len(raw) >= 12:
        return ":".join(f"{b:02x}" for b in raw[6:12]), ":".join(f"{b:02x}" for b in raw[0:6])
    return "-", "-"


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


@dataclass(frozen=True)
class CredentialSummary:
    path: Path
    total_packets: int
    matches: int
    hits: list[CredentialHit]
    truncated: bool
    kind_counts: Counter[str]
    user_counts: Counter[str]
    confidence_counts: Counter[str] = field(default_factory=Counter)
    auth_abuse_sequences: list[dict[str, object]] = field(default_factory=list)
    replay_candidates: list[dict[str, object]] = field(default_factory=list)
    token_fanout: list[dict[str, object]] = field(default_factory=list)
    privileged_exposures: list[dict[str, object]] = field(default_factory=list)
    external_exposures: list[dict[str, object]] = field(default_factory=list)
    deterministic_checks: dict[str, list[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def _get_ip_pair(pkt: Packet) -> tuple[str, str]:
    src_ip, dst_ip = extract_packet_endpoints(pkt)
    return src_ip or "0.0.0.0", dst_ip or "0.0.0.0"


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


def _auth_outcome(payload: bytes, text: str) -> str:
    """Whether a login worked, from the server's reply to it: "ok", "failed",
    "HTTP <code>" (a status, not a verdict), or "" when this reply does not
    say (an FTP 331, a Telnet echo)."""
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
    for line in head.splitlines():
        tagged = _TAGGED_RE.match(line.strip())
        if tagged and not line.startswith("*"):
            return "ok" if tagged.group(1).upper() == "OK" else "failed"
    if payload[:1] == b"\x30":
        for message in iter_ldap_messages(payload):
            if message.op == "BindResponse" and message.result_code is not None:
                return "ok" if message.result_code == 0 else "failed"
    low = head.lower()
    if "login incorrect" in low or "authentication failed" in low or "access denied" in low:
        return "failed"
    if "last login" in low:
        return "ok"
    return ""


def _transport_and_payload(pkt: Packet) -> tuple[Optional[int], Optional[int], str, bytes]:
    """(sport, dport, transport label, payload bytes) resolved with one walk each.

    A lite record whose only transport layer carries a ``Raw`` payload answers
    from its bytes: ``bytes(pkt[Raw])`` is the payload and the Ethernet padding
    scapy hangs behind it, i.e. everything from the payload's start (and with
    no payload, ``bytes(transport.payload)`` is that padding). Anything else is
    dissected by scapy.
    """
    if type(pkt) is LitePacket:
        l4 = pkt.lite_l4()
        if l4 is not UNSUPPORTED and l4 is not None and l4[5] >= 0:
            return l4[1], l4[2], ("TCP" if l4[0] else "UDP"), pkt.original[l4[5] :]
        pkt = pkt.materialize()
    transport = pkt.getlayer(TCP) if TCP is not None else None
    proto = "TCP"
    if transport is None and UDP is not None:
        transport = pkt.getlayer(UDP)
        proto = "UDP"
    if transport is None:
        proto = "OTHER"
    sport = dport = None
    if transport is not None:
        sport = int(getattr(transport, "sport", 0) or 0)
        dport = int(getattr(transport, "dport", 0) or 0)
    raw_layer = pkt.getlayer(Raw) if Raw is not None else None
    payload = b""
    try:
        if raw_layer is not None:
            payload = bytes(raw_layer)
        elif transport is not None:
            payload = bytes(transport.payload)
    except Exception:
        payload = b""
    return sport, dport, proto, payload


def _padding_only(payload: bytes) -> bool:
    """A payload of NUL bytes only: the Ethernet padding scapy hangs behind an
    empty segment (``bytes(transport.payload)``), the payload of most packets
    in a scan-heavy capture. Scanning it finds nothing and changes no state
    (checked for every port the scan tells apart, TCP and UDP, 1-64 bytes,
    and inside an SMTP AUTH LOGIN exchange: tests/test_lite_it_paths.py)."""
    return not payload.strip(b"\x00")


def _build_context(text: str, needle: str, max_len: int = 80) -> str:
    if not text or not needle:
        return ""
    idx = text.lower().find(needle.lower())
    if idx < 0:
        snippet = text[:max_len]
        return snippet + ("..." if len(text) > max_len else "")
    start = max(0, idx - 30)
    end = min(len(text), idx + len(needle) + 30)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    snippet = text[start:end]
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3] + "..."
        suffix = ""
    return f"{prefix}{snippet}{suffix}"


def _decode_base64(token: str) -> Optional[str]:
    if not token:
        return None
    try:
        padded = token + ("=" * (-len(token) % 4))
        decoded = base64.b64decode(padded, validate=False)
        return decoded.decode("utf-8", errors="ignore")
    except Exception:
        return None


def _looks_reasonable_credential(value: str, max_len: int = 128) -> bool:
    token = str(value or "").strip()
    if not token or len(token) > max_len:
        return False
    if any(ch in token for ch in ("\r", "\n", "\t")):
        return False
    printable = sum(1 for ch in token if ch.isprintable())
    if printable < len(token):
        return False
    return True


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


def _extract_bytes_strings(decoded: bytes) -> list[str]:
    values: list[str] = []
    for match in ASCII_STRINGS_RE.finditer(decoded):
        text = _clean_value(
            match.group(0).decode("ascii", errors="ignore"),
            allow_spaces=False,
            max_len=128,
        )
        if text:
            values.append(text)
    for match in UTF16LE_STRINGS_RE.finditer(decoded):
        try:
            text = match.group(0).decode("utf-16le", errors="ignore")
        except Exception:
            continue
        text = _clean_value(text, allow_spaces=False, max_len=128)
        if text:
            values.append(text)
    return list(dict.fromkeys(values))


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


def _looks_like_prompt_label_secret(value: str) -> bool:
    normalized = " ".join(str(value or "").strip().strip("\"'").split()).lower()
    if not normalized:
        return True
    return normalized in PROMPT_LABEL_SECRET_NOISE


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
    if _HEX_GUID_RE.fullmatch(lower):
        return False
    if _BASE64_24_RE.fullmatch(token):
        return False
    if not _USERNAME_SHAPE_RE.fullmatch(token):
        return False
    return any(ch.isalpha() for ch in token)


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


def _extract_ot_username_candidates(data: bytes) -> list[str]:
    candidates: set[str] = set()
    for candidate in _extract_bytes_strings(data[:768]):
        if _is_likely_username(candidate):
            lowered = candidate.lower()
            if "." in lowered and "@" not in lowered:
                continue
            candidates.add(candidate)
    for variant in _decode_bytes_variants(data[:768]):
        for token in USERNAME_TOKEN_RE.findall(variant):
            cleaned = _clean_value(token, allow_spaces=False, max_len=96)
            if cleaned and _is_likely_username(cleaned):
                lowered = cleaned.lower()
                if "." in lowered and "@" not in lowered:
                    continue
                candidates.add(cleaned)
    return sorted(candidates)[:6]


def _extract_path_symbols(path_str: str) -> list[str]:
    if not path_str:
        return []
    values: list[str] = []
    for segment in path_str.split("/"):
        if not segment.startswith("Symbol:"):
            continue
        symbol = segment.split(":", 1)[-1].strip()
        if symbol:
            values.append(symbol)
    return values


def _parse_cip_string_value(
    data: bytes, offset: int, string_type: int
) -> tuple[Optional[str], int]:
    if offset < 0 or offset >= len(data):
        return None, 0
    if string_type == CIP_SHORT_STRING_TYPE:
        if offset + 1 > len(data):
            return None, 0
        string_len = data[offset]
        start = offset + 1
        end = start + string_len
        if end > len(data):
            return None, max(1, len(data) - offset)
        value = data[start:end].decode("latin-1", errors="ignore")
        cleaned = _clean_value(value, allow_spaces=False, max_len=96)
        return cleaned, 1 + string_len

    if string_type == CIP_STRING_TYPE:
        if offset + 2 > len(data):
            return None, 0
        string_len = int.from_bytes(data[offset : offset + 2], "little")
        start = offset + 2
        end = start + string_len
        if end > len(data):
            return None, max(2, len(data) - offset)
        value = data[start:end].decode("latin-1", errors="ignore")
        cleaned = _clean_value(value, allow_spaces=False, max_len=96)
        return cleaned, 2 + string_len

    if string_type == CIP_STRING2_TYPE:
        if offset + 2 > len(data):
            return None, 0
        string_len = int.from_bytes(data[offset : offset + 2], "little") * 2
        start = offset + 2
        end = start + string_len
        if end > len(data):
            return None, max(2, len(data) - offset)
        value = data[start:end].decode("utf-16le", errors="ignore")
        cleaned = _clean_value(value, allow_spaces=False, max_len=96)
        return cleaned, 2 + string_len

    if string_type == CIP_STRINGN_TYPE:
        if offset + 4 > len(data):
            return None, 0
        char_size = int.from_bytes(data[offset : offset + 2], "little") * 2
        char_count = int.from_bytes(data[offset + 2 : offset + 4], "little")
        if char_size not in {1, 2, 4}:
            return None, 4
        string_len = char_count * char_size
        start = offset + 4
        end = start + string_len
        if end > len(data):
            return None, max(4, len(data) - offset)
        if char_size == 1:
            value = data[start:end].decode("latin-1", errors="ignore")
        elif char_size == 2:
            value = data[start:end].decode("utf-16le", errors="ignore")
        else:
            value = data[start:end].decode("utf-32le", errors="ignore")
        cleaned = _clean_value(value, allow_spaces=False, max_len=96)
        return cleaned, 4 + string_len

    return None, 0


def _extract_cip_stringi_usernames(data: bytes) -> list[str]:
    if len(data) < 8:
        return []
    candidates: set[str] = set()
    max_start = min(96, len(data) - 8)
    for start in range(max_start + 1):
        num_entries = data[start]
        if num_entries <= 0 or num_entries > 4:
            continue
        idx = start + 1
        parsed_any = False
        valid_layout = True
        for _ in range(num_entries):
            if idx + 6 > len(data):
                valid_layout = False
                break
            lang = data[idx : idx + 3]
            if any(ch < 0x20 or ch > 0x7E for ch in lang):
                valid_layout = False
                break
            idx += 3
            string_type = data[idx]
            idx += 1
            if string_type not in CIP_STRING_TYPES:
                valid_layout = False
                break
            idx += 2  # charset
            value, consumed = _parse_cip_string_value(data, idx, string_type)
            if consumed <= 0:
                valid_layout = False
                break
            idx += consumed
            if value and _is_likely_username(value):
                candidates.add(value)
                parsed_any = True
        if valid_layout and parsed_any:
            continue
    return sorted(candidates)[:6]


def _extract_cip_length_prefixed_usernames(data: bytes) -> list[str]:
    candidates: set[str] = set()
    if len(data) >= 2:
        size8 = data[0]
        if 3 <= size8 <= 64 and 1 + size8 <= len(data):
            raw = data[1 : 1 + size8]
            for encoding in ("ascii", "utf-8", "utf-16le"):
                try:
                    text = raw.decode(encoding, errors="ignore")
                except Exception:
                    continue
                cleaned = _clean_value(text, allow_spaces=False, max_len=96)
                if cleaned and _is_likely_username(cleaned):
                    candidates.add(cleaned)
    if len(data) >= 4:
        size16 = int.from_bytes(data[0:2], "little")
        if 3 <= size16 <= 64 and 2 + size16 <= len(data):
            raw = data[2 : 2 + size16]
            for encoding in ("ascii", "utf-8", "utf-16le"):
                try:
                    text = raw.decode(encoding, errors="ignore")
                except Exception:
                    continue
                cleaned = _clean_value(text, allow_spaces=False, max_len=96)
                if cleaned and _is_likely_username(cleaned):
                    candidates.add(cleaned)
    return sorted(candidates)[:6]


def _extract_cip_service_0x37_usernames(
    path_str: str, cip_data: bytes
) -> list[tuple[str, str]]:
    source_rank = {
        "path-symbol": 0,
        "stringi": 1,
        "kv": 2,
        "prompt": 3,
        "xml": 4,
        "length-prefixed": 5,
    }
    language_tags = {
        "eng",
        "deu",
        "fra",
        "spa",
        "ita",
        "jpn",
        "kor",
        "zho",
        "rus",
        "por",
    }
    candidates: dict[str, set[str]] = {}

    def _add(candidate: str, source: str) -> None:
        cleaned = _clean_value(candidate, allow_spaces=False, max_len=96)
        if not cleaned or not _is_likely_username(cleaned):
            return
        if len(cleaned) < 4:
            return
        if cleaned.lower() in language_tags:
            return
        candidates.setdefault(cleaned, set()).add(source)

    for symbol in _extract_path_symbols(path_str):
        _add(symbol, "path-symbol")

    normalized = _normalize_printable(cip_data)
    if normalized:
        for _kind, user, _secret, _evidence in _extract_kv_creds(normalized):
            if user:
                _add(user, "kv")
        for _kind, user, _secret, _evidence in _extract_prompt_creds(normalized):
            if user:
                _add(user, "prompt")
        for _kind, user, _secret, _evidence in _extract_xml_creds(normalized):
            if user:
                _add(user, "xml")

    for candidate in _extract_cip_stringi_usernames(cip_data):
        _add(candidate, "stringi")
    for candidate in _extract_cip_length_prefixed_usernames(cip_data):
        _add(candidate, "length-prefixed")

    ordered = sorted(
        candidates.items(),
        key=lambda item: (
            min(source_rank.get(src, 99) for src in item[1]),
            item[0],
        ),
    )
    results: list[tuple[str, str]] = []
    for username, sources in ordered[:6]:
        source_text = ",".join(
            sorted(sources, key=lambda src: source_rank.get(src, 99))
        )
        results.append((username, source_text))
    return results


def _decode_base64_bytes(token: str) -> Optional[bytes]:
    if not token:
        return None
    try:
        padded = token + ("=" * (-len(token) % 4))
        return base64.b64decode(padded, validate=False)
    except Exception:
        return None


def _read_ntlm_secbuf(payload: bytes, base: int, field_offset: int) -> bytes:
    start = base + field_offset
    if start + 8 > len(payload):
        return b""
    length = int.from_bytes(payload[start : start + 2], "little")
    data_offset = int.from_bytes(payload[start + 4 : start + 8], "little")
    if length <= 0:
        return b""
    data_start = base + data_offset
    data_end = data_start + length
    if data_start < base or data_end > len(payload):
        return b""
    return payload[data_start:data_end]


def _decode_ntlm_text(
    data: bytes, *, unicode_text: bool, max_len: int = 96
) -> Optional[str]:
    if not data:
        return None
    try:
        text = data.decode("utf-16le" if unicode_text else "latin-1", errors="ignore")
    except Exception:
        return None
    return _clean_value(text, allow_spaces=False, max_len=max_len)


def _extract_ntlm_credentials(
    payload: bytes, source: str
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    cursor = 0
    while cursor < len(payload):
        idx = payload.find(NTLM_SIGNATURE, cursor)
        if idx < 0:
            break
        cursor = idx + len(NTLM_SIGNATURE)
        if idx + 12 > len(payload):
            continue
        try:
            msg_type = int.from_bytes(payload[idx + 8 : idx + 12], "little")
        except Exception:
            continue
        if msg_type != 3:
            continue

        flags = 0
        if idx + 64 <= len(payload):
            flags = int.from_bytes(payload[idx + 60 : idx + 64], "little")
        is_unicode = bool(flags & NTLM_UNICODE_FLAG)

        lm_resp = _read_ntlm_secbuf(payload, idx, 12)
        nt_resp = _read_ntlm_secbuf(payload, idx, 20)
        domain_raw = _read_ntlm_secbuf(payload, idx, 28)
        user_raw = _read_ntlm_secbuf(payload, idx, 36)
        workstation_raw = _read_ntlm_secbuf(payload, idx, 44)

        user = _decode_ntlm_text(user_raw, unicode_text=is_unicode, max_len=96)
        if user and not _is_likely_username(user):
            user = None
        domain = _decode_ntlm_text(domain_raw, unicode_text=is_unicode, max_len=96)
        workstation = _decode_ntlm_text(
            workstation_raw, unicode_text=is_unicode, max_len=96
        )

        response_blob = nt_resp or lm_resp
        response_secret = response_blob.hex()[:128] if response_blob else None

        evidence_parts = [f"{source} NTLM Type3"]
        if domain:
            evidence_parts.append(f"domain={domain}")
        if workstation:
            evidence_parts.append(f"workstation={workstation}")
        evidence = " ".join(evidence_parts)

        if user:
            hits.append(("NTLM Authenticate User", user, None, evidence))
        if user and response_secret:
            hits.append(
                (
                    "NTLM Challenge Response",
                    user,
                    response_secret,
                    f"{evidence} response={response_secret[:32]}...",
                )
            )
    return hits


def _http_ntlm_blobs(text: str) -> list[bytes]:
    """Every NTLMSSP message base64-encoded in an HTTP auth header of a payload,
    from its signature on. Handles the raw ``NTLM`` scheme and the SPNEGO-wrapped
    ``Negotiate`` scheme; a Negotiate token carrying Kerberos yields nothing."""
    blobs: list[bytes] = []
    for match in HTTP_NTLM_SPNEGO_RE.finditer(text):
        decoded = _decode_base64_bytes(match.group(1))
        if not decoded:
            continue
        at = decoded.find(NTLM_SIGNATURE)
        if at >= 0:
            blobs.append(decoded[at:])
    return blobs


def _ntlm_messages(payload: bytes) -> list[dict[str, object]]:
    """Parse every NTLMSSP message in a payload. Returns dicts with the fields
    needed to correlate a CHALLENGE (Type 2, server->client) with an
    AUTHENTICATE (Type 3, client->server) into a crackable NetNTLM hash."""
    out: list[dict[str, object]] = []
    cursor = 0
    while True:
        idx = payload.find(NTLM_SIGNATURE, cursor)
        if idx < 0:
            break
        cursor = idx + len(NTLM_SIGNATURE)
        if idx + 12 > len(payload):
            continue
        try:
            msg_type = int.from_bytes(payload[idx + 8 : idx + 12], "little")
        except Exception:
            continue
        if msg_type == 2:
            # CHALLENGE_MESSAGE: 8-byte ServerChallenge at offset 24.
            if idx + 32 <= len(payload):
                out.append(
                    {"type": 2, "challenge": payload[idx + 24 : idx + 32]}
                )
        elif msg_type == 3:
            flags = 0
            if idx + 64 <= len(payload):
                flags = int.from_bytes(payload[idx + 60 : idx + 64], "little")
            is_unicode = bool(flags & NTLM_UNICODE_FLAG)
            lm_resp = _read_ntlm_secbuf(payload, idx, 12)
            nt_resp = _read_ntlm_secbuf(payload, idx, 20)
            domain = _decode_ntlm_text(
                _read_ntlm_secbuf(payload, idx, 28), unicode_text=is_unicode, max_len=96
            )
            user = _decode_ntlm_text(
                _read_ntlm_secbuf(payload, idx, 36), unicode_text=is_unicode, max_len=96
            )
            out.append(
                {
                    "type": 3,
                    "user": user,
                    "domain": domain,
                    "lm_resp": lm_resp,
                    "nt_resp": nt_resp,
                }
            )
    return out


def _build_netntlm_hash(
    msg3: dict[str, object], challenge: bytes
) -> Optional[tuple[str, int, str]]:
    """Build a hashcat-format NetNTLMv1/v2 hash from a Type-3 message and the
    correlated server challenge. Returns (kind, hashcat_mode, hash_string)."""
    user = str(msg3.get("user") or "")
    domain = str(msg3.get("domain") or "")
    nt_resp = msg3.get("nt_resp") or b""
    lm_resp = msg3.get("lm_resp") or b""
    if not user or not isinstance(nt_resp, (bytes, bytearray)) or not nt_resp:
        return None
    if not challenge or len(challenge) < 8:
        return None
    sc = challenge[:8].hex()
    if len(nt_resp) > 24:
        # NetNTLMv2: user::domain:serverchallenge:NTproofstr:blob   (-m 5600)
        ntproof = nt_resp[:16].hex()
        blob = nt_resp[16:].hex()
        h = f"{user}::{domain}:{sc}:{ntproof}:{blob}"
        return ("NetNTLMv2 Hash", 5600, h)
    # NetNTLMv1: user::domain:LMresp:NTresp:serverchallenge          (-m 5500)
    lm = (lm_resp.hex() if isinstance(lm_resp, (bytes, bytearray)) and lm_resp else "0" * 48)
    h = f"{user}::{domain}:{lm}:{nt_resp.hex()}:{sc}"
    return ("NetNTLMv1 Hash", 5500, h)


def _ports_match(sport: Optional[int], dport: Optional[int], ports: set[int]) -> bool:
    return (sport in ports) or (dport in ports)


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


def _extract_ldap_simple_bind(
    payload: bytes,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """Recover cleartext LDAP simple-bind credentials (the bind DN and password).

    LDAP simple bind sends the password in CLEARTEXT (no TLS) — an immediate
    credential compromise. Wire (BER): LDAPMessage SEQUENCE { messageID INTEGER,
    bindRequest [APPLICATION 0] { version INTEGER, name LDAPDN OCTET STRING,
    authentication [0] simple OCTET STRING } }. The bindRequest tag is 0x60 and
    the simple-auth choice is context tag 0x80.
    """
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    cursor = 0
    while True:
        idx = payload.find(b"\x60", cursor)  # [APPLICATION 0] bindRequest
        if idx < 0:
            break
        cursor = idx + 1
        blen, off = _ber_len(payload, idx + 1)
        if blen <= 0 or off + blen > len(payload):
            continue
        end = off + blen
        # version INTEGER
        if off >= end or payload[off] != 0x02:
            continue
        vlen, voff = _ber_len(payload, off + 1)
        if vlen <= 0:
            continue
        off = voff + vlen
        # name LDAPDN OCTET STRING
        if off >= end or payload[off] != 0x04:
            continue
        nlen, noff = _ber_len(payload, off + 1)
        if nlen < 0 or noff + nlen > end:
            continue
        dn = payload[noff : noff + nlen].decode("utf-8", errors="replace").strip()
        off = noff + nlen
        # authentication: simple [0] (context-primitive tag 0x80)
        if off >= end or payload[off] != 0x80:
            continue
        plen, poff = _ber_len(payload, off + 1)
        if plen < 0 or poff + plen > end:
            continue
        password = payload[poff : poff + plen].decode("utf-8", errors="replace")
        # A non-empty DN with a (possibly empty) simple password = cleartext bind.
        if dn:
            hits.append(
                (
                    "LDAP Simple Bind (cleartext)",
                    dn,
                    password if password else None,
                    f"LDAP bindRequest simple auth, DN={dn[:80]}"
                    + (" (empty/anonymous password)" if not password else ""),
                )
            )
    return hits


def _extract_snmp_community(
    payload: bytes, sport: Optional[int], dport: Optional[int]
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    """Recover SNMP v1/v2c community strings (cleartext device credentials).

    SNMP message (BER): SEQUENCE { version INTEGER (0=v1, 1=v2c), community
    OCTET STRING, pdu }. The community string is a cleartext password granting
    read (or, for SET, write) access to the device.
    """
    if not _ports_match(sport, dport, {161, 162}):
        return []
    if not payload or payload[0] != 0x30:
        return []
    slen, off = _ber_len(payload, 1)
    if slen <= 0:
        return []
    # version INTEGER
    if off >= len(payload) or payload[off] != 0x02:
        return []
    vlen, voff = _ber_len(payload, off + 1)
    if vlen <= 0 or voff + vlen > len(payload):
        return []
    version = int.from_bytes(payload[voff : voff + vlen], "big")
    if version not in (0, 1):  # v3 (3) uses USM, not a community string
        return []
    off = voff + vlen
    # community OCTET STRING
    if off >= len(payload) or payload[off] != 0x04:
        return []
    clen, coff = _ber_len(payload, off + 1)
    if clen < 0 or coff + clen > len(payload):
        return []
    community = payload[coff : coff + clen].decode("latin-1", errors="replace").strip()
    if not community or not community.isprintable():
        return []
    ver_name = "v1" if version == 0 else "v2c"
    default_note = (
        " (DEFAULT community — trivial device access)"
        if community.lower() in {"public", "private"}
        else ""
    )
    return [
        (
            "SNMP Community String",
            None,
            community,
            f"SNMP{ver_name} community={community}{default_note}",
        )
    ]


def _looks_like_http(
    text: str, sport: Optional[int], dport: Optional[int], service: str
) -> bool:
    if service.startswith("HTTP") or _ports_match(sport, dport, HTTP_PORTS):
        return True
    sample = text[:2048].lstrip()
    if any(sample.startswith(prefix) for prefix in HTTP_METHOD_PREFIXES):
        return True
    lowered = sample.lower()
    if "\r\nhost:" in lowered or "\nhost:" in lowered:
        return True
    return False


def _head_lines(text: str, lines: Optional[list[str]] = None) -> list[str]:
    """The first 12 non-blank, stripped lines — shared by the protocol sniffers."""
    if lines is not None:
        return lines
    return [line.strip() for line in text.splitlines() if line.strip()][:12]


def _looks_like_ftp(
    text: str,
    sport: Optional[int],
    dport: Optional[int],
    service: str,
    lines: Optional[list[str]] = None,
) -> bool:
    if service == "FTP" or _ports_match(sport, dport, FTP_PORTS):
        return True
    head = _head_lines(text, lines)
    cmd_hits = sum(1 for line in head if _FTP_CMD_RE.match(line))
    response_hits = sum(1 for line in head if _NUMERIC_REPLY_RE.match(line))
    return cmd_hits >= 2 or (cmd_hits >= 1 and response_hits >= 1)


def _looks_like_pop3(
    text: str,
    sport: Optional[int],
    dport: Optional[int],
    service: str,
    lines: Optional[list[str]] = None,
) -> bool:
    if service == "POP3" or _ports_match(sport, dport, POP3_PORTS):
        return True
    head = _head_lines(text, lines)
    cmd_hits = sum(1 for line in head if _POP_CMD_RE.match(line))
    response_hits = sum(
        1 for line in head if line.startswith("+OK") or line.startswith("-ERR")
    )
    return cmd_hits >= 2 or (cmd_hits >= 1 and response_hits >= 1)


def _looks_like_imap(
    text: str,
    sport: Optional[int],
    dport: Optional[int],
    service: str,
    lines: Optional[list[str]] = None,
) -> bool:
    if service == "IMAP" or _ports_match(sport, dport, IMAP_PORTS):
        return True
    return any(_IMAP_CMD_RE.match(line) for line in _head_lines(text, lines))


def _looks_like_smtp(
    text: str,
    sport: Optional[int],
    dport: Optional[int],
    service: str,
    lines: Optional[list[str]] = None,
) -> bool:
    if service == "SMTP" or _ports_match(sport, dport, SMTP_PORTS):
        return True
    head = _head_lines(text, lines)
    cmd_hits = sum(1 for line in head if _SMTP_CMD_RE.match(line))
    response_hits = sum(1 for line in head if _NUMERIC_REPLY_RE.match(line))
    return cmd_hits >= 1 and response_hits >= 1


def _looks_like_telnet(
    text: str, sport: Optional[int], dport: Optional[int], service: str
) -> bool:
    if service == "Telnet" or _ports_match(sport, dport, TELNET_PORTS):
        return True
    lowered = text[:2048].lower()
    return (
        "login:" in lowered or "username:" in lowered or "password:" in lowered
    ) and ("telnet" in lowered or "login:" in lowered)


def _looks_like_tftp(
    payload: bytes, sport: Optional[int], dport: Optional[int], service: str
) -> bool:
    if service == "TFTP" or _ports_match(sport, dport, TFTP_PORTS):
        return True
    if len(payload) < 2:
        return False
    opcode = int.from_bytes(payload[:2], "big")
    return opcode in {1, 2, 3, 4, 5, 6}


def _looks_like_smb_netbios(
    payload: bytes, sport: Optional[int], dport: Optional[int], service: str
) -> bool:
    if service in {"SMB", "NetBIOS"}:
        return True
    if _ports_match(sport, dport, SMB_PORTS | NETBIOS_PORTS):
        return True
    if payload.startswith(SMB1_MAGIC) or payload.startswith(SMB2_MAGIC):
        return True
    return NTLM_SIGNATURE in payload


def _extract_http_basic(
    text: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    for regex in (HTTP_BASIC_RE, HTTP_PROXY_BASIC_RE):
        for match in regex.finditer(text):
            token = match.group(1)
            decoded = _decode_base64(token)
            if decoded and ":" in decoded:
                user, secret = decoded.split(":", 1)
                evidence = match.group(0)
                hits.append(("HTTP Basic Auth", user, secret, evidence))
            else:
                hits.append(("HTTP Basic Auth", None, None, match.group(0)))
    for match in HTTP_BEARER_RE.finditer(text):
        token = match.group(1)
        hits.append(("HTTP Bearer Token", None, token, match.group(0)))
    for match in HTTP_TOKEN_AUTH_RE.finditer(text):
        token = match.group(1)
        hits.append(("HTTP Token Auth", None, token, match.group(0)))
    for match in HTTP_NTLM_RE.finditer(text):
        token = match.group(1)
        decoded_bytes = _decode_base64_bytes(token)
        if decoded_bytes:
            for item in _extract_ntlm_credentials(decoded_bytes, "HTTP/NTLM"):
                hits.append(item)
        else:
            cleaned = _clean_value(token, allow_spaces=False, max_len=256)
            if cleaned:
                hits.append(("HTTP NTLM Token", None, cleaned, match.group(0)))
    for match in HTTP_DIGEST_USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
        if user:
            hits.append(("HTTP Digest Auth", user, None, match.group(0)))
    for match in HTTP_COOKIE_RE.finditer(text):
        raw_cookie = match.group(1)
        for item in raw_cookie.split(";"):
            if "=" not in item:
                continue
            key, value = item.split("=", 1)
            key_l = key.strip().lower().replace("-", "").replace("_", "")
            cleaned = _clean_value(value, allow_spaces=False, max_len=256)
            if not cleaned:
                continue
            if key_l in {
                "user",
                "username",
                "userid",
                "login",
                "loginid",
                "email",
                "account",
            }:
                hits.append(
                    (
                        "HTTP Cookie Credential",
                        cleaned,
                        None,
                        f"Cookie: {key.strip()}={value.strip()}",
                    )
                )
            elif key_l in {
                "token",
                "usertoken",
                "ftusertoken",
                "apikey",
                "accesstoken",
                "refreshtoken",
                "idtoken",
                "sessionid",
                "sessiontoken",
                "secret",
                "secretkey",
                "clientsecret",
                "privatekey",
                "sshkey",
                "bearer",
                "password",
                "passwd",
                "passcode",
                "pwd",
            }:
                hits.append(
                    (
                        "HTTP Cookie Credential",
                        None,
                        cleaned,
                        f"Cookie: {key.strip()}={value.strip()}",
                    )
                )
    return hits


def _extract_http_query_creds(
    text: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    seen: set[tuple[str, Optional[str], Optional[str], str]] = set()
    user_keys = {
        "user",
        "username",
        "userid",
        "login",
        "loginid",
        "email",
        "account",
        "accountname",
        "ut",
        "uid",
        "uname",
        "user_name",
    }

    def _add_hit(
        kind: str, user: Optional[str], secret: Optional[str], evidence: str
    ) -> None:
        item = (kind, user, secret, evidence[:220])
        if item in seen:
            return
        seen.add(item)
        hits.append(item)

    for _method, raw_uri in HTTP_REQUEST_LINE_RE.findall(text):
        uri = str(raw_uri or "").strip()
        if not uri:
            continue
        query = ""
        try:
            if "://" in uri:
                query = urlsplit(uri).query
            else:
                normalized = uri if uri.startswith("/") else f"/{uri}"
                query = urlsplit(f"http://local{normalized}").query
        except Exception:
            query = ""
        if not query and "?" in uri:
            query = uri.split("?", 1)[1]
        if not query:
            continue

        for key_raw, value_raw in parse_qsl(query, keep_blank_values=False):
            key = str(key_raw or "").strip()
            key_n = key.lower().replace("-", "_")
            value = unquote_plus(str(value_raw or ""))
            cleaned = _clean_value(value, allow_spaces=False, max_len=256)
            if not cleaned:
                continue

            # Common username-style keys in query strings.
            if key_n in user_keys:
                candidate = _VALUE_SPLIT_RE.split(cleaned, maxsplit=1)[0]
                user = _clean_value(candidate, allow_spaces=False, max_len=96)
                if user and _is_likely_username(user):
                    _add_hit("HTTP Query Username", user, None, f"{key}={cleaned}")

            # Privileged account hints embedded in non-standard keys (for example guid=ADMINISTRATOR!HOST!...)
            for token in _VALUE_SPLIT_RE.split(cleaned):
                candidate = _clean_value(token, allow_spaces=False, max_len=96)
                if not candidate:
                    continue
                if PRIV_USER_RE.search(candidate) and _is_likely_username(candidate):
                    _add_hit(
                        "HTTP Query Privileged Username",
                        candidate,
                        None,
                        f"{key}={cleaned}",
                    )

    return hits


def _extract_http_query_creds_from_uri(
    uri: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    text = str(uri or "").strip()
    if not text or "?" not in text:
        return []
    synthetic = f"GET {text} HTTP/1.1"
    return _extract_http_query_creds(synthetic)


def _extract_http_request_urls(text: str) -> list[str]:
    urls: list[str] = []
    hosts = [str(v).strip() for v in HTTP_HOST_RE.findall(text or "") if str(v).strip()]
    host = hosts[0] if hosts else ""
    for _method, raw_uri in HTTP_REQUEST_LINE_RE.findall(text or ""):
        uri = str(raw_uri or "").strip()
        if not uri:
            continue
        if "://" in uri:
            urls.append(uri)
            continue
        normalized = uri if uri.startswith("/") else f"/{uri}"
        if host:
            urls.append(f"http://{host}{normalized}")
        else:
            urls.append(normalized)
    return urls


def _extract_kv_creds(
    text: str, *, kind_prefix: str = ""
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    # Usernames must look like usernames and tokens must look like tokens —
    # otherwise a `userid=` in HTML or a `sessionid:sessionid` in JS is reported
    # as a credential. Password values are left unvalidated because the explicit
    # password-style key is itself strong evidence and weak/short passwords are
    # legitimate findings we must not drop.
    for match in USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
        if user and _is_likely_username(user):
            hits.append((f"{kind_prefix}Credential Field", user, None, match.group(0)))
    for match in PASS_RE.finditer(text):
        secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
        if secret:
            hits.append(
                (f"{kind_prefix}Credential Field", None, secret, match.group(0))
            )
    for match in TOKEN_RE.finditer(text):
        token = _clean_value(match.group(1), allow_spaces=False, max_len=512)
        if token and _is_likely_secret(token):
            hits.append((f"{kind_prefix}Token Field", None, token, match.group(0)))

    for match in URL_USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
        if user and _is_likely_username(user):
            hits.append((f"{kind_prefix}URL Credential", user, None, match.group(0)))
    for match in URL_PASS_RE.finditer(text):
        secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
        if secret:
            hits.append((f"{kind_prefix}URL Credential", None, secret, match.group(0)))
    for match in URL_TOKEN_RE.finditer(text):
        token = _clean_value(match.group(1), allow_spaces=False, max_len=512)
        if token and _is_likely_secret(token):
            hits.append((f"{kind_prefix}URL Token", None, token, match.group(0)))

    for match in JSON_USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
        if user and _is_likely_username(user):
            hits.append((f"{kind_prefix}JSON Credential", user, None, match.group(0)))
    for match in JSON_PASS_RE.finditer(text):
        secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
        if secret:
            hits.append((f"{kind_prefix}JSON Credential", None, secret, match.group(0)))
    for match in JSON_TOKEN_RE.finditer(text):
        token = _clean_value(match.group(1), allow_spaces=False, max_len=512)
        if token and _is_likely_secret(token):
            hits.append((f"{kind_prefix}JSON Token", None, token, match.group(0)))
    return hits


def _extract_mail_auth(
    lines: list[str],
    state: Optional[dict[str, object]] = None,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    auth_login_seen = bool(state.get("auth_login_seen")) if state else False
    awaiting_login = str(state.get("awaiting_login") or "") if state else ""
    pending_login_user = str(state.get("pending_login_user") or "") if state else ""
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = SMTP_AUTH_PLAIN_RE.match(stripped)
        if match:
            decoded = _decode_base64(match.group(1))
            if decoded and "\x00" in decoded:
                parts = decoded.split("\x00")
                if len(parts) >= 3:
                    user = _clean_value(parts[-2], allow_spaces=False, max_len=128)
                    secret = _clean_value(parts[-1], allow_spaces=False, max_len=256)
                    if (
                        user
                        and secret
                        and _looks_reasonable_credential(user)
                        and _looks_reasonable_credential(secret)
                    ):
                        hits.append(("SMTP AUTH PLAIN", user, secret, stripped))
                else:
                    hits.append(("SMTP AUTH PLAIN", None, None, stripped))
            else:
                hits.append(("SMTP AUTH PLAIN", None, None, stripped))
            continue

        match = SMTP_AUTH_LOGIN_RE.match(stripped)
        if match:
            auth_login_seen = True
            awaiting_login = "username"
            pending_login_user = ""
            token = match.group(1)
            if token:
                decoded = _decode_base64(token)
                cleaned = _clean_value(decoded or "", allow_spaces=False, max_len=256)
                if cleaned:
                    if awaiting_login == "username" and _is_likely_username(cleaned):
                        pending_login_user = cleaned
                        awaiting_login = "password"
                        hits.append(
                            ("SMTP AUTH LOGIN Username", cleaned, None, stripped)
                        )
                    elif awaiting_login == "password" and _looks_reasonable_credential(
                        cleaned
                    ):
                        hits.append(
                            (
                                "SMTP AUTH LOGIN Password",
                                pending_login_user or None,
                                cleaned,
                                stripped,
                            )
                        )
                        auth_login_seen = False
                        pending_login_user = ""
                        awaiting_login = ""
            continue

        if auth_login_seen:
            if stripped.startswith("334 "):
                challenge = stripped[4:].strip()
                decoded_challenge = (_decode_base64(challenge) or "").lower()
                if "username" in decoded_challenge:
                    awaiting_login = "username"
                elif "password" in decoded_challenge:
                    awaiting_login = "password"
                continue
            if _NUMERIC_CODE_RE.match(stripped):
                if stripped.startswith(("235", "535", "454", "530")):
                    auth_login_seen = False
                    awaiting_login = ""
                    pending_login_user = ""
                continue
            token = stripped
            if awaiting_login in {"username", "password"} and _BASE64_8_RE.fullmatch(token):
                decoded = _decode_base64(token)
                cleaned = _clean_value(decoded or "", allow_spaces=False, max_len=256)
                if cleaned:
                    if awaiting_login == "username" and _is_likely_username(cleaned):
                        pending_login_user = cleaned
                        awaiting_login = "password"
                        hits.append(
                            ("SMTP AUTH LOGIN Username", cleaned, None, stripped)
                        )
                    elif awaiting_login == "password":
                        if _looks_reasonable_credential(cleaned):
                            hits.append(
                                (
                                    "SMTP AUTH LOGIN Password",
                                    pending_login_user or None,
                                    cleaned,
                                    stripped,
                                )
                            )
                            auth_login_seen = False
                            pending_login_user = ""
                            awaiting_login = ""
            if stripped.upper().startswith(
                ("MAIL FROM", "RCPT TO", "DATA", "RSET", "QUIT")
            ):
                auth_login_seen = False
                awaiting_login = ""
                pending_login_user = ""
    if state is not None:
        state["auth_login_seen"] = auth_login_seen
        state["awaiting_login"] = awaiting_login
        state["pending_login_user"] = pending_login_user
    return hits


def _extract_line_creds(
    text: str,
    *,
    looks_ftp: bool,
    looks_pop3: bool,
    looks_imap: bool,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if looks_ftp:
        for match in FTP_USER_RE.finditer(text):
            user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
            if user:
                hits.append(("FTP USER", user, None, match.group(0).strip()))
        for match in FTP_PASS_RE.finditer(text):
            secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
            if secret:
                hits.append(("FTP PASS", None, secret, match.group(0).strip()))
    if looks_pop3:
        for match in POP_USER_RE.finditer(text):
            user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
            if user:
                hits.append(("POP3 USER", user, None, match.group(0).strip()))
        for match in POP_PASS_RE.finditer(text):
            secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
            if secret:
                hits.append(("POP3 PASS", None, secret, match.group(0).strip()))
    if looks_imap:
        for line in lines:
            imap_login = IMAP_LOGIN_RE.match(line)
            if not imap_login:
                continue
            user = _clean_value(
                imap_login.group(1).strip('"'), allow_spaces=False, max_len=128
            )
            secret = _clean_value(
                imap_login.group(2).strip('"'), allow_spaces=False, max_len=256
            )
            hits.append(("IMAP LOGIN", user, secret, line))
    return hits


def _extract_telnet_creds(
    text: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    for match in _TELNET_USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=96)
        if user and _is_likely_username(user):
            hits.append(("TELNET Username", user, None, match.group(0).strip()))
    for match in _TELNET_PASS_RE.finditer(text):
        secret = _clean_value(match.group(1), allow_spaces=False, max_len=160)
        if secret:
            hits.append(("TELNET Password", None, secret, match.group(0).strip()))
    for item in _extract_kv_creds(text, kind_prefix="TELNET "):
        hits.append(item)
    for item in _extract_prompt_creds(text, kind_prefix="TELNET "):
        hits.append(item)
    return hits


def _extract_tftp_creds(
    payload: bytes,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    if len(payload) < 2:
        return hits
    opcode = int.from_bytes(payload[:2], "big")
    if opcode not in {1, 2, 6}:
        return hits

    data = payload[2:]
    parts = data.split(b"\x00")
    if len(parts) < 2:
        return hits
    filename = (
        _clean_value(
            parts[0].decode("latin-1", errors="ignore"), allow_spaces=False, max_len=256
        )
        or ""
    )
    mode = (
        _clean_value(
            parts[1].decode("latin-1", errors="ignore"), allow_spaces=False, max_len=64
        )
        or ""
    )

    request_type = "RRQ" if opcode == 1 else "WRQ" if opcode == 2 else "OACK"
    if filename:
        filename_context = f"filename={filename} mode={mode or '-'}"
        for kind, user, secret, evidence in _extract_kv_creds(
            filename, kind_prefix="TFTP "
        ):
            hits.append(
                (kind, user, secret, f"{request_type} {filename_context} {evidence}")
            )
        for kind, user, secret, evidence in _extract_prompt_creds(
            filename, kind_prefix="TFTP "
        ):
            hits.append(
                (kind, user, secret, f"{request_type} {filename_context} {evidence}")
            )

    # Parse options (RFC 2347 style key/value string pairs).
    if len(parts) > 3:
        for idx in range(2, len(parts) - 1, 2):
            key = _clean_value(
                parts[idx].decode("latin-1", errors="ignore"),
                allow_spaces=False,
                max_len=64,
            )
            value = _clean_value(
                parts[idx + 1].decode("latin-1", errors="ignore"),
                allow_spaces=False,
                max_len=256,
            )
            if not key or not value:
                continue
            key_n = key.lower().replace("-", "").replace("_", "")
            if key_n in {
                "user",
                "username",
                "userid",
                "login",
                "account",
                "accountname",
            } and _is_likely_username(value):
                hits.append(
                    (
                        "TFTP Username Option",
                        value,
                        None,
                        f"{request_type} option {key}={value}",
                    )
                )
            elif key_n in {
                "pass",
                "password",
                "passwd",
                "pwd",
                "token",
                "secret",
                "apikey",
                "accesstoken",
                "refreshtoken",
            }:
                hits.append(
                    (
                        "TFTP Secret Option",
                        None,
                        value,
                        f"{request_type} option {key}={value}",
                    )
                )
    return hits


def _extract_smb_netbios_ntlm_creds(
    payload: bytes,
    text: str,
    sport: Optional[int],
    dport: Optional[int],
    service: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    source = (
        "SMB"
        if _ports_match(sport, dport, SMB_PORTS) or service == "SMB"
        else "NetBIOS"
    )

    if NTLM_SIGNATURE in payload:
        for item in _extract_ntlm_credentials(payload, f"{source}/NTLM"):
            hits.append(item)

    lowered = text.lower()
    if any(
        token in lowered
        for token in ("user=", "username=", "password=", "token=", "ntlmssp")
    ):
        for item in _extract_kv_creds(text, kind_prefix=f"{source} "):
            hits.append(item)
        for item in _extract_prompt_creds(text, kind_prefix=f"{source} "):
            hits.append(item)
    return hits


def _extract_prompt_creds(
    text: str, *, kind_prefix: str = ""
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    for match in PROMPT_USER_RE.finditer(text):
        user = _clean_value(match.group(1), allow_spaces=False, max_len=128)
        if user and _is_likely_username(user):
            hits.append(
                (
                    f"{kind_prefix}Prompt Credential",
                    user,
                    None,
                    _build_context(text, user),
                )
            )
    for match in PROMPT_SECRET_RE.finditer(text):
        secret = _clean_value(match.group(1), allow_spaces=False, max_len=256)
        if secret:
            if _looks_like_prompt_label_secret(secret):
                continue
            hits.append(
                (
                    f"{kind_prefix}Prompt Credential",
                    None,
                    secret,
                    _build_context(text, secret),
                )
            )
    return hits


def _extract_xml_creds(
    text: str, *, kind_prefix: str = ""
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    for match in XML_USER_RE.finditer(text):
        user = _clean_value(match.group(2), allow_spaces=True, max_len=256)
        if user:
            hits.append(
                (f"{kind_prefix}XML Credential", user, None, match.group(0)[:180])
            )
    for match in XML_SECRET_RE.finditer(text):
        secret_raw = _clean_value(match.group(1), allow_spaces=False, max_len=512)
        if not secret_raw:
            continue
        hits.append(
            (f"{kind_prefix}XML Credential", None, secret_raw, match.group(0)[:180])
        )
        for decoded in _decode_base64_variants(secret_raw):
            for _kind, user, secret, evidence in _extract_kv_creds(
                decoded, kind_prefix=kind_prefix
            ):
                hits.append((_kind, user, secret, f"decoded-base64: {evidence}"))
            for _kind, user, secret, evidence in _extract_prompt_creds(
                decoded, kind_prefix=kind_prefix
            ):
                hits.append((_kind, user, secret, f"decoded-base64: {evidence}"))
    return hits


def _normalize_printable(value: bytes | str, max_len: int = 240) -> str:
    if isinstance(value, bytes):
        text = decode_payload(value, encoding="latin-1")
    else:
        text = value
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    normalized = " ".join(cleaned.split())
    return normalized[:max_len]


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


def _clean_value_candidate(value: str) -> Optional[str]:
    candidate = value.strip().strip("\"'").strip()
    if not candidate:
        return None
    return candidate[:96]


def _extract_ot_value_hint(service_code: int, payload: bytes) -> Optional[str]:
    data = payload
    if service_code == 0x4C and len(data) > 4:
        data = data[4:]
    elif service_code == 0x4E and len(data) > 8:
        data = data[8:]
    elif service_code == 0x4F and len(data) > 2:
        data = data[2:]

    normalized = _normalize_printable(data)
    if normalized:
        for _kind, user, secret, _evidence in _extract_kv_creds(normalized):
            candidate = _clean_value_candidate(secret or user or "")
            if candidate:
                return candidate
        for _kind, user, secret, _evidence in _extract_prompt_creds(normalized):
            candidate = _clean_value_candidate(secret or user or "")
            if candidate:
                return candidate
        for _kind, user, secret, _evidence in _extract_xml_creds(normalized):
            candidate = _clean_value_candidate(secret or user or "")
            if candidate:
                return candidate

    for variant in _decode_bytes_variants(data[:160]):
        for _kind, user, secret, _evidence in _extract_kv_creds(variant):
            candidate = _clean_value_candidate(secret or user or "")
            if candidate:
                return candidate

    for match in OT_VALUE_TOKEN_BYTES_RE.finditer(data[:160]):
        token = match.group(0).decode("ascii", errors="ignore")
        candidate = _clean_value_candidate(token)
        if not candidate:
            continue
        if candidate.lower() in OT_DROP_TOKENS:
            continue
        return candidate
    return None


def _is_ot_port(sport: Optional[int], dport: Optional[int]) -> bool:
    ports = {CIP_TCP_PORT, CIP_UDP_PORT, CIP_SECURITY_PORT}
    return (sport in ports) or (dport in ports)


def _extract_cip_credential_hits(
    payload: bytes,
    transport: str,
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    if _parse_cip_message is None:
        return []

    try:
        (
            service,
            service_name,
            is_request,
            _general_status,
            _status_text,
            class_id,
            _instance_id,
            _attribute_id,
            path_str,
            cip_data,
        ) = _parse_cip_message(payload)
    except Exception:
        return []

    if service is None:
        return []
    if service_name is None and class_id is None and not path_str:
        return []

    service_code = service & 0x7F
    label = (
        service_name
        or CIP_SERVICE_NAMES.get(service_code)
        or f"Service 0x{service_code:02x}"
    )
    hits: list[tuple[str, Optional[str], Optional[str], str]] = []

    path_is_msg_router = "Class:2" in path_str if path_str else False
    if (
        bool(is_request)
        and service_code == 0x37
        and (class_id == 0x02 or path_is_msg_router)
    ):
        for username_candidate, source in _extract_cip_service_0x37_usernames(
            path_str, cip_data
        ):
            detail_parts = [
                f"{transport} {label}",
                f"username={username_candidate}",
                f"source={source}",
            ]
            if class_id is not None:
                detail_parts.append(f"class={class_id}")
            if path_str:
                detail_parts.append(
                    f"path={_normalize_printable(path_str, max_len=120)}"
                )
            hits.append(
                (
                    "CIP Service 0x37 Username",
                    username_candidate,
                    None,
                    " ".join(detail_parts),
                )
            )

    tag_name = _extract_symbol(path_str) if _extract_symbol is not None else None
    tag_role = _classify_ot_tag(tag_name or "")
    is_write = bool(is_request) and service_code in OT_WRITE_SERVICE_CODES
    if bool(is_request) and tag_name and tag_role:
        value_hint = _extract_ot_value_hint(service_code, cip_data)
        username: Optional[str] = None
        secret: Optional[str] = None
        if tag_role == "user":
            username = value_hint or tag_name
        else:
            secret = value_hint or tag_name
        evidence_parts = [f"{transport} {label}", f"tag={tag_name}"]
        if value_hint:
            evidence_parts.append(f"value={value_hint}")
        hits.append(("CIP Credential Tag", username, secret, " ".join(evidence_parts)))

    if bool(is_request) and class_id in CIP_SECURITY_CLASS_IDS and is_write:
        detail = f"{transport} {label} class={class_id}"
        if path_str:
            detail = f"{detail} path={_normalize_printable(path_str, max_len=120)}"
        value_hint = _extract_ot_value_hint(service_code, cip_data)
        username_hint: Optional[str] = None
        secret_hint: Optional[str] = None
        if value_hint:
            if _is_likely_secret(value_hint):
                secret_hint = value_hint
            elif _is_likely_username(value_hint):
                username_hint = value_hint
            else:
                secret_hint = value_hint
        if value_hint:
            detail = f"{detail} value={value_hint}"
        hits.append(
            ("CIP Security Credential Operation", username_hint, secret_hint, detail)
        )
        for username_candidate in _extract_ot_username_candidates(cip_data):
            hits.append(
                (
                    "CIP Security Username Candidate",
                    username_candidate,
                    None,
                    f"{transport} {label} class={class_id} candidate={username_candidate}",
                )
            )

    if tag_role or class_id in CIP_SECURITY_CLASS_IDS:
        normalized = _normalize_printable(cip_data)
        if normalized:
            for kind, user, secret, evidence in _extract_kv_creds(normalized):
                hits.append(
                    (f"{transport} {kind}", user, secret, f"{label} {evidence}")
                )
            for kind, user, secret, evidence in _extract_prompt_creds(normalized):
                hits.append(
                    (f"{transport} {kind}", user, secret, f"{label} {evidence}")
                )
            for kind, user, secret, evidence in _extract_xml_creds(normalized):
                hits.append(
                    (f"{transport} {kind}", user, secret, f"{label} {evidence}")
                )

    return hits


def _extract_ot_protocol_creds(
    payload: bytes,
    sport: Optional[int],
    dport: Optional[int],
) -> list[tuple[str, Optional[str], Optional[str], str]]:
    if not payload:
        return []

    hits: list[tuple[str, Optional[str], Optional[str], str]] = []
    on_ot_port = _is_ot_port(sport, dport)
    enip_parsed = False

    if _parse_enip_details is not None and (on_ot_port or len(payload) >= 24):
        try:
            enip = _parse_enip_details(payload)
            command = enip.get("command")
            command_name = enip.get("command_name")
            if isinstance(command, int) and (command_name or command in ENIP_COMMANDS):
                enip_parsed = True
                cip_payload = enip.get("cip_payload")
                if isinstance(cip_payload, (bytes, bytearray)):
                    hits.extend(
                        _extract_cip_credential_hits(bytes(cip_payload), "ENIP/CIP")
                    )
        except Exception:
            pass

    if on_ot_port and not enip_parsed:
        hits.extend(_extract_cip_credential_hits(payload, "CIP"))

    return hits


def credential_severity(summary: "CredentialSummary") -> Optional[str]:
    """The one severity `--creds`, `--threats` and `--overview` grade a
    capture's credential exposure by, so the three reports agree.

    Report vocabulary -- ``"critical"`` (a cleartext secret or offline-guessable
    exchange for a privileged account, or sent to a public destination),
    ``"high"`` (an active credential attack: brute force, spray or stuffing;
    or a cleartext secret the server accepted),
    ``"medium"`` (cleartext secrets, crackable hashes, or reuse, with no
    privileged/external angle), ``"low"`` (only account names, no credential
    with them) or ``None`` (nothing). A bare account name with no secret
    anywhere (an RDP cookie, an SNMPv3 user) does not make the verdict
    critical; but an FTP or Telnet USER and its PASS are separate hits, so a
    privileged account name counts when a secret rode the same flow or account.
    `--threats` maps medium->warning and low->info."""
    priv = [row for row in (summary.privileged_exposures or []) if isinstance(row, dict)]
    ext = [row for row in (summary.external_exposures or []) if isinstance(row, dict)]

    secret_flows: set[tuple[object, object]] = set()
    secret_users: set[str] = set()
    any_secret = False
    for hit in summary.hits:
        evidence = str(hit.evidence or "")
        if (
            hit.secret
            or "hashcat -m" in evidence
            or str(hit.kind or "").endswith("Hash")
            or OFFLINE_GUESSABLE in evidence
        ):
            any_secret = True
            secret_flows.add((hit.src_ip, hit.dst_ip))
            if hit.username:
                secret_users.add(str(hit.username).lower())

    def _is_material(row: dict) -> bool:
        if str(row.get("material", "cleartext")) != "account name":
            return True
        if str(row.get("user", "")).lower() in secret_users:
            return True
        return (row.get("src"), row.get("dst")) in secret_flows

    if any(_is_material(row) for row in priv + ext):
        return "critical"
    if summary.auth_abuse_sequences:
        return "high"
    # A cleartext secret the server accepted is a live password, not a guess.
    if any(hit.secret and getattr(hit, "outcome", "") == "ok" for hit in summary.hits):
        return "high"
    if summary.replay_candidates or summary.token_fanout or any_secret:
        return "medium"
    if summary.matches:
        return "low"
    return None


@memoize_analysis
def analyze_creds(
    path: Path,
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    max_hits: int | None = None,
) -> CredentialSummary:
    if TCP is None and UDP is None and Raw is None:
        return CredentialSummary(
            path, 0, 0, [], False, Counter(), Counter(), ["Scapy not available"]
        )

    # Resolved here, not as a default argument, so a test can lower the cap by
    # setting creds.MAX_STORED_HITS and have it take effect.
    if max_hits is None:
        max_hits = MAX_STORED_HITS

    total_packets = 0
    matches = 0
    hits: list[CredentialHit] = []
    errors: list[str] = []
    skipped_packets = 0
    first_skip_error: str | None = None
    kind_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    confidence_counts: Counter[str] = Counter()
    smtp_auth_state: dict[tuple[str, str, int, int], dict[str, object]] = {}
    # Per-flow NTLM server challenge (Type 2), keyed direction-independently so a
    # later Type 3 (client->server) can be joined into a crackable NetNTLM hash.
    ntlm_challenges: dict[tuple[object, object], bytes] = {}
    http_url_observations: dict[
        str, tuple[int, Optional[float], str, str, Optional[int], Optional[int]]
    ] = {}
    text_flows = _TextFlows()
    tacacs_state = authproto.TacacsState()
    pending_sources = list(cred_sources.ANALYZER_SOURCES)
    fired_sources: set[str] = set()

    def _record(
        kind: str,
        user: Optional[str],
        secret: Optional[str],
        evidence: str,
        *,
        packet_number: int,
        ts: Optional[float],
        src_ip: str,
        dst_ip: str,
        src_port: Optional[int],
        dst_port: Optional[int],
        protocol: str,
    ) -> Optional[int]:
        nonlocal matches
        matches += 1
        kind_counts[kind] += 1
        if user:
            user_counts[user] += 1
        if len(hits) < max_hits:
            hits.append(
                CredentialHit(
                    packet_number=packet_number,
                    ts=ts,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol=protocol,
                    kind=kind,
                    username=user,
                    secret=secret,
                    evidence=evidence,
                )
            )
            return len(hits) - 1
        return None

    # A secret sent on a TCP flow waits for the server's reply on it: the
    # reply says whether it worked. reverse flow -> (hit indices, replies read)
    awaiting_reply: dict[tuple[object, ...], list] = {}

    def _scan_frame(pkt: object, packet_number: int) -> None:
        """A frame without TCP/UDP: wake the analyzers whose traffic it is
        (OSPF, VRRP, IS-IS, 802.11) and read PPP/EAP logins in it."""
        raw, linktype = _frame_bytes(pkt)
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
        when = safe_float(getattr(pkt, "time", None))
        for kind, user, secret, evidence in dict.fromkeys(found):
            _record(
                kind, user, secret, evidence, packet_number=packet_number, ts=when,
                src_ip=src, dst_ip=dst, src_port=None, dst_port=None, protocol=kind.split()[0],
            )

    # Read from disk, records come lite: most packets of a large capture carry
    # no payload, and only those that do (or that the lite parser cannot read)
    # are worth dissecting.
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True):
        total_packets += 1
        try:
            src_port, dst_port, proto, payload = _transport_and_payload(pkt)
            if proto == "OTHER":
                _scan_frame(pkt, total_packets)
            if not payload or _padding_only(payload):
                continue

            src_ip, dst_ip = _get_ip_pair(pkt)  # type: ignore[arg-type]
            service = _service_name(src_port, dst_port, proto)
            ts = safe_float(getattr(pkt, "time", None))

            # Insertion-ordered: a set here made the hit order within a packet
            # follow the per-process string hash seed, so two runs of the same
            # capture could list the same credentials in a different order.
            seen: dict[tuple[str, Optional[str], Optional[str], str], None] = {}

            text = decode_payload(payload, encoding="latin-1")
            lines = text.splitlines()
            head = [line.strip() for line in lines if line.strip()][:12]
            looks_http = _looks_like_http(text, src_port, dst_port, service)
            looks_ftp = _looks_like_ftp(text, src_port, dst_port, service, head)
            looks_pop3 = _looks_like_pop3(text, src_port, dst_port, service, head)
            looks_imap = _looks_like_imap(text, src_port, dst_port, service, head)
            looks_smtp = _looks_like_smtp(text, src_port, dst_port, service, head)
            looks_telnet = _looks_like_telnet(text, src_port, dst_port, service)
            looks_tftp = _looks_like_tftp(payload, src_port, dst_port, service)
            looks_smb_netbios = _looks_like_smb_netbios(
                payload, src_port, dst_port, service
            )
            if proto == "TCP" and head:
                flow_proto, confirmed_user = text_flows.observe(
                    _flow_key(src_ip, src_port, dst_ip, dst_port),
                    (src_ip, src_port),
                    head[0],
                    (total_packets, ts, src_ip, dst_ip, src_port, dst_port, head[0]),
                )
                if flow_proto:
                    # The dialogue settles the protocol: a mail body that says
                    # "Your login is ..." is not an IMAP LOGIN or a Telnet prompt.
                    looks_http = looks_telnet = False
                    looks_ftp = flow_proto == "FTP"
                    looks_smtp = flow_proto == "SMTP"
                    looks_pop3 = flow_proto == "POP3"
                    looks_imap = flow_proto == "IMAP"
                if flow_proto and confirmed_user is not None:
                    # The USER line came before the reply that showed this
                    # flow to be a login; record it against its own packet.
                    number, when, u_src, u_dst, u_sport, u_dport, line = confirmed_user
                    user_match = _BARE_USER_RE.match(str(line))
                    if user_match:
                        _record(
                            f"{flow_proto} USER", user_match.group(1), None, str(line),
                            packet_number=int(number), ts=when, src_ip=str(u_src), dst_ip=str(u_dst),  # type: ignore[arg-type]
                            src_port=u_sport, dst_port=u_dport, protocol=flow_proto,  # type: ignore[arg-type]
                        )
            protocol_label = service
            if looks_smtp:
                protocol_label = "SMTP"
            elif looks_imap:
                protocol_label = "IMAP"
            elif looks_pop3:
                protocol_label = "POP3"
            elif looks_ftp:
                protocol_label = "FTP"
            elif looks_http:
                protocol_label = "HTTP"

            if looks_http:
                for observed_url in _extract_http_request_urls(text):
                    if (
                        observed_url
                        and observed_url not in http_url_observations
                        and len(http_url_observations) < _MAX_URL_OBSERVATIONS
                    ):
                        http_url_observations[observed_url] = (
                            total_packets,
                            ts,
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                        )
                # Credentials in HTTP only ever travel in the REQUEST: the
                # Authorization/Cookie headers, the request-line URI query, and
                # the POST body. Response bodies (HTML/CSS/JS) routinely contain
                # userid= links, sessionid= tracking JS and "username:hover" CSS
                # that are not credentials, so scanning them produces a flood of
                # false positives. Restrict keyword scanning to request packets
                # (identified by an HTTP request line); response and body-
                # continuation packets carry no request line and are skipped.
                if HTTP_REQUEST_LINE_RE.search(text):
                    for item in _extract_http_basic(text):
                        seen[item] = None
                    for item in _extract_http_query_creds(text):
                        seen[item] = None
                    for item in _extract_kv_creds(text, kind_prefix="HTTP "):
                        seen[item] = None
                    for item in _extract_xml_creds(text, kind_prefix="HTTP "):
                        seen[item] = None
            elif not (
                looks_telnet or looks_ftp or looks_pop3 or looks_imap or looks_smtp
            ):
                # Generic keyword scan is a catch-all for protocols WITHOUT a
                # dedicated handler. Skip it when a text protocol with its own
                # extractor matched (telnet/ftp/pop3/imap/smtp) — otherwise the
                # same line is reported twice (e.g. "Credential Field" and
                # "TELNET Credential Field" for one telnet login prompt).
                for item in _extract_kv_creds(text):
                    seen[item] = None
                for item in _extract_prompt_creds(text):
                    seen[item] = None
                for item in _extract_xml_creds(text):
                    seen[item] = None

            for item in _extract_line_creds(
                text,
                looks_ftp=looks_ftp,
                looks_pop3=looks_pop3,
                looks_imap=looks_imap,
            ):
                seen[item] = None
            if looks_smtp:
                s_port = int(src_port or 0)
                d_port = int(dst_port or 0)
                side_a = (src_ip, s_port)
                side_b = (dst_ip, d_port)
                if side_a <= side_b:
                    flow_key = (side_a[0], side_b[0], side_a[1], side_b[1])
                else:
                    flow_key = (side_b[0], side_a[0], side_b[1], side_a[1])
                state = smtp_auth_state.setdefault(
                    flow_key,
                    {
                        "auth_login_seen": False,
                        "awaiting_login": "",
                        "pending_login_user": "",
                    },
                )
                for item in _extract_mail_auth(lines, state):
                    seen[item] = None
            if looks_smtp or looks_pop3 or looks_imap:
                for item in _mail_content_creds(text, head):
                    seen[item] = None
            if looks_telnet:
                for item in _extract_telnet_creds(text):
                    seen[item] = None
            if looks_tftp:
                for item in _extract_tftp_creds(payload):
                    seen[item] = None
            if looks_smb_netbios:
                for item in _extract_smb_netbios_ntlm_creds(
                    payload, text, src_port, dst_port, service
                ):
                    seen[item] = None
            # LDAP simple bind (cleartext AD password) on the LDAP / Global
            # Catalog ports, and the GC ports also carry LDAP.
            if _ports_match(src_port, dst_port, {389, 3268}):
                for item in _extract_ldap_simple_bind(payload):
                    seen[item] = None
            # SNMP v1/v2c community strings (cleartext device credentials).
            for item in _extract_snmp_community(payload, src_port, dst_port):
                seen[item] = None
            # NTLM challenge/response correlation -> crackable NetNTLM hash.
            # Type 2 (server->client) carries the challenge; Type 3 the response.
            # On HTTP the message is base64 inside an NTLM/Negotiate auth header,
            # not raw in the payload, so decode those blobs too.
            ntlm_msgs = _ntlm_messages(payload)
            if looks_http and b"NTLMSSP\x00" not in payload:
                for blob in _http_ntlm_blobs(text):
                    ntlm_msgs.extend(_ntlm_messages(blob))
            if ntlm_msgs:
                flow_key = tuple(
                    sorted([(src_ip, src_port), (dst_ip, dst_port)])
                )
                for msg in ntlm_msgs:
                    if msg.get("type") == 2:
                        chal = msg.get("challenge")
                        if isinstance(chal, (bytes, bytearray)) and chal:
                            ntlm_challenges[flow_key] = bytes(chal)
                    elif msg.get("type") == 3:
                        challenge = ntlm_challenges.get(flow_key)
                        if challenge:
                            built = _build_netntlm_hash(msg, challenge)
                            if built:
                                kind, mode, hash_str = built
                                seen[
                                    (
                                        kind,
                                        str(msg.get("user") or "") or None,
                                        hash_str,
                                        f"offline-crackable: hashcat -m {mode}",
                                    )
                                ] = None
            for item in _extract_ot_protocol_creds(payload, src_port, dst_port):
                seen[item] = None
            for protocol, source in _OT_LOGON_SOURCES:
                found = source(payload)
                if found:
                    protocol_label = protocol
                    seen.update(dict.fromkeys(found))
            # Credentials other analyzers read: MQTT, BACnet, ACSE, S7, MELSEC.
            for protocol, reader in cred_sources.PAYLOAD_READERS:
                found = reader(payload)
                if found:
                    protocol_label = protocol
                    seen.update(dict.fromkeys(found))
            for item in cred_sources.text_credentials(text):
                seen[item] = None
            if proto == "UDP":
                found = cred_sources.ike_aggressive_identity(payload, src_port, dst_port)
                if found:
                    protocol_label = "IKE"
                    seen.update(dict.fromkeys(found))
            found = authproto.credentials(
                src_port, dst_port, payload, tcp=proto == "TCP",
                src=src_ip, dst=dst_ip, tacacs=tacacs_state,
            )
            if found:
                protocol_label = found[0][0].split()[0]
                seen.update(dict.fromkeys(found))
            if pending_sources:
                for source in list(pending_sources):
                    if source.payload_gate is not None and source.payload_gate(src_port, dst_port, payload):
                        fired_sources.add(source.name)
                        pending_sources.remove(source)

            recorded: list[int] = []
            for kind, user, secret, evidence in seen:
                index = _record(
                    kind, user, secret, evidence, packet_number=total_packets, ts=ts,
                    src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                    protocol=protocol_label,
                )
                if index is not None and secret and "hashcat -m" not in evidence and not kind.endswith("Hash"):
                    recorded.append(index)
            if proto == "TCP":
                waiting = awaiting_reply.get((src_ip, src_port, dst_ip, dst_port))
                if waiting is not None and not seen:
                    outcome = _auth_outcome(payload, text)
                    waiting[1] += 1
                    if outcome:
                        for index in waiting[0]:
                            hits[index] = replace(hits[index], outcome=outcome)
                    if outcome or waiting[1] >= 8:  # a Telnet echo can take a few replies
                        del awaiting_reply[(src_ip, src_port, dst_ip, dst_port)]
                if recorded:
                    awaiting_reply[(dst_ip, dst_port, src_ip, src_port)] = [recorded, 0]
        except Exception as exc:  # noqa: BLE001 — one malformed payload must not end the scan
            skipped_packets += 1
            if first_skip_error is None:
                first_skip_error = f"{type(exc).__name__}: {exc}"

    if skipped_packets:
        errors.append(
            f"{skipped_packets} packet(s) skipped after a decode error "
            f"(first: {first_skip_error}); counts are lower bounds."
        )

    # Supplemental HTTP URL mining: recover credentials from reconstructed request URLs
    # that may not appear contiguously in single packet payloads.
    try:
        from .http import analyze_http  # local import to avoid heavyweight import path

        # Only the request URLs are read here: no file analysis behind them.
        http_summary = analyze_http(
            path, show_status=False, packets=packets, meta=meta, discover_files=False
        )
        seen_hit_keys: set[tuple[str, Optional[str], Optional[str], str]] = {
            (str(hit.kind), hit.username, hit.secret, str(hit.evidence)) for hit in hits
        }
        for url, count in (http_summary.url_counts or Counter()).items():
            if int(count or 0) <= 0:
                continue
            observed = http_url_observations.get(str(url))
            for kind, user, secret, evidence in _extract_http_query_creds_from_uri(
                str(url)
            ):
                enriched_evidence = f"url={url} {evidence}"
                key = (kind, user, secret, enriched_evidence)
                if key in seen_hit_keys:
                    continue
                seen_hit_keys.add(key)
                packet_number = 0
                ts_value: Optional[float] = http_summary.first_seen
                src_ip = "-"
                dst_ip = "-"
                src_port: Optional[int] = None
                dst_port: Optional[int] = None
                if observed is not None:
                    (
                        packet_number,
                        ts_value,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                    ) = observed
                _record(
                    kind, user, secret, enriched_evidence[:240], packet_number=packet_number,
                    ts=ts_value, src_ip=src_ip, dst_ip=dst_ip, src_port=src_port,
                    dst_port=dst_port, protocol="HTTP",
                )
    except Exception as exc:
        errors.append(f"HTTP URL credential mining error: {exc}")

    # Supplemental Telnet pass: interactive (character-mode) telnet sends one
    # echoed keystroke per packet, so the per-packet scan above never sees a
    # whole "login:"/"Password:" exchange. analyze_telnet reassembles the
    # session transcript and recovers the credentials; fold its results in so
    # --creds (the credential-focused view) reports them too.
    try:
        from .telnet import analyze_telnet

        telnet_summary = analyze_telnet(
            path, show_status=False, packets=packets, meta=meta
        )
        existing_hit_keys = {
            (str(h.kind), h.username, h.secret, str(h.evidence)) for h in hits
        }
        for conv in getattr(telnet_summary, "conversations", []) or []:
            # Every login attempt of the session, in order: a failed attempt
            # often comes before the one that works, and keeping only the
            # first lost the account that got in.
            logins = list(getattr(conv, "logins", ()) or ())
            if not logins:
                conv_users = list(getattr(conv, "usernames", []) or [])
                conv_pwds = list(getattr(conv, "password_values", ()) or ())
                if not conv_users and not conv_pwds:
                    continue
                logins = [(conv_users[0] if conv_users else None, conv_pwds[0] if conv_pwds else None, False)]
            src = str(getattr(conv, "client_ip", "-") or "-")
            dst = str(getattr(conv, "server_ip", "-") or "-")
            dport = getattr(conv, "server_port", None)
            outcomes = list(getattr(conv, "login_outcomes", ()) or ())
            outcomes += [""] * (len(logins) - len(outcomes))
            attempts = [(u, p, r, o) for (u, p, r), o in zip(logins, outcomes) if u or p]
            for index, (user, secret, rejected, outcome) in enumerate(attempts, 1):
                evidence = "telnet session transcript (reassembled)"
                if len(attempts) > 1:
                    evidence += f", login {index} of {len(attempts)}"
                if rejected:
                    evidence += ", rejected by the server"
                key = ("Telnet Login", user, secret, evidence)
                if key in existing_hit_keys:
                    continue
                existing_hit_keys.add(key)
                recorded_at = _record(
                    "Telnet Login", user, secret, evidence, packet_number=0,
                    ts=getattr(conv, "first_seen", None), src_ip=src, dst_ip=dst,
                    src_port=getattr(conv, "client_port", None), dst_port=dport, protocol="Telnet",
                )
                if recorded_at is not None and (outcome or rejected):
                    hits[recorded_at] = replace(hits[recorded_at], outcome=outcome or "failed")
    except Exception as exc:
        errors.append(f"Telnet credential mining error: {exc}")

    # Credentials the protocol analyzers recover from their own state: each
    # runs only when its traffic was seen above (cred_sources.py).
    sourced_seen: set[tuple[object, ...]] = set()
    for source in cred_sources.ANALYZER_SOURCES:
        if source.name not in fired_sources:
            continue
        try:
            for item in source.collect(path, packets, meta):
                key = (item.kind, item.user, item.secret, item.src_ip, item.dst_ip)
                if key in sourced_seen:
                    continue
                sourced_seen.add(key)
                _record(
                    item.kind, item.user, item.secret, item.evidence,
                    packet_number=item.packet_number, ts=item.ts, src_ip=item.src_ip,
                    dst_ip=item.dst_ip, src_port=item.src_port, dst_port=item.dst_port,
                    protocol=item.protocol,
                )
        except Exception as exc:  # noqa: BLE001 - one analyzer must not end --creds
            errors.append(f"{source.name} credential mining error: {exc}")

    truncated = matches > len(hits)

    auth_abuse_sequences: list[dict[str, object]] = []
    replay_candidates: list[dict[str, object]] = []
    token_fanout: list[dict[str, object]] = []
    privileged_exposures: list[dict[str, object]] = []
    external_exposures: list[dict[str, object]] = []
    deterministic_checks: dict[str, list[str]] = {
        "plaintext_credential_exposure": [],
        "crackable_hash_capture": [],
        "auth_abuse_pattern": [],
        "credential_replay": [],
        "privileged_account_exposure": [],
        "token_misuse_fanout": [],
        "external_destination_exposure": [],
        "likely_benign_test_credentials": [],
    }

    privileged_index: dict[tuple[str, str, str, str], dict[str, object]] = {}
    external_index: dict[tuple[str, str, str, str], dict[str, object]] = {}
    for hit in hits:
        score = 0
        secret = str(hit.secret or "")
        user = str(hit.username or "")
        kind_l = hit.kind.lower()
        if (
            "basic" in kind_l
            or "pass" in kind_l
            or "credential" in kind_l
            or "cleartext" in kind_l
        ):
            score += 2
        elif "token" in kind_l or "bearer" in kind_l or "key" in kind_l:
            score += 1
        if user:
            score += 1
        if secret and len(secret) >= 10:
            score += 1
        if is_public_ip(hit.dst_ip):
            score += 1

        if score >= 4:
            confidence = "high"
        elif score >= 2:
            confidence = "medium"
        else:
            confidence = "low"
        confidence_counts[confidence] += 1

        # Classify the evidence accurately: a captured NetNTLM/Kerberos hash or
        # NTLM challenge-response is offline-crackable material (NOT plaintext);
        # only a hit carrying an actual cleartext secret is a plaintext exposure;
        # a username-only observation (e.g. "NTLM Authenticate User") is neither.
        kind_low = hit.kind.lower()
        is_hash = (
            "hashcat -m" in str(hit.evidence or "")
            or hit.kind.endswith("Hash")
            or "challenge response" in kind_low
            or OFFLINE_GUESSABLE in str(hit.evidence or "")
        )
        if is_hash:
            deterministic_checks["crackable_hash_capture"].append(
                f"pkt={hit.packet_number} {hit.src_ip}->{hit.dst_ip} {hit.kind} "
                f"account={user or '-'}"
            )
        elif secret:
            deterministic_checks["plaintext_credential_exposure"].append(
                f"pkt={hit.packet_number} {hit.src_ip}->{hit.dst_ip} {hit.kind} confidence={confidence}"
            )

        # One row per (account, source, destination, kind) with a count: a
        # brute-force run repeats the same exposure thousands of times.
        material = "offline-guessable" if is_hash else ("cleartext" if secret else "account name")
        if is_public_ip(hit.dst_ip):
            ext_key = (user.lower(), hit.src_ip, hit.dst_ip, hit.kind)
            row = external_index.get(ext_key)
            if row is None:
                row = {
                    "src": hit.src_ip,
                    "dst": hit.dst_ip,
                    "kind": hit.kind,
                    "user": hit.username or "-",
                    "pkt": hit.packet_number,
                    "count": 0,
                    "material": material,
                }
                external_index[ext_key] = row
                external_exposures.append(row)
                deterministic_checks["external_destination_exposure"].append(
                    f"{hit.src_ip}->{hit.dst_ip} kind={hit.kind}"
                )
            row["count"] = int(row["count"]) + 1  # type: ignore[call-overload]

        if user and PRIV_USER_RE.search(user):
            priv_key = (user.lower(), hit.src_ip, hit.dst_ip, hit.kind)
            row = privileged_index.get(priv_key)
            if row is None:
                row = {
                    "src": hit.src_ip,
                    "dst": hit.dst_ip,
                    "user": user,
                    "kind": hit.kind,
                    "pkt": hit.packet_number,
                    "count": 0,
                    "material": material,
                }
                privileged_index[priv_key] = row
                privileged_exposures.append(row)
                deterministic_checks["privileged_account_exposure"].append(
                    f"{user} exposed via {hit.kind} {hit.src_ip}->{hit.dst_ip}"
                )
            row["count"] = int(row["count"]) + 1  # type: ignore[call-overload]

        if secret and secret.lower() in PLACEHOLDER_SECRETS:
            deterministic_checks["likely_benign_test_credentials"].append(
                f"placeholder secret on pkt={hit.packet_number} {hit.src_ip}->{hit.dst_ip}"
            )

    # Classify auth-abuse by the shape of the attempt set per source. The three
    # canonical patterns an IR analyst cares about are distinguished by which
    # dimension fans out:
    #   - password brute-force : one (or few) account(s)/target(s), MANY distinct
    #     secrets tried (the most common pattern, e.g. an FTP/SSH guessing run).
    #   - password spray       : MANY distinct accounts, few secrets/targets.
    #   - credential stuffing / lateral reuse : same material replayed at MANY
    #     destinations.
    by_src: dict[str, list[CredentialHit]] = {}
    for hit in hits:
        by_src.setdefault(hit.src_ip, []).append(hit)
    for src_ip, items in by_src.items():
        unique_users = {str(item.username).lower() for item in items if item.username}
        unique_dsts = {item.dst_ip for item in items if item.dst_ip and item.dst_ip != "-"}
        unique_secrets = {str(item.secret) for item in items if item.secret}
        events = len(items)
        n_users, n_dsts, n_secrets = (
            len(unique_users),
            len(unique_dsts),
            len(unique_secrets),
        )
        patterns: list[str] = []
        if events >= 6 and n_secrets >= 5 and n_users <= 2 and n_dsts <= 2:
            patterns.append("password brute-force")
        if n_users >= 4:
            patterns.append("password spray")
        if n_dsts >= 4:
            patterns.append("credential stuffing / lateral reuse")
        if patterns:
            sample_user = next(iter(sorted(unique_users)), "-") if unique_users else "-"
            sample_dst = next(iter(sorted(unique_dsts)), "-") if unique_dsts else "-"
            auth_abuse_sequences.append(
                {
                    "src": src_ip,
                    "patterns": patterns,
                    "events": events,
                    "users": n_users,
                    "dsts": n_dsts,
                    "secrets": n_secrets,
                    "sample_user": sample_user,
                    "sample_dst": sample_dst,
                }
            )
            deterministic_checks["auth_abuse_pattern"].append(
                f"{src_ip} {'/'.join(patterns)}: events={events} accounts={n_users} "
                f"passwords={n_secrets} targets={n_dsts}"
            )

    replay_index: dict[tuple[str, str], set[str]] = {}
    for hit in hits:
        key_user = str(hit.username or "").strip().lower()
        if key_user:
            replay_index.setdefault(("user", key_user), set()).add(hit.dst_ip)
        key_secret = str(hit.secret or "").strip()
        if key_secret and len(key_secret) >= 8:
            replay_index.setdefault(("secret", key_secret), set()).add(hit.dst_ip)

    for (rtype, value), dsts in replay_index.items():
        if len(dsts) >= 3:
            replay_candidates.append(
                {
                    "type": rtype,
                    "value": value[:48],
                    "dst_count": len(dsts),
                    "dsts": sorted(dsts)[:8],
                }
            )
            deterministic_checks["credential_replay"].append(
                f"{rtype} reused across {len(dsts)} destinations value={value[:24]}"
            )

    token_index: dict[str, set[str]] = {}
    for hit in hits:
        if "token" not in hit.kind.lower() and "bearer" not in hit.kind.lower():
            continue
        token = str(hit.secret or "").strip()
        if not token or len(token) < 8:
            continue
        token_index.setdefault(token, set()).add(hit.dst_ip)
    for token, dsts in token_index.items():
        if len(dsts) >= 3:
            token_fanout.append(
                {
                    "token": token[:24],
                    "dst_count": len(dsts),
                    "dsts": sorted(dsts)[:8],
                }
            )
            deterministic_checks["token_misuse_fanout"].append(
                f"token={token[:24]} used across {len(dsts)} destinations"
            )

    return CredentialSummary(
        path=path,
        total_packets=total_packets,
        matches=matches,
        hits=hits,
        truncated=truncated,
        kind_counts=kind_counts,
        user_counts=user_counts,
        confidence_counts=confidence_counts,
        auth_abuse_sequences=auth_abuse_sequences,
        replay_candidates=replay_candidates,
        token_fanout=token_fanout,
        privileged_exposures=privileged_exposures,
        external_exposures=external_exposures,
        deterministic_checks={
            key: values[:40] for key, values in deterministic_checks.items()
        },
        errors=errors,
    )


def merge_creds_summaries(
    summaries: list[CredentialSummary]
    | tuple[CredentialSummary, ...]
    | set[CredentialSummary],
) -> CredentialSummary:
    summary_list = list(summaries)
    if not summary_list:
        return CredentialSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            matches=0,
            hits=[],
            truncated=False,
            kind_counts=Counter(),
            user_counts=Counter(),
            confidence_counts=Counter(),
            auth_abuse_sequences=[],
            replay_candidates=[],
            token_fanout=[],
            privileged_exposures=[],
            external_exposures=[],
            deterministic_checks={},
            errors=[],
        )

    total_packets = sum(
        int(getattr(item, "total_packets", 0) or 0) for item in summary_list
    )
    matches = sum(int(getattr(item, "matches", 0) or 0) for item in summary_list)
    truncated = any(bool(getattr(item, "truncated", False)) for item in summary_list)

    hits: list[CredentialHit] = []
    kind_counts: Counter[str] = Counter()
    user_counts: Counter[str] = Counter()
    confidence_counts: Counter[str] = Counter()
    auth_abuse_sequences: list[dict[str, object]] = []
    replay_candidates: list[dict[str, object]] = []
    token_fanout: list[dict[str, object]] = []
    privileged_exposures: list[dict[str, object]] = []
    external_exposures: list[dict[str, object]] = []
    deterministic_checks: dict[str, list[str]] = {}
    errors: set[str] = set()

    seen_hits: set[tuple[object, ...]] = set()

    def _dedup_dict_rows(
        rows: list[dict[str, object]], limit: int = 200
    ) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        seen: set[str] = set()
        for row in rows:
            key = repr(sorted((str(k), repr(v)) for k, v in row.items()))
            if key in seen:
                continue
            seen.add(key)
            out.append(row)
            if len(out) >= limit:
                break
        return out

    for summary in summary_list:
        kind_counts.update(getattr(summary, "kind_counts", Counter()) or Counter())
        user_counts.update(getattr(summary, "user_counts", Counter()) or Counter())
        confidence_counts.update(
            getattr(summary, "confidence_counts", Counter()) or Counter()
        )
        errors.update(
            str(err)
            for err in (getattr(summary, "errors", []) or [])
            if str(err).strip()
        )

        for hit in getattr(summary, "hits", []) or []:
            key = (
                int(getattr(hit, "packet_number", 0) or 0),
                str(getattr(hit, "src_ip", "") or ""),
                str(getattr(hit, "dst_ip", "") or ""),
                int(getattr(hit, "src_port", 0) or 0)
                if getattr(hit, "src_port", None) is not None
                else None,
                int(getattr(hit, "dst_port", 0) or 0)
                if getattr(hit, "dst_port", None) is not None
                else None,
                str(getattr(hit, "protocol", "") or ""),
                str(getattr(hit, "kind", "") or ""),
                str(getattr(hit, "username", "") or ""),
                str(getattr(hit, "secret", "") or ""),
                str(getattr(hit, "evidence", "") or ""),
            )
            if key in seen_hits:
                continue
            seen_hits.add(key)
            hits.append(hit)

        auth_abuse_sequences.extend(
            list(getattr(summary, "auth_abuse_sequences", []) or [])
        )
        replay_candidates.extend(list(getattr(summary, "replay_candidates", []) or []))
        token_fanout.extend(list(getattr(summary, "token_fanout", []) or []))
        privileged_exposures.extend(
            list(getattr(summary, "privileged_exposures", []) or [])
        )
        external_exposures.extend(
            list(getattr(summary, "external_exposures", []) or [])
        )

        checks = getattr(summary, "deterministic_checks", {}) or {}
        for key, values in checks.items():
            bucket = deterministic_checks.setdefault(str(key), [])
            for value in values or []:
                text = str(value).strip()
                if text:
                    bucket.append(text)

    for key, values in list(deterministic_checks.items()):
        deterministic_checks[key] = sorted(set(values))[:80]

    hits.sort(
        key=lambda item: (
            safe_float(getattr(item, "ts", None))
            if getattr(item, "ts", None) is not None
            else float("inf"),
            int(getattr(item, "packet_number", 0) or 0),
        )
    )

    return CredentialSummary(
        path=Path(f"ALL_PCAPS_{len(summary_list)}"),
        total_packets=total_packets,
        matches=matches,
        hits=hits,
        truncated=truncated or matches > len(hits),
        kind_counts=kind_counts,
        user_counts=user_counts,
        confidence_counts=confidence_counts,
        auth_abuse_sequences=_dedup_dict_rows(auth_abuse_sequences, limit=200),
        replay_candidates=_dedup_dict_rows(replay_candidates, limit=200),
        token_fanout=_dedup_dict_rows(token_fanout, limit=200),
        privileged_exposures=_dedup_dict_rows(privileged_exposures, limit=200),
        external_exposures=_dedup_dict_rows(external_exposures, limit=200),
        deterministic_checks=deterministic_checks,
        errors=sorted(errors),
    )
