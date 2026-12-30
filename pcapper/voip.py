"""Phone calls over IP: who called whom and how it ended, which phone is
registered as which extension, the sound that went with it, and who tries his
way in.

SIP is read as the dialogs it is, on any port, over UDP and TCP; Skinny, IAX2,
H.323, MGCP and MEGACO as far as they name phones, numbers and digits
(:mod:`pcapper.voip_signaling`); the sound and STUN by
:mod:`pcapper.voip_media`. With ``output_dir`` (--voip-out) G.711 sound is
written as WAV.

Not to be confused with :mod:`pcapper.srtp`, a protocol of GE's controllers."""

from __future__ import annotations

import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from .headed_messages import HeadedMessage, HeadedMessages, read_message
from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, frame_number, iter_packets
from .tcp_order import SEQ, Directions
from .utils import (
    env_int,
    is_outside,
    is_public_ip,
    lines_of,
    memoize_analysis,
    plural,
    restrict_dir_permissions,
    restrict_permissions,
    some,
    tcp_ack_of,
    text_of,
    time_of,
    transport_of,
    whole_number,
)
from .voip_media import (
    CODECS,
    RtpState,
    decode_dtmf_event,
    is_rtcp,
    is_rtp_candidate,
    is_stun,
    parse_rtcp,
    parse_rtp,
    parse_stun,
    update_rtp_state,
    write_wav,
)
from .voip_signaling import (
    H225_PORT,
    H225_RAS_PORTS,
    IAX2_PORT,
    MEGACO_PORTS,
    MGCP_PORTS,
    SCCP_PORTS,
    TFTP_PORT,
    classify_provisioning,
    looks_like_sccp,
    parse_iax2,
    parse_megaco,
    parse_mgcp,
    parse_q931,
    parse_ras,
    parse_sccp,
    parse_tftp_request,
)

MAX_CALLS = env_int("PCAPPER_VOIP_MAX_CALLS", 5000, minimum=1)
MAX_CREDENTIALS = env_int("PCAPPER_VOIP_MAX_CREDENTIALS", 2000, minimum=1)
MAX_RTP_STREAMS = env_int("PCAPPER_VOIP_MAX_RTP_STREAMS", 5000, minimum=1)
# 8 kHz, 16 bit, mono are 16 kB a second: about 17 minutes in all.
MAX_AUDIO_BYTES = env_int("PCAPPER_VOIP_MAX_AUDIO_BYTES", 16 << 20, minimum=0)
_FEWEST_PACKETS = 4  # of a stream of sound
_MOST_DIGITS = 256  # keys that one side presses in a call
_MOST_ASKED = 50_000  # requests that wait for their answer
_MOST_TEXTS = 1_000

SIP_PORT = 5060
METHODS = ("INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER", "PRACK", "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE")
_SIP_RE = re.compile(rb"SIP/2\.0 \d{3}\b|(?:%s) [^\s]{1,4000} SIP/2\.0\r?(?:\n|$)" % b"|".join(name.encode() for name in METHODS))
_SIP_OPENS = frozenset(b"SIABCORPNUM")  # the first letters of those
_URI_RE = re.compile(r"\b(?:sips?|tel):(?:([^@;<>\s]{1,300})@)?(\[[0-9A-Fa-f:.]+\]|[^;:<>\s?]{0,255})", re.IGNORECASE)
_AUTH_PARAM_RE = re.compile(r'(?<!\w)(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')
_RELAYED_DIGIT_RE = re.compile(r"Signal\s*=\s*([0-9*#A-D])", re.IGNORECASE)
_ABROAD_RE = re.compile(r"(?:\+|0{2}|011|9(?:00|011))[1-9]\d{8,}$")  # an international number, a 9 for the outside line before it
_MADE_UP_RE = re.compile(r"[0-9a-fA-F{}-]{8,}(?:@.*)?")  # a name that a program draws by lot for each call
# Programs that say of themselves that they search or attack.
_SCANNERS = tuple((re.compile(pattern, re.IGNORECASE), name) for pattern, name in (
    (r"friendly-scanner|sipvicious|svmap|svwar|svcrack", "SIPVicious"), (r"\bsipcli\b", "sipcli"), (r"sundayddr", "sundayddr"),
    (r"VaxSIPUserAgent", "VaxSIPUserAgent"), (r"\bsipsak\b", "sipsak"), (r"\bsmap\b", "smap"), (r"\bNmap\b", "Nmap"), (r"sip-?scan", "sip-scan"),
    (r"\bpplsip\b|\biWar\b|\bsivus\b", "a war dialer"), (r"\bsipptk\b", "sipptk"),
))

NO_ANSWER, _ASKED = "no answer captured", "logon asked for"
_NO_SUCH = frozenset({404, 410, 484, 604})
_THERE = frozenset({408, 480, 486, 487, 600, 603})  # not taken, but there is such a number
_TRIED, _SPRAYED, _GUESSED = 10, 5, 10  # extensions in vain; accounts, tries at one account
_FLOOD, _FLOOD_SECONDS = 100, 10.0  # calls to one number
_PATIENT = 5.0  # seconds between two logons of a program that is in no hurry


@dataclass
class VoipCredential:
    ts: Optional[float]
    protocol: str
    src_ip: str
    dst_ip: str
    context: str
    username: str
    realm: str
    # For --creds alone, neither printed nor exported.
    secret: str = field(repr=False, metadata={"export": False})
    crackable: str = field(repr=False, metadata={"export": False})
    outcome: str = ""  # "ok", "failed", or not known


@dataclass
class SdpMedia:
    call_id: str
    owner_ip: str
    media_type: str
    transport: str
    address: str
    port: int
    codecs: tuple[str, ...]
    direction: str
    crypto_suites: tuple[str, ...]
    cleartext_keys: tuple[str, ...] = field(repr=False, metadata={"export": False})
    dtls_fingerprint: str
    payload_types: tuple[int, ...] = ()

    @property
    def encrypted(self) -> bool:
        """A profile that asks for SRTP. An a=crypto line under plain RTP/AVP
        is an offer that the other side may leave."""
        return "SAVP" in self.transport.upper() or bool(self.dtls_fingerprint)


@dataclass
class VoipCall:
    protocol: str
    call_id: str
    caller: str  # addresses
    callee: str
    from_user: str
    to_user: str
    result: str = NO_ANSWER
    logon: str = ""  # accepted, refused, asked for; empty: none was asked for
    talk_seconds: Optional[float] = None
    program: str = ""
    digits: str = ""
    packet: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class VoipRegistration:
    protocol: str
    account: str
    client: str
    server: str
    program: str = ""
    accepted_count: int = 0
    refused_count: int = 0
    unanswered_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class RtpStream:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ssrc: int
    codec: str
    packet_count: int
    lost_count: int
    jitter_ms: float
    call_id: str  # the call that announced it; empty: none in the capture
    encrypted: bool
    digits: str
    audio_path: str = ""
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class VoipHost:
    """A phone or a server, by what it says of itself."""

    address: str
    protocols: Counter[str] = field(default_factory=Counter)
    programs: Counter[str] = field(default_factory=Counter)
    names: Counter[str] = field(default_factory=Counter)  # extensions, devices, endpoints
    message_count: int = 0


@dataclass
class VoipDigits:
    """Keys pressed during a call."""

    carrier: str
    src: str
    dst: str
    digits: str
    ts: Optional[float] = None


@dataclass
class VoipText:
    src: str
    dst: str
    from_user: str
    to_user: str
    text: str
    ts: Optional[float] = None


@dataclass
class PhoneConfig:
    client: str
    server: str
    protocol: str
    name: str
    kind: str
    packet: int
    ts: Optional[float] = None


@dataclass
class VoipSummary:
    path: Path
    protocols: Counter[str] = field(default_factory=Counter)  # messages of each
    calls: list[VoipCall] = field(default_factory=list)
    registrations: list[VoipRegistration] = field(default_factory=list)
    streams: list[RtpStream] = field(default_factory=list)
    media: list[SdpMedia] = field(default_factory=list)
    hosts: list[VoipHost] = field(default_factory=list)
    digits: list[VoipDigits] = field(default_factory=list)
    texts: list[VoipText] = field(default_factory=list)
    phone_configs: list[PhoneConfig] = field(default_factory=list)
    public_addresses: Counter[tuple[str, str]] = field(default_factory=Counter)  # (host, what a STUN server saw it as)
    credentials: list[VoipCredential] = field(default_factory=list)
    extracted_audio: list[str] = field(default_factory=list)
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


# --- SIP -------------------------------------------------------------------------


def party(value: str) -> tuple[str, str]:
    """(user, host) of a SIP or telephone address."""
    found = _URI_RE.search(value or "")
    if not found:
        return "", ""
    user, host = found[1] or "", found[2]
    return (user.partition(":")[0], host) if user or not value.lower().lstrip("<").startswith("tel:") else (host, "")


def _named(value: str) -> str:
    """Whom an address names: the user, or the host where it has none."""
    user, host = party(value)
    return (user or host)[:200]


def auth_parameters(value: str) -> dict[str, str]:
    return {name.lower(): quoted if quoted else bare for name, quoted, bare in _AUTH_PARAM_RE.findall(value)}


def hashcat_sip_digest(params: dict[str, str], method: str, src_ip: str, dst_ip: str) -> str:
    """The line that hashcat -m 11400 takes: ``$sip$*server*client*user*realm*
    method*uri_prefix*uri_resource*uri_suffix*nonce*cnonce*nonce_count*qop*
    directive*response``."""
    prefix, _, rest = params.get("uri", "").partition(":")
    resource, _, suffix = rest.partition(";")
    if not rest:
        prefix, resource, suffix = "sip", params.get("uri", ""), ""
    return "*".join([
        "$sip$", dst_ip, src_ip, params.get("username", ""), params.get("realm", ""), method, prefix, resource, suffix, params.get("nonce", ""),
        params.get("cnonce", ""), params.get("nc", ""), params.get("qop", ""), params.get("algorithm", "MD5"), params.get("response", "")])


def parse_sdp(body: str, call_id: str, owner_ip: str) -> list[SdpMedia]:
    """One :class:`SdpMedia` for each ``m=`` line of a session description."""
    common, names, found = "", {}, []
    current: Optional[SdpMedia] = None
    for line in lines_of(body):
        kind, equals, value = line.strip().partition("=")
        if not equals or len(kind) != 1:
            continue
        words = value.split()
        if kind == "c" and len(words) >= 3:
            if current is None:
                common = words[2]
            else:
                current.address = words[2]
        elif kind == "m" and len(words) >= 3:
            current = SdpMedia(call_id, owner_ip, words[0], words[2], common, whole_number(words[1].partition("/")[0]) or 0, (), "sendrecv", (), (), "",
                               tuple(number for word in words[3:] if (number := whole_number(word)) is not None))
            found.append(current)
        elif kind == "a":
            name, _, rest = value.partition(":")
            name, words = name.lower(), rest.split()
            if name == "rtpmap" and len(words) >= 2 and (number := whole_number(words[0])) is not None:
                names[(id(current), number)] = words[1]
            elif current is None:
                continue
            elif name in ("sendrecv", "sendonly", "recvonly", "inactive"):
                current.direction = name
            elif name == "crypto" and len(words) >= 2:
                current.crypto_suites += (words[1],)
                current.cleartext_keys += tuple(word[7:] for word in words[2:] if word.lower().startswith("inline:"))
            elif name == "fingerprint":
                current.dtls_fingerprint = rest.strip()
    for media in found:
        media.codecs = tuple(names.get((id(media), kind), CODECS.get(kind, f"type {kind}")) for kind in media.payload_types)
    return found


@dataclass
class _Asked:
    """A request, by which its answer is judged."""

    method: str
    client: str
    server: str
    user: str  # asked for
    account: str  # of the logon it carries
    nonce: str
    credential: Optional[VoipCredential] = None
    done: bool = False  # it has its final answer


@dataclass
class _Pair:
    """What one client asked of one server."""

    methods: Counter[str] = field(default_factory=Counter)
    users: dict[str, str] = field(default_factory=dict)  # asked for -> "yes", "no such", "refused", "asks", ""
    # The numbers that the server gave out for logons, and whose logon with it
    # was accepted: that it is refused later says that the number is used up.
    nonces: dict[str, set[str]] = field(default_factory=dict)
    refused: Counter[str] = field(default_factory=Counter)  # logons by account
    refused_times: list[float] = field(default_factory=list)
    accepted: dict[str, bool] = field(default_factory=dict)  # account -> after refused ones
    tools: Counter[str] = field(default_factory=Counter)
    invited: dict[str, list[float]] = field(default_factory=dict)  # number -> when
    answered: int = 0
    first: Optional[float] = None
    packet: int = 0


def _is_ber(payload: bytes) -> bool:
    """Whether it is one whole sequence of ASN.1."""
    if payload[:1] != b"\x30" or len(payload) < 4:
        return False
    size, more = payload[1], payload[1] & 0x7F
    if size == 0x80:
        return payload[-2:] == b"\0\0"
    return 2 + size == len(payload) if size < 0x80 else more < 4 and 2 + more + int.from_bytes(payload[2 : 2 + more], "big") == len(payload)


class _Reader:
    def __init__(self, keep_audio: bool) -> None:
        self.keep_audio = keep_audio
        self.protocols: Counter[str] = Counter()
        self.calls: dict[str, VoipCall] = {}
        self.talk: dict[str, list[Optional[float]]] = {}  # call -> [answered, over]
        self.registrations: dict[tuple, VoipRegistration] = {}
        self.phones: dict[tuple[str, str], VoipRegistration] = {}  # of H.323, whose renewals don't name the phone
        self.pairs: dict[tuple[str, str], _Pair] = {}
        self.asked: OrderedDict[tuple[str, str, str], _Asked] = OrderedDict()
        self.media: dict[tuple, SdpMedia] = {}
        self.endpoints: dict[tuple[str, int], SdpMedia] = {}
        self.rtp: dict[tuple, RtpState] = {}
        self.told: dict[tuple, tuple[dict[int, str], Optional[SdpMedia]]] = {}  # stream -> its codecs by number, its session
        self.audio_bytes = 0
        self.hosts: dict[str, VoipHost] = {}
        self.digits: dict[tuple[str, str, str, str], VoipDigits] = {}
        self.texts: list[VoipText] = []
        self.configs: list[PhoneConfig] = []
        self.mapped: Counter[tuple[str, str]] = Counter()
        self.credentials: list[VoipCredential] = []
        self.challenges: dict[tuple[str, str], str] = {}  # of IAX2
        self.spoken: set[tuple[str, str]] = set()  # pairs of hosts that proved to speak IAX2 or RAS
        self.left_out: Counter[str] = Counter()
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self._streams = Directions(lambda: HeadedMessages(_SIP_RE.match))
        self.tcp: set[tuple] = set()  # connections that carry SIP
        self.ports: set[tuple[int, int]] = set()

    # -- common
    def seen(self, protocol: str, ts: Optional[float]) -> None:
        self.protocols[protocol] += 1
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)

    def host(self, address: str, protocol: str, program: str = "", name: str = "") -> None:
        row = self.hosts.setdefault(address, VoipHost(address))
        row.message_count += 1
        row.protocols[protocol] += 1
        if program:
            row.programs[program[:120]] += 1
        if name:
            row.names[name[:80]] += 1

    def press(self, carrier: str, src: str, dst: str, stream: str, digits: str, ts: Optional[float]) -> None:
        row = self.digits.setdefault((carrier, src, dst, stream), VoipDigits(carrier, src, dst, "", ts))
        row.digits = (row.digits + digits)[:_MOST_DIGITS]

    def credential(self, **fields: Any) -> Optional[VoipCredential]:
        if len(self.credentials) >= MAX_CREDENTIALS:
            self.left_out["credentials"] += 1
            return None
        self.credentials.append(VoipCredential(**fields))
        return self.credentials[-1]

    def call(self, key: str, new: VoipCall) -> Optional[VoipCall]:
        known = self.calls.get(key)
        if known is None:
            if len(self.calls) >= MAX_CALLS:
                self.left_out["calls"] += 1
                return None
            known = self.calls[key] = new
        return known

    @staticmethod
    def when(row: Any, ts: Optional[float]) -> None:
        if ts is not None:
            row.first_seen = ts if row.first_seen is None else min(row.first_seen, ts)
            row.last_seen = ts if row.last_seen is None else max(row.last_seen, ts)

    # -- SIP over TCP
    def segment(self, found: tuple, ack: int, packet: int, ts: Optional[float]) -> None:
        _tcp, src, dst, sport, dport, seq, flags, payload, lost = found
        key, back = (src, sport, dst, dport), (dst, dport, src, sport)
        if flags & 0x02 and key in self.tcp and self._streams.opens(key, seq):
            self._read(self._streams.restart(key))
        if ack and back in self._streams.waiting:
            self._read(self._streams.acknowledged(back, ack))
        if not payload and not lost:
            return
        if key not in self.tcp:
            self.tcp |= {key, back}
            self.ports |= {(sport, dport), (dport, sport)}
        self._read(self._streams.feed(key, (seq + (flags >> 1 & 1)) % SEQ, payload, lost, (src, dst, packet, ts)))

    def _read(self, messages: Iterable[HeadedMessage]) -> None:
        for message in messages:
            self.sip(message, *message.origin)

    def finish(self) -> None:
        self._read(self._streams.finish())

    # -- SIP
    def sip(self, message: HeadedMessage, src: str, dst: str, packet: int, ts: Optional[float]) -> None:
        first = message.first_line.split(None, 2)
        call_id = message.get("call-id", "i")[:200]
        turn, _, about = message.get("cseq").partition(" ")
        about = about.strip().upper()
        caller, called = _named(message.get("from", "f")), _named(message.get("to", "t"))
        self.seen("SIP", ts)
        if message.first_line.startswith("SIP/2.0"):
            code = whole_number(first[1], 3) or 0 if len(first) > 1 else 0
            self.host(src, "SIP", message.get("server") or message.get("user-agent"))
            self._answer(message, src, dst, call_id, turn, about, code, ts)
        else:
            method = first[0]
            program = message.get("user-agent")
            self.host(src, "SIP", program, caller)
            self._request(message, src, dst, method, call_id, turn, caller, called or _named(first[1]), program, packet, ts)
        kind = message.get("content-type", "c").lower()
        if message.body and "application/sdp" in kind:
            self._describe(text_of(message.body), call_id, src)

    def _describe(self, body: str, call_id: str, owner: str) -> None:
        for media in parse_sdp(body, call_id, owner):
            known = self.media.setdefault((call_id, media.address, media.port, media.media_type), media)
            known.cleartext_keys = tuple(dict.fromkeys(known.cleartext_keys + media.cleartext_keys))
            if media.address and media.port:
                self.endpoints[(media.address, media.port)] = media

    def _request(self, message: HeadedMessage, src: str, dst: str, method: str, call_id: str, turn: str, caller: str, called: str, program: str,
                 packet: int, ts: Optional[float]) -> None:
        pair = self.pairs.setdefault((src, dst), _Pair(first=ts, packet=packet))
        pair.methods[method] += 1
        tool = next((name for pattern, name in _SCANNERS if pattern.search(program)), "")
        if tool:
            pair.tools[tool] += 1
        call = self.calls.get(call_id)
        if method == "INVITE":
            fresh = call is None
            call = self.call(call_id, VoipCall("SIP", call_id, src, dst, caller, called, program=program[:120], packet=packet))
            if fresh and ts is not None:
                pair.invited.setdefault(called, []).append(ts)
        elif method == "BYE" and call is not None:
            self.talk.setdefault(call_id, [None, None])[1] = ts
        elif method == "INFO" and "dtmf-relay" in message.get("content-type", "c").lower():
            self.press("SIP INFO", src, dst, call_id, "".join(_RELAYED_DIGIT_RE.findall(text_of(message.body))), ts)
        elif method == "MESSAGE" and message.body and len(self.texts) < _MOST_TEXTS and message.get("content-type", "c").lower().startswith("text/"):
            self.texts.append(VoipText(src, dst, caller, called, text_of(message.body)[:500], ts))
        if call is not None:
            self.when(call, ts)
        key = (src, call_id, f"{turn} {method}")
        # An ACK repeats the logon of its INVITE, and nobody asks for one at a
        # CANCEL (RFC 3261 22.1). A request that is known was sent again.
        if method in ("ACK", "CANCEL") or key in self.asked:
            return
        if method == "INVITE" and call is not None and call.result in (_ASKED, "logon refused"):
            call.result = NO_ANSWER  # asked again
        account, nonce, credential = "", "", None
        for header in message.all("authorization", "proxy-authorization"):
            given = auth_parameters(header)
            if given.get("response"):
                account, nonce = given.get("username", ""), given.get("nonce", "")
                credential = self.credential(
                    ts=ts, protocol="SIP", src_ip=src, dst_ip=dst, context=f"{method} Digest", username=account, realm=given.get("realm", ""),
                    secret=given["response"], crackable=hashcat_sip_digest(given, method, src, dst))
        if method in ("REGISTER", "INVITE", "OPTIONS", "SUBSCRIBE") and called:
            pair.users.setdefault(called, "")
        self.asked[key] = _Asked(method, src, dst, called, account, nonce, credential)
        if len(self.asked) > _MOST_ASKED:
            self.asked.popitem(last=False)
        if method == "REGISTER":
            row = self._registration("SIP", called or caller, src, dst, program)
            row.unanswered_count += 1
            self.when(row, ts)

    def _registration(self, protocol: str, account: str, client: str, server: str, program: str = "") -> VoipRegistration:
        row = self.registrations.setdefault((protocol, account, client, server), VoipRegistration(protocol, account, client, server))
        row.program = row.program or program[:120]
        return row

    def _answer(self, message: HeadedMessage, src: str, dst: str, call_id: str, turn: str, about: str, code: int, ts: Optional[float]) -> None:
        asked = self.asked.get((dst, call_id, f"{turn} {about}"))
        call = self.calls.get(call_id) if about == "INVITE" else None
        if call is not None:
            self.when(call, ts)
            if 180 <= code < 200 and call.result == NO_ANSWER:
                call.result = "rang, end not captured"
        if code < 200 or asked is None or asked.done:
            return
        asked.done = True
        pair = self.pairs[(asked.client, asked.server)]
        pair.answered += 1
        wants_logon = code in (401, 407)
        if wants_logon:
            for value in message.all("www-authenticate", "proxy-authenticate"):
                if number := auth_parameters(value).get("nonce"):
                    pair.nonces.setdefault(number, set())
        # A number that was good once and is no more says nothing of the
        # password, nor does one that the capture has not seen given out.
        refused = bool(asked.account) and (wants_logon and asked.nonce in pair.nonces and asked.account not in pair.nonces[asked.nonce]
                                           or code == 403)
        if asked.credential is not None:
            asked.credential.outcome = "ok" if code < 300 else "failed" if refused else ""
        if refused:
            pair.refused[asked.account] += 1
            pair.refused_times += [ts] if ts is not None else []
        elif asked.account and code < 300:
            pair.nonces.setdefault(asked.nonce, set()).add(asked.account)
            pair.accepted.setdefault(asked.account, bool(pair.refused[asked.account]))
        if asked.user in pair.users:
            pair.users[asked.user] = (
                "yes" if code < 300 or code in _THERE else "no such" if code in _NO_SUCH else "refused" if refused or code == 403
                else "asks" if wants_logon else pair.users[asked.user])
        if asked.method == "REGISTER":
            row = self._registration("SIP", asked.user, asked.client, asked.server)
            row.unanswered_count = max(0, row.unanswered_count - 1)
            row.accepted_count += code < 300
            row.refused_count += refused or code >= 300 and not wants_logon
        elif asked.method == "INVITE" and call is not None:
            if wants_logon:
                call.logon = "refused" if refused else call.logon or "asked for"
                call.result = "logon refused" if refused else _ASKED
            else:
                call.logon = "accepted" if asked.account and code != 403 else call.logon
                call.result = _RESULTS.get(code) or ("answered" if code < 300 else f"passed on ({code})" if code < 400 else f"failed ({code})")
            if code < 300:
                self.talk.setdefault(call_id, [None, None])[0] = ts

    # -- the other protocols
    def iax2(self, payload: bytes, src: str, dst: str, packet: int, ts: Optional[float]) -> bool:
        frame = parse_iax2(payload)
        ends = (min(src, dst), max(src, dst))
        if frame is None or frame["kind"] == "mini" and ends not in self.spoken:
            return False
        self.seen("IAX2", ts)
        if frame["kind"] == "mini":
            return True
        self.spoken.add(ends)
        name, about = frame["name"], frame["ies"]
        user = str(about.get("USERNAME", ""))
        self.host(src, "IAX2", str(about.get("DEVICETYPE", "")), user or str(about.get("CALLING_NUMBER", "")))
        if name == "NEW":
            self.when(self.call(f"IAX2 {src} {frame['source_call']}", VoipCall(
                "IAX2", f"{frame['source_call']}", src, dst, str(about.get("CALLING_NUMBER", "")) or user, str(about.get("CALLED_NUMBER", "")),
                packet=packet)), ts)
        # The other side names the caller's number as the one it speaks to.
        for call in (self.calls.get(f"IAX2 {src} {frame['source_call']}"), self.calls.get(f"IAX2 {dst} {frame['dest_call']}")):
            if call is not None:
                self.when(call, ts)
                call.result = {"ACCEPT": "taken", "REJECT": "refused", "ANSWER": "answered"}.get(name, call.result)
                call.logon = {"AUTHREQ": "asked for", "ACCEPT": "accepted" if call.logon else ""}.get(name, call.logon)
        if name == "AUTHREQ" and about.get("CHALLENGE"):
            self.challenges[(dst, src)] = str(about["CHALLENGE"])
        if name in ("AUTHREP", "REGREQ") and about.get("MD5_RESULT"):
            challenge = self.challenges.get((src, dst), "")
            self.credential(ts=ts, protocol="IAX2", src_ip=src, dst_ip=dst, context=name, username=user, realm="", secret=str(about["MD5_RESULT"]),
                            crackable=f"IAX2 MD5 of challenge and password: user={user} challenge={challenge or '(not captured)'} "
                            f"md5={about['MD5_RESULT']}")
        if about.get("PASSWORD"):
            self.credential(ts=ts, protocol="IAX2", src_ip=src, dst_ip=dst, context=f"{name} plaintext", username=user, realm="",
                            secret=str(about["PASSWORD"]), crackable="")
        if name in ("REGREQ", "REGACK", "REGREJ"):
            client, server = (src, dst) if name == "REGREQ" else (dst, src)
            account = user or next((row.account for row in self.registrations.values()
                                    if (row.protocol, row.client, row.server) == ("IAX2", client, server)), "")
            row = self._registration("IAX2", account, client, server)
            row.accepted_count += name == "REGACK"
            row.refused_count += name == "REGREJ"
            self.when(row, ts)
        return True

    def skinny(self, payload: bytes, src: str, dst: str, ts: Optional[float]) -> None:
        digits = ""
        for message in parse_sccp(payload):
            self.seen("Skinny", ts)
            self.host(src, "Skinny", "", str(message.get("device", "")))
            if message.get("device"):
                self.when(self._registration("Skinny", str(message["device"]), src, dst), ts)
            if message["name"] in ("RegisterAck", "RegisterReject"):
                for row in self.registrations.values():
                    if (row.protocol, row.client, row.server) == ("Skinny", dst, src):
                        row.accepted_count += message["name"] == "RegisterAck"
                        row.refused_count += message["name"] == "RegisterReject"
                        self.when(row, ts)
            digits += str(message.get("digit", ""))
        if digits:
            self.press("Skinny", src, dst, "", digits, ts)

    def h323(self, payload: bytes, key: tuple, src: str, dst: str, to_server: bool, packet: int, ts: Optional[float]) -> None:
        message = parse_q931(payload)
        if message is None:
            return
        self.seen("H.323", ts)
        about = (message["display"], message["calling"], *message["names"][:1]) if to_server else (message["display"],)
        self.host(src, "H.323", "", next(filter(None, about), ""))
        name = f"H.323 {key if to_server else (key[2], key[3], key[0], key[1])}"
        if message["message"] == "SETUP":
            names = message["names"] + ["", ""]
            self.call(name, VoipCall("H.323", "", src, dst, message["calling"] or message["display"] or names[0], message["called"] or names[1],
                                     packet=packet))
        call = self.calls.get(name)
        if call is not None:
            self.when(call, ts)
            if message["message"] == "CONNECT":
                call.result, self.talk[name] = "answered", [ts, None]
            elif message["message"] == "ALERTING" and call.result == NO_ANSWER:
                call.result = "rang, end not captured"
            elif message["message"] == "RELEASE COMPLETE":
                call.result = call.result if call.result == "answered" else "ended without an answer"
                self.talk.setdefault(name, [None, None])[1] = ts

    def _gatekeeper(self, told: dict, src: str, dst: str, ts: Optional[float]) -> None:
        name, asks = next(iter(told["names"]), ""), told["message"].endswith("Request")
        self.host(src, "H.323", told["product"] if asks else "", name if asks else "")
        if not told["message"].startswith("registration"):
            return
        client, server = (src, dst) if asks else (dst, src)
        row = self.phones.get((client, server))
        if row is None or name and row.account and name != row.account:
            row = self.phones[(client, server)] = self._registration("H.323", name, client, server)
        if asks:
            row.account, row.program = row.account or name, row.program or told["product"]
        row.accepted_count += told["message"] == "registrationConfirm"
        row.refused_count += told["message"] == "registrationReject"
        self.when(row, ts)

    def gateway(self, text: str, src: str, dst: str, ports: set[int], ts: Optional[float]) -> bool:
        """MGCP and MEGACO, which steer gateways."""
        if ports & MGCP_PORTS and (told := parse_mgcp(text)):
            self.seen("MGCP", ts)
            self.host(src, "MGCP", "", told["endpoint"] if told["verb"] in ("NTFY", "RSIP") else "")
            if told["digits"]:
                self.press("MGCP", src, dst, told["endpoint"], told["digits"], ts)
            return True
        if ports & MEGACO_PORTS and (told := parse_megaco(text)):
            self.seen("MEGACO/H.248", ts)
            self.host(src, "MEGACO/H.248")
            if told["digits"]:
                self.press("MEGACO", src, dst, told["context"], told["digits"], ts)
            return True
        return False

    # -- what goes over UDP besides signalling
    def datagram(self, found: tuple, packet: int, ts: Optional[float]) -> None:
        _tcp, src, dst, sport, dport, _seq, _flags, payload, _lost = found
        ports = {sport, dport}
        if _SIP_RE.match(payload):
            self.sip(read_message(payload), src, dst, packet, ts)
        elif is_stun(payload):
            self._stun(parse_stun(payload), src, dst, ts)
        elif IAX2_PORT in ports and self.iax2(payload, src, dst, packet, ts) or ports & (MGCP_PORTS | MEGACO_PORTS) and self.gateway(
                text_of(payload[:4096]), src, dst, ports, ts):
            return
        elif ports & MEGACO_PORTS and _is_ber(payload):  # H.248 in its other form
            self.seen("MEGACO/H.248", ts)
            self.host(src, "MEGACO/H.248")
            self.left_out["binary"] += 1
        elif ports & H225_RAS_PORTS:
            ends = (min(src, dst), max(src, dst))
            if told := parse_ras(payload, known=ends in self.spoken):
                self.spoken.add(ends)
                self.seen("H.323", ts)
                self._gatekeeper(told, src, dst, ts)
        elif dport == TFTP_PORT and (asked := parse_tftp_request(payload)) and (kind := classify_provisioning(asked["filename"])):
            self.seen("Phone set-up", ts)
            self.configs.append(PhoneConfig(src, dst, "TFTP", asked["filename"], kind, packet, ts))
        elif is_rtcp(payload):
            self.seen("RTCP", ts)
            for item, text in parse_rtcp(payload)["sdes"]:
                if text and item in ("CNAME", "NAME", "EMAIL", "PHONE", "TOOL") and not _MADE_UP_RE.fullmatch(text):
                    self.host(src, "RTCP", text if item == "TOOL" else "", "" if item == "TOOL" else text)
        elif is_rtp_candidate(payload, sport, dport):
            self._sound(payload, src, sport, dst, dport, ts)

    def _stun(self, told: dict, src: str, dst: str, ts: Optional[float]) -> None:
        self.seen("STUN", ts)
        about = told["attributes"]
        for name in ("XOR-MAPPED-ADDRESS", "XOR-RELAYED-ADDRESS"):
            if about.get(name) and told["class"] == "success":
                self.mapped[(dst, about[name].rpartition(":")[0] + (" (relayed)" if "RELAYED" in name else ""))] += 1
        if about.get("USERNAME") and about.get("REALM") and about.get("MESSAGE-INTEGRITY"):  # a logon at a TURN server
            self.credential(ts=ts, protocol="TURN", src_ip=src, dst_ip=dst, context=f"{told['method']} {told['class']}", username=about["USERNAME"],
                            realm=about["REALM"], secret=about["MESSAGE-INTEGRITY"],
                            crackable=f"TURN HMAC-SHA1: user={about['USERNAME']} realm={about['REALM']} nonce={about.get('NONCE', '')} "
                            f"hmac={about['MESSAGE-INTEGRITY']}")

    def _sound(self, payload: bytes, src: str, sport: int, dst: str, dport: int, ts: Optional[float]) -> None:
        packet = parse_rtp(payload)
        if packet is None:
            return
        key = (src, sport, dst, dport, packet["ssrc"])
        state = self.rtp.get(key)
        if state is None:
            if len(self.rtp) >= MAX_RTP_STREAMS:
                self.left_out["streams"] += 1
                return
            # Each side says which numbers it wants to get which codec under. A
            # port that serves one call after another belongs to the latest one.
            there, here = self.endpoints.get((dst, dport)), self.endpoints.get((src, sport))
            if there and here and there.call_id != here.call_id:
                there = None
            names = {number: codec for media in (here, there) if media for number, codec in zip(media.payload_types, media.codecs)}
            self.told[key] = (names, there or here)
            rate = (names.get(packet["payload_type"]) or CODECS.get(packet["payload_type"], "")).split("/")
            state = self.rtp[key] = RtpState(*key, payload_type=packet["payload_type"],  # type: ignore[misc]
                                             clock_rate=whole_number(rate[1]) or 8000 if len(rate) > 1 else 8000)
        held = len(state.audio)
        update_rtp_state(state, packet, ts, keep_audio=self.keep_audio, max_audio_bytes=held + max(0, MAX_AUDIO_BYTES - self.audio_bytes))
        self.audio_bytes += len(state.audio) - held
        if self.keep_audio and packet["payload_type"] in (0, 8) and self.audio_bytes >= MAX_AUDIO_BYTES:
            self.left_out["sound"] += 1
        means = self.told[key][0].get(packet["payload_type"], "telephone-event" if packet["payload_type"] >= 96 else "")
        if len(packet["payload"]) == 4 and means.startswith("telephone-event"):
            event = decode_dtmf_event(packet["payload"])
            # One key is sent in many packets, all with the time it was pressed.
            if event is not None and state.last_dtmf_event != (event[0], packet["timestamp"]):
                state.last_dtmf_event = (event[0], packet["timestamp"])
                if len(state.dtmf) < _MOST_DIGITS:
                    state.dtmf.append(event[0])


_RESULTS = {
    403: "refused (403)", 404: "no such number", 408: "not answered", 410: "no such number", 480: "not available", 484: "number not complete",
    486: "busy", 487: "cancelled", 488: "no codec in common", 600: "busy", 603: "declined", 604: "no such number",
}


# --- what speaks against somebody ----------------------------------------------------


_STATES = {"yes": "there", "asks": "asks for a logon", "no such": "no such number", "refused": "refused", "": NO_ANSWER}


def _pair_findings(read: _Reader, told_of: set[tuple[object, object]]) -> Iterator[dict[str, object]]:
    for (client, server), pair in read.pairs.items():
        ends = {"src": client, "dst": server, "ts": pair.first, "packet": pair.packet}
        with_tool = f", by {next(iter(pair.tools))}" if pair.tools else ""
        told = (client, server) in told_of
        asked = [user for user in pair.users if user not in pair.refused]  # those are told as guessed passwords
        states = Counter(pair.users[user] for user in asked)
        vain = len(asked) - states["yes"]
        if vain >= _TRIED and vain >= 3 * states["yes"]:
            known = [user for user in asked if pair.users[user] in ("yes", "asks")]
            split = bool(known) and states["no such"] >= _TRIED  # the answers tell them apart
            unknown = states["no such"] + states["refused"]
            yield {
                "severity": "high" if split else "warning", "summary": "SIP extensions guessed", "attack": "T1087",
                "details": "; ".join(filter(None, (
                    f"{plural(len(asked), 'extension')} asked for{with_tool}: {some(asked, 3)}",
                    f"{unknown:,} not there or refused" if unknown else "" if pair.answered else "no answer captured",
                    f"found {some(known, 4)}" if split else ""))),
                **ends, "evidence": [f"{user}: {_STATES[pair.users[user]]}" for user in asked[:200]]}
            told = True
        tries, accounts = sum(pair.refused.values()), len(pair.refused)
        if accounts >= _SPRAYED or pair.refused and max(pair.refused.values()) >= _GUESSED:
            won = [account for account, after in pair.accepted.items() if after]
            spray = accounts >= _SPRAYED and max(pair.refused.values()) < _GUESSED
            # A phone with a wrong password goes on trying, too: a minute apart.
            span = max(pair.refused_times, default=0.0) - min(pair.refused_times, default=0.0)
            slow = not won and not spray and span > _PATIENT * tries
            yield {
                "severity": "critical" if won else "warning" if slow else "high",
                "summary": f"SIP password {'spraying' if spray else 'guessing'}" + (", one accepted" if won else ""),
                "attack": "T1110.003" if spray else "T1110.001",
                "details": f"{plural(tries, 'logon')} refused for {some(pair.refused, 3)}{with_tool}"
                + (f"; accepted as {some(won, 3)}" if won else "")
                + (f" in {span / 60:.0f} min: perhaps a phone with a wrong password" if slow else ""), **ends,
                "evidence": [f"{account}: {n:,} refused" for account, n in pair.refused.most_common(100)]}
            told = True
        for number, times in pair.invited.items():
            times.sort()
            worst = max((late - early for early, late in ((at, _behind(times, at)) for at in range(len(times)))), default=0)
            if worst >= _FLOOD and client != server:  # a host that calls itself is tested
                yield {
                    "severity": "high", "summary": "Flood of calls to one number", "attack": "T1499.002",
                    "details": f"{plural(len(times), 'call')} to {number or 'a number'}{with_tool}, up to {worst:,} within {_FLOOD_SECONDS:.0f} s",
                    **ends}
                told = True
        if pair.tools and not told:
            yield {
                "severity": "warning" if pair.answered else "low", "summary": "SIP scanner at work",
                "details": f"{next(iter(pair.tools))} by its own name: {plural(sum(pair.methods.values()), 'request')} "
                f"({', '.join(pair.methods)}), {pair.answered:,} answered" if pair.answered
                else f"{next(iter(pair.tools))} by its own name, no answer captured",
                **ends, **({"attack": "T1595.002" if is_public_ip(client) else "T1046"} if pair.answered else {})}
        elif pair.answered and not told and is_outside(client, server) and (server, client) not in read.pairs:
            yield {
                "severity": "low", "summary": "SIP server answers the internet",
                "details": f"{plural(pair.answered, 'answer')} to {', '.join(f'{name} ({n})' for name, n in pair.methods.most_common(4))} "
                "from a public address", **ends}


def _behind(times: list[float], at: int) -> int:
    """The place behind the last of the times within a flood's length of one."""
    stop = at
    while stop < len(times) and times[stop] - times[at] <= _FLOOD_SECONDS:
        stop += 1
    return stop


def _call_findings(read: _Reader) -> Iterator[dict[str, object]]:
    """Calls that a stranger outside placed through a server inside. The
    server's own provider also calls without a logon: it is known by what the
    server asked of it."""
    groups: dict[tuple[str, str, bool], list[VoipCall]] = {}
    for call in read.calls.values():
        asked_back = (call.callee, call.caller) in read.pairs
        if call.protocol == "SIP" and is_outside(call.caller, call.callee) and call.logon != "accepted" and not asked_back:
            groups.setdefault((call.caller, call.callee, call.result == "answered"), []).append(call)
    for (caller, callee, answered), calls in groups.items():
        abroad = [call.to_user for call in calls if _ABROAD_RE.match(call.to_user)]
        if not answered and len(calls) < 3 and not abroad:
            continue
        numbers = list(dict.fromkeys(call.to_user for call in calls))
        ended = ", ".join(f"{name} ({n})" for name, n in Counter(call.result for call in calls).most_common(3))
        yield {
            "severity": ("high" if abroad else "warning") if answered else "low",
            "summary": "Calls from the internet without a logon"
            + ("" if answered else ", refused" if any(call.result != NO_ANSWER for call in calls) else ""),
            "details": f"{plural(len(calls), 'call')} to {some(numbers, 3)}: {ended}"
            + (", numbers abroad that cost the owner" if abroad and answered else ""),
            "src": caller, "dst": callee, "ts": min((c.first_seen for c in calls if c.first_seen is not None), default=None),
            "packet": calls[0].packet,
            **({"attack": "T1496"} if answered else {}),
            "evidence": [f"packet {c.packet:,}: {c.from_user or '-'} -> {c.to_user or '-'}, {c.result}" for c in calls[:200]]}


def _weakness_findings(read: _Reader) -> Iterator[dict[str, object]]:
    by_pair: dict[tuple[str, str, str], list[PhoneConfig]] = {}
    for config in read.configs:
        by_pair.setdefault((config.client, config.server, config.protocol), []).append(config)
    for (client, server, protocol), configs in by_pair.items():
        yield {
            "severity": "low", "summary": "Phone settings fetched in clear", "src": client, "dst": server, "ts": configs[0].ts,
            "packet": configs[0].packet,
            "details": f"{some(dict.fromkeys(c.name for c in configs), 2)} over {protocol}: such files hold the SIP password"}
    pressed: dict[tuple[str, str], list[VoipDigits]] = {}
    for row in read.digits.values():
        if len(row.digits) >= 4:
            pressed.setdefault((row.src, row.dst), []).append(row)
    for (src, dst), rows in pressed.items():
        yield {
            "severity": "low", "summary": "Keys pressed in a call sent in clear", "src": src, "dst": dst, "ts": rows[0].ts,
            "details": f"{plural(sum(len(row.digits) for row in rows), 'key')} by {rows[0].carrier}: people type PINs and card numbers so"}


# --- the analysis -----------------------------------------------------------------------


def _is_sound(state: RtpState) -> bool:
    """Whether a stream counts its packets, as sound does: other datagrams
    begin with the same two bits and hold a fixed or any word there."""
    sent = state.packets - state.duplicates
    return sent >= _FEWEST_PACKETS and state.packets <= 4 * sent and state.restarts * 10 <= sent and state.lost <= 3 * sent + 100


def _streams(read: _Reader, output_dir: Optional[Path], errors: list[str]) -> tuple[list[RtpStream], list[str]]:
    streams, written = [], []
    if output_dir is not None:
        try:
            restrict_dir_permissions(output_dir)
        except OSError as exc:
            errors.append(f"The folder for the sound could not be made: {exc}")
            output_dir = None
    for state in read.rtp.values():
        if not _is_sound(state):
            continue
        names, media = read.told[(state.src_ip, state.src_port, state.dst_ip, state.dst_port, state.ssrc)]
        read.protocols["RTP"] += state.packets
        for ts in (state.first_seen, state.last_seen):
            if ts is not None:
                read.first, read.last = min(read.first or ts, ts), max(read.last or ts, ts)
        kinds = [kind for kind, _n in state.payload_types.most_common() if kind not in (13, 19)
                 and not names.get(kind, "").startswith("telephone-event")] or [
            state.payload_type]  # 13 and 19 are silence
        digits = "".join(state.dtmf)
        stream = RtpStream(
            state.src_ip, state.src_port, state.dst_ip, state.dst_port, state.ssrc, names.get(kinds[0]) or CODECS.get(kinds[0], f"type {kinds[0]}"),
            state.packets, state.lost,
            round(1000 * state.jitter / state.clock_rate, 1), media.call_id if media else "", bool(media and media.encrypted), digits, "",
            state.first_seen, state.last_seen)
        if output_dir is not None and state.audio and not stream.encrypted:  # sound of a cipher is noise
            target = output_dir / (re.sub(r"[^\w.-]+", "_",
                                          f"rtp_{stream.src_ip}_{stream.src_port}-{stream.dst_ip}_{stream.dst_port}_{stream.ssrc:08x}") + ".wav")
            try:
                write_wav(target, bytes(state.audio))
                restrict_permissions(target)
                stream.audio_path = str(target)
                written.append(str(target))
            except OSError as exc:
                errors.append(f"{target.name} could not be written: {exc}")
        if digits:
            pressed = VoipDigits("RTP", state.src_ip, state.dst_ip, digits, state.first_seen)
            read.digits[("RTP", state.src_ip, state.dst_ip, f"{state.ssrc:08x}")] = pressed
        streams.append(stream)
    return sorted(streams, key=lambda row: (row.first_seen or 0.0, row.src_ip, row.src_port, row.ssrc)), sorted(written)


_LIMITS = (
    ("calls", "call", MAX_CALLS, "PCAPPER_VOIP_MAX_CALLS"), ("credentials", "logon", MAX_CREDENTIALS, "PCAPPER_VOIP_MAX_CREDENTIALS"),
    ("streams", "packet of sound", MAX_RTP_STREAMS, "PCAPPER_VOIP_MAX_RTP_STREAMS"),
)


@memoize_analysis
def analyze_voip(
    path: Path, show_status: bool = True, packets: Optional[list[Any]] = None, meta: Optional[PcapMeta] = None, target_ip: Optional[str] = None,
    output_dir: Optional[Path] = None,
) -> VoipSummary:
    """The calls of a capture; ``output_dir`` is where their sound is written."""
    summary, read = VoipSummary(path), _Reader(output_dir is not None)
    try:
        for position, pkt in enumerate(iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True), 1):
            if type(pkt) is LitePacket:
                l4 = pkt.lite_ports()
                if l4 is None or l4 is not UNSUPPORTED and not _wanted(pkt.original, l4, read.ports):
                    continue
            found = transport_of(pkt)
            if found is None or target_ip and target_ip not in found[1:3]:
                continue
            ts, packet = time_of(pkt), frame_number(pkt, position)
            if not found[0]:
                if found[7]:
                    read.datagram(found, packet, ts)
                continue
            _tcp, src, dst, sport, dport, _seq, _flags, payload, _lost = found
            begins = payload[:1] and payload[0] in _SIP_OPENS and _SIP_RE.match(payload)
            if begins or (src, sport, dst, dport) in read.tcp or SIP_PORT in (sport, dport):
                read.segment(found, tcp_ack_of(pkt) or 0, packet, ts)
            elif payload and {sport, dport} & SCCP_PORTS and looks_like_sccp(payload):
                read.skinny(payload, src, dst, ts)
            elif payload and H225_PORT in (sport, dport) and payload[:2] == b"\x03\x00":
                read.h323(payload, (src, sport, dst, dport), src, dst, dport == H225_PORT, packet, ts)
            elif payload[:5] == b"GET /" and (kind := classify_provisioning(name := text_of(payload.split(b" ", 2)[1][:300]))):
                read.seen("Phone set-up", ts)
                read.configs.append(PhoneConfig(src, dst, "HTTP", name, kind, packet, ts))
    except Exception as exc:  # noqa: BLE001 - what was read so far is still reported
        summary.errors.append(f"The capture could not be read to its end: {type(exc).__name__}: {exc}")
    read.finish()
    summary.streams, summary.extracted_audio = _streams(read, output_dir, summary.errors)
    for key, call in read.calls.items():
        answered, over = read.talk.get(key, (None, None))
        if answered is not None and over is not None and call.result == "answered":
            call.talk_seconds = round(max(0.0, over - answered), 3)
        call.digits = "".join(row.digits for (_carrier, _src, _dst, about), row in read.digits.items() if about == key) or "".join(
            stream.digits for stream in summary.streams if stream.digits and stream.call_id == key)
    for name, noun, most, variable in _LIMITS:
        if read.left_out[name]:
            summary.errors.append(f"{plural(read.left_out[name], noun)} beyond the first {most:,} {name} not read ({variable}).")
    if read.left_out["binary"]:
        summary.errors.append(f"{plural(read.left_out['binary'], 'MEGACO message')} in binary form (ASN.1): counted, their content not read.")
    if read.left_out["sound"]:
        summary.errors.append(f"The sound is cut at {plural(MAX_AUDIO_BYTES, 'byte')} in all (PCAPPER_VOIP_MAX_AUDIO_BYTES).")
    summary.protocols, summary.credentials, summary.texts, summary.phone_configs = read.protocols, read.credentials, read.texts, read.configs
    summary.public_addresses, summary.media = read.mapped, list(read.media.values())
    summary.calls = sorted(read.calls.values(), key=lambda row: (row.first_seen or 0.0, row.packet, row.call_id))
    summary.registrations = sorted(read.registrations.values(), key=lambda row: (row.first_seen or 0.0, row.account, row.client, row.server))
    summary.hosts = sorted(read.hosts.values(), key=lambda row: (-row.message_count, row.address))
    summary.digits = sorted((row for row in read.digits.values() if row.digits), key=lambda row: (row.ts or 0.0, row.src, row.dst))
    summary.first_seen, summary.last_seen = read.first, read.last
    calls = list(_call_findings(read))
    summary.detections = [*_pair_findings(read, {(item["src"], item["dst"]) for item in calls}), *calls, *_weakness_findings(read)]
    return summary


_TCP_PORTS = SCCP_PORTS | {H225_PORT, SIP_PORT}


def _wanted(data: bytes, l4: tuple, sip_ports: set[tuple[int, int]]) -> bool:
    """Whether a packet can matter here, by its first bytes and its ports."""
    is_tcp, sport, dport, at = l4[0], l4[1], l4[2], l4[7]
    if at >= len(data):
        return bool(is_tcp) and (sport, dport) in sip_ports
    if not is_tcp or (sport, dport) in sip_ports or sport in _TCP_PORTS or dport in _TCP_PORTS:
        return True
    if data.startswith(b"GET /", at):  # a phone may fetch its settings
        return any(kind in data[at : at + 300] for kind in (b".cnf", b".cfg", b".xml"))
    return data[at] in _SIP_OPENS and _SIP_RE.match(data, at) is not None

