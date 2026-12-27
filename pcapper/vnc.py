from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PcapMeta, iter_packets
from .textscan import SuffixedRun
from .utils import beacon_score as _beaconing_score
from .utils import (
    env_int,
    extract_packet_endpoints,
    format_duration,
    is_public_ip,
    memoize_analysis,
    packet_length,
    safe_float,
    tcp_segment_length,
)
from .utils import extract_ascii_strings as _extract_ascii_strings

try:
    from scapy.layers.inet import IP, TCP  # type: ignore
    from scapy.layers.inet6 import IPv6  # type: ignore
    from scapy.layers.l2 import Ether  # type: ignore
    from scapy.packet import Raw  # type: ignore
except Exception:  # pragma: no cover
    IP = None  # type: ignore
    TCP = None  # type: ignore
    IPv6 = None  # type: ignore
    Ether = None  # type: ignore
    Raw = None  # type: ignore


VNC_PORTS = {5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909, 5800}
MAX_VNC_SESSIONS = env_int("PCAPPER_MAX_VNC_SESSIONS", 50000, minimum=1)
MAX_VNC_UNIQUE_VALUES = env_int("PCAPPER_MAX_VNC_UNIQUE_VALUES", 2000, minimum=1)
MAX_VNC_ARTIFACTS = env_int("PCAPPER_MAX_VNC_ARTIFACTS", 2000, minimum=1)
MAX_VNC_MACS_PER_IP = env_int("PCAPPER_MAX_VNC_MACS_PER_IP", 32, minimum=1)
# A VNC port on the *source* side is the service only when the destination is
# an ephemeral port; a flow from ephemeral 5900 to 443 is not VNC.
_EPHEMERAL_MIN = 1024
VNC_BANNER_RE = re.compile(r"(RFB\s+\d+\.\d+)")
# A viewer listening for reverse connections ("vncviewer -listen", UltraVNC's
# listening viewer) uses 5500; UltraVNC servers announce themselves to a
# repeater / listening viewer with "ID:<number>" NUL-padded to 250 bytes.
REVERSE_VNC_PORTS = {5500}
ULTRAVNC_ID_RE = re.compile(rb"^ID:(\d{1,12})\x00")
# UltraVNC repeater "Mode II": the server registers by dialling the repeater's
# server port (5500) and sending a fixed 250-byte block "ID:<n>" + NUL padding;
# a viewer later dials the repeater's viewer port (5901 by default) with the
# same ID and the repeater splices the two. The ID is the only thing that
# pairs them. Windows builds send the block from an uninitialised stack
# buffer, so the padding leaks process memory (pointers, "WinSock 2.0" ...).
ULTRAVNC_HELLO_LEN = 250
ULTRAVNC_REPEATER_VIEWER_PORT = 5901
# A frame copied by more than one SPAN/tap point arrives again within
# microseconds with the same IP id, sequence, ack and flags.
DUPLICATE_WINDOW_SECONDS = 0.05
MAX_KEEPALIVE_TIMES = 5000
PENDING_FLOW_PACKETS = 16
MAX_PENDING_FLOWS = env_int("PCAPPER_MAX_VNC_PENDING_FLOWS", 200000, minimum=1)
# RFB security types are BINARY bytes negotiated in the handshake (NOT text), so
# they must be parsed from the handshake — matching the words "None"/"Tight" in
# arbitrary framebuffer/clipboard text produced constant false "no auth" alerts.
VNC_SECURITY_TYPES = {
    0: "Invalid",
    1: "None (no authentication)",
    2: "VNC Authentication (DES challenge-response)",
    5: "RA2",
    6: "RA2ne",
    16: "Tight",
    17: "Ultra",
    18: "TLS",
    19: "VeNCrypt",
    20: "SASL",
    30: "Apple Remote Desktop",
}


def _parse_rfb_version(payload: bytes) -> Optional[tuple[int, int]]:
    """Parse an 'RFB 003.008\\n' ProtocolVersion (exactly 12 bytes)."""
    if len(payload) < 12 or not payload.startswith(b"RFB ") or payload[11] != 0x0A:
        return None
    try:
        major = int(payload[4:7])
        minor = int(payload[8:11])
        return (major, minor)
    except (ValueError, IndexError):
        return None


def _parse_rfb_security_types(payload: bytes, version: tuple[int, int]) -> list[int]:
    """Parse the server's security-type message. RFB 3.3 sends a single 4-byte
    big-endian type; RFB 3.7+ sends [count][type bytes]."""
    if not payload:
        return []
    if version <= (3, 3):
        if len(payload) >= 4:
            return [int.from_bytes(payload[:4], "big")]
        return []
    count = payload[0]
    if count == 0 or len(payload) < 1 + count:
        return []
    return list(payload[1 : 1 + count])

SUSPICIOUS_PLAINTEXT = [
    (re.compile(r"password\s*[:=]", re.IGNORECASE), "Credential indicator"),
    (re.compile(r"(?<![\w-])user(name)?\s*[:=]\s*\S", re.IGNORECASE), "User indicator"),
    (re.compile(r"vncpasswd|x11vnc|tigervnc", re.IGNORECASE), "VNC tooling"),
    (re.compile(r"wget\s+|curl\s+|tftp\s+", re.IGNORECASE), "File transfer tooling"),
]

FILE_NAME_RE = SuffixedRun(
    r"[\w\-.()\[\]/](?:[\w\-.()\[\]/]| (?! ))*",
    r"\.(?:exe|bin|elf|dll|pdf|doc|docx|xls|xlsx|ppt|pptx|zip|rar|7z|tar|gz|tgz|txt|csv|log|ps1|sh|bat|py|js|jar|apk|iso|img)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class VncConversation:
    client_ip: str
    server_ip: str
    server_port: int
    client_port: int
    client_mac: Optional[str]
    server_mac: Optional[str]
    packets: int
    bytes: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    first_seen: Optional[float]
    last_seen: Optional[float]
    client_banner: Optional[str]
    server_banner: Optional[str]
    # The VNC server opened the TCP connection to a listening viewer.
    reverse: bool = False
    repeater_id: str = ""  # UltraVNC repeater/backconnect "ID:" number
    handshake: str = ""  # how far the RFB handshake got
    hello_strings: tuple[str, ...] = ()  # strings in the UltraVNC hello buffer
    security: str = ""  # the security type the session settled on
    # What the listening side is: "UltraVNC repeater" when the desktop
    # registered an ID with it, "listening viewer" for a plain reverse
    # connection, "" for a normal (viewer -> desktop) session.
    peer_role: str = ""
    id_strength: str = ""  # why the repeater ID is guessable, "" when not
    hello_leak_bytes: int = 0  # non-NUL bytes in the hello block's padding
    mid_stream: bool = False  # the connection began before the capture
    duplicate_frames: int = 0  # copies of a frame already counted
    keepalives: int = 0  # TCP keepalive probes (counted, not VNC data)
    keepalive_interval: Optional[float] = None  # median probe interval, seconds
    keepalive_sender: str = ""  # the side sending most probes
    data_bytes: int = 0  # TCP payload that is not a keepalive probe
    standby: bool = False  # no viewer ever attached: no remote control
    closed_by: str = ""  # the IP whose FIN came first ("" = still open)
    closed_at: Optional[float] = None  # when that first FIN was seen


@dataclass(frozen=True)
class VncSummary:
    path: Path
    total_packets: int
    vnc_packets: int
    total_bytes: int
    client_packets: int
    server_packets: int
    client_bytes: int
    server_bytes: int
    total_sessions: int
    unique_clients: int
    unique_servers: int
    client_counts: Counter[str]
    server_counts: Counter[str]
    client_macs: Counter[str]
    server_macs: Counter[str]
    ip_to_macs: dict[str, list[str]]
    server_ports: Counter[int]
    client_banners: Counter[str]
    server_banners: Counter[str]
    auth_types: Counter[str]
    plaintext_strings: Counter[str]
    suspicious_plaintext: Counter[str]
    file_artifacts: Counter[str]
    conversations: list[VncConversation]
    detections: list[dict[str, object]]
    anomalies: list[dict[str, object]]
    artifacts: list[str]
    errors: list[str]
    first_seen: Optional[float]
    last_seen: Optional[float]
    duration_seconds: Optional[float]
    duplicate_frames: int = 0  # frames dropped as copies (multi-tap capture)
    keepalives: int = 0  # TCP keepalive probes inside VNC sessions

    def to_dict(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "total_packets": self.total_packets,
            "vnc_packets": self.vnc_packets,
            "total_bytes": self.total_bytes,
            "client_packets": self.client_packets,
            "server_packets": self.server_packets,
            "client_bytes": self.client_bytes,
            "server_bytes": self.server_bytes,
            "total_sessions": self.total_sessions,
            "unique_clients": self.unique_clients,
            "unique_servers": self.unique_servers,
            "client_counts": dict(self.client_counts),
            "server_counts": dict(self.server_counts),
            "client_macs": dict(self.client_macs),
            "server_macs": dict(self.server_macs),
            "ip_to_macs": {key: list(value) for key, value in self.ip_to_macs.items()},
            "server_ports": dict(self.server_ports),
            "client_banners": dict(self.client_banners),
            "server_banners": dict(self.server_banners),
            "auth_types": dict(self.auth_types),
            "plaintext_strings": dict(self.plaintext_strings),
            "suspicious_plaintext": dict(self.suspicious_plaintext),
            "file_artifacts": dict(self.file_artifacts),
            "conversations": [
                {
                    "client_ip": conv.client_ip,
                    "server_ip": conv.server_ip,
                    "server_port": conv.server_port,
                    "client_port": conv.client_port,
                    "client_mac": conv.client_mac,
                    "server_mac": conv.server_mac,
                    "packets": conv.packets,
                    "bytes": conv.bytes,
                    "client_packets": conv.client_packets,
                    "server_packets": conv.server_packets,
                    "client_bytes": conv.client_bytes,
                    "server_bytes": conv.server_bytes,
                    "first_seen": conv.first_seen,
                    "last_seen": conv.last_seen,
                    "client_banner": conv.client_banner,
                    "server_banner": conv.server_banner,
                    "reverse": conv.reverse,
                    "repeater_id": conv.repeater_id,
                    "handshake": conv.handshake,
                    "security": conv.security,
                    "peer_role": conv.peer_role,
                    "id_strength": conv.id_strength,
                    "hello_leak_bytes": conv.hello_leak_bytes,
                    "mid_stream": conv.mid_stream,
                    "duplicate_frames": conv.duplicate_frames,
                    "keepalives": conv.keepalives,
                    "keepalive_interval": conv.keepalive_interval,
                    "keepalive_sender": conv.keepalive_sender,
                    "data_bytes": conv.data_bytes,
                    "standby": conv.standby,
                    "closed_by": conv.closed_by,
                    "closed_at": conv.closed_at,
                }
                for conv in self.conversations
            ],
            "duplicate_frames": self.duplicate_frames,
            "keepalives": self.keepalives,
            "detections": list(self.detections),
            "anomalies": list(self.anomalies),
            "artifacts": list(self.artifacts),
            "errors": list(self.errors),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class _SessionState:
    client_ip: str
    server_ip: str
    client_port: int
    server_port: int
    client_mac: Optional[str] = None
    server_mac: Optional[str] = None
    packets: int = 0
    bytes: int = 0
    client_packets: int = 0
    server_packets: int = 0
    client_bytes: int = 0
    server_bytes: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    client_banner: Optional[str] = None
    server_banner: Optional[str] = None
    # RFB handshake state for binary security-type parsing.
    rfb_version: tuple[int, int] = (0, 0)
    rfb_stage: int = 0  # 0=init, 1=server-version, 2=client-version, 3=sec-types parsed
    vnc_security: str = ""
    offered_security_types: tuple[int, ...] = ()
    initiator: Optional[tuple[str, int]] = None  # the side that sent the SYN
    roles_fixed: bool = False
    reverse: bool = False
    repeater_id: str = ""
    hello_strings: tuple[str, ...] = ()
    hello_leak_bytes: int = 0
    side_macs: dict = field(default_factory=dict)
    ip_macs: dict = field(default_factory=lambda: defaultdict(set))
    # A flow on the reverse-VNC port that has shown no RFB/hello yet: kept
    # only if it does, or if it joins a confirmed session's endpoints (a
    # standby link that was already open when the capture started).
    provisional: bool = False
    duplicate_frames: int = 0
    recent_frames: dict = field(default_factory=dict)
    next_seq: dict = field(default_factory=dict)  # side -> next expected seq
    keepalives: Counter = field(default_factory=Counter)  # side -> probes
    keepalive_times: dict = field(default_factory=lambda: defaultdict(list))
    data_bytes: Counter = field(default_factory=Counter)  # side -> payload bytes
    first_fin: Optional[tuple[str, int]] = None
    first_fin_ts: Optional[float] = None
    sibling_id: str = ""  # the repeater ID a mid-stream link's successor registered

    def swap_roles(self) -> None:
        self.client_ip, self.server_ip = self.server_ip, self.client_ip
        self.client_port, self.server_port = self.server_port, self.client_port
        self.client_packets, self.server_packets = self.server_packets, self.client_packets
        self.client_bytes, self.server_bytes = self.server_bytes, self.client_bytes
        self.client_banner, self.server_banner = self.server_banner, self.client_banner

    def handshake(self) -> str:
        if self.rfb_stage >= 3:
            return f"security: {self.vnc_security}" if self.vnc_security else "security types offered"
        if self.rfb_stage == 2:
            return "versions exchanged"
        if self.rfb_stage == 1:
            return "viewer never answered"
        return "repeater hello only" if self.repeater_id else "no RFB handshake seen"


def _guessable_id(value: str) -> str:
    """Why an UltraVNC repeater ID is guessable ("" when it is not). The ID is
    the only thing pairing a viewer with the desktop at the repeater."""
    if not value:
        return ""
    if len(set(value)) == 1:
        return "one repeated digit"
    digits = [int(ch) for ch in value]
    steps = {b - a for a, b in zip(digits, digits[1:])}
    if len(value) >= 3 and steps in ({1}, {-1}):
        return "sequential digits"
    if len(value) <= 4:
        return f"only {len(value)} digits"
    return ""


def _handshake_text(session: _SessionState) -> str:
    if session.initiator is None and session.rfb_stage == 0 and not session.repeater_id:
        return "began before the capture"
    return session.handshake()


def _conversation_extras(session: _SessionState) -> dict[str, object]:
    """The VncConversation fields that describe a standby / repeater link."""
    repeater_id = session.repeater_id or session.sibling_id
    sender, probes = ("", 0)
    if session.keepalives:
        (sender_ip, _sender_port), probes = session.keepalives.most_common(1)[0]
        sender = sender_ip
        times = sorted(session.keepalive_times.get((sender_ip, _sender_port), []))
        interval = _median([b - a for a, b in zip(times, times[1:]) if b > a])
    else:
        interval = None
    viewer_side = (session.client_ip, session.client_port)
    standby = (
        session.reverse
        and session.rfb_stage <= 1
        and not session.vnc_security
        and session.data_bytes.get(viewer_side, 0) == 0
    )
    return {
        "peer_role": ("UltraVNC repeater" if repeater_id else "listening viewer") if session.reverse else "",
        "id_strength": _guessable_id(repeater_id),
        "hello_leak_bytes": session.hello_leak_bytes,
        "mid_stream": session.initiator is None,
        "duplicate_frames": session.duplicate_frames,
        "keepalives": sum(session.keepalives.values()),
        "keepalive_interval": interval,
        "keepalive_sender": sender if probes else "",
        "data_bytes": sum(session.data_bytes.values()),
        "standby": bool(standby),
        "closed_by": session.first_fin[0] if session.first_fin else "",
        "closed_at": session.first_fin_ts,
    }


def _median(values: list[float]) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    return ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2


def _scan_plaintext(
    payload: bytes,
    plaintext_counter: Counter[str],
    suspicious_counter: Counter[str],
    file_counter: Counter[str],
    artifacts: list[str],
    auth_types: Counter[str],
    max_unique: int = MAX_VNC_UNIQUE_VALUES,
) -> None:
    def _increment_limited(counter: Counter[str], key: str) -> None:
        if key in counter or len(counter) < max_unique:
            counter[key] += 1

    for item in _extract_ascii_strings(payload):
        if not item:
            continue
        if len(plaintext_counter) < max_unique or item in plaintext_counter:
            plaintext_counter[item] += 1
        for pattern, reason in SUSPICIOUS_PLAINTEXT:
            if pattern.search(item):
                _increment_limited(suspicious_counter, f"{reason}: {item}")
        for match in FILE_NAME_RE.findall(item):
            _increment_limited(file_counter, match)
        # NOTE: VNC security types are parsed from the binary RFB handshake (see
        # the analyze loop), NOT matched as text here — matching "None"/"Tight"
        # in framebuffer/clipboard text caused constant false "no auth" alerts.
        if "RFB" in item and len(artifacts) < MAX_VNC_ARTIFACTS:
            artifacts.append(item)


def _tcp_payload_bytes(pkt: object, tcp: object) -> bytes:
    """TCP application data without scapy's trailing Ethernet ``Padding``.

    Short frames are padded to 60 bytes and scapy hangs the pad under TCP, so
    ``bytes(tcp.payload)`` of a one-keystroke segment is the keystroke plus
    NULs. The IP total length is immune to padding.
    """
    try:
        raw = bytes(getattr(tcp, "payload", b"") or b"")
    except Exception:
        return b""
    if not raw:
        return b""
    ip_layer = pkt.getlayer(IP) if IP is not None else None  # type: ignore[attr-defined]
    if ip_layer is None and IPv6 is not None:
        ip_layer = pkt.getlayer(IPv6)  # type: ignore[attr-defined]
    length = tcp_segment_length(tcp, ip_layer)
    return raw if length is None else raw[:length]


def _reverse_port_flow(sport: int, dport: int) -> bool:
    """A flow between an ephemeral port and the reverse-VNC (listening
    viewer / repeater) port: tracked provisionally until it proves VNC."""
    return (dport in REVERSE_VNC_PORTS and sport >= _EPHEMERAL_MIN) or (
        sport in REVERSE_VNC_PORTS and dport >= _EPHEMERAL_MIN
    )


def _direction(
    src_ip: str, dst_ip: str, sport: int, dport: int
) -> tuple[str, str, int, int]:
    if dport in VNC_PORTS:
        return src_ip, dst_ip, sport, dport
    if sport in VNC_PORTS and dport >= _EPHEMERAL_MIN:
        return dst_ip, src_ip, dport, sport
    if dport < 1024 and sport >= 1024:
        return src_ip, dst_ip, sport, dport
    if sport < 1024 and dport >= 1024:
        return dst_ip, src_ip, dport, sport
    return src_ip, dst_ip, sport, dport


def _reverse_link_detection(
    desktop: str, peer: str, peer_port: int, convs: list[VncConversation]
) -> dict[str, object]:
    """One finding per reverse link (desktop -> listening viewer / repeater),
    however many times it re-registered: what registered, whether a viewer
    ever attached, and how the link was kept alive and re-established."""
    convs = sorted(convs, key=lambda c: c.first_seen or 0.0)
    public = is_public_ip(peer)
    repeater_id = next((c.repeater_id for c in convs if c.repeater_id), "")
    role = "UltraVNC repeater" if repeater_id else "listening viewer"
    strength = _guessable_id(repeater_id)
    starts = [c.first_seen for c in convs if c.first_seen is not None]
    ends = [c.last_seen for c in convs if c.last_seen is not None]
    span = (max(ends) - min(starts)) if starts and ends else None
    standby = all(c.standby for c in convs)
    attached = [c for c in convs if not c.standby]
    leak = max((c.hello_leak_bytes for c in convs), default=0)
    hello_strings = sorted({item for c in convs for item in c.hello_strings})
    probes = sum(c.keepalives for c in convs)
    intervals = [c.keepalive_interval for c in convs if c.keepalive_interval]
    interval = _median(intervals)
    prober = Counter(c.keepalive_sender for c in convs if c.keepalive_sender).most_common(1)
    duplicates = sum(c.duplicate_frames for c in convs)

    # Lifecycle: who closed each link, and how soon the desktop re-dialled.
    closes = Counter(c.closed_by for c in convs if c.closed_by)
    # Measured from the first FIN (the side that ended the link), not the
    # last packet: the other side may take a while to finish the close.
    gaps = [
        nxt.first_seen - cur.closed_at
        for cur, nxt in zip(convs, convs[1:])
        if nxt.first_seen is not None and cur.closed_at is not None and not nxt.mid_stream
    ]
    lived = [
        (c.closed_at - c.first_seen)
        for c in convs
        if c.closed_at is not None and not c.mid_stream and c.first_seen is not None
    ]

    evidence: list[str] = [f"{len(convs)} registration(s) of {desktop} with {peer}:{peer_port}"]
    if repeater_id:
        evidence.append(f"repeater ID {repeater_id}" + (f" (guessable: {strength})" if strength else ""))
    if standby:
        evidence.append("no viewer ever attached: RFB stopped at the desktop's version")
    elif attached:
        evidence.append(f"a viewer attached in {len(attached)} session(s): {attached[0].handshake}")
    if probes:
        evidence.append(
            f"{probes:,} TCP keepalives"
            + (f" from {prober[0][0]}" if prober else "")
            + (f" every ~{interval:.0f}s" if interval else "")
        )
    if gaps:
        evidence.append(f"re-dialled {len(gaps)}x, within {format_duration(max(gaps))} of each close")
    if leak:
        evidence.append(
            f"hello block leaks {leak} bytes of uninitialised memory"
            + (f" ({', '.join(hello_strings[:3])})" if hello_strings else "")
        )
    if any(c.mid_stream for c in convs):
        evidence.append("first link already open when the capture started")
    if duplicates:
        evidence.append(f"{duplicates:,} duplicate frames (multi-tap capture) not counted")

    parts = [
        f"{desktop} (the VNC server / desktop) dialled {'external' if public else 'internal'} "
        f"{role} {peer}:{peer_port}"
        + (f" and registered UltraVNC repeater ID {repeater_id}" if repeater_id else "")
        + (f" - a guessable ID ({strength})" if strength else ""),
        f"{len(convs)} registration(s)" + (f" over {format_duration(span)}" if span else ""),
    ]
    if standby:
        parts.append(
            "handshake: viewer never answered - no viewer attached, so no screen/keyboard "
            "control happened in this window; the desktop sits on standby for whoever "
            + (f"presents ID {repeater_id} to the repeater" if repeater_id else "the viewer side lets in")
        )
    else:
        parts.append(f"a viewer attached: {attached[0].handshake}")
    if probes and interval:
        parts.append(
            f"link held open by TCP keepalives every ~{interval:.0f}s"
            + (f" from {prober[0][0]}" if prober else "")
        )
    if closes:
        closer, n_closed = closes.most_common(1)[0]
        text = f"{closer} closed the link {n_closed}x"
        if lived:
            text += f" (after ~{format_duration(_median(lived) or 0)})"
        if gaps:
            text += f"; {desktop} re-dialled within {format_duration(max(gaps))} each time (auto-reconnect)"
        parts.append(text)
    if leak:
        parts.append(
            "hello padding is uninitialised memory - a Windows UltraVNC server build"
            + (f" ({', '.join(hello_strings[:3])})" if hello_strings else "")
        )
    if repeater_id:
        parts.append(
            f"Next: find who connects to {peer} on its viewer port "
            f"({ULTRAVNC_REPEATER_VIEWER_PORT} by default) presenting ID {repeater_id}, and confirm "
            f"the repeater and {desktop}'s UltraVNC repeater setting are sanctioned"
        )
    parts.append(
        "Remote-control malware (hVNC / UltraVNC backconnect) connects out like this to pass firewalls"
    )
    return {
        "severity": "high" if public else "warning",
        "summary": (
            "Reverse VNC: desktop registered with an UltraVNC repeater"
            if repeater_id
            else "Reverse VNC: a VNC server connected out to a listening viewer"
        ),
        "details": "; ".join(parts) + ".",
        "source": "VNC",
        "mitre": "T1219",
        "attack": "T1219",
        "src": desktop,
        "dst": peer,
        "dst_port": peer_port,
        "ts": min(starts) if starts else None,
        "top_sources": [(desktop, len(convs))],
        "top_destinations": [(peer, len(convs))],
        "evidence": evidence,
        "repeater_id": repeater_id,
        "standby": standby,
    }


@memoize_analysis
def analyze_vnc(
    path: Path,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> VncSummary:
    errors: list[str] = []
    if TCP is None or (IP is None and IPv6 is None):
        errors.append(
            "Scapy IP/TCP layers unavailable; install scapy for VNC analysis."
        )
        return VncSummary(
            path=path,
            total_packets=0,
            vnc_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            client_banners=Counter(),
            server_banners=Counter(),
            auth_types=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=errors,
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )


    total_packets = 0
    vnc_packets = 0
    total_bytes = 0
    client_packets = 0
    server_packets = 0
    client_bytes = 0
    server_bytes = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    sessions: dict[tuple, _SessionState] = {}
    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    client_macs: Counter[str] = Counter()
    server_macs: Counter[str] = Counter()
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    server_ports: Counter[int] = Counter()
    client_banners: Counter[str] = Counter()
    server_banners: Counter[str] = Counter()
    auth_types: Counter[str] = Counter()

    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    artifacts: list[str] = []

    short_session_counts: Counter[tuple[str, str]] = Counter()
    short_session_by_client: Counter[str] = Counter()
    short_session_targets: dict[str, set[str]] = defaultdict(set)
    pair_first_seen: dict[tuple[str, str], list[float]] = defaultdict(list)
    session_cap_reached = False

    def _flow_key(a_ip: str, a_port: int, b_ip: str, b_port: int) -> tuple:
        a, b = (a_ip, a_port), (b_ip, b_port)
        return (a, b) if a <= b else (b, a)

    # The first packets of every TCP flow, briefly: a flow identified as VNC
    # only later (an UltraVNC hello or a banner on an unregistered port, e.g.
    # a reverse connection to a viewer listening on 5500) is then counted from
    # its handshake on, not from the banner packet.
    pending: dict[tuple, dict] = {}

    try:
        for pkt in iter_packets(
            path, packets=packets, meta=meta, show_status=show_status, lite=True
        ):
            total_packets += 1
            pkt_len = packet_length(pkt)
            total_bytes += pkt_len

            if type(pkt) is LitePacket:
                # Read from disk, a segment that is not VNC (yet) only feeds
                # the pending-flow table: that is done here from the record's
                # bytes, exactly as the scapy path below does it, and only a
                # segment that may be VNC is dissected.
                l4 = pkt.lite_l4()
                if l4 is None:
                    continue  # no TCP layer
                if l4 is not UNSUPPORTED:
                    if not l4[0]:
                        continue  # UDP: haslayer(TCP) is false
                    if l4[5] >= 0:
                        src_ip, dst_ip = extract_packet_endpoints(pkt)
                        if not src_ip or not dst_ip:
                            continue
                        sport, dport = l4[1], l4[2]
                        flow = _flow_key(src_ip, sport, dst_ip, dport)
                        # _tcp_payload_bytes() is a prefix of everything from
                        # the payload's start (cut to the IP/TCP length): it
                        # opens with a banner or a hello only if that does.
                        head = pkt.original[l4[5] : l4[5] + 16]
                        if sessions.get(flow) is None and not (
                            dport in VNC_PORTS
                            or (sport in VNC_PORTS and dport >= _EPHEMERAL_MIN)
                            or head[:4] == b"RFB "
                            or ULTRAVNC_ID_RE.match(head) is not None
                            or _reverse_port_flow(sport, dport)
                        ):
                            ts = safe_float(getattr(pkt, "time", None))
                            state = pending.get(flow)
                            if state is None:
                                if len(pending) >= MAX_PENDING_FLOWS:
                                    pending.clear()
                                state = pending[flow] = {"packets": Counter(), "bytes": Counter(), "first": ts,
                                                         "last": ts, "syn": None}
                            elif state.get("done"):
                                continue
                            side = (src_ip, sport)
                            state["packets"][side] += 1
                            state["bytes"][side] += pkt_len
                            if ts is not None:
                                state["first"] = ts if state["first"] is None else min(state["first"], ts)
                                state["last"] = ts if state["last"] is None else max(state["last"], ts)
                            if l4[4] & 0x02 and not l4[4] & 0x10:  # SYN without ACK
                                state["syn"] = side
                            if sum(state["packets"].values()) > PENDING_FLOW_PACKETS:
                                pending[flow] = {"done": True}
                            continue
                pkt = pkt.materialize()

            if TCP is None or not pkt.haslayer(TCP):  # type: ignore[truthy-bool]
                continue

            src_ip, dst_ip = extract_packet_endpoints(pkt)
            if not src_ip or not dst_ip:
                continue

            tcp = pkt[TCP]  # type: ignore[index]
            sport = int(getattr(tcp, "sport", 0) or 0)
            dport = int(getattr(tcp, "dport", 0) or 0)
            try:
                tcp_flags = int(getattr(tcp, "flags", 0) or 0)
            except Exception:
                tcp_flags = 0
            is_syn = bool(tcp_flags & 0x02) and not tcp_flags & 0x10
            payload = _tcp_payload_bytes(pkt, tcp)
            ts = safe_float(getattr(pkt, "time", None))
            flow = _flow_key(src_ip, sport, dst_ip, dport)
            hello = ULTRAVNC_ID_RE.match(payload) if payload else None

            session = sessions.get(flow)
            if session is None:
                is_vnc = (
                    dport in VNC_PORTS
                    or (sport in VNC_PORTS and dport >= _EPHEMERAL_MIN)
                    or payload[:4] == b"RFB "
                    or hello is not None
                )
                provisional = not is_vnc and _reverse_port_flow(sport, dport)
                if not is_vnc and not provisional:
                    state = pending.get(flow)
                    if state is None:
                        if len(pending) >= MAX_PENDING_FLOWS:
                            pending.clear()
                        state = pending[flow] = {"packets": Counter(), "bytes": Counter(), "first": ts, "last": ts,
                                                 "syn": None}
                    elif state.get("done"):
                        continue
                    side = (src_ip, sport)
                    state["packets"][side] += 1
                    state["bytes"][side] += pkt_len
                    if ts is not None:
                        state["first"] = ts if state["first"] is None else min(state["first"], ts)
                        state["last"] = ts if state["last"] is None else max(state["last"], ts)
                    if is_syn:
                        state["syn"] = side
                    if sum(state["packets"].values()) > PENDING_FLOW_PACKETS:
                        pending[flow] = {"done": True}
                    continue
                if len(sessions) >= MAX_VNC_SESSIONS:
                    if not session_cap_reached:
                        errors.append(
                            f"VNC session tracking capped at {MAX_VNC_SESSIONS}; "
                            "additional session details were omitted."
                        )
                        session_cap_reached = True
                    continue
                if provisional:
                    # The listening side (5500) is the viewer / repeater: the
                    # "client" here; the side that dialled it is the desktop.
                    if dport in REVERSE_VNC_PORTS:
                        client_ip, server_ip, client_port, server_port = dst_ip, src_ip, dport, sport
                    else:
                        client_ip, server_ip, client_port, server_port = src_ip, dst_ip, sport, dport
                else:
                    client_ip, server_ip, client_port, server_port = _direction(src_ip, dst_ip, sport, dport)
                session = _SessionState(
                    client_ip=client_ip, server_ip=server_ip, client_port=client_port, server_port=server_port,
                    first_seen=ts, last_seen=ts, provisional=provisional,
                )
                prior = pending.pop(flow, None)
                if prior and not prior.get("done"):
                    for side, n in prior["packets"].items():
                        nbytes = prior["bytes"][side]
                        session.packets += n
                        session.bytes += nbytes
                        if side == (client_ip, client_port):
                            session.client_packets += n
                            session.client_bytes += nbytes
                        else:
                            session.server_packets += n
                            session.server_bytes += nbytes
                    session.initiator = prior["syn"]
                    for value in (prior["first"], prior["last"]):
                        if value is not None:
                            session.first_seen = value if session.first_seen is None else min(session.first_seen, value)
                            session.last_seen = value if session.last_seen is None else max(session.last_seen, value)
                sessions[flow] = session

            # A copy of a frame already counted (the same segment seen by
            # more than one tap/SPAN source): counted apart, never twice.
            ip_layer = pkt.getlayer(IP) if IP is not None else None  # type: ignore[attr-defined]
            ip_id = int(getattr(ip_layer, "id", 0) or 0) if ip_layer is not None else 0
            seq = int(getattr(tcp, "seq", 0) or 0)
            frame_key = (src_ip, sport, seq, int(getattr(tcp, "ack", 0) or 0), tcp_flags, len(payload), ip_id)
            previous = session.recent_frames.get(frame_key)
            if previous is not None and (ts is None or ts - previous <= DUPLICATE_WINDOW_SECONDS):
                session.duplicate_frames += 1
                continue
            if len(session.recent_frames) >= 64:
                session.recent_frames.clear()
            session.recent_frames[frame_key] = ts if ts is not None else 0.0

            if is_syn and session.initiator is None:
                session.initiator = (src_ip, sport)
            side = (src_ip, sport)
            if tcp_flags & 0x01 and session.first_fin is None:
                session.first_fin = side
                session.first_fin_ts = ts

            # TCP keepalive probe: no data, one sequence number behind (the
            # Windows form carries one garbage byte). A capture that starts
            # mid-connection has no expected sequence yet: a lone NUL byte on
            # a bare ACK is then the probe.
            expected = session.next_seq.get(side)
            plain_ack = not tcp_flags & 0x0F  # no FIN/SYN/RST/PSH
            is_keepalive = plain_ack and len(payload) <= 1 and (
                ((seq + 1) & 0xFFFFFFFF) == expected
                if expected is not None
                else payload == b"\x00"
            )
            end = (seq + len(payload) + (1 if tcp_flags & 0x03 else 0)) & 0xFFFFFFFF
            if expected is None or 0 < ((end - expected) & 0xFFFFFFFF) < 0x80000000:
                session.next_seq[side] = end
            if is_keepalive:
                session.keepalives[side] += 1
                times = session.keepalive_times[side]
                if ts is not None and len(times) < MAX_KEEPALIVE_TIMES:
                    times.append(ts)
                payload = b""
                hello = None
            else:
                session.data_bytes[side] += len(payload)

            # Roles follow the protocol, not the ports: the VNC server speaks
            # first (its ProtocolVersion, or UltraVNC's "ID:" hello to a
            # repeater/listening viewer). When that side opened the TCP
            # connection, the server dialled the viewer: a reverse connection.
            ver = _parse_rfb_version(payload)
            if (hello is not None or ver is not None) and not session.roles_fixed:
                session.roles_fixed = True
                session.provisional = False
                if (src_ip, sport) != (session.server_ip, session.server_port):
                    session.swap_roles()
                if session.initiator is not None:
                    session.reverse = session.initiator == (src_ip, sport)
                else:  # capture started mid-connection: judge by the ports
                    session.reverse = sport not in VNC_PORTS and dport not in VNC_PORTS and (
                        dport in REVERSE_VNC_PORTS or sport > dport
                    )
            if hello is not None and not session.repeater_id:
                session.repeater_id = hello.group(1).decode("ascii", "replace")
                padding = payload[len(hello.group(0)):ULTRAVNC_HELLO_LEN]
                session.hello_leak_bytes = sum(1 for byte in padding if byte)
                session.hello_strings = tuple(
                    item for item in _extract_ascii_strings(padding, min_len=4)[:8]
                    if any(ch.isalpha() for ch in item)
                )

            eth_src = None
            if Ether is not None and pkt.haslayer(Ether):  # type: ignore[truthy-bool]
                try:
                    eth_layer = pkt[Ether]  # type: ignore[index]
                    eth_src = str(getattr(eth_layer, "src", "")) or None
                    eth_dst = str(getattr(eth_layer, "dst", "")) or None
                except Exception:
                    eth_src = eth_dst = None
                for ip_value, mac in ((src_ip, eth_src), (dst_ip, eth_dst)):
                    known = session.ip_macs[ip_value]
                    if mac and (len(known) < MAX_VNC_MACS_PER_IP or mac.lower() in known):
                        known.add(mac.lower())
            if eth_src:
                session.side_macs.setdefault((src_ip, sport), eth_src.lower())

            from_server = (src_ip, sport) == (session.server_ip, session.server_port)
            session.packets += 1
            session.bytes += pkt_len
            if from_server:
                session.server_packets += 1
                session.server_bytes += pkt_len
            else:
                session.client_packets += 1
                session.client_bytes += pkt_len
            if ts is not None:
                if session.first_seen is None or ts < session.first_seen:
                    session.first_seen = ts
                if session.last_seen is None or ts > session.last_seen:
                    session.last_seen = ts

            text = ""
            if payload and not session.provisional:
                try:
                    text = payload.decode("latin-1", errors="ignore")
                except Exception:
                    text = ""

            # ---- RFB handshake security-type parsing (binary) ----------------
            if ver is not None:
                session.rfb_version = ver
                # Server sends its version first, then the client echoes its own.
                if from_server and session.rfb_stage == 0:
                    session.rfb_stage = 1
                elif not from_server and session.rfb_stage in (0, 1):
                    session.rfb_stage = 2
            elif from_server and session.rfb_stage == 2 and not session.vnc_security:
                # First server payload after the version exchange = security types.
                sec_types = _parse_rfb_security_types(payload, session.rfb_version)
                if sec_types:
                    session.rfb_stage = 3
                    if session.rfb_version <= (3, 3):
                        selected_type = sec_types[0]
                        name = VNC_SECURITY_TYPES.get(
                            selected_type, f"Security Type {selected_type}"
                        )
                        session.vnc_security = name
                        auth_types[name] += 1
                    else:
                        session.offered_security_types = tuple(sec_types)
            elif not from_server and session.rfb_stage == 3 and not session.vnc_security:
                # RFB 3.7+ clients select exactly one of the server's offered
                # types. An offered "None" type is not proof that it was used.
                if payload and payload[0] in session.offered_security_types:
                    selected_type = payload[0]
                    name = VNC_SECURITY_TYPES.get(
                        selected_type, f"Security Type {selected_type}"
                    )
                    session.vnc_security = name
                    auth_types[name] += 1
                    session.rfb_stage = 4

            if text:
                banner = VNC_BANNER_RE.search(text)
                if banner:
                    value = banner.group(1)
                    if not from_server:
                        session.client_banner = session.client_banner or value
                        if value in client_banners or len(client_banners) < MAX_VNC_UNIQUE_VALUES:
                            client_banners[value] += 1
                    else:
                        session.server_banner = session.server_banner or value
                        if value in server_banners or len(server_banners) < MAX_VNC_UNIQUE_VALUES:
                            server_banners[value] += 1
                _scan_plaintext(
                    payload,
                    plaintext_strings,
                    suspicious_plaintext,
                    file_artifacts,
                    artifacts,
                    auth_types,
                )

    except Exception as exc:
        errors.append(str(exc))

    # A provisional reverse-port flow is VNC once it spoke RFB / the hello
    # (then no longer provisional), or when it was already open as the
    # capture began and joins the endpoints of a confirmed reverse session:
    # the earlier registration of the same standby link.
    confirmed = [s for s in sessions.values() if not s.provisional]
    reverse_links: dict[tuple[str, int, str], _SessionState] = {
        (s.client_ip, s.client_port, s.server_ip): s for s in confirmed if s.reverse
    }
    kept: list[_SessionState] = []
    for session in sessions.values():
        if session.provisional:
            sibling = reverse_links.get((session.client_ip, session.client_port, session.server_ip))
            if sibling is None or session.initiator is not None:
                continue
            session.reverse = True
            session.provisional = False
            session.sibling_id = sibling.repeater_id
        kept.append(session)

    for session in kept:
        vnc_packets += session.packets
        for ip_value, macs in session.ip_macs.items():
            for mac in macs:
                if len(ip_to_macs[ip_value]) < MAX_VNC_MACS_PER_IP or mac in ip_to_macs[ip_value]:
                    ip_to_macs[ip_value].add(mac)
        for value in (session.first_seen, session.last_seen):
            if value is not None:
                first_seen = value if first_seen is None else min(first_seen, value)
                last_seen = value if last_seen is None else max(last_seen, value)

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    duplicate_frames = sum(s.duplicate_frames for s in kept)
    keepalive_total = sum(sum(s.keepalives.values()) for s in kept)

    conversations: list[VncConversation] = []
    for session in kept:
        session.client_mac = session.side_macs.get((session.client_ip, session.client_port))
        session.server_mac = session.side_macs.get((session.server_ip, session.server_port))
        client_counts[session.client_ip] += session.packets
        server_counts[session.server_ip] += session.packets
        # The service port of a reverse session is the one the viewer /
        # repeater listens on, not the desktop's ephemeral source port.
        server_ports[session.client_port if session.reverse else session.server_port] += session.packets
        client_packets += session.client_packets
        server_packets += session.server_packets
        client_bytes += session.client_bytes
        server_bytes += session.server_bytes
        if session.client_mac:
            client_macs[session.client_mac] += session.client_packets
        if session.server_mac:
            server_macs[session.server_mac] += session.server_packets
        conversations.append(
            VncConversation(
                client_ip=session.client_ip,
                server_ip=session.server_ip,
                server_port=session.server_port,
                client_port=session.client_port,
                client_mac=session.client_mac,
                server_mac=session.server_mac,
                packets=session.packets,
                bytes=session.bytes,
                client_packets=session.client_packets,
                server_packets=session.server_packets,
                client_bytes=session.client_bytes,
                server_bytes=session.server_bytes,
                first_seen=session.first_seen,
                last_seen=session.last_seen,
                client_banner=session.client_banner,
                server_banner=session.server_banner,
                reverse=session.reverse,
                repeater_id=session.repeater_id,
                handshake=_handshake_text(session),
                hello_strings=session.hello_strings,
                security=session.vnc_security,
                **_conversation_extras(session),
            )
        )
        if session.packets <= 6 and session.bytes < 2000:
            short_session_counts[(session.client_ip, session.server_ip)] += 1
            short_session_by_client[session.client_ip] += 1
            short_session_targets[session.client_ip].add(session.server_ip)
        if session.first_seen is not None:
            pair_first_seen[(session.client_ip, session.server_ip)].append(
                session.first_seen
            )

    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []

    reverse = [c for c in conversations if c.reverse]
    links: dict[tuple[str, str, int], list[VncConversation]] = defaultdict(list)
    for conv in reverse:
        links[(conv.server_ip, conv.client_ip, conv.client_port)].append(conv)
    ranked_links = sorted(links.items(), key=lambda kv: (-sum(c.packets for c in kv[1]), kv[0]))
    for (desktop, peer, peer_port), convs in ranked_links[:5]:
        detections.append(_reverse_link_detection(desktop, peer, peer_port, convs))

    non_standard_ports = [port for port in server_ports if port not in VNC_PORTS
                          and not any(c.reverse and c.client_port == port for c in conversations)]
    if non_standard_ports:
        detections.append(
            {
                "severity": "info",
                "summary": "VNC observed on non-standard ports",
                "details": ", ".join(str(port) for port in sorted(non_standard_ports)),
            }
        )

    if auth_types:
        if any("no authentication" in name.lower() for name in auth_types):
            detections.append(
                {
                    "severity": "high",
                    "summary": "VNC server offering NO authentication",
                    "details": (
                        "RFB security type 1 (None) negotiated — the VNC server "
                        "grants remote screen/keyboard/mouse control with no "
                        "password. Anyone who can reach the port has full control "
                        "(ATT&CK T1021.005 Remote Services: VNC)."
                    ),
                }
            )
        if any("DES challenge-response" in name for name in auth_types):
            detections.append(
                {
                    "severity": "warning",
                    "summary": "VNC using weak DES challenge-response auth",
                    "details": (
                        "RFB security type 2 (VNC Authentication) uses a DES "
                        "challenge/response limited to an 8-character password — "
                        "the captured challenge/response is offline-crackable."
                    ),
                }
            )

    if suspicious_plaintext:
        detections.append(
            {
                "severity": "warning",
                "summary": "Suspicious plaintext strings observed in VNC payloads",
                "details": "Potential credentials, tooling, or sensitive strings in cleartext.",
            }
        )

    for (client_ip, server_ip), count in short_session_counts.items():
        if count >= 20:
            anomalies.append(
                {
                    "title": "Potential brute force or probing",
                    "details": f"{client_ip} -> {server_ip} short sessions: {count}",
                }
            )

    for client_ip, count in short_session_by_client.items():
        targets = short_session_targets.get(client_ip, set())
        if count >= 30 and len(targets) >= 10:
            anomalies.append(
                {
                    "title": "Potential VNC scanning",
                    "details": f"{client_ip} short sessions: {count} across {len(targets)} servers",
                }
            )

    for (client_ip, server_ip), times in pair_first_seen.items():
        if any(c.reverse and (c.client_ip, c.server_ip) == (client_ip, server_ip) for c in conversations):
            continue  # re-registrations of a standby link are its lifecycle, above
        score = _beaconing_score(times)
        if score:
            detections.append(
                {
                    "severity": "info",
                    "summary": "Potential VNC beaconing",
                    "details": f"{client_ip} -> {server_ip} avg interval {score['avg']:.1f}s, stddev {score['stddev']:.1f}s",
                }
            )

    for session in sessions.values():
        if (
            session.client_bytes >= 50 * 1024 * 1024
            and session.client_bytes > session.server_bytes * 3
        ):
            detections.append(
                {
                    "severity": "warning",
                    "summary": "Potential VNC data upload/exfiltration",
                    "details": (
                        f"{session.client_ip} -> {session.server_ip} "
                        f"client->server {session.client_bytes / (1024 * 1024):.1f} MB"
                    ),
                }
            )
        # A reverse link's lifetime is reported with its registration (the
        # finding above): its length is the standby, not an active session.
        if session.last_seen is not None and session.first_seen is not None and not session.reverse:
            duration = session.last_seen - session.first_seen
            if duration >= 4 * 3600:
                anomalies.append(
                    {
                        "title": "Long-lived VNC session",
                        "details": f"viewer {session.client_ip} -> desktop {session.server_ip}:{session.server_port} "
                        f"for {format_duration(duration)}",
                    }
                )

    total_sessions = len(conversations)

    return VncSummary(
        path=path,
        total_packets=total_packets,
        vnc_packets=vnc_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        client_banners=client_banners,
        server_banners=server_banners,
        auth_types=auth_types,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
        duplicate_frames=duplicate_frames,
        keepalives=keepalive_total,
    )


def merge_vnc_summaries(
    summaries: list[VncSummary] | tuple[VncSummary, ...] | set[VncSummary],
) -> VncSummary:
    summary_list = list(summaries)
    if not summary_list:
        return VncSummary(
            path=Path("ALL_PCAPS_0"),
            total_packets=0,
            vnc_packets=0,
            total_bytes=0,
            client_packets=0,
            server_packets=0,
            client_bytes=0,
            server_bytes=0,
            total_sessions=0,
            unique_clients=0,
            unique_servers=0,
            client_counts=Counter(),
            server_counts=Counter(),
            client_macs=Counter(),
            server_macs=Counter(),
            ip_to_macs={},
            server_ports=Counter(),
            client_banners=Counter(),
            server_banners=Counter(),
            auth_types=Counter(),
            plaintext_strings=Counter(),
            suspicious_plaintext=Counter(),
            file_artifacts=Counter(),
            conversations=[],
            detections=[],
            anomalies=[],
            artifacts=[],
            errors=[],
            first_seen=None,
            last_seen=None,
            duration_seconds=None,
        )

    total_packets = 0
    vnc_packets = 0
    total_bytes = 0
    client_packets = 0
    server_packets = 0
    client_bytes = 0
    server_bytes = 0
    total_sessions = 0

    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    client_counts: Counter[str] = Counter()
    server_counts: Counter[str] = Counter()
    client_macs: Counter[str] = Counter()
    server_macs: Counter[str] = Counter()
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    server_ports: Counter[int] = Counter()
    client_banners: Counter[str] = Counter()
    server_banners: Counter[str] = Counter()
    auth_types: Counter[str] = Counter()
    plaintext_strings: Counter[str] = Counter()
    suspicious_plaintext: Counter[str] = Counter()
    file_artifacts: Counter[str] = Counter()
    conversations: list[VncConversation] = []
    detections: list[dict[str, object]] = []
    anomalies: list[dict[str, object]] = []
    artifacts: list[str] = []
    errors: list[str] = []

    for summary in summary_list:
        total_packets += summary.total_packets
        vnc_packets += summary.vnc_packets
        total_bytes += summary.total_bytes
        client_packets += summary.client_packets
        server_packets += summary.server_packets
        client_bytes += summary.client_bytes
        server_bytes += summary.server_bytes
        total_sessions += summary.total_sessions

        if summary.first_seen is not None:
            first_seen = (
                summary.first_seen
                if first_seen is None
                else min(first_seen, summary.first_seen)
            )
        if summary.last_seen is not None:
            last_seen = (
                summary.last_seen
                if last_seen is None
                else max(last_seen, summary.last_seen)
            )

        client_counts.update(summary.client_counts)
        server_counts.update(summary.server_counts)
        client_macs.update(summary.client_macs)
        server_macs.update(summary.server_macs)
        for ip_value, macs in summary.ip_to_macs.items():
            ip_to_macs[ip_value].update(macs)
        server_ports.update(summary.server_ports)
        client_banners.update(summary.client_banners)
        server_banners.update(summary.server_banners)
        auth_types.update(summary.auth_types)
        plaintext_strings.update(summary.plaintext_strings)
        suspicious_plaintext.update(summary.suspicious_plaintext)
        file_artifacts.update(summary.file_artifacts)
        conversations.extend(summary.conversations)
        detections.extend(summary.detections)
        anomalies.extend(summary.anomalies)
        artifacts.extend(summary.artifacts)
        errors.extend(summary.errors)

    duration_seconds = None
    if first_seen is not None and last_seen is not None:
        duration_seconds = max(0.0, last_seen - first_seen)

    return VncSummary(
        duplicate_frames=sum(getattr(item, "duplicate_frames", 0) for item in summary_list),
        keepalives=sum(getattr(item, "keepalives", 0) for item in summary_list),
        path=Path("ALL_PCAPS"),
        total_packets=total_packets,
        vnc_packets=vnc_packets,
        total_bytes=total_bytes,
        client_packets=client_packets,
        server_packets=server_packets,
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        total_sessions=total_sessions,
        unique_clients=len(client_counts),
        unique_servers=len(server_counts),
        client_counts=client_counts,
        server_counts=server_counts,
        client_macs=client_macs,
        server_macs=server_macs,
        ip_to_macs={key: sorted(value) for key, value in ip_to_macs.items()},
        server_ports=server_ports,
        client_banners=client_banners,
        server_banners=server_banners,
        auth_types=auth_types,
        plaintext_strings=plaintext_strings,
        suspicious_plaintext=suspicious_plaintext,
        file_artifacts=file_artifacts,
        conversations=conversations,
        detections=detections,
        anomalies=anomalies,
        artifacts=artifacts,
        errors=errors,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration_seconds,
    )
