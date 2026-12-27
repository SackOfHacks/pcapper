from __future__ import annotations

import bisect
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Generator, Iterable

from .ot_ports import foreign_service_reply
from .utils import is_private_ip as _is_private_ip
from .utils import is_public_ip as _is_public_ip
from .utils import packet_length

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Padding, Raw
except ImportError:  # pragma: no cover - scapy optional at runtime
    TCP = UDP = IP = Raw = Ether = Padding = None

from .lite import UNSUPPORTED, LitePacket
from .pcap_cache import PassStats, PcapMeta, iter_packets
from .utils import extract_packet_endpoints, safe_float

DEFAULT_KEYWORDS = {
    "user",
    "username",
    "login",
    "pass",
    "password",
    "token",
    "apikey",
    "secret",
    "auth",
    "cmd",
    "command",
    "write",
    "read",
    "upload",
    "download",
    "file",
    "start",
    "stop",
    "set",
    "get",
    "exec",
}


@dataclass
class IndustrialArtifact:
    kind: str
    detail: str
    src: str
    dst: str
    ts: float


@dataclass
class IndustrialAnomaly:
    severity: str
    title: str
    description: str
    src: str
    dst: str
    ts: float
    # Optional ATT&CK-for-ICS technique id (e.g. "T0855") and supporting
    # evidence strings. Defaulted so existing positional constructors keep
    # working; analyzers populate them to enrich the IR/triage output.
    attack: str = ""
    evidence: list[str] = field(default_factory=list)


def public_exposure(protocol_name: str, endpoints: Iterable[object]) -> tuple[str, str, str] | None:
    """(severity, title, description) for an OT protocol seen with public
    endpoints, or None. Crossing from private to public addresses is HIGH
    (exposure or remote access); with every endpoint public the capture
    cannot tell an internet-exposed device from a network numbered in public
    space (utilities and labs own such blocks): MEDIUM, to check."""
    seen = {str(ip) for ip in endpoints if ip}
    public = sorted(ip for ip in seen if _is_public_ip(ip))
    if not public:
        return None
    shown = ", ".join(public[:5])
    if any(_is_private_ip(ip) for ip in seen):
        return ("HIGH", f"{protocol_name} Exposure to Public IP",
                f"{protocol_name} traffic observed with public endpoint(s): {shown}.")
    return ("MEDIUM", f"{protocol_name} on Public Addresses",
            f"Every {protocol_name} endpoint is a public address ({shown}): an internet-exposed device, "
            "or a network numbered in public space. Check whether these addresses are routed to the internet.")


def append_public_exposure_anomaly(
    analysis: "IndustrialAnalysis",
    protocol_name: str,
    *,
    max_anomalies: int = 200,
) -> None:
    """Flag an OT protocol observed talking to a public/Internet endpoint.

    Shared by the OT protocol analyzers (was a byte-identical ~12-line block
    copy-pasted across ~25 modules). Carries the ATT&CK-for-ICS technique and
    evidence so every OT protocol reports the exposure consistently.

    Mutates ``analysis`` in place. That is safe only because
    :func:`analyze_port_protocol` / :func:`analyze_ethertype_protocol` return
    a fresh object on every call (they are deliberately *not* memoized); the
    outer ``analyze_<protocol>`` function that owns the object is the one
    memoized, after all post-processing has run.
    """
    endpoints = set(analysis.src_ips) | set(analysis.dst_ips)
    public_endpoints = [ip for ip in endpoints if _is_public_ip(ip)]
    exposure = public_exposure(protocol_name, endpoints)
    if exposure is not None and len(analysis.anomalies) < max_anomalies:
        severity, title, description = exposure
        analysis.anomalies.append(
            IndustrialAnomaly(
                severity=severity,
                title=title,
                description=description,
                src="*",
                dst="*",
                ts=0.0,
                attack="T0883 Internet Accessible Device",
                evidence=[f"public endpoint(s): {', '.join(sorted(public_endpoints)[:8])}"],
            )
        )


@dataclass
class IndustrialCommandEvent:
    ts: float
    src: str
    dst: str
    command: str


@dataclass
class IndustrialAnalysis:
    path: Path
    duration: float = 0.0
    # When the capture's traffic starts and ends: -summarize spans them (a
    # duration alone could only be added up, as if the captures never overlapped).
    first_seen: float | None = None
    last_seen: float | None = None
    total_packets: int = 0
    protocol_packets: int = 0
    total_bytes: int = 0
    protocol_bytes: int = 0
    requests: int = 0
    responses: int = 0
    src_ips: Counter[str] = field(default_factory=Counter)
    dst_ips: Counter[str] = field(default_factory=Counter)
    client_ips: Counter[str] = field(default_factory=Counter)
    server_ips: Counter[str] = field(default_factory=Counter)
    sessions: Counter[str] = field(default_factory=Counter)
    ports: Counter[int] = field(default_factory=Counter)
    commands: Counter[str] = field(default_factory=Counter)
    service_endpoints: dict[str, Counter[str]] = field(default_factory=dict)
    packet_size_buckets: list["SizeBucket"] = field(default_factory=list)
    payload_size_buckets: list["SizeBucket"] = field(default_factory=list)
    command_events: list[IndustrialCommandEvent] = field(default_factory=list)
    artifacts: list[IndustrialArtifact] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SizeBucket:
    label: str
    count: int
    avg: float
    min: int
    max: int
    pct: float


def cleared_analysis(analysis: IndustrialAnalysis) -> IndustrialAnalysis:
    """A fresh result keeping only the capture-level facts of ``analysis``.

    Used when a protocol analyzer decides its match was low-confidence (a port
    collision, a few ambiguous packets) and must report "not present" without
    losing the total packet/byte counts, duration and any errors. Building a
    new object — rather than clearing every counter on the old one in place —
    keeps the result independent of anything else still holding the original.
    """
    return IndustrialAnalysis(
        path=analysis.path,
        duration=analysis.duration,
        first_seen=analysis.first_seen,
        last_seen=analysis.last_seen,
        total_packets=analysis.total_packets,
        total_bytes=analysis.total_bytes,
        errors=list(analysis.errors),
    )


CommandParser = Callable[[bytes], Iterable[str]]
ArtifactParser = Callable[[bytes], Iterable[tuple[str, str]]]
AnomalyDetector = Callable[
    [bytes, str, str, float, Iterable[str]], Iterable[IndustrialAnomaly]
]
SignatureMatcher = Callable[[bytes], bool]
PayloadReassembler = Callable[[object, "_Matched"], bytes]

# Ephemeral/dynamic source-port floor (Linux 32768+, Windows 49152+). A flow is
# treated as OT-protocol traffic only when the OT port is the server side: the
# destination, or the source paired with an ephemeral destination (a response).
# This prevents an ephemeral source port that merely equals an OT port number
# from misclassifying unrelated traffic as OT.
_PORT_SERVER_EPHEMERAL_MIN = 32768


def _format_ascii(payload: bytes, limit: int = 200) -> str:
    if not payload:
        return ""
    text = payload[:limit].decode("utf-8", errors="ignore")
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    return " ".join(cleaned.split())


def _keyword_artifacts(payload: bytes, keywords: set[str]) -> list[tuple[str, str]]:
    text = _format_ascii(payload)
    if not text:
        return []
    lowered = text.lower()
    hits = [kw for kw in keywords if kw in lowered]
    if not hits:
        return []
    detail = text[:160]
    return [("keyword", f"{', '.join(sorted(hits))}: {detail}")]


def _default_artifacts(payload: bytes) -> list[tuple[str, str]]:
    return _keyword_artifacts(payload, DEFAULT_KEYWORDS)


def default_artifacts(payload: bytes) -> list[tuple[str, str]]:
    return _default_artifacts(payload)


_SIZE_BUCKETS: tuple[tuple[int, int, str], ...] = (
    (0, 19, "0-19"),
    (20, 39, "20-39"),
    (40, 79, "40-79"),
    (80, 159, "80-159"),
    (160, 319, "160-319"),
    (320, 639, "320-639"),
    (640, 1279, "640-1279"),
    (1280, 2559, "1280-2559"),
    (2560, 5119, "2560-5119"),
    (5120, 65535, "5120+"),
)
_BUCKET_UPPERS = [high for _low, high, _label in _SIZE_BUCKETS]


def merge_size_buckets(all_buckets: list[list["SizeBucket"]]) -> list["SizeBucket"]:
    """Roll per-capture size histograms into one, weighting averages by count.

    Shared by the `-summarize` merges of the OT analyzers; the CIP merge used
    to leave both histograms empty in the rolled-up report.
    """
    by_label: dict[str, dict[str, float]] = {}
    for bucket_list in all_buckets:
        for bucket in bucket_list or []:
            entry = by_label.setdefault(
                bucket.label, {"count": 0.0, "sum": 0.0, "min": 0.0, "max": 0.0}
            )
            count = float(bucket.count)
            if count <= 0:
                continue
            if entry["count"] == 0:
                entry["min"] = float(bucket.min)
                entry["max"] = float(bucket.max)
            else:
                entry["min"] = min(entry["min"], float(bucket.min))
                entry["max"] = max(entry["max"], float(bucket.max))
            entry["count"] += count
            entry["sum"] += float(bucket.avg) * count

    total_count = sum(entry["count"] for entry in by_label.values())
    merged: list[SizeBucket] = []
    for _low, _high, label in _SIZE_BUCKETS:
        entry = by_label.get(label)
        if not entry or entry["count"] <= 0:
            merged.append(SizeBucket(label=label, count=0, avg=0.0, min=0, max=0, pct=0.0))
            continue
        count = int(entry["count"])
        merged.append(
            SizeBucket(
                label=label,
                count=count,
                avg=entry["sum"] / entry["count"],
                min=int(entry["min"]),
                max=int(entry["max"]),
                pct=(entry["count"] / total_count) * 100 if total_count else 0.0,
            )
        )
    return merged


def _bucketize(values: list[int]) -> list[SizeBucket]:
    """Histogram of sizes into the fixed bucket ranges, in one pass
    (was one list comprehension per bucket over the whole sample)."""
    if not values:
        return []
    count = [0] * len(_SIZE_BUCKETS)
    total_in = [0] * len(_SIZE_BUCKETS)
    min_in = [0] * len(_SIZE_BUCKETS)
    max_in = [0] * len(_SIZE_BUCKETS)
    for val in values:
        idx = bisect.bisect_left(_BUCKET_UPPERS, val)
        if idx >= len(_SIZE_BUCKETS):
            continue  # above 65535: outside every bucket, as before
        if count[idx] == 0 or val < min_in[idx]:
            min_in[idx] = val
        if val > max_in[idx]:
            max_in[idx] = val
        count[idx] += 1
        total_in[idx] += val
    total = len(values)
    return [
        SizeBucket(
            label=label,
            count=count[i],
            avg=(total_in[i] / count[i]) if count[i] else 0.0,
            min=min_in[i],
            max=max_in[i],
            pct=(count[i] / total) * 100 if total else 0.0,
        )
        for i, (_low, _high, label) in enumerate(_SIZE_BUCKETS)
    ]


def _default_anomalies(
    payload: bytes,
    src_ip: str,
    dst_ip: str,
    ts: float,
    commands: Iterable[str],
) -> list[IndustrialAnomaly]:
    anomalies: list[IndustrialAnomaly] = []
    lowered = _format_ascii(payload).lower()
    if any(
        token in lowered
        for token in ("password", "passwd", "token", "apikey", "secret")
    ):
        anomalies.append(
            IndustrialAnomaly(
                severity="MEDIUM",
                title="Possible credential material",
                description="Potential credential keywords observed in payload.",
                src=src_ip,
                dst=dst_ip,
                ts=ts,
            )
        )
    if any(
        cmd.lower().startswith("write") or "write" in cmd.lower() for cmd in commands
    ):
        anomalies.append(
            IndustrialAnomaly(
                severity="MEDIUM",
                title="Write/Control Operation",
                description="Write or control-related operation observed.",
                src=src_ip,
                dst=dst_ip,
                ts=ts,
            )
        )
    return anomalies


@dataclass(frozen=True)
class _Matched:
    """One packet the protocol claims: endpoints, ports, payload and role."""

    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    is_request: bool
    is_response: bool
    session_key: str


class TPKTTCPReassembler:
    def __init__(self, protocol_name: str) -> None:
        self.protocol_name = protocol_name
        self._streams: OrderedDict[
            tuple[str, str, int, int], tuple[int, bytes]
        ] = OrderedDict()
        self.errors: list[str] = []

    def __call__(self, packet: object, match: object) -> bytes:
        payload = bytes(getattr(match, "payload", b"") or b"")
        if TCP is None:
            return payload
        seq_flags = _tcp_seq_flags(packet)
        if seq_flags is None:
            return payload
        sequence, flags = seq_flags

        key = (
            str(getattr(match, "src", "?")),
            str(getattr(match, "dst", "?")),
            int(getattr(match, "sport", 0)),
            int(getattr(match, "dport", 0)),
        )
        previous = self._streams.pop(key, None)
        if flags & 0x02 and previous is not None:
            self._report_incomplete()
            previous = None

        if not payload:
            if previous is not None and flags & 0x05:
                self._report_incomplete()
            elif previous is not None:
                self._streams[key] = previous
            return b""

        original_length = len(payload)
        if previous is not None:
            expected, buffered = previous
            delta = (sequence - expected + (1 << 31)) % (1 << 32) - (1 << 31)
            if delta < 0:
                overlap = -delta
                if overlap >= len(payload):
                    self._streams[key] = previous
                    return b""
                payload = payload[overlap:]
            elif delta > 0:
                self._report_gap()
                buffered = b""
            payload = buffered + payload

        frames, remainder = self._complete_frames(payload)
        if remainder and not flags & 0x05:
            if len(self._streams) >= _MAX_TPKT_TCP_STREAMS:
                self._streams.popitem(last=False)
                self._report_limit()
            self._streams[key] = (
                (sequence + original_length + int(bool(flags & 0x02))) & 0xFFFFFFFF,
                remainder,
            )
        elif remainder:
            self._report_incomplete()
        return b"".join(frames)

    def _complete_frames(self, data: bytes) -> tuple[list[bytes], bytes]:
        # A cursor, not ``data = data[n:]``: that copied the rest once per
        # frame, a gigabyte for one 64 KB segment of two-byte headers.
        frames: list[bytes] = []
        pos = 0
        end = len(data)
        while pos < end:
            start = data.find(b"\x03\x00", pos)
            if start < 0:
                remainder = b"\x03" if data.endswith(b"\x03") else b""
                if end - pos > len(remainder):
                    self._report_framing()
                return frames, remainder
            if start > pos:
                self._report_framing()
                pos = start
            if end - pos < 4:
                return frames, data[pos:]
            frame_length = int.from_bytes(data[pos + 2 : pos + 4], "big")
            if frame_length < 7:
                self._report_framing()
                pos += 2
                continue
            if end - pos < frame_length:
                return frames, data[pos:]
            frames.append(data[pos : pos + frame_length])
            pos += frame_length
        return frames, b""

    def _report(self, message: str) -> None:
        if message not in self.errors:
            self.errors.append(message)

    def _report_framing(self) -> None:
        self._report(
            f"Malformed {self.protocol_name} TPKT framing; invalid bytes or length discarded."
        )

    def _report_gap(self) -> None:
        self._report(
            f"{self.protocol_name} TCP sequence gap discarded an incomplete TPKT frame."
        )

    def _report_incomplete(self) -> None:
        self._report(
            f"{self.protocol_name} TCP stream ended with an incomplete TPKT frame."
        )

    def _report_limit(self) -> None:
        self._report(
            f"{self.protocol_name} TCP stream limit reached; oldest partial stream discarded."
        )

    def finish(self) -> None:
        if self._streams:
            self._report_incomplete()
            self._streams.clear()


def _strip_padding(layer: object) -> bytes:
    """Bytes of a transport payload without scapy's trailing ``Padding``.

    Ethernet pads short frames to 60 bytes; scapy dissects the pad as a
    ``Padding`` layer *inside* the transport payload, so ``bytes(tcp.payload)``
    of a 12-byte Modbus request comes back as 12 protocol bytes plus zeros
    that the protocol parsers then read as data.
    """
    if not layer:
        return b""
    try:
        raw = bytes(layer)
    except Exception:
        return b""
    pad = layer.getlayer(Padding) if Padding is not None else None
    if pad is not None:
        try:
            raw = raw[: len(raw) - len(bytes(pad))]
        except Exception:
            pass
    return raw


def _packet_store(pkt: object) -> dict | None:
    """Where per-packet derived values live: a lite packet's cache, or the
    scapy packet's instance dict (packets are never modified once read)."""
    if type(pkt) is LitePacket:
        return pkt.cache()
    return getattr(pkt, "__dict__", None)


_MISSING = object()


def _scapy_transport_record(pkt: object) -> list | None:
    getlayer = pkt.getlayer  # type: ignore[attr-defined]
    transport = getlayer(TCP) if TCP is not None else None
    is_tcp = transport is not None
    if transport is None:
        transport = getlayer(UDP) if UDP is not None else None
    if transport is None:
        return None
    return [
        is_tcp,
        int(getattr(transport, "sport", 0) or 0),
        int(getattr(transport, "dport", 0) or 0),
        transport,
        None,  # payload, filled on first use
        None,  # endpoints, filled on first use
    ]


def _transport_record(pkt: object, cache: dict | None = None) -> list | None:
    """``[is_tcp, sport, dport, layer, payload, endpoints]`` of the first TCP
    (else UDP) layer, kept on the packet so the ~40 port analyzers of a
    --threats/--overview run classify each packet once. ``layer`` is the scapy
    transport layer, or None for a lite packet (its payload is exact, or None
    until :func:`_record_payload` asks scapy). ``cache`` is accepted for old
    callers and ignored.
    """
    store = _packet_store(pkt)
    if store is not None:
        record = store.get("_pcapper_tr", _MISSING)
        if record is not _MISSING:
            return record
    if type(pkt) is LitePacket:
        lite = pkt.lite_ports()
        if lite is UNSUPPORTED:
            record = _scapy_transport_record(pkt.materialize())
        elif lite is None:
            record = None
        else:
            record = [lite[0], lite[1], lite[2], None, None, None]
    else:
        record = _scapy_transport_record(pkt)
    if store is not None:
        store["_pcapper_tr"] = record
    return record


def _record_payload(pkt: object, record: list) -> bytes:
    payload = record[4]
    if payload is None:
        layer = record[3]
        if layer is None:  # lite packet: its own bytes, unless scapy dissects further
            payload = pkt.lite_payload()  # type: ignore[attr-defined]
            if payload is None:
                layer = pkt.materialize().getlayer(TCP if record[0] else UDP)  # type: ignore[attr-defined]
        if payload is None:
            payload = _strip_padding(layer.payload) if layer is not None else b""
        record[4] = payload
    return payload


def _record_endpoints(pkt: object, record: list) -> tuple[str, str]:
    endpoints = record[5]
    if endpoints is None:
        src, dst = extract_packet_endpoints(pkt)
        if not src or not dst:
            first = (pkt.materialize() if type(pkt) is LitePacket else pkt)[0]  # type: ignore[index, attr-defined]
            src = getattr(first, "src", None) or "?"
            dst = getattr(first, "dst", None) or "?"
        endpoints = record[5] = (src, dst)
    return endpoints


def _tcp_seq_flags(pkt: object) -> tuple[int, int] | None:
    """(sequence number, flags) of the first TCP layer, or None."""
    if type(pkt) is LitePacket:
        lite = pkt.lite_ports()
        if lite is not UNSUPPORTED:
            if lite is None or not lite[0]:
                return None
            return lite[3], lite[4]
        pkt = pkt.materialize()
    tcp = pkt.getlayer(TCP) if TCP is not None else None  # type: ignore[attr-defined]
    if tcp is None:
        return None
    return int(getattr(tcp, "seq", 0)), int(getattr(tcp, "flags", 0))


def _extract_transport(pkt: object) -> tuple[bool, str, str, int, int, bytes]:
    """``(has_transport, src, dst, sport, dport, payload)`` for a TCP/UDP packet.

    Kept for the analyzers with their own packet loop (cip, enip,
    ot_commands). Shares the per-packet transport record, padding stripped.
    """
    record = _transport_record(pkt)
    if record is None:
        return False, "?", "?", 0, 0, b""
    payload = _record_payload(pkt, record)
    src, dst = _record_endpoints(pkt, record)
    return True, src, dst, record[1], record[2], payload


def _match_ports(
    pkt: object,
    tcp_ports: set[int],
    udp_ports: set[int],
    signature_matcher: SignatureMatcher | None,
    cache: dict | None = None,
    require_signature: bool = False,
) -> _Matched | None:
    """Port/signature classification for TCP- and UDP-carried protocols."""
    record = _transport_record(pkt)
    if record is None:
        return None
    is_tcp, sport, dport = record[0], record[1], record[2]
    server_ports = tcp_ports if is_tcp else udp_ports

    # Classify by port only when the OT port is the *server* side: the
    # destination (client -> server) or the source with an ephemeral
    # destination (server -> client response). A bare "sport or dport in
    # ports" test misclassifies any flow whose ephemeral source port happens
    # to equal an OT port number. Signature matches are always honored.
    matches_port = (dport in server_ports and not foreign_service_reply(sport, server_ports)) or (
        sport in server_ports and dport >= _PORT_SERVER_EPHEMERAL_MIN
    )
    if not matches_port and signature_matcher is None:
        return None  # no payload work for the ~all packets that cannot match
    payload = _record_payload(pkt, record)
    matches_sig = bool(signature_matcher and payload and signature_matcher(payload))
    if not matches_port and not matches_sig:
        return None
    if require_signature and not matches_sig:
        return None  # a sub-protocol of a shared port (UMAS on Modbus/502)

    src, dst = _record_endpoints(pkt, record)
    return _Matched(
        src=src,
        dst=dst,
        sport=sport,
        dport=dport,
        payload=payload,
        is_request=dport in server_ports,
        is_response=sport in server_ports,
        session_key=f"{src}:{sport} -> {dst}:{dport}",
    )


def _port_prefilter(
    tcp_ports: set[int], udp_ports: set[int], signature_matcher: SignatureMatcher | None
) -> Callable[[object], bool]:
    """Records :func:`_match_ports` could claim, decided from the lite headers
    (anything the headers cannot settle is kept for the full check)."""

    def keep(record: object) -> bool:
        lite = record.lite_ports()  # type: ignore[attr-defined]
        if lite is UNSUPPORTED:
            return True
        if lite is None:
            return False
        sport, dport = lite[1], lite[2]
        server_ports = tcp_ports if lite[0] else udp_ports
        if (dport in server_ports and not foreign_service_reply(sport, server_ports)) or (
            sport in server_ports and dport >= _PORT_SERVER_EPHEMERAL_MIN
        ):
            return True
        if signature_matcher is None:
            return False
        # A signature can only match a non-empty payload (or one only scapy
        # can produce: payload_start -1).
        return lite[5] < 0 or lite[6] > lite[5]

    return keep


def _ethertype_prefilter(ethertype: int) -> Callable[[object], bool]:
    def keep(record: object) -> bool:
        return record.lite_ether(ethertype) is not None  # type: ignore[attr-defined]

    return keep


def _match_ethertype(pkt: object, ethertype: int) -> _Matched | None:
    """EtherType classification for L2 protocols (GOOSE, SV, PROFINET RT, …).
    Endpoints are MAC addresses; every frame counts as a request."""
    if type(pkt) is LitePacket:
        lite = pkt.lite_ether(ethertype)
        if lite is None:
            return None
        if lite is not UNSUPPORTED:
            src, dst, payload = lite
            return _Matched(
                src=src, dst=dst, sport=0, dport=0, payload=payload,
                is_request=True, is_response=False, session_key=f"{src} -> {dst}",
            )
        pkt = pkt.materialize()
    ether = pkt.getlayer(Ether) if Ether is not None else None  # type: ignore[attr-defined]
    if ether is None:
        return None
    src = getattr(ether, "src", None) or "?"
    dst = getattr(ether, "dst", None) or "?"
    inner_type = int(getattr(ether, "type", 0) or 0)
    payload_layer = getattr(ether, "payload", None)
    while inner_type in _VLAN_ETHERTYPES and payload_layer is not None:
        inner_type = int(getattr(payload_layer, "type", 0) or 0)
        payload_layer = getattr(payload_layer, "payload", None)
    if inner_type != ethertype:
        return None
    payload = _strip_padding(payload_layer) if payload_layer is not None else b""
    return _Matched(
        src=src, dst=dst, sport=0, dport=0, payload=payload,
        is_request=True, is_response=False, session_key=f"{src} -> {dst}",
    )


_ANOMALY_CAP = 200
_ARTIFACT_CAP = 200
_COMMAND_EVENT_CAP = 5000
_VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}
_MAX_TPKT_TCP_STREAMS = 256


class _PassEnd:
    """Sent to a pass's steps after the last packet, with the pass totals."""

    __slots__ = ("stats",)

    def __init__(self, stats: PassStats) -> None:
        self.stats = stats


def _industrial_steps(
    path: Path,
    protocol_name: str,
    *,
    classify: Callable[[object], "_Matched | None"],
    command_parser: CommandParser | None,
    artifact_parser: ArtifactParser | None,
    anomaly_detector: AnomalyDetector | None,
    enable_enrichment: bool,
    scanning_check: bool,
    payload_reassembler: PayloadReassembler | None = None,
) -> Generator[None, object, IndustrialAnalysis]:
    """One protocol's share of an industrial pass: a generator that is sent
    every packet the pass hands it, then a :class:`_PassEnd`, and returns the
    protocol's analysis (see :func:`_industrial_passes`)."""
    analysis = IndustrialAnalysis(path=path)
    # Collapse identical per-packet detector findings (same title/src/dst/detail)
    # to one — OT detectors that emit an anomaly per packet otherwise flood the
    # cap with thousands of identical entries (e.g. one "Control Object
    # Operation" per DNP3 packet) and bury the distinct findings.
    seen_anomalies: set[tuple[str, str, str, str]] = set()
    seen_artifacts: set[str] = set()
    start_time = None
    last_time = None
    payload_sizes: list[int] = []
    packet_sizes: list[int] = []
    session_last_ts: dict[str, float] = {}
    session_intervals: dict[str, list[float]] = defaultdict(list)
    session_endpoints: dict[str, tuple[str, str]] = {}
    src_requests: Counter[str] = Counter()
    src_responses: Counter[str] = Counter()
    src_dst_bytes: dict[str, Counter[str]] = defaultdict(Counter)
    detector = anomaly_detector or _default_anomalies
    skipped = 0
    first_error: str | None = None

    while True:
        pkt = yield
        if type(pkt) is _PassEnd:
            stats = pkt.stats
            break
        analysis.total_packets += 1
        pkt_len = packet_length(pkt)
        analysis.total_bytes += pkt_len
        ts = safe_float(getattr(pkt, "time", 0))
        if start_time is None:
            start_time = ts
        last_time = ts

        try:
            match = classify(pkt)
            if match is None:
                continue

            analysis.protocol_packets += 1
            analysis.protocol_bytes += pkt_len
            analysis.src_ips[match.src] += 1
            analysis.dst_ips[match.dst] += 1
            analysis.sessions[match.session_key] += 1
            if match.sport:
                analysis.ports[match.sport] += 1
            if match.dport:
                analysis.ports[match.dport] += 1
            payload = match.payload
            parser_payload = (
                payload_reassembler(pkt, match)
                if payload_reassembler is not None
                else payload
            )

            if enable_enrichment:
                payload_sizes.append(len(payload))
                packet_sizes.append(pkt_len)
                key = match.session_key
                session_endpoints.setdefault(key, (match.src, match.dst))
                if key in session_last_ts and ts is not None:
                    interval = ts - session_last_ts[key]
                    if interval >= 0:
                        session_intervals[key].append(interval)
                if ts is not None:
                    session_last_ts[key] = ts
                if match.is_request and not match.is_response:
                    analysis.requests += 1
                    analysis.client_ips[match.src] += 1
                    analysis.server_ips[match.dst] += 1
                    src_requests[match.src] += 1
                elif match.is_response and not match.is_request:
                    analysis.responses += 1
                    analysis.client_ips[match.dst] += 1
                    analysis.server_ips[match.src] += 1
                    src_responses[match.src] += 1
                if payload:
                    src_dst_bytes[match.src][match.dst] += len(payload)

            commands = list(command_parser(parser_payload)) if command_parser else []
            if commands:
                analysis.commands.update(commands)
                # Attribute command endpoints to the request (client -> server)
                # direction only, so a service isn't listed as both "A -> B" and
                # "B -> A" for one request/response exchange.
                if enable_enrichment and (match.is_request or not match.is_response):
                    for cmd in commands:
                        endpoints = analysis.service_endpoints.setdefault(str(cmd), Counter())
                        endpoints[f"{match.src} -> {match.dst}"] += 1
                if ts is not None and len(analysis.command_events) < _COMMAND_EVENT_CAP:
                    for cmd in commands:
                        analysis.command_events.append(
                            IndustrialCommandEvent(ts=ts, src=match.src, dst=match.dst, command=str(cmd))
                        )

            artifacts = (
                _default_artifacts(parser_payload)
                if artifact_parser is None
                else list(artifact_parser(parser_payload))
            )
            for kind, detail in artifacts:
                key = f"{kind}:{detail}"
                if key in seen_artifacts:
                    continue
                seen_artifacts.add(key)
                if len(analysis.artifacts) < _ARTIFACT_CAP:
                    analysis.artifacts.append(
                        IndustrialArtifact(kind=kind, detail=detail, src=match.src, dst=match.dst, ts=ts)
                    )

            for anomaly in detector(
                parser_payload, match.src, match.dst, ts, commands
            ):
                akey = (
                    str(getattr(anomaly, "title", "")),
                    str(getattr(anomaly, "src", "")),
                    str(getattr(anomaly, "dst", "")),
                    str(getattr(anomaly, "description", "")),
                )
                if akey in seen_anomalies:
                    continue
                seen_anomalies.add(akey)
                if len(analysis.anomalies) < _ANOMALY_CAP:
                    analysis.anomalies.append(anomaly)
        except Exception as exc:  # noqa: BLE001 — one bad packet must not end the pass
            skipped += 1
            if first_error is None:
                first_error = f"{type(exc).__name__}: {exc}"

    if stats.active:
        analysis.total_packets = stats.packets
        analysis.total_bytes = stats.bytes
        if stats.first is not None:
            start_time = safe_float(getattr(stats.first, "time", 0))
            last_time = safe_float(getattr(stats.last, "time", 0))
    if skipped:
        analysis.errors.append(
            f"{skipped} packet(s) skipped by the {protocol_name} parser "
            f"(first error: {first_error}); counts are lower bounds."
        )
    if start_time is not None and last_time is not None:
        analysis.duration = last_time - start_time
        analysis.first_seen, analysis.last_seen = start_time, last_time

    if enable_enrichment:
        analysis.packet_size_buckets = _bucketize(packet_sizes)
        analysis.payload_size_buckets = _bucketize(payload_sizes)

        if scanning_check:
            for src, dsts in src_dst_bytes.items():
                unique_dsts = len(dsts)
                req_count = src_requests.get(src, 0)
                resp_count = src_responses.get(src, 0)
                if unique_dsts >= 20 and req_count > resp_count * 2 and len(analysis.anomalies) < _ANOMALY_CAP:
                    sample_dsts = ", ".join(
                        str(d) for d, _b in sorted(dsts.items(), key=lambda kv: kv[1], reverse=True)[:6]
                    )
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="MEDIUM",
                            title=f"{protocol_name} Scanning/Probing",
                            description=f"Source contacted {unique_dsts} endpoints with low response rate.",
                            src=src, dst="*", ts=0.0,
                            attack="T0846 Remote System Discovery",
                            evidence=[
                                f"{unique_dsts} unique destinations",
                                f"requests={req_count} responses={resp_count}",
                                f"top dst: {sample_dsts}",
                            ],
                        )
                    )

        for session_key, intervals in session_intervals.items():
            if len(intervals) < 6:
                continue
            avg = sum(intervals) / len(intervals)
            if avg <= 0:
                continue
            variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
            cv = (variance**0.5) / avg
            if cv <= 0.2 and 1.0 <= avg <= 300.0:
                # Endpoints come from the session record, not from re-parsing
                # the "src:port -> dst:port" key, which cut IPv6 addresses at
                # their first colon.
                src_ip, dst_ip = session_endpoints.get(session_key, ("?", "?"))
                # Low-jitter regular intervals are normal SCADA polling; only an
                # EXTERNAL destination makes periodic OT traffic a beacon/C2 lead.
                if not _is_public_ip(dst_ip):
                    continue
                if len(analysis.anomalies) < _ANOMALY_CAP:
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="LOW",
                            title=f"Possible {protocol_name} Beaconing",
                            description=f"Regular interval traffic (~{avg:.2f}s) observed.",
                            src=src_ip, dst=dst_ip, ts=0.0,
                            attack="T0869 Standard Application Layer Protocol",
                            evidence=[
                                f"mean interval ~{avg:.2f}s (CV={cv:.2f}, n={len(intervals)})",
                                f"external destination {dst_ip}",
                            ],
                        )
                    )

        for src, dsts in src_dst_bytes.items():
            for dst, byte_count in dsts.items():
                if byte_count >= 5_000_000 and _is_public_ip(dst) and len(analysis.anomalies) < _ANOMALY_CAP:
                    analysis.anomalies.append(
                        IndustrialAnomaly(
                            severity="MEDIUM",
                            title=f"Possible {protocol_name} Data Exfiltration",
                            description=f"{byte_count} bytes sent to public IP.",
                            src=src, dst=dst, ts=0.0,
                            attack="T0883 Internet Accessible Device",
                            evidence=[f"{byte_count:,} bytes to public IP {dst}"],
                        )
                    )

    return analysis




def _industrial_passes(
    path: Path,
    specs: list[dict],
    *,
    show_status: bool,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> list[IndustrialAnalysis]:
    """The packet pass behind every port- and EtherType-based OT analyzer,
    for one or several protocols over one read of the capture.

    ``classify`` decides whether a packet belongs to the protocol and returns
    its endpoints/payload/role; everything after that — counters, command and
    artifact extraction, per-packet anomaly detection with de-duplication,
    size buckets, cadence (beaconing) and exfiltration checks — is shared.
    Was two ~250-line copies that had already drifted apart.

    A packet that raises inside a protocol parser is counted and skipped;
    the pass no longer aborts at the first malformed packet and reports the
    number skipped, so a partial result is visible as partial.

    Read from disk, the pass gets lightweight records (no scapy dissection
    unless a parser needs it) and ``prefilter`` drops the ones ``classify``
    could never claim before any work is done; the capture totals and time
    span then come from :class:`PassStats`, which saw every record.

    Each spec (the keyword arguments of :func:`_industrial_steps` plus its
    ``prefilter``) gets exactly the packets a pass of its own would get, in
    capture order: read from disk, the records its prefilter keeps; from
    memory, every packet. Its analysis is therefore the one a pass of its
    own returns, totals included.
    """
    steps = []
    filters = []
    for spec in specs:
        spec = dict(spec)
        filters.append(spec.pop("prefilter", None))
        gen = _industrial_steps(path, **spec)
        next(gen)
        steps.append(gen)
    if len(filters) == 1:
        combined = filters[0]
    elif all(f is not None for f in filters):
        def combined(record: object, _filters: tuple = tuple(filters)) -> bool:
            for keep in _filters:
                if keep(record):
                    return True
            return False
    else:
        combined = None
    stats = PassStats()
    single = len(steps) == 1
    for pkt in iter_packets(
        path,
        packets=packets,
        meta=meta,
        show_status=show_status,
        lite=True,
        prefilter=combined,
        stats=stats,
    ):
        if single or not stats.active or type(pkt) is not LitePacket:
            for gen in steps:
                gen.send(pkt)
        else:  # records the union kept: each pass takes the ones it keeps
            for gen, keep in zip(steps, filters):
                if keep is None or keep(pkt):
                    gen.send(pkt)
    results: list[IndustrialAnalysis] = []
    for gen in steps:
        try:
            gen.send(_PassEnd(stats))
        except StopIteration as stop:
            results.append(stop.value)
        else:  # pragma: no cover - the steps always return after _PassEnd
            raise RuntimeError("industrial pass did not finish")
    return results


def analyze_port_protocol(
    path: Path,
    protocol_name: str,
    tcp_ports: set[int] | None = None,
    udp_ports: set[int] | None = None,
    signature_matcher: SignatureMatcher | None = None,
    command_parser: CommandParser | None = None,
    artifact_parser: ArtifactParser | None = None,
    anomaly_detector: AnomalyDetector | None = None,
    enable_enrichment: bool = False,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    payload_reassembler: PayloadReassembler | None = None,
    port_key: str | None = None,
    signature_required: bool = False,
) -> IndustrialAnalysis:
    """Analyse a TCP/UDP-carried OT protocol. Returns a fresh object every
    call (not memoized) so callers may post-process it in place.

    ``port_key`` names the analyzer step (``"s7"``, ``"fins"`` ...) so ports
    registered with ``--decode-as`` (or by payload-structure auto-detection)
    are matched as server ports exactly like the protocol's registered ones.
    """
    spec = port_protocol_spec(
        path,
        protocol_name,
        tcp_ports=tcp_ports,
        udp_ports=udp_ports,
        signature_matcher=signature_matcher,
        command_parser=command_parser,
        artifact_parser=artifact_parser,
        anomaly_detector=anomaly_detector,
        enable_enrichment=enable_enrichment,
        payload_reassembler=payload_reassembler,
        port_key=port_key,
        signature_required=signature_required,
    )
    return analyze_protocols_together(path, [spec], show_status=show_status, packets=packets, meta=meta)[0]


def port_protocol_spec(
    path: Path,
    protocol_name: str,
    *,
    tcp_ports: set[int] | None = None,
    udp_ports: set[int] | None = None,
    signature_matcher: SignatureMatcher | None = None,
    command_parser: CommandParser | None = None,
    artifact_parser: ArtifactParser | None = None,
    anomaly_detector: AnomalyDetector | None = None,
    enable_enrichment: bool = False,
    payload_reassembler: PayloadReassembler | None = None,
    port_key: str | None = None,
    signature_required: bool = False,
) -> dict:
    """What :func:`analyze_port_protocol` analyses, for
    :func:`analyze_protocols_together`. ``signature_required`` claims a packet
    on a registered port only when its payload also matches the signature
    (a protocol sharing another's port, as UMAS shares Modbus/TCP 502)."""
    if TCP is None and UDP is None:
        return {"unavailable": "Scapy unavailable (TCP/UDP missing)"}
    from .port_overrides import extra_ports

    tcp_set = set(tcp_ports or ()) | extra_ports(port_key, "tcp", path)
    udp_set = set(udp_ports or ()) | extra_ports(port_key, "udp", path)
    return {
        "protocol_name": protocol_name,
        "classify": lambda pkt: _match_ports(pkt, tcp_set, udp_set, signature_matcher,
                                             require_signature=signature_required),
        "prefilter": _port_prefilter(tcp_set, udp_set, signature_matcher),
        "command_parser": command_parser,
        "artifact_parser": artifact_parser,
        "anomaly_detector": anomaly_detector,
        "enable_enrichment": enable_enrichment,
        "scanning_check": True,
        "payload_reassembler": payload_reassembler,
    }


def analyze_ethertype_protocol(
    path: Path,
    protocol_name: str,
    ethertype: int,
    command_parser: CommandParser | None = None,
    artifact_parser: ArtifactParser | None = None,
    anomaly_detector: AnomalyDetector | None = None,
    enable_enrichment: bool = False,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> IndustrialAnalysis:
    """Analyse an EtherType-carried (L2) OT protocol. Returns a fresh object
    every call (not memoized) so callers may post-process it in place."""
    spec = ethertype_protocol_spec(
        path,
        protocol_name,
        ethertype,
        command_parser=command_parser,
        artifact_parser=artifact_parser,
        anomaly_detector=anomaly_detector,
        enable_enrichment=enable_enrichment,
    )
    return analyze_protocols_together(path, [spec], show_status=show_status, packets=packets, meta=meta)[0]


def ethertype_protocol_spec(
    path: Path,
    protocol_name: str,
    ethertype: int,
    *,
    command_parser: CommandParser | None = None,
    artifact_parser: ArtifactParser | None = None,
    anomaly_detector: AnomalyDetector | None = None,
    enable_enrichment: bool = False,
) -> dict:
    """What :func:`analyze_ethertype_protocol` analyses, for
    :func:`analyze_protocols_together`."""
    if Ether is None:
        return {"unavailable": "Scapy unavailable (Ether missing)"}
    return {
        "protocol_name": protocol_name,
        "classify": lambda pkt: _match_ethertype(pkt, ethertype),
        "prefilter": _ethertype_prefilter(ethertype),
        "command_parser": command_parser,
        "artifact_parser": artifact_parser,
        "anomaly_detector": anomaly_detector,
        "enable_enrichment": enable_enrichment,
        "scanning_check": False,
    }


def analyze_protocols_together(
    path: Path,
    specs: list[dict],
    *,
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
) -> list[IndustrialAnalysis]:
    """The analyses ``specs`` (from :func:`port_protocol_spec` and
    :func:`ethertype_protocol_spec`) describe, from one read of the capture:
    each is the analysis its own analyze_port_protocol/analyze_ethertype_protocol
    call returns (fresh objects, not memoized)."""
    results: list[IndustrialAnalysis | None] = [None] * len(specs)
    runnable = []
    for index, spec in enumerate(specs):
        if "unavailable" in spec:
            results[index] = IndustrialAnalysis(path=path, errors=[spec["unavailable"]])
        else:
            runnable.append(index)
    if runnable:
        done = _industrial_passes(
            path, [specs[i] for i in runnable], show_status=show_status, packets=packets, meta=meta
        )
        for index, analysis in zip(runnable, done):
            results[index] = analysis
    return results  # type: ignore[return-value]
