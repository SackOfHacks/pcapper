from __future__ import annotations

import bisect
import re
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Generator, Iterable

from .ot_ports import on_server_port
from .transport import sender_serves
from .tunnels import innermost_frame, payload_of_type
from .process_values import ProcessValue, ValueWrite
from .utils import cut_short, innermost, is_private_ip as _is_private_ip, plural, read_ber_length, some, transport_of
from .utils import is_outside, is_public_ip as _is_public_ip, is_stand_in as _is_stand_in, is_unicast_host_ip
from .utils import packet_length

try:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import Ether
    from scapy.packet import Padding, Raw
except ImportError:  # pragma: no cover - scapy optional at runtime
    TCP = UDP = IP = Raw = Ether = Padding = None

from .lite import UNSUPPORTED, LitePacket, bytes_of
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .utils import extract_packet_endpoints, tcp_ack_of, time_of

if TYPE_CHECKING:
    from .ot_acts import OtAction, OtOperation, OtReader, Talk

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
    # Optional ATT&CK-for-ICS technique id (e.g. "T1692.001") and supporting
    # evidence strings. Defaulted so existing positional constructors keep
    # working; analyzers populate them to enrich the IR/triage output.
    attack: str = ""
    evidence: list[str] = field(default_factory=list)
    told_by: str = ""  # the report that raises the finding, where another one repeats it
    # Every host at an end that has several, the busiest first; src and dst
    # are empty then.
    top_sources: list[tuple[str, int]] = field(default_factory=list)
    top_destinations: list[tuple[str, int]] = field(default_factory=list)


def exposure_anomaly(protocol: str, flows: Iterable[tuple[str, str, int, float | None]]) -> IndustrialAnomaly | None:
    """The finding for an OT protocol that is spoken with public addresses,
    from (client, server, packets, first time) rows. Between a private and a public
    address it is HIGH, exposure or remote access. With both ends public the
    capture cannot tell a device on the internet from a network numbered in
    public space, as utilities and labs do: MEDIUM, to check. Hosts of one
    network whose addresses are those for documentation are nothing to check."""
    crossing: list[tuple[str, str, int, float | None]] = []
    outside: list[tuple[str, str, int, float | None]] = []
    for flow in flows:
        public = [_is_public_ip(address) for address in flow[:2]]
        if all(public):
            if not _is_stand_in(flow[1]) or is_outside(flow[0], flow[1]):
                outside.append(flow)
        elif any(public) and _is_private_ip(flow[0 if public[1] else 1]):
            crossing.append(flow)
    clients: Counter[str] = Counter()
    servers: Counter[str] = Counter()
    for client, server, count, _first in crossing or outside:
        clients[client] += count
        servers[server] += count
    if not clients:
        return None
    first = min((ts for *_ends, ts in crossing or outside if ts is not None), default=0.0)
    found = IndustrialAnomaly("MEDIUM", f"{protocol} on public addresses",
                              "devices on the internet, or a network numbered in public space: check whether the addresses are routed",
                              next(iter(clients)) if len(clients) == 1 else "", next(iter(servers)) if len(servers) == 1 else "", first,
                              attack="T0883", top_sources=clients.most_common(), top_destinations=servers.most_common())
    if crossing:
        public_hosts = [address for address in dict.fromkeys([*clients, *servers]) if _is_public_ip(address)]
        found.severity, found.title = "HIGH", f"{protocol} exposure to a public IP"
        found.description = f"{plural(len(public_hosts), 'public address')}: {some(public_hosts)}"
    return found


def unusual_port_anomalies(
    protocol: str, step: str | tuple[str, ...], path: Path, flows: Iterable["IndustrialFlow"], home: frozenset[tuple[str, int]]
) -> list[IndustrialAnomaly]:
    """The protocol proven on a port it does not normally use: a port forwarded
    to a device, a gateway, a honeypot, or commands kept from a monitor that
    goes by ports. ``home`` holds its usual (transport, port) pairs; a port the
    user declared with --decode-as is no surprise either."""
    from .port_overrides import overrides

    steps = (step,) if isinstance(step, str) else step
    origins = {(o.transport.upper(), o.port): o.origin for o in overrides(path) if o.step in steps}
    found: dict[tuple[str, int], tuple[Counter[str], Counter[str], list[float]]] = {}
    for flow in flows:
        place = (flow.transport, flow.port)
        if home and flow.transport and place not in home and origins.get(place) != "user":
            clients, devices, times = found.setdefault(place, (Counter(), Counter(), []))
            clients[flow.client] += flow.packets
            devices[flow.server] += flow.packets
            times.append(flow.first_seen or 0.0)
    rows = []
    for (transport, port), (clients, devices, times) in found.items():
        basis = origins.get((transport, port), "").removeprefix("auto: ")
        rows.append(IndustrialAnomaly(
            "MEDIUM", f"{protocol} on an unusual port", f"{transport} port {port}: {basis or 'proven by its messages'}",
            next(iter(clients)) if len(clients) == 1 else "", next(iter(devices)) if len(devices) == 1 else "", min(times), attack="T1571",
            top_sources=clients.most_common() if len(clients) > 1 else [], top_destinations=devices.most_common() if len(devices) > 1 else []))
    return rows


@dataclass
class IndustrialCommandEvent:
    ts: float
    src: str
    dst: str
    command: str


@dataclass
class IndustrialFlow:
    """What a client and a device exchanged on one of the device's ports."""

    client: str
    server: str
    port: int  # the device's; 0 below IP
    transport: str  # "TCP", "UDP"; empty below IP
    packets: int = 0
    bytes: int = 0
    first_seen: float | None = None
    last_seen: float | None = None


@dataclass
class IndustrialAnalysis:
    path: Path
    protocol: str = ""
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
    flows: list[IndustrialFlow] = field(default_factory=list)
    packet_size_buckets: list["SizeBucket"] = field(default_factory=list)
    payload_size_buckets: list["SizeBucket"] = field(default_factory=list)
    command_events: list[IndustrialCommandEvent] = field(default_factory=list)
    artifacts: list[IndustrialArtifact] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    # From the protocols whose answers are read, too (:class:`.ot_acts.OtReader`).
    operations: list["OtOperation"] = field(default_factory=list)
    actions: list["OtAction"] = field(default_factory=list)
    # What was written to or switched, "10.0.0.5 station 3 point 7", by how often.
    targets: Counter[str] = field(default_factory=Counter)
    values: list[ProcessValue] = field(default_factory=list)  # of the process: those written or moved
    value_writes: list[ValueWrite] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class SizeBucket:
    label: str
    count: int
    avg: float
    min: int
    max: int
    pct: float


def absorb(target: IndustrialAnalysis, other: IndustrialAnalysis) -> None:
    """Add another layer of the same protocol, read in the same pass (PROFINET's
    cyclic frames and its RPC), to ``target``."""
    for name in ("protocol_packets", "protocol_bytes", "requests", "responses"):
        setattr(target, name, getattr(target, name) + getattr(other, name))
    for name in ("src_ips", "dst_ips", "client_ips", "server_ips", "sessions", "ports", "commands", "targets"):
        getattr(target, name).update(getattr(other, name))
    for command, endpoints in other.service_endpoints.items():
        target.service_endpoints.setdefault(command, Counter()).update(endpoints)
    for name in ("flows", "command_events", "artifacts", "anomalies", "operations", "actions", "values", "value_writes", "errors"):
        getattr(target, name).extend(getattr(other, name))
    for name in ("packet_size_buckets", "payload_size_buckets"):
        setattr(target, name, merge_size_buckets([getattr(target, name), getattr(other, name)]))


CommandParser = Callable[[bytes], Iterable[str]]
SignatureMatcher = Callable[[bytes], bool]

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


@dataclass
class _Matched:
    """One packet the protocol claims: endpoints, ports, payload and role,
    and its number in the capture."""

    src: str
    dst: str
    sport: int
    dport: int
    payload: bytes
    is_request: bool
    is_response: bool
    session_key: str
    transport: str = ""
    number: int = 0


_S7_ROSCTR = frozenset({1, 2, 3, 7})  # Job, Ack, Ack_Data, Userdata
_S7PLUS_VERSIONS = frozenset({1, 2, 3, 0xFE})
_SESSION_SPDUS = frozenset({0x09, 0x0A, 0x0C, 0x0D, 0x0E, 0x19})  # FINISH DISCONNECT REFUSE CONNECT ACCEPT ABORT
_MMS_PDUS = range(0xA0, 0xAE)
# Names of objects that only ICCP (TASE.2) has, and names after IEC 61850-8-1:
# "XCBR1$CO$Pos$Oper", with what kind of data it is behind the first "$".
_ICCP_NAMES = re.compile(
    rb"Bilateral_Table_ID|Supported_Features|TASE\.?2_Version|Next_DSTransfer_Set|Transfer_Set_Name|DSConditions_Detected|"
    rb"Event_Code_Detected|Transfer_Set_Time_Stamp|Transfer_Report_N?ACK|Info_Mess_Header|IM_Transfer_Set")
_IEC61850_NAMES = re.compile(rb"\w\$(?:ST|MX|SP|SV|CF|DC|SG|SE|SR|OR|BL|EX|CO|US|MS|RP|BR|LG|GO)(?!\w)")


def _opens_osi_message(data: bytes, size: int) -> bool:
    """Whether a COTP data unit of ``size`` bytes, of which ``data`` is the
    captured start, opens with an ISO 8327 session message or a bare MMS PDU:
    a known first byte followed by a length that fits."""
    if data[:4] == b"\x01\x00\x01\x00":  # GIVE TOKENS, DATA TRANSFER
        return True
    if data[0] in _SESSION_SPDUS:
        return data[1] == 0xFF or abs(data[1] + 2 - size) <= 2
    if data[0] in _MMS_PDUS:
        length, start = read_ber_length(data, 1)
        return start + length == size
    return False


def tpkt_carries(payload: bytes) -> str:
    """What the COTP data units in some TCP payload carry: ``"S7"`` (S7comm or
    S7comm-plus), ``"ICCP"`` or ``"MMS"`` by the names in it, ``"OSI"`` when
    it is a user of the ISO session layer that could be either, or ``""`` when
    nothing in it says."""
    pos = 0
    while payload[pos : pos + 2] == b"\x03\x00" and len(payload) >= pos + 7:
        length = int.from_bytes(payload[pos + 2 : pos + 4], "big")
        if length < 7:
            break
        start = pos + 5 + payload[pos + 4]
        data = payload[start : pos + length]
        if payload[pos + 5] & 0xF0 == 0xF0 and len(data) >= 2:
            if (data[0] == 0x32 and data[1] in _S7_ROSCTR) or (data[0] == 0x72 and data[1] in _S7PLUS_VERSIONS):
                return "S7"
            if _opens_osi_message(data, pos + length - start):
                return "ICCP" if _ICCP_NAMES.search(payload) else "MMS" if _IEC61850_NAMES.search(payload) else "OSI"
        pos += length
    return ""


class _ConnectionGate:
    """Lets through the packets of a shared port's connections that carry one
    protocol. S7, MMS and ICCP all use tcp/102, so the port alone made one
    connection count as S7 and as MMS, and S7 bytes read as MMS services.

    The first payload that says what a connection carries decides it. Until
    then its packets wait, so the handshake before it counts as well and the
    capture is still read once. A connection that never says is S7's, and one
    of the ISO session layer without a telling name is MMS's."""

    _MAX_WAITING = 64  # packets of one connection
    _MAX_CONNECTIONS = 1024
    _TAKES = {"S7": ("S7", ""), "MMS": ("MMS", "OSI"), "ICCP": ("ICCP",)}

    def __init__(self, protocol: str) -> None:
        self.takes = self._TAKES[protocol]
        self.open = ("",) if protocol == "S7" else ("", "OSI")  # what leaves it undecided
        self.carries: dict[frozenset, str] = {}
        self.waiting: OrderedDict[frozenset, list[tuple[object, _Matched]]] = OrderedDict()
        self.hints: dict[frozenset, str] = {}

    def admit(self, pkt: object, match: _Matched) -> list[tuple[object, _Matched]]:
        """The packets that can be analysed now that ``pkt`` was seen."""
        ends = frozenset(((match.src, match.sport), (match.dst, match.dport)))
        kind = self.carries.get(ends)
        if kind is not None:
            return [(pkt, match)] if kind in self.takes else []
        if not match.payload:
            return []
        queue = self.waiting.setdefault(ends, [])
        queue.append((pkt, match))
        kind = tpkt_carries(b"".join(m.payload for _, m in queue if (m.src, m.sport) == (match.src, match.sport)))
        if kind:
            self.hints[ends] = kind
        if kind not in self.open or len(queue) >= self._MAX_WAITING:
            return self._decide(ends)
        if len(self.waiting) > self._MAX_CONNECTIONS:
            return self._decide(next(iter(self.waiting)))
        return []

    def _decide(self, ends: frozenset) -> list[tuple[object, _Matched]]:
        kind = self.carries[ends] = self.hints.pop(ends, "")
        queue = self.waiting.pop(ends)
        return queue if kind in self.takes else []

    def finish(self) -> list[tuple[object, _Matched]]:
        """The packets of the connections that never said what they carry."""
        return [item for ends in list(self.waiting) for item in self._decide(ends)]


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
    transport = innermost(pkt).transport
    if transport is None:
        return None
    return [
        type(transport) is TCP,
        int(getattr(transport, "sport", 0) or 0),
        int(getattr(transport, "dport", 0) or 0),
        transport,
        None,  # payload, filled on first use
        None,  # endpoints, filled on first use
    ]


def _transport_record(pkt: object, cache: dict | None = None) -> list | None:
    """``[is_tcp, sport, dport, layer, payload, endpoints]`` of the TCP or UDP
    layer that counts (:func:`.utils.innermost`), kept on the packet so the ~40 port analyzers of a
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
        if layer is None:  # lite packet: its own bytes
            whole = pkt.wire_payload()  # type: ignore[attr-defined]
            if whole is not None:
                payload = whole[0]
            else:
                layer = innermost(pkt.materialize()).transport  # type: ignore[attr-defined]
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
    """(sequence number, flags) of the TCP layer that counts, or None."""
    if type(pkt) is LitePacket:
        lite = pkt.lite_ports()
        if lite is not UNSUPPORTED:
            if lite is None or not lite[0]:
                return None
            return lite[3], lite[4]
        pkt = pkt.materialize()
    tcp = innermost(pkt).transport
    if type(tcp) is not TCP:
        return None
    return int(getattr(tcp, "seq", 0)), int(getattr(tcp, "flags", 0))


def _match_ports(
    pkt: object,
    tcp_ports: set[int],
    udp_ports: set[int],
    signature_matcher: SignatureMatcher | None,
) -> _Matched | None:
    """Port/signature classification for TCP- and UDP-carried protocols. One
    that has its ports on UDP alone is not looked for in TCP."""
    record = _transport_record(pkt)
    if record is None:
        return None
    is_tcp, sport, dport = record[0], record[1], record[2]
    server_ports = tcp_ports if is_tcp else udp_ports

    # Classify by port only when the OT port is the *server* side: the
    # destination (client -> server) or the source with a client-port
    # destination (server -> client response). A bare "sport or dport in
    # ports" test misclassifies any flow whose ephemeral source port happens
    # to equal an OT port number. Signature matches are always honored.
    matches_port = on_server_port(sport, dport, server_ports)
    if not matches_port and (signature_matcher is None or not server_ports and (tcp_ports or udp_ports)):
        return None  # no payload work for the ~all packets that cannot match
    payload = _record_payload(pkt, record)
    matches_sig = bool(signature_matcher and payload and signature_matcher(payload))
    if not matches_port and not matches_sig:
        return None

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
        transport="TCP" if is_tcp else "UDP",
    )


def _port_prefilter(
    tcp_ports: set[int], udp_ports: set[int], signature_matcher: SignatureMatcher | None
) -> Callable[[object], bool]:
    """Records :func:`_match_ports` could claim, decided from the lite headers
    (anything the headers cannot settle is kept for the full check)."""

    def keep(record: object) -> bool:
        lite = record.headers()[2]  # type: ignore[attr-defined]
        if lite is UNSUPPORTED:
            return True
        if lite is None:
            return False
        sport, dport = lite[1], lite[2]
        server_ports = tcp_ports if lite[0] else udp_ports
        if (dport in server_ports or sport in server_ports) and on_server_port(sport, dport, server_ports):
            return True
        if signature_matcher is None or not server_ports and (tcp_ports or udp_ports):
            return False
        # A signature can only match a non-empty payload (or one only scapy
        # can produce: payload_start -1).
        return lite[5] < 0 or lite[6] > lite[5]

    return keep


def _ethertype_prefilter(ethertype: int) -> Callable[[object], bool]:
    def keep(record: object) -> bool:
        return record.lite_ether(ethertype) is not None  # type: ignore[attr-defined]

    return keep


def is_group_mac(address: str) -> bool:
    """A multicast or broadcast address of Ethernet."""
    return address[1:2] in tuple("13579bdfBDF") and address[2:3] == ":"


def _match_ethertype(pkt: object, ethertype: int) -> _Matched | None:
    """EtherType classification for L2 protocols (GOOSE, SV, PROFINET RT, …).
    Endpoints are MAC addresses, and who asks is for the reader to say, else
    the one who spoke first."""
    if type(pkt) is LitePacket:
        lite = pkt.lite_ether(ethertype)
        if lite is None:
            return None
        if lite is not UNSUPPORTED:
            src, dst, payload = lite
            return _Matched(
                src=src, dst=dst, sport=0, dport=0, payload=payload,
                is_request=False, is_response=False, session_key=f"{src} -> {dst}",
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
        frame, _linktype = innermost_frame(pkt)
        mirrored = payload_of_type(frame, ethertype) if frame != bytes_of(pkt) else None
        if mirrored is None:
            return None
        src, dst, payload = mirrored
    else:  # what the frame holds, whatever scapy makes of it (the same as from a light record)
        payload = getattr(payload_layer, "original", b"") or _strip_padding(payload_layer)
    return _Matched(
        src=src, dst=dst, sport=0, dport=0, payload=payload,
        is_request=False, is_response=False, session_key=f"{src} -> {dst}",
    )


_COMMAND_EVENT_CAP = 5000
_FLOW_CAP = 20_000
_VLAN_ETHERTYPES = {0x8100, 0x88A8, 0x9100}


class _PassEnd:
    """Sent to a pass's steps after the last packet, with the pass totals."""

    __slots__ = ("stats",)

    def __init__(self, stats: PassStats) -> None:
        self.stats = stats


def _sides(
    match: _Matched, spoke: dict[frozenset, tuple[str, str, int]], reader: "OtReader | None" = None
) -> tuple[str, str, int]:
    """Client, device and the device's port: by what the packet says, by the
    protocol's port, else (both ends use it, or neither) by who spoke first.
    Where a device answers from ports of its own (``reader.one_port``), all
    that it says counts under the port that it is asked on."""
    by_port = match.is_request != match.is_response
    asks = reader.role(match.payload) if reader is not None and match.payload and not (reader.by_port and by_port) else None
    if asks is None and by_port:
        asks = match.is_request
    ends = frozenset(((match.src, match.sport), (match.dst, match.dport)))
    if asks is not None:
        # Among equals either end may use a port of its own: the other tells the protocol then.
        port = match.dport if (match.is_request if by_port else asks) else match.sport
        sides = (match.src, match.dst, port) if asks else (match.dst, match.src, port)
        if reader is not None and reader.one_port:
            return (*sides[:2], reader.one_port)
        if not by_port:
            spoke[ends] = sides
        return sides
    if ends not in spoke:
        answers = not match.is_request and sender_serves(match.sport, match.dport)
        spoke[ends] = (match.dst, match.src, match.sport) if answers else (match.src, match.dst, match.dport)
    return spoke[ends]


def _talk(match: _Matched, sides: tuple[str, str, int], reader: "OtReader") -> tuple["Talk", bool]:
    """The connection of a packet, and whether its client sent the packet."""
    from .ot_acts import Talk

    client, server, port = sides
    if reader.one_port:
        return Talk(client, 0, server, port), match.src == client if client != server else bool(reader.role(match.payload))
    asks = match.src == client if client != server else match.dport == port
    return Talk(client, match.sport if match.dport == port else match.dport, server, port), asks


def _heard(reader: "OtReader", pkt: object, match: _Matched, talk: tuple["Talk", bool], ts: float) -> list[str]:
    """The names of the messages that a packet brings to light."""
    segment = transport_of(pkt)
    return reader.feed(match.payload, *talk, (match.number, ts), segment[5] if segment and segment[0] else None, segment[8] if segment else 0)


def _industrial_steps(
    path: Path,
    protocol_name: str,
    *,
    classify: Callable[[object], "_Matched | None"],
    command_parser: CommandParser | None,
    step: str = "",
    home: frozenset[tuple[str, int]] = frozenset(),
    reader: "OtReader | None" = None,
    gate: _ConnectionGate | None = None,
    within: str = "",
    passed: PassStats | None = None,
) -> Generator[None, object, IndustrialAnalysis]:
    """One protocol's share of an industrial pass: a generator that is sent
    every packet the pass hands it, then a :class:`_PassEnd`, and returns the
    protocol's analysis (see :func:`_industrial_passes`). ``passed`` counts
    the packets that went by."""
    analysis = IndustrialAnalysis(path=path, protocol=protocol_name)
    start_time = None
    last_time = None
    payload_sizes: list[int] = []
    packet_sizes: list[int] = []
    spoke: dict[frozenset, tuple[str, str, int]] = {}
    flows: dict[tuple[str, str, int, str], IndustrialFlow] = {}
    skipped = 0
    first_error: str | None = None

    stats = None
    ready: deque[tuple[object, _Matched]] = deque()  # held back by the gate, now due
    while True:
        if ready:
            pkt, match = ready.popleft()
            pkt_len = packet_length(pkt)
            ts = time_of(pkt)
        elif stats is not None:
            break
        else:
            pkt = yield
            if type(pkt) is _PassEnd:
                stats = pkt.stats
                if gate is not None:
                    ready.extend(gate.finish())
                continue
            analysis.total_packets += 1
            pkt_len = packet_length(pkt)
            analysis.total_bytes += pkt_len
            ts = time_of(pkt)
            if ts is None:
                pass  # a simple packet block has no time
            elif start_time is None or last_time is None:
                start_time = last_time = ts
            elif ts < start_time:
                start_time = ts
            elif ts > last_time:
                last_time = ts
            match = None

        try:
            if match is None:
                match = classify(pkt)
                if match is None:
                    continue
                match.number = frame_number(pkt, passed.position(analysis.total_packets) if passed is not None else analysis.total_packets)
                if gate is not None:
                    ready.extend(gate.admit(pkt, match))
                    continue

            if reader is not None and reader.waiting:
                segment = _tcp_seq_flags(pkt)
                if segment is not None and segment[1] & 0x10:
                    reader.acknowledged(*_talk(match, _sides(match, spoke, reader), reader), tcp_ack_of(pkt) or 0)

            # A bare ACK, SYN or FIN carries no message: it is TCP's, not a
            # packet (nor a "request") of the protocol.
            if not match.payload and not cut_short(pkt):
                segment = _tcp_seq_flags(pkt) if reader is not None else None
                if segment is not None and segment[1] & 0x02:
                    reader.opened(*_talk(match, _sides(match, spoke, reader), reader), segment[0])  # type: ignore[union-attr, arg-type]
                continue

            commands = []
            if within:  # only what holds this protocol's messages counts
                talk = _talk(match, _sides(match, spoke, reader), reader)  # type: ignore[arg-type]
                commands = _heard(reader, pkt, match, talk, ts)  # type: ignore[arg-type]
                if not commands and not reader.begun(match.payload, *talk):  # type: ignore[union-attr]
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
            payload_sizes.append(len(match.payload))
            packet_sizes.append(pkt_len)
            client, server, port = _sides(match, spoke, reader)
            if match.src == client:
                analysis.requests += 1
            else:
                analysis.responses += 1
            for hosts, address in ((analysis.client_ips, client), (analysis.server_ips, server)):
                if is_unicast_host_ip(address) if match.transport else not is_group_mac(address):  # a group address is no host
                    hosts[address] += 1
            flow = flows.get((client, server, port, match.transport))
            if flow is None and len(flows) < _FLOW_CAP:
                flow = flows[client, server, port, match.transport] = IndustrialFlow(
                    client, server, port, match.transport, first_seen=ts, last_seen=ts)
            if flow is not None:
                flow.packets += 1
                flow.bytes += pkt_len
                if ts is not None:
                    flow.first_seen = ts if flow.first_seen is None else min(flow.first_seen, ts)
                    flow.last_seen = ts if flow.last_seen is None else max(flow.last_seen, ts)

            if reader is None:
                commands = list(command_parser(match.payload)) if command_parser else []
            elif not within:
                commands = _heard(reader, pkt, match, _talk(match, (client, server, port), reader), ts)
            if commands:
                analysis.commands.update(commands)
                # Attribute command endpoints to the request (client -> server)
                # direction only, so a service isn't listed as both "A -> B" and
                # "B -> A" for one request/response exchange.
                if match.is_request or not match.is_response:
                    for cmd in commands:
                        endpoints = analysis.service_endpoints.setdefault(str(cmd), Counter())
                        endpoints[f"{match.src} -> {match.dst}"] += 1
                if ts is not None and len(analysis.command_events) < _COMMAND_EVENT_CAP:
                    for cmd in commands:
                        analysis.command_events.append(
                            IndustrialCommandEvent(ts=ts, src=match.src, dst=match.dst, command=str(cmd))
                        )
        except Exception as exc:  # noqa: BLE001 — one bad packet must not end the pass
            skipped += 1
            if first_error is None:
                first_error = f"{type(exc).__name__}: {exc}"

    if stats.active:
        analysis.total_packets = stats.packets
        analysis.total_bytes = stats.bytes
        if stats.earliest is not None:
            start_time = time_of(stats.earliest)
            last_time = time_of(stats.latest)
    if skipped:
        analysis.errors.append(
            f"{plural(skipped, 'packet')} skipped by the {protocol_name} parser "
            f"(first error: {first_error}); counts are lower bounds."
        )
    if start_time is not None and last_time is not None:
        analysis.duration = last_time - start_time
        analysis.first_seen, analysis.last_seen = start_time, last_time

    analysis.packet_size_buckets = _bucketize(packet_sizes)
    analysis.payload_size_buckets = _bucketize(payload_sizes)
    analysis.flows = sorted(flows.values(), key=lambda row: (-row.packets, row.client, row.server, row.port))
    if reader is not None:
        reader.disown(analysis)
    exposed = exposure_anomaly(protocol_name, [(row.client, row.server, row.packets, row.first_seen) for row in analysis.flows])
    for anomaly in [*([exposed] if exposed is not None else []), *unusual_port_anomalies(protocol_name, step, path, analysis.flows, home)]:
        anomaly.told_by = within
        analysis.anomalies.append(anomaly)
    if reader is not None:
        reader.finish(analysis)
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
    its endpoints/payload/role; everything after that — counters, size buckets
    and who talked to whom — is shared.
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
    stats = PassStats()
    for spec in specs:
        spec = dict(spec)
        filters.append(spec.pop("prefilter", None))
        gen = _industrial_steps(path, passed=stats, **spec)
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
    show_status: bool = True,
    packets: list[object] | None = None,
    meta: PcapMeta | None = None,
    reader: "OtReader | None" = None,
    port_key: str | None = None,
    within: str = "",
    connection_carries: str = "",
) -> IndustrialAnalysis:
    """Analyse a TCP/UDP-carried OT protocol. Returns a fresh object every
    call (not memoized) so callers may post-process it in place.

    ``port_key`` names the analyzer step (``"s7"``, ``"fins"`` ...) so ports
    registered with ``--decode-as`` (or by payload-structure auto-detection)
    are matched as server ports exactly like the protocol's registered ones.
    A ``reader`` sees whole messages, and each request with its answer;
    ``command_parser`` only names what a packet holds.
    """
    spec = port_protocol_spec(
        path,
        protocol_name,
        tcp_ports=tcp_ports,
        udp_ports=udp_ports,
        signature_matcher=signature_matcher,
        command_parser=command_parser,
        reader=reader,
        port_key=port_key,
        within=within,
        connection_carries=connection_carries,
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
    reader: "OtReader | None" = None,
    port_key: str | None = None,
    within: str = "",
    connection_carries: str = "",
) -> dict:
    """What :func:`analyze_port_protocol` analyses, for
    :func:`analyze_protocols_together`. ``within`` names the protocol whose
    messages carry this one's (Modbus, for UMAS): only packets that hold a
    message for which ``reader.ours`` stands count, and what there is to tell
    about the connection itself is told by that other protocol's analysis.
    ``connection_carries`` ("S7", "MMS" or "ICCP") claims a TPKT connection
    only when it carries that protocol (see :func:`tpkt_carries`)."""
    if TCP is None and UDP is None:
        return {"unavailable": "Scapy unavailable (TCP/UDP missing)"}
    from .port_overrides import extra_ports

    tcp_set = set(tcp_ports or ()) | extra_ports(port_key, "tcp", path)
    udp_set = set(udp_ports or ()) | extra_ports(port_key, "udp", path)
    return {
        "protocol_name": protocol_name,
        "classify": lambda pkt: _match_ports(pkt, tcp_set, udp_set, signature_matcher),
        "within": within,
        "gate": _ConnectionGate(connection_carries) if connection_carries else None,
        "prefilter": _port_prefilter(tcp_set, udp_set, signature_matcher),
        "command_parser": command_parser,
        "step": port_key or "",
        "home": frozenset({("TCP", port) for port in tcp_ports or ()} | {("UDP", port) for port in udp_ports or ()}),
        "reader": reader,
    }


def ethertype_protocol_spec(
    path: Path,
    protocol_name: str,
    ethertype: int,
    *,
    command_parser: CommandParser | None = None,
    reader: "OtReader | None" = None,
) -> dict:
    """A protocol right on Ethernet, for :func:`analyze_protocols_together`."""
    if Ether is None:
        return {"unavailable": "Scapy unavailable (Ether missing)"}
    return {
        "protocol_name": protocol_name,
        "classify": lambda pkt: _match_ethertype(pkt, ethertype),
        "prefilter": _ethertype_prefilter(ethertype),
        "command_parser": command_parser,
        "reader": reader,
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
