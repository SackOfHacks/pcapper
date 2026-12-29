"""File transfers carried by OT/ICS protocols, for ``--files``.

DNP3 file transfer (function codes 25-30 with Group 70 objects), MMS file
services (FileOpen/FileRead/FileClose, FileDirectory, FileDelete, FileRename,
ObtainFile), S7 block download and upload, the CIP File Object (class 0x37)
and BACnet AtomicReadFile/AtomicWriteFile are rebuilt from the TCP streams and
UDP datagrams that files.py collects.

Content is carved only when the protocol says where every piece belongs and
all of them were captured: DNP3 blocks 0..N with the last-block flag, MMS
FileRead replies on one FRSM up to ``moreFollows`` false (and the size
FileOpen announced), S7 parts up to the one that says it is the last (and the
size the request announced), CIP packets up to the last (and the size the
transfer began with), BACnet stream data from position 0 up to end-of-file.
Anything less is reported with its name, direction and declared size, without
content, and its note says why.

Not rebuilt here: S7comm-plus, ROC Plus, CODESYS and Modicon/UMAS transfers,
Logix program downloads (tag and program services, which --cip reports), and
DNP3 AUTHENTICATE_FILE (it carries a user name and password, which are
--creds' business, not a file).
"""

from __future__ import annotations

import heapq
from collections import defaultdict
from dataclasses import dataclass, field, replace
from typing import Dict, Iterator, List, Optional, Tuple

from . import bacnet_wire, dnp3_wire, mms_wire
from .cip_names import FILE as _CIP_FILE_CLASS
from .cip_wire import CipReader
from .mms_wire import file_name, integer, tlvs
from .s7 import block_label, block_name, error_text, is_firmware, load_size
from .utils import plural

# By (source, destination, source port, destination port), with behind them the
# number of the connection on these ports where the caller counts them.
TcpStreams = Dict[tuple, List[Tuple[int, bytes, int]]]
UdpPackets = List[Tuple[str, str, int, int, bytes, int]]
Endpoint = Tuple[str, int]

# Transfers reported per protocol, and carved bytes kept in all: a BACnet
# controller polled for its trend files can answer tens of thousands of reads.
MAX_TRANSFERS_PER_PROTOCOL = 500
MAX_CARVED_BYTES = 64 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
_MAX_NOTE_NAMES = 6
# A note opens with one of these when the artifact holds no file bytes: the
# --files table cuts notes at 40 characters, and whether the content is there
# is the first thing to know. NOT_CARVED: a file moved but it could not be
# rebuilt (the reason follows); NO_CONTENT: the operation moves no content.
NOT_CARVED = "[not carved]"
NO_CONTENT = "[no content]"


@dataclass
class OtFileTransfer:
    """One file operation. ``src``/``dst`` follow the content: the side that
    sent the file's bytes comes first (the outstation/server for a read, the
    master/client for a write); for an operation that moves no content
    (delete, rename, a failed open) the requester comes first."""

    protocol: str
    operation: str
    name: str
    src_ip: str
    dst_ip: str
    src_port: Optional[int]
    dst_port: Optional[int]
    packets: List[int]
    size: Optional[int] = None
    payload: Optional[bytes] = None
    detail: str = ""
    to_device: bool = False  # it changes what the controller, outstation or server holds
    refused: bool = False

    @property
    def first_packet(self) -> int:
        return min(self.packets) if self.packets else 0


@dataclass
class _Pdu:
    """One protocol message rebuilt from the wire. ``packet`` (the packet
    that completed it) orders the messages of both directions of a flow."""

    packet: int
    src: Endpoint
    dst: Endpoint
    packets: List[int]
    body: object
    gap_before: int = 0  # bytes in one piece that the capture lacks before it


def datagram_matters(sport: int, dport: int, payload: bytes) -> bool:
    """Whether a UDP datagram can be part of a transfer found here."""
    return payload.startswith(_DNP3_START) or _bacnet_says(sport, dport, payload)


def extract_ot_file_transfers(
    tcp_streams: TcpStreams, udp_packets: UdpPackets
) -> Tuple[List[OtFileTransfer], List[str]]:
    """Every OT protocol's file transfers in the streams/datagrams, and the
    errors met rebuilding them."""
    transfers: List[OtFileTransfer] = []
    errors: List[str] = []
    units = _tsdus(tcp_streams)
    for label, finder in (
        ("DNP3", lambda: _dnp3_transfers(tcp_streams, udp_packets)),
        ("MMS", lambda: _mms_transfers(units)),
        ("S7", lambda: [item for flow in units.values() for item in _s7_flow_transfers(flow)]),
        ("CIP", lambda: _cip_transfers(tcp_streams)),
        ("BACnet", lambda: _bacnet_transfers(udp_packets)),
    ):
        try:
            found = finder()
        except Exception as exc:  # noqa: BLE001 - one parser must not cost the rest
            errors.append(f"{label} file-transfer parsing failed: {type(exc).__name__}: {exc}")
            continue
        found.sort(key=lambda item: item.first_packet)
        if len(found) > MAX_TRANSFERS_PER_PROTOCOL:
            errors.append(
                f"{len(found) - MAX_TRANSFERS_PER_PROTOCOL:,} more {label} file transfers "
                f"not listed (first {MAX_TRANSFERS_PER_PROTOCOL} kept)."
            )
            found = found[:MAX_TRANSFERS_PER_PROTOCOL]
        transfers.extend(found)
    carved = 0
    for item in transfers:
        if item.payload is None:
            continue
        if carved + len(item.payload) > MAX_CARVED_BYTES:
            item.payload = None
            rebuilt = item.detail.replace(" B carved", " B rebuilt")
            item.detail = f"{NOT_CARVED} {rebuilt}; over the {MAX_CARVED_BYTES >> 20} MiB carving budget"
            continue
        carved += len(item.payload)
    return transfers, errors


# --- shared helpers -----------------------------------------------------------


def _ordered_segments(
    chunks: List[Tuple[int, bytes, int]],
) -> Iterator[Tuple[Optional[bytes], int]]:
    """A TCP direction's payload in sequence order as (bytes, packet number),
    retransmitted bytes dropped. ``None`` marks a gap, with the number of
    bytes that were never captured. Each message keeps the packet numbers it
    came in, so both directions still replay in capture order."""
    expected: Optional[int] = None
    for seq, payload, idx in sorted(chunks, key=lambda item: (item[0], item[2])):
        if not payload:
            continue
        if expected is not None:
            if seq > expected:
                yield None, seq - expected
            elif seq < expected:
                overlap = expected - seq
                if overlap >= len(payload):
                    continue
                payload = payload[overlap:]
                seq = expected
        yield payload, idx
        expected = seq + len(payload)


class _Buffer:
    """Bytes of one direction awaiting a whole frame, with the packet each
    run of them came in."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.marks: List[Tuple[int, int]] = []  # (end offset, packet)

    def add(self, data: bytes, idx: int) -> None:
        self.data.extend(data)
        self.marks.append((len(self.data), idx))

    def packets(self, start: int, end: int) -> List[int]:
        """The packets that brought bytes ``start:end``."""
        out: List[int] = []
        begin = 0
        for mark_end, idx in self.marks:
            if mark_end > start and begin < end and idx not in out:
                out.append(idx)
            begin = mark_end
        return out

    def consume(self, count: int) -> None:
        if count <= 0:
            return
        del self.data[:count]
        self.marks = [(end - count, idx) for end, idx in self.marks if end > count]

    def clear(self) -> None:
        self.data.clear()
        self.marks.clear()


def _flow_key(src: Endpoint, dst: Endpoint) -> Tuple[Endpoint, Endpoint]:
    return (src, dst) if src <= dst else (dst, src)


def _local_name(name: str) -> str:
    """The last component of a wire path, under POSIX and Windows rules."""
    return name.replace("\\", "/").rstrip("/").split("/")[-1].strip()


def _names_preview(names: List[str]) -> str:
    shown = ", ".join(names[:_MAX_NOTE_NAMES])
    if len(names) > _MAX_NOTE_NAMES:
        shown += f", +{len(names) - _MAX_NOTE_NAMES} more"
    return shown


def _packets_text(packets: List[int]) -> str:
    ordered = sorted(set(packets))
    if len(ordered) <= 8:
        return ",".join(str(p) for p in ordered)
    return f"{ordered[0]}-{ordered[-1]} ({plural(len(ordered), 'packet')})"


# --- DNP3 ---------------------------------------------------------------------

_DNP3_START = b"\x05\x64"
_DNP3_MAX_FRAGMENT = 65535
_DNP3_MODES = {0: "null", 1: "read", 2: "write", 3: "append"}
# Group 70 command / transport status codes (IEEE 1815-2012).
_DNP3_STATUS = {
    0: "success",
    1: "permission denied",
    2: "invalid mode",
    3: "file not found",
    4: "file locked",
    5: "too many open files",
    6: "invalid handle",
    7: "write block size",
    8: "communication lost",
    9: "cannot abort",
    16: "file not open",
    17: "handle expired",
    18: "buffer overrun",
    19: "fatal error",
    20: "block sequence error",
    255: "undefined error",
}


def _dnp3_status(code: Optional[int]) -> str:
    if code is None:
        return "unknown"
    return _DNP3_STATUS.get(code, f"status {code}")


def _dnp3_frames(buf: _Buffer) -> Iterator[Tuple[int, int, bytes, List[int]]]:
    """Whole link frames at the start of the buffer, both CRCs checked:
    (link source, link destination, user data, packets). Bytes before a
    valid header are skipped; an incomplete frame stays buffered."""
    data = buf.data
    pos = 0
    while True:
        start = data.find(_DNP3_START, pos)
        if start < 0:
            buf.consume(len(data) - (1 if data.endswith(b"\x05") else 0))
            return
        if len(data) - start < 10:
            buf.consume(start)
            return
        size = dnp3_wire.frame_size(data[start:start + 3])
        if not size or not dnp3_wire.opens_frame(bytes(data[start:start + 10])):
            pos = start + 1
            continue
        end = start + size
        if end > len(data):
            buf.consume(start)
            return
        frame = dnp3_wire.read_frame(bytes(data[start:end]))
        packets = buf.packets(start, end)
        buf.consume(end)
        pos = 0
        if frame.intact and frame.user:
            yield frame.source, frame.destination, frame.user, packets


class _Dnp3Direction:
    """Link frames -> transport segments -> application fragments of one
    direction of one flow."""

    def __init__(self) -> None:
        self.buf = _Buffer()
        self.transport: Dict[Tuple[int, int], Tuple[bytearray, int, List[int]]] = {}

    def reset(self) -> None:
        self.buf.clear()
        self.transport.clear()

    def feed(self, data: bytes, idx: int) -> Iterator[Tuple[bytes, List[int]]]:
        self.buf.add(data, idx)
        for dl_src, dl_dst, user, packets in _dnp3_frames(self.buf):
            header = user[0]
            fin, fir, seq = bool(header & 0x80), bool(header & 0x40), header & 0x3F
            key = (dl_src, dl_dst)
            if fir:
                self.transport[key] = (bytearray(user[1:]), seq, list(packets))
            elif key in self.transport and seq == (self.transport[key][1] + 1) % 64:
                fragment, _seq, frag_packets = self.transport[key]
                fragment.extend(user[1:])
                frag_packets.extend(p for p in packets if p not in frag_packets)
                self.transport[key] = (fragment, seq, frag_packets)
            else:
                self.transport.pop(key, None)
                continue
            if len(self.transport[key][0]) > _DNP3_MAX_FRAGMENT:
                self.transport.pop(key, None)
                continue
            if fin:
                fragment, _seq, frag_packets = self.transport.pop(key)
                yield bytes(fragment), frag_packets


def _dnp3_group70(fragment: bytes) -> Tuple[Optional[int], List[Tuple[int, bytes]]]:
    """(function code, [(variation, object bytes)]) of the Group 70 objects in
    an application fragment."""
    read = dnp3_wire.read_fragment(fragment)
    if read is None:
        return None, []
    return read.function, [(block.variation, data) for block in read.blocks if block.group == dnp3_wire.FILES for _index, data in block.objects]


def _u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 2], "little")


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 4], "little")


def _dnp3_name(obj: bytes, fixed: int) -> Optional[str]:
    """A Group 70 name: the string-offset and string-size fields that open the
    object, the name itself after the ``fixed``-byte part."""
    offset, size = _u16(obj, 0), _u16(obj, 2)
    if offset < fixed or offset + size > len(obj):
        return None
    return obj[offset : offset + size].decode("latin-1", errors="replace")


def _dnp3_events(fc: int, objects: List[Tuple[int, bytes]]) -> List[dict]:
    """The file-transfer meaning of each Group 70 object of a fragment."""
    events: List[dict] = []
    for variation, obj in objects:
        if variation == 3 and len(obj) >= 26:  # file command
            events.append(
                {
                    "kind": "command",
                    "name": _dnp3_name(obj, 26),
                    "size": _u32(obj, 16),
                    "mode": _u16(obj, 20),
                    "request_id": _u16(obj, 24),
                }
            )
        elif variation == 4 and len(obj) >= 13:  # file command status
            events.append(
                {
                    "kind": "status",
                    "handle": _u32(obj, 0),
                    "size": _u32(obj, 4),
                    "request_id": _u16(obj, 10),
                    "status": obj[12],
                }
            )
        elif variation == 5 and len(obj) >= 8:  # file transport
            block = _u32(obj, 4)
            events.append(
                {
                    "kind": "read" if fc == 1 else "data",
                    "handle": _u32(obj, 0),
                    "block": block & 0x7FFFFFFF,
                    "last": bool(block & 0x80000000),
                    "data": obj[8:],
                }
            )
        elif variation == 6 and len(obj) >= 9:  # file transport status
            events.append({"kind": "transport_status", "handle": _u32(obj, 0), "status": obj[8]})
        elif variation == 7 and len(obj) >= 20:  # file descriptor
            events.append(
                {
                    "kind": "descriptor",
                    "name": _dnp3_name(obj, 20),
                    "type": _u16(obj, 4),
                    "size": _u32(obj, 6),
                    "request_id": _u16(obj, 18),
                }
            )
        elif variation == 8 and obj:  # file specification string
            events.append({"kind": "spec", "name": obj.decode("latin-1", errors="replace")})
    return events


def _dnp3_directory(payload: bytes) -> Optional[List[str]]:
    """Entry names when ``payload`` is a whole run of Group 70 file
    descriptors (what a directory read returns), else None."""
    names: List[str] = []
    pos = 0
    while pos < len(payload):
        if pos + 20 > len(payload):
            return None
        offset, size, kind = _u16(payload, pos), _u16(payload, pos + 2), _u16(payload, pos + 4)
        if offset != 20 or pos + offset + size > len(payload) or kind > 1:
            return None
        name = payload[pos + offset : pos + offset + size].decode("latin-1", errors="replace")
        names.append(name + ("/" if kind == 0 else ""))
        pos += offset + size
    return names or None


@dataclass
class _Dnp3File:
    name: Optional[str]
    mode: Optional[int]
    master: Optional[Endpoint]
    outstation: Optional[Endpoint]
    declared_size: Optional[int]
    handle: int
    packets: List[int] = field(default_factory=list)
    blocks: Dict[int, bytes] = field(default_factory=dict)
    last_block: Optional[int] = None
    from_outstation: bool = False
    from_master: bool = False
    conflict: bool = False
    closing: bool = False
    aborted: bool = False
    write_errors: List[str] = field(default_factory=list)


def _dnp3_finish(item: _Dnp3File) -> OtFileTransfer:
    reading = item.from_outstation or (item.mode == 1 and not item.from_master)
    sender, receiver = (item.outstation, item.master) if reading else (item.master, item.outstation)
    sender = sender or ("", None)
    receiver = receiver or ("", None)
    wire_name = item.name or ""
    blocks = item.blocks
    payload: Optional[bytes] = None
    reasons: List[str] = []
    if not blocks:
        reasons.append("no file data captured")
    elif item.last_block is None:
        reasons.append("last block not captured")
    elif any(block not in blocks for block in range(item.last_block + 1)):
        missing = sum(1 for block in range(item.last_block + 1) if block not in blocks)
        reasons.append(f"{missing} of {item.last_block + 1} blocks not captured")
    elif item.conflict:
        reasons.append("a block number seen twice with different data")
    else:
        payload = b"".join(blocks[block] for block in range(item.last_block + 1))
        if len(payload) > MAX_FILE_BYTES:
            payload = None
            reasons.append("larger than the carving limit")
        elif reading and item.declared_size and item.declared_size != len(payload):
            reasons.append(f"{len(payload):,} B carved but {item.declared_size:,} B announced")
            payload = None
    listing = _dnp3_directory(payload) if payload is not None and reading else None
    if listing is not None:
        operation = "directory"
        filename = f"dnp3_directory_{item.handle:08x}.bin"
        what = (
            f"DNP3 directory listing of {wire_name or '?'}: {plural(len(listing), 'entry')} "
            f"({_names_preview(listing)})"
        )
    else:
        operation = "read" if reading else ("append" if item.mode == 3 else "write")
        filename = _local_name(wire_name) or f"dnp3_file_{item.handle:08x}.bin"
        what = f"DNP3 file {operation} ({'upload from' if reading else 'download to'} outstation)"
        what += f" {wire_name}" if wire_name else ""
    if payload is not None:
        what += f"; {plural(len(blocks), 'block')}, {len(payload):,} B carved"
    else:
        size_text = f"; {item.declared_size} B announced" if item.declared_size else ""
        what = f"{NOT_CARVED} {what}; {'; '.join(reasons)}{size_text}"
    if item.aborted:
        what += "; transfer aborted"
    if item.write_errors:
        what += f"; write status: {', '.join(item.write_errors[:3])}"
    what += f"; packets {_packets_text(item.packets)}"
    return OtFileTransfer(
        protocol="DNP3",
        operation=operation,
        name=filename,
        src_ip=sender[0],
        dst_ip=receiver[0],
        src_port=sender[1],
        dst_port=receiver[1],
        packets=sorted(set(item.packets)),
        size=len(payload) if payload is not None else (item.declared_size or None),
        payload=payload,
        detail=what,
        to_device=not reading,
        refused=bool(item.write_errors),
    )


def _dnp3_no_content(
    operation: str,
    name: Optional[str],
    master: Endpoint,
    outstation: Endpoint,
    packets: List[int],
    outcome: str,
    size: Optional[int] = None,
) -> OtFileTransfer:
    wire_name = name or ""
    return OtFileTransfer(
        protocol="DNP3",
        operation=operation,
        name=_local_name(wire_name) or "dnp3_file.bin",
        src_ip=master[0],
        dst_ip=outstation[0],
        src_port=master[1],
        dst_port=outstation[1],
        packets=sorted(set(packets)),
        size=size,
        detail=(
            f"{NO_CONTENT} DNP3 {operation} {wire_name or '?'} ({outcome}); "
            f"packets {_packets_text(packets)}"
        ),
        to_device=operation.startswith("file delete") or "write" in operation or "append" in operation,
        refused="refused" in operation or (operation == "file delete" and outcome != "success"),
    )


def _dnp3_candidate(chunks: List[Tuple[int, bytes, int]]) -> bool:
    """A TCP direction with a DNP3 link header (start bytes and a good header
    CRC) in one of its first segments."""
    for _seq, payload, _idx in heapq.nsmallest(4, chunks, key=lambda item: (item[0], item[2])):
        pos = payload.find(_DNP3_START)
        while 0 <= pos <= len(payload) - 10:
            if dnp3_wire.opens_frame(payload[pos : pos + 10]):
                return True
            pos = payload.find(_DNP3_START, pos + 1)
    return False


def _dnp3_pdus(tcp_streams: TcpStreams, udp_packets: UdpPackets) -> Dict[tuple, List[_Pdu]]:
    """Application fragments of every DNP3 flow (TCP on any port whose stream
    carries DNP3 link frames, UDP datagrams that start with one)."""
    flows: Dict[tuple, List[_Pdu]] = defaultdict(list)
    for key, chunks in tcp_streams.items():
        if not _dnp3_candidate(chunks):
            continue
        src, dst, sport, dport = key[:4]
        direction = _Dnp3Direction()
        for data, idx in _ordered_segments(chunks):
            if data is None:
                direction.reset()
                continue
            for fragment, packets in direction.feed(data, idx):
                flows[(*_flow_key((src, sport), (dst, dport)), *key[4:])].append(
                    _Pdu(max(packets), (src, sport), (dst, dport), packets, fragment)
                )
    udp_directions: Dict[Tuple[str, str, int, int], _Dnp3Direction] = {}
    for src, dst, sport, dport, payload, idx in udp_packets:
        if not payload.startswith(_DNP3_START):
            continue
        direction = udp_directions.setdefault((src, dst, sport, dport), _Dnp3Direction())
        direction.buf.clear()  # a datagram holds whole frames: nothing carries over
        for fragment, packets in direction.feed(payload, idx):
            flows[_flow_key((src, sport), (dst, dport))].append(
                _Pdu(idx, (src, sport), (dst, dport), packets, fragment)
            )
    return flows


def _dnp3_transfers(tcp_streams: TcpStreams, udp_packets: UdpPackets) -> List[OtFileTransfer]:
    out: List[OtFileTransfer] = []
    for pdus in _dnp3_pdus(tcp_streams, udp_packets).values():
        out.extend(_dnp3_flow_transfers(sorted(pdus, key=lambda pdu: pdu.packet)))
    return out


@dataclass
class _Dnp3Command:
    """An OPEN_FILE, DELETE_FILE or GET_FILE_INFO request awaiting its answer."""

    fc: int
    event: dict
    master: Endpoint
    outstation: Endpoint
    packets: List[int]

    @property
    def operation(self) -> str:
        if self.fc == 25:
            mode = self.event.get("mode")
            return f"file open ({_DNP3_MODES.get(mode, mode)})"
        return "file delete" if self.fc == 27 else "file info"

    def no_content(
        self, operation: str, outcome: str, more_packets: List[int], name: Optional[str] = None,
        size: Optional[int] = None,
    ) -> OtFileTransfer:
        return _dnp3_no_content(
            operation,
            name or self.event.get("name"),
            self.master,
            self.outstation,
            self.packets + list(more_packets),
            outcome,
            size,
        )


def _dnp3_flow_transfers(pdus: List[_Pdu]) -> List[OtFileTransfer]:
    """Replay one flow's fragments in packet order: OPEN_FILE and its status
    name a handle, file transport objects carry its blocks, CLOSE/ABORT end it."""
    out: List[OtFileTransfer] = []
    commands: Dict[int, _Dnp3Command] = {}  # by request id
    files: Dict[int, _Dnp3File] = {}  # by file handle
    for pdu in pdus:
        fc, objects = _dnp3_group70(pdu.body)  # type: ignore[arg-type]
        if fc is None or not objects:
            continue
        is_response = fc in (129, 130)
        master, outstation = (pdu.dst, pdu.src) if is_response else (pdu.src, pdu.dst)
        for event in _dnp3_events(fc, objects):
            kind = event["kind"]
            if not is_response and kind in ("command", "descriptor", "spec") and fc in (25, 27, 28):
                commands[event.get("request_id", -1)] = _Dnp3Command(
                    fc, event, master, outstation, list(pdu.packets)
                )
            elif kind == "status" and not is_response and fc in (26, 30):  # CLOSE / ABORT
                item = files.get(event["handle"])
                if item is not None:
                    item.packets.extend(pdu.packets)
                    item.closing = True
                    item.aborted = item.aborted or fc == 30
            elif kind == "status" and is_response:
                item = files.get(event["handle"])
                if item is not None and item.closing:
                    item.packets.extend(pdu.packets)
                    out.append(_dnp3_finish(files.pop(event["handle"])))
                    continue
                command = commands.pop(event["request_id"], None)
                if command is None:
                    if item is not None:
                        item.packets.extend(pdu.packets)
                    continue
                status = _dnp3_status(event["status"])
                if command.fc in (27, 28):
                    out.append(command.no_content(command.operation, status, pdu.packets))
                elif event["status"] != 0:
                    operation = f"{command.operation} refused"
                    out.append(command.no_content(operation, status, pdu.packets))
                else:
                    previous = files.pop(event["handle"], None)
                    if previous is not None:
                        out.append(_dnp3_finish(previous))
                    mode = command.event["mode"]
                    declared = event["size"] if mode == 1 else command.event["size"]
                    files[event["handle"]] = _Dnp3File(
                        command.event["name"],
                        mode,
                        command.master,
                        command.outstation,
                        declared or None,
                        event["handle"],
                        packets=command.packets + list(pdu.packets),
                    )
            elif kind == "descriptor" and is_response:
                command = commands.pop(event["request_id"], None)
                if command is not None:
                    kind_name = "directory" if event["type"] == 0 else "file"
                    out.append(
                        command.no_content(
                            "file info", f"{kind_name}, {event['size']} B", pdu.packets,
                            name=event["name"], size=event["size"],
                        )
                    )
            elif kind == "data" and (is_response or fc == 2):
                item = files.get(event["handle"])
                if item is None:
                    item = _Dnp3File(None, None, master, outstation, None, event["handle"])
                    files[event["handle"]] = item
                item.packets.extend(pdu.packets)
                if is_response:
                    item.from_outstation = True
                else:
                    item.from_master = True
                if item.blocks.setdefault(event["block"], event["data"]) != event["data"]:
                    item.conflict = True
                if event["last"]:
                    item.last_block = event["block"]
            elif kind == "read":
                item = files.get(event["handle"])
                if item is not None:
                    item.packets.extend(pdu.packets)
            elif kind == "transport_status" and is_response:
                item = files.get(event["handle"])
                if item is not None:
                    item.packets.extend(pdu.packets)
                    if event["status"] != 0:
                        item.write_errors.append(_dnp3_status(event["status"]))
    for item in files.values():
        out.append(_dnp3_finish(item))
    for command in commands.values():
        out.append(command.no_content(command.operation, "no response captured", []))
    return out


# --- ISO on TCP (port 102): MMS and S7 ----------------------------------------

_ISO_PORT = 102
_MMS_FILE_SERVICES = {
    "FileOpen",
    "FileRead",
    "FileClose",
    "FileDelete",
    "FileRename",
    "FileDirectory",
    "ObtainFile",
}


class _CotpDirection:
    """TPKT/COTP data TPDUs of one direction joined into transport service
    data units (a TSDU ends with a TPDU carrying the EOT bit)."""

    def __init__(self) -> None:
        self.buf = _Buffer()
        self.tsdu = bytearray()
        self.tsdu_packets: List[int] = []

    def reset(self) -> None:
        self.buf.clear()
        self.tsdu = bytearray()
        self.tsdu_packets = []

    def feed(self, data: bytes, idx: int) -> Iterator[Tuple[bytes, List[int]]]:
        self.buf.add(data, idx)
        while len(self.buf.data) >= 4:
            pending = self.buf.data
            if pending[0] != 0x03 or pending[1] != 0x00:
                self.reset()  # framing lost: resynchronise on a later segment
                return
            length = int.from_bytes(pending[2:4], "big")
            if length < 7:
                self.reset()
                return
            if len(pending) < length:
                return
            tpdu = bytes(pending[4:length])
            packets = self.buf.packets(0, length)
            self.buf.consume(length)
            li = tpdu[0]
            if li < 2 or li + 1 > len(tpdu) or (tpdu[1] & 0xF0) != 0xF0:
                continue  # not a data TPDU (connection setup, expedited, ...)
            self.tsdu.extend(tpdu[li + 1 :])
            self.tsdu_packets.extend(p for p in packets if p not in self.tsdu_packets)
            if len(self.tsdu) > MAX_FILE_BYTES:
                self.tsdu = bytearray()
                self.tsdu_packets = []
                continue
            # The EOT/TPDU-NR octet: third in class 0 (RFC 1006), after the
            # destination reference in the other classes.
            eot = tpdu[2] if li == 2 else (tpdu[4] if len(tpdu) > 4 else 0)
            if eot & 0x80:
                yield bytes(self.tsdu), self.tsdu_packets
                self.tsdu = bytearray()
                self.tsdu_packets = []


def _tsdus(tcp_streams: TcpStreams) -> Dict[tuple, List[_Pdu]]:
    """What the two sides of every ISO-on-TCP connection said, in the order
    of the capture."""
    flows: Dict[tuple, List[_Pdu]] = defaultdict(list)
    for key, chunks in tcp_streams.items():
        src, dst, sport, dport = key[:4]
        if _ISO_PORT not in (sport, dport):
            continue
        direction = _CotpDirection()
        gap = 0
        for data, idx in _ordered_segments(chunks):
            if data is None:
                direction.reset()
                gap = max(gap, idx)
                continue
            for tsdu, packets in direction.feed(data, idx):
                flows[(*_flow_key((src, sport), (dst, dport)), *key[4:])].append(
                    _Pdu(max(packets), (src, sport), (dst, dport), list(packets), tsdu, gap)
                )
                gap = 0
    for units in flows.values():
        units.sort(key=lambda unit: unit.packet)
    return flows


# --- MMS ----------------------------------------------------------------------


def _mms_message(tsdu: bytes) -> Optional[mms_wire.Message]:
    """A confirmed request or answer of a file service, or a refusal (of any
    service: it is matched to its request by invoke id)."""
    for raw in mms_wire.unwrap(tsdu)[1]:
        said = mms_wire.read(raw)
        if said is not None and (said.kind == "refusal" or said.kind in ("request", "answer") and said.service in _MMS_FILE_SERVICES):
            return said
    return None


def _mms_file_size(attributes: bytes) -> Optional[int]:
    """sizeOfFile [0] of FileAttributes."""
    for tag, item in tlvs(attributes):
        if tag == 0x80:
            return integer(item, signed=False)
    return None


def _mms_request(message: mms_wire.Message) -> Optional[dict]:
    service, body = message.service, message.body
    request: dict = {"service": service, "name": "", "frsm": None, "extra": ""}
    if service == "FileOpen":
        for tag, value in tlvs(body):
            if tag == 0xA0:
                request["name"] = file_name(value)
    elif service in ("FileRead", "FileClose"):
        request["frsm"] = integer(body)
        if request["frsm"] is None:
            return None
    elif service == "FileDelete":
        request["name"] = file_name(body)
    elif service == "FileRename":
        names = {tag: file_name(value) for tag, value in tlvs(body)}
        request["name"] = names.get(0xA0, "")
        request["extra"] = f" -> {names.get(0xA1) or '?'}"
    elif service == "FileDirectory":
        for tag, value in tlvs(body):
            if tag == 0xA0:
                request["name"] = file_name(value)
    elif service == "ObtainFile":
        names = {tag: file_name(value) for tag, value in tlvs(body)}
        request["name"] = names.get(0xA2, "")
        request["extra"] = f" from {names.get(0xA1) or '?'}"
    return request


def _mms_directory(body: bytes) -> Tuple[List[str], bool]:
    """Entry names (with sizes) and moreFollows of a FileDirectory response."""
    entries: List[str] = []
    more = False
    for tag, value in tlvs(body):
        if tag == 0x81:
            more = bool(value and value[0])
            continue
        if tag != 0xA0:
            continue
        items = list(tlvs(value))
        # [0] SEQUENCE OF DirectoryEntry, with or without its own SEQUENCE.
        if len(items) == 1 and items[0][0] == 0x30:
            inner = list(tlvs(items[0][1]))
            if inner and all(inner_tag == 0x30 for inner_tag, _ in inner):
                items = inner
        for entry_tag, entry in items:
            if entry_tag != 0x30:
                continue
            name, size = "", None
            for field_tag, field_value in tlvs(entry):
                if field_tag == 0xA0:
                    name = file_name(field_value)
                elif field_tag == 0xA1:
                    size = _mms_file_size(field_value)
            entries.append(f"{name} ({size} B)" if size is not None else name)
    return entries, more


@dataclass
class _MmsFile:
    name: str
    reader: Endpoint
    provider: Endpoint
    declared_size: Optional[int]
    packets: List[int]
    chunks: List[bytes] = field(default_factory=list)
    finished: bool = False
    gap: bool = False
    pending_reads: int = 0
    problems: List[str] = field(default_factory=list)


def _mms_finish(item: _MmsFile) -> OtFileTransfer:
    payload: Optional[bytes] = None
    reasons = list(item.problems)
    if item.pending_reads:
        reasons.append(f"{plural(item.pending_reads, 'FileRead response')} not captured")
    if not item.chunks:
        reasons.append("no FileRead data captured")
    elif not item.finished:
        reasons.append("last FileRead (moreFollows false) not captured")
    elif item.gap and item.declared_size is None:
        reasons.append("capture gap in the transfer")
    if not reasons:
        payload = b"".join(item.chunks)
        if item.declared_size is not None and item.declared_size != len(payload):
            reasons.append(f"{len(payload)} B read but {item.declared_size} B announced")
            payload = None
        elif len(payload) > MAX_FILE_BYTES:
            reasons.append("larger than the carving limit")
            payload = None
    what = f"MMS file read {item.name or '?'}"
    if payload is not None:
        what += f"; {plural(len(item.chunks), 'FileRead')}, {len(payload):,} B carved"
    else:
        size_text = f"; {item.declared_size} B announced" if item.declared_size else ""
        what = f"{NOT_CARVED} {what}; {'; '.join(dict.fromkeys(reasons))}{size_text}"
    what += f"; packets {_packets_text(item.packets)}"
    return OtFileTransfer(
        protocol="MMS",
        operation="read",
        name=_local_name(item.name) or "mms_file.bin",
        src_ip=item.provider[0],
        dst_ip=item.reader[0],
        src_port=item.provider[1],
        dst_port=item.reader[1],
        packets=sorted(set(item.packets)),
        size=len(payload) if payload is not None else item.declared_size,
        payload=payload,
        detail=what,
    )


_MMS_OPERATIONS = {
    "FileOpen": "file open",
    "FileDelete": "file delete",
    "FileRename": "file rename",
    "FileDirectory": "file directory",
    "ObtainFile": "obtain file",
}


def _mms_no_content(
    request: dict, requester: Endpoint, responder: Endpoint, packets: List[int], outcome: str
) -> OtFileTransfer:
    """A file service that moved no file content (or whose content is not
    rebuilt here), named after the file it was about."""
    operation = _MMS_OPERATIONS.get(request["service"], request["service"])
    name = request["name"]
    return OtFileTransfer(
        protocol="MMS",
        operation=operation,
        name=_local_name(name) or f"mms_{operation.replace(' ', '_')}.bin",
        src_ip=requester[0],
        dst_ip=responder[0],
        src_port=requester[1],
        dst_port=responder[1],
        packets=sorted(set(packets)),
        detail=(
            f"{NO_CONTENT} MMS {operation} {name or '?'}{request['extra']}{outcome}; "
            f"packets {_packets_text(packets)}"
        ),
        to_device=request["service"] in ("FileDelete", "FileRename", "ObtainFile"),
        refused=outcome == " (refused)",
    )


def _mms_transfers(units: Dict[tuple, List[_Pdu]]) -> List[OtFileTransfer]:
    out: List[OtFileTransfer] = []
    for flow in units.values():
        messages: List[_Pdu] = []
        gap = 0
        for unit in flow:
            gap = max(gap, unit.gap_before)
            message = _mms_message(unit.body)  # type: ignore[arg-type]
            if message is not None:
                messages.append(replace(unit, body=message, gap_before=gap))
                gap = 0
        if messages:
            out.extend(_mms_flow_transfers(messages))
    return out


def _mms_flow_transfers(pdus: List[_Pdu]) -> List[OtFileTransfer]:
    """Replay one association's file services in packet order. Requests are
    matched to responses by (requester, invoke id): either side may request,
    as an ObtainFile makes the server read the file from the client."""
    out: List[OtFileTransfer] = []
    # (requester, invoke id) -> (request, packets, responder)
    pending: Dict[Tuple[Endpoint, Optional[int]], Tuple[dict, List[int], Endpoint]] = {}
    files: Dict[Tuple[Endpoint, int], _MmsFile] = {}
    for pdu in pdus:
        message: mms_wire.Message = pdu.body  # type: ignore[assignment]
        if pdu.gap_before:
            for item in files.values():
                item.gap = True
        if message.kind == "request":
            request = _mms_request(message)
            if request is None:
                continue
            pending[(pdu.src, message.number)] = (request, list(pdu.packets), pdu.dst)
            if request["service"] == "FileRead":
                item = files.get((pdu.src, request["frsm"]))
                if item is not None:
                    item.pending_reads += 1
                    item.packets.extend(pdu.packets)
            continue
        entry = pending.pop((pdu.dst, message.number), None)
        if entry is None:
            continue
        request, packets, _responder = entry
        packets = packets + list(pdu.packets)
        requester, responder = pdu.dst, pdu.src
        service = request["service"]
        failed = message.kind == "refusal"
        if not failed and message.service != service:
            continue
        if service == "FileOpen":
            if failed:
                out.append(_mms_no_content(request, requester, responder, packets, " (refused)"))
                continue
            frsm, size = None, None
            for tag, value in tlvs(message.body):
                if tag == 0x80:
                    frsm = integer(value)
                elif tag == 0xA1:
                    size = _mms_file_size(value)
            if frsm is None:
                continue
            previous = files.pop((requester, frsm), None)
            if previous is not None:
                out.append(_mms_finish(previous))
            files[(requester, frsm)] = _MmsFile(
                request["name"], requester, responder, size, packets
            )
        elif service == "FileRead":
            key = (requester, request["frsm"])
            item = files.get(key)
            if item is None:
                item = files[key] = _MmsFile("", requester, responder, None, [])
                item.problems.append("FileOpen not captured")
            else:
                item.pending_reads = max(0, item.pending_reads - 1)
            item.packets.extend(packets)
            if failed:
                item.problems.append("FileRead refused")
                continue
            data, more = b"", True
            for tag, value in tlvs(message.body):
                if tag == 0x80:
                    data = value
                elif tag == 0x81:
                    more = bool(value and value[0])
            item.chunks.append(data)
            if not more:
                item.finished = True
        elif service == "FileClose":
            item = files.pop((requester, request["frsm"]), None)
            if item is not None:
                item.packets.extend(packets)
                out.append(_mms_finish(item))
        elif service == "FileDirectory":
            if failed:
                listing = " (refused)"
            else:
                entries, more = _mms_directory(message.body)
                listing = ": no entries"
                if entries:
                    listing = f": {plural(len(entries), 'entry')} ({_names_preview(entries)})"
                if more:
                    listing += ", more follow"
            out.append(_mms_no_content(request, requester, responder, packets, listing))
        else:  # FileDelete, FileRename, ObtainFile
            outcome = " (refused)" if failed else ""
            out.append(_mms_no_content(request, requester, responder, packets, outcome))
    for item in files.values():
        out.append(_mms_finish(item))
    for (requester, _invoke), (request, packets, responder) in pending.items():
        if request["service"] in _MMS_OPERATIONS:
            # A request with no answer still names the file the peer was asked about.
            outcome = " (no response captured)"
            out.append(_mms_no_content(request, requester, responder, packets, outcome))
    return out


# --- S7 -----------------------------------------------------------------------

_S7_START_DOWNLOAD, _S7_FETCH, _S7_DOWNLOADED, _S7_START_UPLOAD, _S7_UPLOAD, _S7_UPLOADED = range(0x1A, 0x20)
_S7_SMALLEST_PART = 26  # the reply that carries one byte of a block, TPKT and COTP headers included


@dataclass
class _S7Block:
    """A block on its way into the PLC (which fetches it part by part from
    the engineering station) or out of it."""

    name: str
    station: Endpoint
    plc: Endpoint
    download: bool
    declared: Optional[int] = None
    parts: List[bytes] = field(default_factory=list)
    packets: List[int] = field(default_factory=list)
    whole: bool = False  # the last part came
    gap: bool = False  # the capture may lack a part
    refused: str = ""
    problems: List[str] = field(default_factory=list)
    listed: bool = False


def _s7_flow_transfers(units: List[_Pdu]) -> List[OtFileTransfer]:
    out: List[OtFileTransfer] = []
    jobs: Dict[Tuple[Endpoint, bytes], Tuple[int, _S7Block]] = {}  # by who asked, and its reference
    downloads: Dict[str, _S7Block] = {}
    uploads: Dict[bytes, _S7Block] = {}
    for unit in units:
        body: bytes = unit.body  # type: ignore[assignment]
        if unit.gap_before >= _S7_SMALLEST_PART:
            for block in (*downloads.values(), *uploads.values()):
                block.gap = True
        if len(body) < 11 or body[0] != 0x32 or body[1] not in (1, 3):
            continue
        start = 10 if body[1] == 1 else 12  # a reply has its error class and code there
        end = start + int.from_bytes(body[6:8], "big")
        params, data = body[start:end], body[end:]
        function = params[0] if params else 0
        if not _S7_START_DOWNLOAD <= function <= _S7_UPLOADED:
            continue
        reference = body[4:6]
        if body[1] == 1:
            found = _s7_job(function, params, unit, downloads, uploads, out)
            if found is not None:
                found.packets.extend(unit.packets)
                jobs[(unit.src, reference)] = (function, found)
            continue
        asked, block = jobs.pop((unit.dst, reference), (0, None))
        if block is None or asked != function:
            continue
        block.packets.extend(unit.packets)
        if body[10] or body[11]:
            block.refused = error_text(body[10], body[11])
        elif function in (_S7_FETCH, _S7_UPLOAD):
            size = int.from_bytes(data[:2], "big")
            block.parts.append(data[4 : 4 + size])
            if len(data) < 4 + size:
                block.problems.append("a part cut short in the capture")
            block.whole = len(params) > 1 and not params[1] & 1
        elif function == _S7_START_UPLOAD:
            block.declared = int(params[9:]) if params[9:].isdigit() else None
            uploads[params[4:8]] = block
        if function in (_S7_DOWNLOADED, _S7_UPLOADED) or (block.refused and not block.parts):
            for table in (downloads, uploads):
                for key in [key for key, value in table.items() if value is block]:
                    del table[key]
            out.append(_s7_finish(block))
    for block in (*downloads.values(), *uploads.values(), *(asked for _function, asked in jobs.values())):
        if not block.listed:
            out.append(_s7_finish(block))
    return out


def _s7_job(function: int, params: bytes, unit: _Pdu, downloads: Dict[str, _S7Block], uploads: Dict[bytes, _S7Block],
            out: List[OtFileTransfer]) -> Optional[_S7Block]:
    """The block that a job is about."""
    if function in (_S7_UPLOAD, _S7_UPLOADED):
        block = uploads.get(params[4:8])
        if block is None and function == _S7_UPLOAD:
            block = uploads[params[4:8]] = _S7Block("", unit.src, unit.dst, False)
            block.problems.append("start of the upload not captured")
        return block
    name = block_name(params)
    if function == _S7_START_UPLOAD:
        return _S7Block(name, unit.src, unit.dst, False)
    if function == _S7_START_DOWNLOAD:
        if name in downloads:
            out.append(_s7_finish(downloads[name]))
        block = downloads[name] = _S7Block(name, unit.src, unit.dst, True, load_size(params))
        return block
    block = downloads.get(name)
    if block is None and function == _S7_FETCH:
        block = downloads[name] = _S7Block(name, unit.dst, unit.src, True)
        block.problems.append("start of the download not captured")
    return block


def _s7_finish(block: _S7Block) -> OtFileTransfer:
    block.listed = True
    label = block_label(block.name)
    size = sum(map(len, block.parts))
    reasons = list(dict.fromkeys(block.problems))
    if block.refused:
        reasons.insert(0, f"refused: {block.refused}")
    elif not block.parts:
        reasons.append("no data captured")
    elif not block.whole:
        reasons.append("last part not captured")
    elif block.declared is None and block.gap:
        reasons.append("capture gap in the transfer")
    elif block.declared is not None and block.declared != size:
        reasons.append(f"{size:,} B carried but {block.declared:,} B announced")
    kind = "block" if label != block.name else "file"
    what = f"S7 {kind} {label or '?'} " + ("downloaded to the PLC" if block.download else "uploaded from the PLC")
    if is_firmware(block.name):
        what += " (its firmware)"
    if reasons:
        what = f"{NO_CONTENT if block.refused and not size else NOT_CARVED} {what}; {'; '.join(reasons)}"
    else:
        what += f"; {plural(len(block.parts), 'part')}, {size:,} B carved"
    what += f"; packets {_packets_text(block.packets)}"
    sender, receiver = (block.station, block.plc) if block.download else (block.plc, block.station)
    first = min(block.packets, default=0)
    return OtFileTransfer(
        protocol="S7",
        operation="download" if block.download else "upload",
        name=(f"{label}.mc7" if kind == "block" else f"{label}.bin") if label else f"s7_upload_{first}.bin",
        src_ip=sender[0],
        dst_ip=receiver[0],
        src_port=sender[1],
        dst_port=receiver[1],
        packets=sorted(set(block.packets)),
        size=block.declared if reasons else size,
        payload=None if reasons else b"".join(block.parts),
        detail=what,
        to_device=block.download,
        refused=bool(block.refused),
    )


# --- CIP File Object ----------------------------------------------------------

_ENIP_PORT = 44818
_CIP_FILE_PATHS = (b"\x20\x37", b"\x21\x00\x37\x00")  # class 0x37 in a request's path
_CIP_START_UPLOAD, _CIP_START_DOWNLOAD, _CIP_UPLOAD, _CIP_DOWNLOAD, _CIP_CLEAR = 0x4B, 0x4C, 0x4F, 0x50, 0x51
_CIP_LAST_PACKETS = (2, 4)  # of several, or first and last at once; a checksum of 2 bytes ends it


@dataclass
class _CipFile:
    instance: int
    client: Endpoint
    device: Endpoint
    download: bool
    declared: Optional[int]
    parts: List[bytes] = field(default_factory=list)
    packets: List[int] = field(default_factory=list)
    number: Optional[int] = None  # of the last transfer packet
    whole: bool = False


def _enip_messages(tcp_streams: TcpStreams) -> Dict[tuple, List[_Pdu]]:
    """The encapsulation messages of the connections in which a request names
    the File Object."""
    flows: Dict[tuple, List[_Pdu]] = defaultdict(list)
    asked = {
        frozenset(((key[0], key[2]), (key[1], key[3]))) for key, chunks in tcp_streams.items()
        if _ENIP_PORT in key[2:4] and any(path in payload for _seq, payload, _idx in chunks for path in _CIP_FILE_PATHS)
    }
    for key, chunks in tcp_streams.items():
        src, dst, sport, dport = key[:4]
        if frozenset(((src, sport), (dst, dport))) not in asked:
            continue
        buf = _Buffer()
        for data, idx in _ordered_segments(chunks):
            if data is None:
                buf.clear()
                continue
            buf.add(data, idx)
            while len(buf.data) >= 24:
                end = 24 + int.from_bytes(buf.data[2:4], "little")
                if buf.data[1] or end > 24 + 65511:
                    buf.clear()  # framing lost: resynchronise on a later segment
                    break
                if len(buf.data) < end:
                    break
                packets = buf.packets(0, end)
                flows[(*_flow_key((src, sport), (dst, dport)), *key[4:])].append(
                    _Pdu(max(packets), (src, sport), (dst, dport), packets, bytes(buf.data[:end]))
                )
                buf.consume(end)
    for messages in flows.values():
        messages.sort(key=lambda message: message.packet)
    return flows


def _cip_transfers(tcp_streams: TcpStreams) -> List[OtFileTransfer]:
    out: List[OtFileTransfer] = []
    for messages in _enip_messages(tcp_streams).values():
        out.extend(_cip_flow_transfers(messages))
    return out


def _cip_flow_transfers(messages: List[_Pdu]) -> List[OtFileTransfer]:
    out: List[OtFileTransfer] = []
    files: Dict[Tuple[int, bool], _CipFile] = {}
    reader = CipReader()
    for message in messages:
        reader.feed((*message.src, *message.dst), None, message.body, 0, message.packets)  # type: ignore[arg-type]
    for x in reader.exchanges():  # those with an answer
        if not x.request or x.path.cls != _CIP_FILE_CLASS:
            continue
        code, instance, status, request, data = x.service, x.path.instance or 0, x.status, x.data, x.answer
        client, device = (x.client, x.client_port), (x.server, x.server_port)
        packets = [*x.origin, *x.answer_origin]
        download = code in (_CIP_START_DOWNLOAD, _CIP_DOWNLOAD)
        key = (instance, download)
        if code in (_CIP_START_UPLOAD, _CIP_START_DOWNLOAD, _CIP_CLEAR) and (status or code == _CIP_CLEAR):
            action = {_CIP_START_UPLOAD: "upload", _CIP_START_DOWNLOAD: "download"}.get(code, "clear")
            out.append(_cip_no_content(action, instance, client, device, packets, status))
        elif code in (_CIP_START_UPLOAD, _CIP_START_DOWNLOAD):
            if key in files:
                out.append(_cip_finish(files[key]))
            size = request[:4] if download else data[:4]
            files[key] = _CipFile(
                instance, client, device, download, int.from_bytes(size, "little") if len(size) == 4 else None,
                packets=packets,
            )
        elif code in (_CIP_UPLOAD, _CIP_DOWNLOAD) and not status:
            part = request if download else data
            item = files.setdefault(key, _CipFile(instance, client, device, download, None))
            item.packets.extend(packets)
            if len(part) < 2:
                continue
            number, kind = part[0], part[1]
            if number == item.number and item.parts:
                item.parts.pop()  # asked for again
            item.number = number
            item.whole = kind in _CIP_LAST_PACKETS
            item.parts.append(part[2:-2] if item.whole else part[2:])
            if item.whole:
                out.append(_cip_finish(files.pop(key)))
    out.extend(_cip_finish(item) for item in files.values())
    return out


def _cip_name(instance: int) -> str:
    return f"File Object instance {instance}" + (" (its EDS file)" if instance == 0xC8 else "")


def _cip_no_content(
    action: str, instance: int, client: Endpoint, device: Endpoint, packets: List[int], status: Optional[int]
) -> OtFileTransfer:
    outcome = f"refused, status 0x{status:02x}" if status else "accepted"
    return OtFileTransfer(
        protocol="CIP", operation=action, name=f"cip_file_{instance}.bin", src_ip=client[0], dst_ip=device[0],
        src_port=client[1], dst_port=device[1], packets=sorted(set(packets)),
        detail=f"{NO_CONTENT} CIP {action} of {_cip_name(instance)} ({outcome}); packets {_packets_text(packets)}",
        to_device=action != "upload", refused=bool(status),
    )


def _cip_finish(item: _CipFile) -> OtFileTransfer:
    size = sum(map(len, item.parts))
    reasons = []
    if not item.whole:
        reasons.append("last packet not captured" if item.parts else "no data captured")
    elif item.declared is None:
        reasons.append("start of the transfer not captured")
    elif item.declared != size:
        reasons.append(f"{size:,} B carried but {item.declared:,} B announced")
    what = f"CIP {'download to' if item.download else 'upload from'} the device of {_cip_name(item.instance)}"
    if reasons:
        what = f"{NOT_CARVED} {what}; {'; '.join(reasons)}"
    else:
        what += f"; {plural(len(item.parts), 'packet')}, {size:,} B carved"
    what += f"; packets {_packets_text(item.packets)}"
    sender, receiver = (item.client, item.device) if item.download else (item.device, item.client)
    return OtFileTransfer(
        protocol="CIP", operation="download" if item.download else "upload", name=f"cip_file_{item.instance}.bin",
        src_ip=sender[0], dst_ip=receiver[0], src_port=sender[1], dst_port=receiver[1],
        packets=sorted(set(item.packets)), size=item.declared if reasons else size,
        payload=None if reasons else b"".join(item.parts), detail=what, to_device=item.download,
    )


# --- BACnet -------------------------------------------------------------------

def _bacnet_says(sport: int, dport: int, payload: bytes) -> bool:
    """Whether a datagram is a BACnet/IP message: on another port only one
    whose length field is right, which devices get wrong."""
    return bacnet_wire.opens(payload) and (bacnet_wire.PORT in (sport, dport) or bacnet_wire.length_is_right(payload))


@dataclass
class _BacnetRun:
    """Reads, or writes, of one file one after the other."""

    file: bacnet_wire.FilePart
    behind: str  # where the device is when a router stands between
    client: Endpoint
    server: Endpoint
    writing: bool
    pieces: Dict[int, Tuple[int, List[bytes]]] = field(default_factory=dict)  # by request: a later one replaces what is there
    packets: List[int] = field(default_factory=list)
    requests: int = 0
    accepted: int = 0
    refused: Dict[int, str] = field(default_factory=dict)  # by where the piece begins
    unplaced: int = 0  # appended, and no captured answer says where
    ends: bool = False


def _bacnet_finish(run: _BacnetRun) -> OtFileTransfer:
    operation = "write" if run.writing else "read"
    reasons: List[str] = []
    end = 0  # of what is there without a hole, in bytes or records
    spans = [(start, start + (len(data) if run.file.records else sum(map(len, data)))) for start, data in run.pieces.values()]
    for start, behind in sorted(spans):
        if start > end:
            reasons.append("data does not run contiguously from the start of the file")
            break
        end = max(end, behind)
    there = {start for start, _behind in spans}
    refused = [why for start, why in run.refused.items() if start not in there]
    if refused:
        reasons.append((f"{len(refused):,} pieces " if len(refused) > 1 else "") + f"refused ({refused[0]})")
    if run.unplaced:
        reasons.append("appended to a file whose content was not captured")
    if not run.pieces and not reasons:
        reasons.append("no file data captured")
    elif run.pieces and not run.writing and not run.ends:
        reasons.append("end of file not reached")
    if sum(len(piece) for _start, data in run.pieces.values() for piece in data) > MAX_FILE_BYTES:
        reasons.append("larger than the carving limit")
    payload: Optional[bytes] = None
    if not reasons:
        if run.file.records:
            records = {start + number: record for start, data in run.pieces.values() for number, record in enumerate(data)}
            payload = b"".join(records[number] for number in range(end))
        else:
            content = bytearray(end)
            for start, data in run.pieces.values():
                piece = b"".join(data)
                content[start:start + len(piece)] = piece
            payload = bytes(content)
    what = f"BACnet file {operation}, file {run.file.file}" + (f" of {run.behind}" if run.behind else "")
    if payload is not None:
        what += f"; {plural(run.requests, 'request')}, " + (f"{len(payload):,} B carved" if payload else "empty file (0 B)")
    else:
        what = f"{NOT_CARVED} {what}; {'; '.join(reasons)}"
    what += f"; packets {_packets_text(run.packets)}"
    sender, receiver = (run.client, run.server) if run.writing else (run.server, run.client)
    return OtFileTransfer(
        protocol="BACnet",
        operation=operation,
        name=f"bacnet_file_{run.file.file}_{operation}_{min(run.packets)}.bin",
        src_ip=sender[0],
        dst_ip=receiver[0],
        src_port=sender[1],
        dst_port=receiver[1],
        packets=sorted(set(run.packets)),
        size=len(payload) if payload is not None else None,
        payload=payload,
        detail=what,
        to_device=run.writing,
        refused=bool(refused) and not run.accepted,
    )


def _bacnet_transfers(udp_packets: UdpPackets) -> List[OtFileTransfer]:
    """AtomicReadFile and AtomicWriteFile requests with their answers. Those
    for one file of one device are one transfer; it starts over when the
    start of the file is asked for again."""
    transfers: List[_BacnetRun] = []
    running: Dict[tuple, _BacnetRun] = {}
    asked: Dict[tuple, Tuple[bacnet_wire.FilePart, _BacnetRun, int, bool]] = {}  # with the request's place in the run, and whether it was answered
    segments = bacnet_wire.Segments()
    for src, dst, sport, dport, payload, idx in udp_packets:
        message = bacnet_wire.read(payload) if _bacnet_says(sport, dport, payload) else None
        if message is None or message.layer != "application":
            continue
        sender, receiver = (src, sport), (dst, dport)
        whole = segments.whole((sender, receiver, message.to, message.sender), message, idx)
        if whole is None:
            continue
        message, packets = whole
        if message.kind == bacnet_wire.REQUEST:
            key = (sender, receiver, message.to, message.number)
            before = asked.pop(key, None)
            part, writing = bacnet_wire.file_part(message), message.service == 7
            if part is None:
                continue
            place = (*key[:3], part.file, writing)
            run = running.get(place)
            if before is not None and before[1] is run and before[2] == run.requests and before[0] == part:
                run.packets.extend(packets)  # sent again: the client did not get the answer
                asked[key] = part, run, run.requests, False
                continue
            if run is None or run.file.records != part.records or (part.start == 0 and run.pieces):
                run = running[place] = _BacnetRun(part, message.to, sender, receiver, writing)
                transfers.append(run)
            run.requests += 1
            run.packets.extend(packets)
            asked[key] = part, run, run.requests, False
            if writing and part.data:  # written, unless the device says otherwise
                if part.start >= 0:
                    run.pieces[run.requests] = part.start, part.data
                else:
                    run.unplaced += 1
            continue
        if message.asks or message.kind == bacnet_wire.SEGMENT:
            continue
        key = (receiver, sender, message.sender, message.number)
        if key not in asked or asked[key][3]:
            continue
        part, run, number, _answered = asked[key]
        asked[key] = part, run, number, True
        run.packets.extend(packets)
        refusal, answer = bacnet_wire.refusal(message)[0], bacnet_wire.file_part(message)
        if refusal:
            run.refused[part.start] = refusal
            if run.writing and part.start < 0:
                run.unplaced -= 1
            run.pieces.pop(number, None)
            continue
        run.accepted += 1
        if answer is None or answer.start < 0:
            continue
        if not run.writing:
            run.ends = run.ends or answer.ends
            if answer.data:
                run.pieces[number] = answer.start, answer.data
        elif part.start < 0 and part.data:
            run.unplaced -= 1
            run.pieces[number] = answer.start, part.data
    return [_bacnet_finish(run) for run in transfers]
