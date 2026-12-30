"""The capture file itself (``--pcapmeta``): which one exactly, what it holds,
who made it and how, and what limits its value as evidence -- packets dropped,
cut short or filtered away, a clock that jumps, a file that ends too early."""

from __future__ import annotations

import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .capture_parts import capture_parts
from .pcap_cache import capture_hashes, iter_packets, load_capture_meta, reads_whole_capture
from .link_types import TAKEN_KEY
from .lite import MOST_NESTED, TOO_DEEP, LitePacket, frame_bytes
from .rawcap import largest_record
from .utils import (
    WRONG_CHECKSUM,
    format_bytes_as_mb,
    format_duration,
    gzip_trouble,
    is_gzip_file,
    packet_wirelen,
    plural,
    time_of,
    why_not_a_capture,
)

_CLASSIC = {b"\xa1\xb2\xc3\xd4": (">", "microseconds"), b"\xd4\xc3\xb2\xa1": ("<", "microseconds"),
            b"\xa1\xb2\x3c\x4d": (">", "nanoseconds"), b"\x4d\x3c\xb2\xa1": ("<", "nanoseconds")}
_HEADER, _RECORD = 24, 16  # bytes of a pcap's header, and of each packet's
_EARLIEST = 631_152_000  # 1990-01-01


@dataclass(frozen=True)
class PcapMetaSummary:
    path: Path
    file_type: str
    size_bytes: int = 0
    linktype: Optional[int] = None
    snaplen: Optional[int] = None
    precision: str = ""  # of the packet times
    interfaces: list[dict[str, object]] = field(default_factory=list)
    dropcount: Optional[int] = None  # None: the file doesn't say
    hardware: str = ""
    system: str = ""
    application: str = ""
    comment: str = ""
    commented_packets: int = 0
    secret_blocks: int = 0
    sha256: Optional[str] = None
    sha1: Optional[str] = None
    packet_count: int = 0
    wire_bytes: int = 0  # length of all packets on the wire
    captured_bytes: int = 0  # ... and what the file holds of them
    first_seen: Optional[float] = None  # the earliest packet
    last_seen: Optional[float] = None
    out_of_order: int = 0  # packets earlier than the one before them
    largest_step_back: float = 0.0  # seconds
    truncated: int = 0  # packets of which the file holds less than was on the wire
    bad_times: int = 0  # before 1990, or more than a day ahead of this clock
    longest_silence: float = 0.0  # seconds between two packets
    silence_packet: int = 0  # the one that ended it
    capture_filters: list[str] = field(default_factory=list)
    damage: str = ""
    detections: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _precision(path: Path, interfaces: list[dict[str, object]], file_type: str) -> str:
    if file_type == "pcapng":
        units = {_unit(row.get("if_tsresol")) for row in interfaces}
        return ", ".join(sorted(units)) if units else ""
    try:
        with path.open("rb") as handle:
            return _CLASSIC.get(handle.read(4), ("", ""))[1]
    except OSError:
        return ""


def _unit(resolution: object) -> str:
    """What a pcapng counts time in: ten or two to the minus so much seconds."""
    value = 6 if resolution is None else int(resolution)  # type: ignore[call-overload]
    return {0: "seconds", 3: "milliseconds", 6: "microseconds", 9: "nanoseconds"}.get(value,
                                                                                      f"2^-{value & 0x7F} s" if value & 0x80 else f"10^-{value} s")


def _without_packets(size: int) -> str:
    """What is wrong with a pcap that holds none: "" for a whole header alone."""
    if size < _HEADER:
        return f"the file ends in the middle of its header, after {plural(size, 'byte')}"
    return f"behind its header the file holds {plural(size - _HEADER, 'byte')} that make no packet" if size > _HEADER else ""


class Ending:
    """Where the records of a capture end, to tell whether the file does too."""

    def __init__(self) -> None:
        self.packets, self._place, self._last = 0, _HEADER, 0
        self.nested = 0

    def add(self, length: int, pkt: object) -> None:
        """The next packet, with so many bytes in the file unless it had another form there."""
        taken = pkt.taken if type(pkt) is LitePacket else (getattr(pkt, "__dict__", None) or {}).get(TAKEN_KEY)
        length = length if taken is None else taken.stored
        self.nested += type(pkt) is LitePacket and pkt.headers() is TOO_DEEP
        if self.packets:
            self._place += _RECORD + self._last
        self.packets += 1
        self._last = length

    def told(self, path: Path) -> str:
        """What of the file can't be read."""
        nested = f"{plural(self.nested, 'frame')} not read: headers inside headers, more than {MOST_NESTED} deep" if self.nested else ""
        return "; ".join(filter(None, (self._broken_off(path), nested)))

    def _broken_off(self, path: Path) -> str:
        """How the file breaks off; "" where its last packet is whole and
        nothing follows, or when not all of its packets were read."""
        if not reads_whole_capture(path) or len(capture_parts(path)) > 1:
            return ""
        if is_gzip_file(path):
            return self._told_of_gzip(path)
        try:
            size = path.stat().st_size
            with path.open("rb") as handle:
                magic = handle.read(4)
                order = _CLASSIC.get(magic)
                if order is None:
                    return load_capture_meta(path).trouble
                if not self.packets:
                    return _without_packets(size)
                linktype = handle.read(20)[16:]
                handle.seek(self._place)
                header = handle.read(_RECORD)
                behind = self._place + _RECORD + self._last
                handle.seek(behind)
                following = handle.read(_RECORD)
        except OSError:
            return ""
        if len(header) < _RECORD:
            return ""
        announced = struct.unpack(order[0] + "IIII", header)[2]
        if announced > self._last:
            return f"the file ends in the middle of packet {self.packets:,}, with {self._last:,} of its {announced:,} bytes"
        if len(following) == _RECORD:
            claimed = struct.unpack(order[0] + "IIII", following)[2]
            if claimed > largest_record(struct.unpack(order[0] + "I", linktype)[0]):
                return (f"the file is damaged from packet {self.packets + 1:,} on: that one claims {claimed:,} bytes, "
                        f"so the last {size - behind:,} bytes can't be read")
        return f"the file ends with {plural(size - behind, 'byte')} that make no packet" if size > behind else ""


    def _told_of_gzip(self, path: Path) -> str:
        """What the read that these packets came from found."""
        trouble = gzip_trouble(path)
        if trouble == WRONG_CHECKSUM:
            return f"{trouble}: some of its bytes are not those that were packed"
        if trouble:
            return f"{trouble}: it can be read up to packet {self.packets:,}" if self.packets else f"{trouble}: no packet of it can be read"
        return load_capture_meta(path).trouble


def _findings(one: PcapMetaSummary) -> list[dict[str, object]]:
    """What limits what the capture can prove."""
    out: list[dict[str, object]] = []

    def tell(severity: str, title: str, details: str) -> None:
        out.append({"severity": severity, "summary": title, "details": details, "ts": one.first_seen})

    if one.damage:
        tell("warning", "File incomplete", one.damage)
    if one.dropcount:
        received = sum(int(row.get("received") or 0) for row in one.interfaces)  # type: ignore[call-overload]
        tell("warning", "Packets dropped while capturing",
             f"{plural(one.dropcount, 'packet')}" + (f" of {received:,} that came in" if received
                                                     else "") + ": what is missing here may still have happened")
    if one.truncated:
        missing = format_bytes_as_mb(one.wire_bytes - one.captured_bytes)
        tell("warning" if one.truncated >= one.packet_count / 100 else "low", "Packets cut short",
             f"the file holds only the beginning of {one.truncated:,} of {plural(one.packet_count, 'packet')}, {missing} are missing: files and long "
             "messages can't be put together")
    if one.out_of_order:
        # A few are the queues of a network card, many a merged file.
        many = one.out_of_order > one.packet_count / 1000 and one.largest_step_back > 1.0
        tell("warning" if many else "info", "Packets out of order",
             f"{plural(one.out_of_order, 'packet')} earlier than the one before, by "
             + (f"up to {format_duration(one.largest_step_back)}: " if one.largest_step_back >= 0.0001 else "less than 0.1 ms: ")
             + ("files put together, or an altered one" if many else "as the queues of a network card leave them"))
    if one.bad_times:
        tell("warning", "Impossible times",
             f"{plural(one.bad_times, 'packet')} from before 1990 or from the future: the clock was wrong, so times prove nothing here")
    if one.capture_filters:
        tell("info", "Captured through a filter", f"{', '.join(one.capture_filters)}: other traffic isn't in the file")
    if one.secret_blocks or "CLIENT_RANDOM" in one.comment:
        tell("low", "Session keys in the file", "whoever gets the file can decrypt the TLS connections that they belong to")
    return out


def analyze_pcapmeta(path: Path, show_status: bool = True) -> PcapMetaSummary:
    try:
        meta = load_capture_meta(path)
    except Exception as exc:  # noqa: BLE001 -- a file nobody can read still gets its report
        return PcapMetaSummary(path=path, file_type="unknown", errors=[f"{type(exc).__name__}: {exc}"])

    errors: list[str] = []
    interfaces = [dict(row) for row in meta.interfaces or [] if isinstance(row, dict)]  # type: ignore[attr-defined]
    dropped = [int(row["dropcount"]) for row in interfaces if row.get("dropcount") is not None]
    packets = out_of_order = truncated = bad_times = commented = wire = held = silence_packet = 0
    first = last = previous = None
    step_back = silence = 0.0
    seen_on: Counter[str] = Counter()
    ending = Ending()
    future = time.time() + 86_400
    try:
        for pkt in iter_packets(path, show_status=show_status, lite=True):
            packets += 1
            length, on_wire = len(frame_bytes(pkt)[0]), packet_wirelen(pkt)
            ending.add(length, pkt)
            wire += on_wire
            held += length
            truncated += length < on_wire
            commented += bool(getattr(pkt, "comments", None))
            name = getattr(pkt, "sniffed_on", None)
            if name:
                seen_on[str(name)] += 1
            ts = time_of(pkt)
            if ts is None:
                continue
            if previous is not None:
                if ts < previous:
                    out_of_order += 1
                    step_back = max(step_back, previous - ts)
                elif ts - previous > silence:
                    silence, silence_packet = ts - previous, packets
            previous = ts
            first = ts if first is None or ts < first else first
            last = ts if last is None or ts > last else last
            bad_times += ts < _EARLIEST or ts > future
    except Exception as exc:  # noqa: BLE001 -- what was read so far is still reported
        errors.append(f"{type(exc).__name__}: {exc}")
    try:
        sha256, sha1 = capture_hashes(path)
    except Exception as exc:  # noqa: BLE001
        sha256 = sha1 = None
        errors.append(f"{type(exc).__name__}: {exc}")
    for row in interfaces:
        name = str(row.get("if_name") or "")
        if seen_on[name]:
            row["packets"] = seen_on[name]

    damage = ending.told(path)
    if meta.file_type == "pcap":
        truncated -= "in the middle of packet" in damage
    elif not packets and meta.file_type != "pcapng":
        errors.append(f"The file {why_not_a_capture(path)}.")
    summary = PcapMetaSummary(
        path=path, file_type=meta.file_type, size_bytes=meta.size_bytes,
        linktype=int(meta.linktype) if isinstance(meta.linktype, int) else None, snaplen=int(meta.snaplen) if isinstance(meta.snaplen, int) else None,
        precision=_precision(path, interfaces, meta.file_type), interfaces=interfaces, dropcount=sum(dropped) if dropped else None,
        hardware=meta.capture_hardware or "", system=meta.capture_os or "", application=meta.capture_application or "",
        comment=meta.capture_comment or "",
        commented_packets=commented, secret_blocks=meta.secret_blocks, sha256=sha256, sha1=sha1, packet_count=packets, wire_bytes=wire,
        captured_bytes=held,
        first_seen=first, last_seen=last, out_of_order=out_of_order, largest_step_back=step_back, truncated=truncated, bad_times=bad_times,
        longest_silence=silence, silence_packet=silence_packet,
        capture_filters=sorted({str(row["if_filter"]) for row in interfaces if row.get("if_filter")}), damage=damage, errors=errors,
    )
    summary.detections.extend(_findings(summary))
    return summary


def capture_length(summary: PcapMetaSummary) -> Optional[float]:
    """Seconds from the earliest to the latest packet."""
    return summary.last_seen - summary.first_seen if summary.first_seen is not None and summary.last_seen is not None else None

