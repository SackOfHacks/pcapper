"""IEC 61850 Sampled Values: the streams of current and voltage that merging
units publish for protection and metering (IEC 61850-9-2).

A stream counts its samples (smpCnt) and begins again every second. A number
that comes twice within half a second, with other values, has two senders."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, Optional

from .goose import ethernet_payload
from .industrial_helpers import IndustrialAnomaly, _ethertype_prefilter
from .mms_wire import integer, read_tlv, tlvs
from .pcap_cache import PassStats, PcapMeta, frame_number, iter_packets
from .utils import memoize_analysis, plural, safe_float, text_of

SV_ETHERTYPE = 0x88BA
_SYNC = {0: "none", 1: "local clock", 2: "global clock"}
_COPY, _SOON = 0.0001, 0.5  # seconds: the same frame captured twice; the same number again, before the count begins anew
_HOUSEKEEPING = 2_000  # samples remembered of a stream


class SvSample(NamedTuple):
    """One sample of every channel of a stream."""

    sv_id: str
    dataset: str
    count: int
    revision: int
    sync: int
    data: bytes


def parse_sv(payload: bytes) -> Optional[tuple[int, bool, list[SvSample]]]:
    """(APPID, simulated, samples) of what stands behind the EtherType, None
    when it isn't whole."""
    size = int.from_bytes(payload[2:4], "big")
    if len(payload) < 8 or size < 8:
        return None
    # Some merging units leave the APPID and the length itself out of the length.
    end = len(payload) if size + 4 == len(payload) else size
    tag, body, _next = read_tlv(payload[8:end], 0) if end <= len(payload) else (None, b"", 0)
    if tag != 0x60:
        return None
    samples = []
    for kind, units in tlvs(body):
        for _tag, unit in tlvs(units) if kind == 0xA2 else ():
            said = dict(tlvs(unit))
            count = integer(said.get(0x82, b""), False)
            if count is not None:
                samples.append(SvSample(text_of(said.get(0x80, b"")).strip("\0"), text_of(said.get(0x81, b"")).strip("\0"), count,
                                        integer(said.get(0x83, b""), False) or 0, integer(said.get(0x85, b""), False) or 0, said.get(0x87, b"")))
    return (int.from_bytes(payload[:2], "big"), bool(payload[4] & 0x80), samples) if samples else None


@dataclass
class SvStream:
    """A stream of samples, and who publishes it."""

    sv_id: str
    publisher: str
    group: str
    app_id: str
    dataset: str = ""
    marks: str = ""  # "simulated"
    frames: int = 0
    sample_count: int = 0
    missing_count: int = 0  # samples that the capture lacks, by their numbers
    sync: list[str] = field(default_factory=list)  # what the samples are timed by
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass
class SvSummary:
    path: Path
    total_packets: int = 0
    sv_packets: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    duration_seconds: Optional[float] = None
    streams: list[SvStream] = field(default_factory=list)
    anomalies: list[IndustrialAnomaly] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class _Stream:
    def __init__(self, row: SvStream, packet: int, ts: Optional[float]) -> None:
        self.row, self.packet, self.ts = row, packet, ts
        self.last: Optional[SvSample] = None
        self.recent: OrderedDict[int, tuple[bytes, Optional[float]]] = OrderedDict()
        self.twins: list[tuple[int, Optional[float], int]] = []  # packet, time and number of samples that came twice
        self.steps: list[tuple[str, int, Optional[float], str]] = []  # what changed: title, packet, time, text

    def add(self, sample: SvSample, packet: int, ts: Optional[float]) -> None:
        known = self.recent.get(sample.count)
        if known is not None and (ts is None or known[1] is None or abs(ts - known[1]) < _SOON):
            if known[0] != sample.data:
                self.twins.append((packet, ts, sample.count))
            return
        self.recent.pop(sample.count, None)
        self.recent[sample.count] = sample.data, ts
        if len(self.recent) > _HOUSEKEEPING:
            self.recent.popitem(last=False)
        row, last = self.row, self.last
        row.sample_count += 1
        sync = _SYNC.get(sample.sync, f"clock {sample.sync}")
        if last is not None:
            if last.count < sample.count:
                row.missing_count += sample.count - last.count - 1
            if sample.revision != last.revision:
                self.steps.append(("Sampled values configuration changed", packet, ts, f"revision {last.revision} -> {sample.revision}"))
            if sample.sync != last.sync and not sample.sync:
                self.steps.append(("Merging unit lost its time source", packet, ts, f"timed by {_SYNC.get(last.sync, 'a clock')} until then"))
        if sync not in row.sync:
            row.sync.append(sync)
        self.last = sample


def _tell(out: SvSummary, streams: list[_Stream]) -> None:
    """The findings about one stream, by who sends it."""
    streams.sort(key=lambda stream: stream.packet)
    first = streams[0].row
    for stream in streams:
        row = stream.row

        def note(severity: str, title: str, text: str, src: str, dst: str, packet: int, ts: Optional[float], attack: str = "") -> None:
            out.anomalies.append(IndustrialAnomaly(severity, title, f"{row.sv_id}: {text}", src, dst, ts or 0.0, attack=attack,
                                                   evidence=[f"packet {packet}"]))

        if row.marks:
            note("MEDIUM", "Simulated sampled values", f"{plural(row.sample_count, 'sample')} with the test bit; a device in test mode acts on them "
                 "instead of the real ones", row.publisher, row.group, stream.packet, stream.ts)
            continue
        if row.publisher != first.publisher:
            note("HIGH", "Second sender of a stream of sampled values", f"{plural(row.sample_count, 'sample')}; the publisher is {first.publisher}",
                 row.publisher, row.group, stream.packet, stream.ts, "T1692.002")
            continue
        if stream.twins:
            packet, ts, number = stream.twins[0]
            note("HIGH", "Sampled values forged",
                 f"{plural(len(stream.twins), 'number')} used twice, with other values the second time, the first {number:,}",
                 row.publisher, row.group, packet, ts, "T1692.002")
        for title, packet, ts, text in stream.steps[:5]:
            note("MEDIUM", title, text, "", row.publisher, packet, ts)


@memoize_analysis
def analyze_sv(path: Path, show_status: bool = True, packets: Optional[list[object]] = None, meta: Optional[PcapMeta] = None) -> SvSummary:
    out, stats, counted, damaged = SvSummary(path), PassStats(), 0, 0
    streams: dict[tuple[str, int, bool], dict[str, _Stream]] = {}  # by the publisher
    for pkt in iter_packets(path, packets=packets, meta=meta, show_status=show_status, lite=True, prefilter=_ethertype_prefilter(SV_ETHERTYPE),
                            stats=stats):
        counted += 1
        found = ethernet_payload(pkt, SV_ETHERTYPE)
        if found is None:
            continue
        src, dst, payload = found
        packet, ts = frame_number(pkt, stats.position(counted)), safe_float(getattr(pkt, "time", None))
        out.sv_packets += 1
        if ts is not None:
            out.first_seen = ts if out.first_seen is None else min(out.first_seen, ts)
            out.last_seen = ts if out.last_seen is None else max(out.last_seen, ts)
        said = parse_sv(payload)
        if said is None:
            damaged += 1
            continue
        app_id, simulated, samples = said
        for name in dict.fromkeys(sample.sv_id for sample in samples):
            senders = streams.setdefault((name, app_id, simulated), {})
            stream = senders.get(src)
            if stream is None:
                row = SvStream(name or "(no name)", src, dst, f"0x{app_id:04X}", samples[0].dataset, "simulated" if simulated else "", first_seen=ts,
                               last_seen=ts)
                stream = senders[src] = _Stream(row, packet, ts)
            row = stream.row
            row.frames += 1
            if ts is not None:
                row.first_seen, row.last_seen = min(row.first_seen or ts, ts), max(row.last_seen or ts, ts)
            for sample in samples:
                if sample.sv_id == name:
                    stream.add(sample, packet, ts)
    out.total_packets = stats.packets if stats.active else counted
    if damaged:
        out.errors.append(f"{plural(damaged, 'frame')} of sampled values not read: cut short, or not as long as they say.")
    if out.first_seen is not None and out.last_seen is not None:
        out.duration_seconds = out.last_seen - out.first_seen
    for senders in streams.values():
        _tell(out, list(senders.values()))
        out.streams += [stream.row for stream in senders.values()]
    return out
