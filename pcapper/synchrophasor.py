"""IEEE C37.118 synchrophasors: which PMUs measure the grid, who receives
them, and whether somebody else turned a stream off.

A frame opens with AA and its type, says how long it is, and ends in a
checksum (CRC-CCITT). The commands go to the PMU (port 4712), the data to the
data concentrator, the PDC (over the same connection, or port 4713 on UDP).
"""

from __future__ import annotations

import binascii
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional

from .industrial_helpers import IndustrialAnalysis, IndustrialArtifact, analyze_port_protocol
from .ot_acts import OtReader, Talk, Tally
from .pcap_cache import PcapMeta
from .utils import memoize_analysis, plural, some

SYNCHROPHASOR_PORTS = {4712, 4713}
SYNC_BYTE = 0xAA
COMMAND = 4
C37118_FRAME_TYPES = {
    0: "Data frame", 1: "Header frame", 2: "Configuration frame 1", 3: "Configuration frame 2", COMMAND: "Command frame",
    5: "Configuration frame 3",
}
TURN_OFF, TURN_ON = 1, 2
C37118_COMMANDS = {
    TURN_OFF: "Turn data off", TURN_ON: "Turn data on", 3: "Send header", 4: "Send configuration 1", 5: "Send configuration 2",
    6: "Send configuration 3", 8: "Extended frame",
}
_HEAD = 14  # sync, size, ID code, second, fraction


def frame_size(data: bytes) -> Optional[int]:
    """How long the frame is that the bytes open with (see
    :class:`.tcp_order.Messages`)."""
    if data[0] != SYNC_BYTE:
        return 0
    if len(data) < 4:
        return None
    size = int.from_bytes(data[2:4], "big")
    return size if data[1] & 0x80 == 0 and data[1] >> 4 in C37118_FRAME_TYPES and size >= _HEAD + 2 else 0


def _configuration(frame: bytes) -> list[str]:
    """The PMUs of a configuration frame 1 or 2 and what they measure."""
    found = []
    at, blocks = _HEAD + 6, int.from_bytes(frame[_HEAD + 4:_HEAD + 6], "big")
    rate = int.from_bytes(frame[-4:-2], "big", signed=True)
    for _number in range(min(blocks, 256)):
        if at + 26 > len(frame) - 4:
            break
        phasors, analogs, digitals = (int.from_bytes(frame[at + 20 + n:at + 22 + n], "big") for n in (0, 2, 4))
        end = at + 26 + 16 * (phasors + analogs + 16 * digitals) + 4 * (phasors + analogs + digitals) + 4
        if end > len(frame) - 4:
            break
        hertz = 50 if frame[end - 3] & 1 else 60
        name = "".join(chr(byte) for byte in frame[at:at + 16] if 32 <= byte < 127).strip()
        found.append(f"PMU {name or 'without a name'}, ID {int.from_bytes(frame[at + 16:at + 18], 'big')}, {plural(phasors, 'phasor')}, "
                     f"{hertz} Hz grid, " + (f"{rate} frames a second" if rate > 0 else f"one frame every {-rate} s"))
        at = end
    return found


class _Reader(OtReader):
    size = staticmethod(frame_size)
    home = frozenset(SYNCHROPHASOR_PORTS)

    def __init__(self) -> None:
        super().__init__()
        self.pmus: dict[str, tuple[str, str, float]] = {}  # described by themselves: PMU, PDC, time
        # By ID code: who receives the stream, and when it was last turned on.
        self.receivers: dict[int, set[str]] = {}
        self.turned_on: dict[int, float] = {}
        # Each time it was turned off: talk, ID code, origin, when data came again.
        self.stops: list[list[Any]] = []
        self.unknown: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}
        self.broken = 0

    def role(self, payload: bytes) -> Optional[bool]:
        return payload[1] >> 4 == COMMAND if len(payload) >= 4 and frame_size(payload) else None

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        kind, code, ts = raw[1] >> 4, int.from_bytes(raw[4:6], "big"), origin[1] or 0.0
        if binascii.crc_hqx(raw[:-2], 0xFFFF) != int.from_bytes(raw[-2:], "big"):
            self.broken += 1
        if kind != COMMAND:
            if kind in (2, 3):
                for text in _configuration(raw):
                    self.pmus.setdefault(text, (talk.server, talk.client, ts))
            if kind == 0:
                self._receiver(code, talk.client)
                for stop in self.stops:
                    if stop[1] == code and stop[3] is None and ts > (stop[2][1] or 0.0):
                        stop[3] = ts
            return [C37118_FRAME_TYPES[kind]]
        order = int.from_bytes(raw[_HEAD:_HEAD + 2], "big")
        name = C37118_COMMANDS.get(order)
        if name is None:
            name = f"User-defined command {order}" if 0x100 <= order < 0x1000 else f"Reserved command {order}"
            tally, names = self.unknown.setdefault(talk.pair, (Tally(), Counter()))
            tally.add(origin, None)
            names[f"{name}, ID {code}"] += 1
        if order == TURN_OFF and len(self.stops) < 1000:
            self.stops.append([talk, code, origin, None])
        elif order == TURN_ON:
            self.turned_on[code] = ts
        if order in (TURN_ON, 3, 4, 5, 6):
            self._receiver(code, talk.client)
        # A PMU answers with frames, not with a code: no command is refused.
        self.operation(name, "control" if order in (TURN_OFF, TURN_ON) else "read", talk, "", origin)
        return [name]

    def _receiver(self, code: int, address: str) -> None:
        hosts = self.receivers.setdefault(code, set())
        if len(hosts) < 64:
            hosts.add(address)

    def tell(self) -> None:
        """A PDC turns its own stream off before it asks for the configuration
        and when it closes down. Somebody else who does so takes the
        operators' view of the grid."""
        dark: dict[tuple[str, str, bool], tuple[Tally, Counter[str], list[float]]] = {}
        for talk, code, origin, resumed in self.stops:
            if talk.client in self.receivers.get(code, ()):
                continue
            back = resumed or (self.turned_on.get(code, 0.0) if self.turned_on.get(code, 0.0) > (origin[1] or 0.0) else None)
            tally, pmus, gaps = dark.setdefault((*talk.pair, back is None), (Tally(), Counter(), []))
            tally.add(origin, "")
            pmus[f"PMU {code}"] += 1
            gaps.append((back or 0.0) - (origin[1] or 0.0))
        for (client, server, for_good), (tally, pmus, gaps) in dark.items():
            detail = f"{some(pmus)}, by a host that does not receive the stream; " + (
                "no data came after it" if for_good else f"data came again after {max(gaps):.1f} s")
            self.acts.tell(client, server, tally, "HIGH" if for_good else "MEDIUM", "PMU data turned off by another host", "Data turned off", detail,
                           "T0815", outcome="data stopped" if for_good else "data stopped for a while")
        for pair, (tally, names) in self.unknown.items():
            self.acts.note(*pair, tally, "LOW", "PMU commands outside the standard", some(names))

    def finish(self, analysis: IndustrialAnalysis) -> None:
        super().finish(analysis)
        analysis.artifacts += [IndustrialArtifact("device", text, *where) for text, where in self.pmus.items()]
        if self.broken:
            analysis.errors.append(f"{plural(self.broken, 'frame')} with a wrong checksum.")


@memoize_analysis
def analyze_synchrophasor(
    path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None
) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="synchrophasor", path=path, protocol_name="C37.118", tcp_ports=SYNCHROPHASOR_PORTS, udp_ports=SYNCHROPHASOR_PORTS,
        reader=_Reader(), show_status=show_status, packets=packets, meta=meta)
