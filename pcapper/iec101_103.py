"""IEC 60870-5-101 and -103 on IP: the serial frames of telecontrol stations
and protection relays, as terminal servers carry them on whatever port. They
are found by their shape and checksum.

How long the addresses of a station and its points are is a matter of
agreement in -101 and not on the wire, so a command is told with the link
address and its value, which stand at known places.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Optional

from . import iec_wire as wire
from .iec104 import Orders
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import OtReader, Talk, Tally
from .pcap_cache import PcapMeta
from .utils import memoize_analysis, some

_SECURITY = range(81, 96)  # not enough to know the protocol by: meters use the same frame


def _unit(frame: wire.Ft12) -> Optional[wire.Asdu]:
    """A -101 data unit behind a link address of one byte."""
    data = frame.data
    if len(data) < 6 or data[1] in range(114, 120) or wire.type_name(data[1]).startswith("ASDU") or not data[2] & 0x7F:
        return None
    cause = data[3]
    if cause & 0x3F not in wire.CAUSES:
        return None
    size = wire.element_size(data[1])
    points = ((0, data[-size:]),) if size and len(data) >= 6 + size else ()
    return wire.Asdu(data[1], cause & 0x3F, bool(cause & 0x40), bool(cause & 0x80), data[0], points)


def _is_telecontrol(payload: bytes) -> bool:
    if b"\x68" not in payload:
        return False
    for frame in wire.ft12_frames(payload):
        unit = _unit(frame)
        if unit is not None and unit.type not in _SECURITY or wire.is_relay_order(frame.data):
            return True
    return False


class _Reader(OtReader):
    def __init__(self) -> None:
        super().__init__()
        self.orders = Orders("IEC-101", self, numbered=False)
        self.relays: set[Talk] = set()  # connections that carry -103
        self.told: dict[tuple, tuple[str, Any]] = {}  # orders to relays that wait for an answer
        self.switched: dict[tuple[str, str], tuple[Tally, Counter[str]]] = {}

    def role(self, payload: bytes) -> Optional[bool]:
        for frame in wire.ft12_frames(payload):
            unit = _unit(frame)
            if frame.from_primary and wire.is_relay_order(frame.data):
                return True
            if unit is not None:  # a station that is asked in turn answers as the secondary one; others speak up by themselves
                return frame.from_primary and unit.type >= 45 and unit.type != 70 and unit.cause in (5, wire.ACTIVATION, wire.DEACTIVATION)
        return None

    def feed(self, payload: bytes, talk: Talk, asks: bool, origin: Any, seq: Optional[int], lost: int) -> list[str]:
        names: list[str] = []
        for frame in wire.ft12_frames(payload):
            names += self._frame(frame, talk, asks, origin)
        return names

    def _frame(self, frame: wire.Ft12, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        if asks and frame.from_primary and wire.is_relay_order(frame.data):
            self.relays.add(talk)
            return [self._relay_order(frame.data, talk, origin)]
        if talk in self.relays and not asks and frame.data[1:2]:
            return [self._relay_report(frame.data, talk)]
        unit = _unit(frame)
        if unit is None:
            return []
        if asks and unit.type >= 45 and unit.type != 70 and unit.cause in (5, wire.ACTIVATION, wire.DEACTIVATION):
            return [self.orders.order(unit, talk, origin)]
        self.orders.answer(unit, talk)
        self.orders.report(unit, talk, origin)
        return [f"{wire.type_name(unit.type)}: {wire.CAUSES[unit.cause]}"]

    def _relay_order(self, data: bytes, talk: Talk, origin: Any) -> str:
        code = data[1]
        name = f"Relay order: {wire.RELAY_ORDERS[code]}"
        if code == 20 and len(data) >= 8:
            value = {1: "OFF", 2: "ON"}.get(data[7] & 3, "neither ON nor OFF")
            place = f"relay {data[0]} function {data[5]} item {data[6]}"
            before = self.told.get((talk, *data[:1], *data[5:7]))
            if before is not None:
                self._settle(talk, *before, None)
            self.told[(talk, *data[:1], *data[5:7])] = (f"{place}: {value}", origin)
        else:
            # What these are answered with has no number that belongs to both.
            writes = code == 10 and len(data) > 3 and data[3] == 40
            self.operation(name, "write" if writes else "setup" if code == 6 else "read", talk, "", origin)
        return name

    def _relay_report(self, data: bytes, talk: Talk) -> str:
        code, cause = data[1], data[3] if len(data) > 3 else 0
        if code == 1 and cause in (20, 21) and len(data) >= 7:
            order = self.told.pop((talk, *data[:1], *data[5:7]), None)
            if order is not None:
                self._settle(talk, *order, "" if cause == 20 else "negative acknowledgement")
        return f"Relay report: {wire.RELAY_REPORTS.get(code, f'type {code}')}"

    def _settle(self, talk: Talk, place: str, origin: Any, refusal: Optional[str]) -> None:
        self.operation(f"Relay order: {wire.RELAY_ORDERS[20]}", "control", talk, refusal, origin)
        tally, places = self.switched.setdefault(talk.pair, (Tally(), Counter()))
        tally.add(origin, refusal)
        places[place] += 1
        self.acts.tell(*talk.pair, Tally().add(origin, refusal), "", "", "Relay switched", place, "")

    def tell(self) -> None:
        self.orders.finish()
        self.orders.points.tell(self)
        for (talk, *_place), order in self.told.items():
            self._settle(talk, *order, None)
        for pair, (tally, places) in self.switched.items():
            self.acts.tell(*pair, tally, "MEDIUM", "Relay switched over IEC-103", "", some([place for place, _count in places.most_common()]),
                           "T1692.001", places)


@memoize_analysis
def analyze_iec101_103(
    path: Path, show_status: bool = True, packets: list[object] | None = None, meta: PcapMeta | None = None
) -> IndustrialAnalysis:
    return analyze_port_protocol(
        path=path, protocol_name="IEC-101/103", signature_matcher=_is_telecontrol, reader=_Reader(), show_status=show_status,
        packets=packets, meta=meta)
