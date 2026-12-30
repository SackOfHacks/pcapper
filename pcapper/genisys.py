"""Genisys, how the office of a railway polls and controls its field units
(Union Switch & Signal), over TCP usually on port 10001: what was ordered at
which station, and what the stations indicate.

That port has other users, so a packet is told by its frames, on any port. The
layout and the functions are those of CISA's parser (icsnpp-genisys). There is
no way to refuse an order: a station answers it, or doesn't."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import Act, Exchanges, Place, PointOrders, Talk, Tally
from .process_values import Values
from .rocplus import crc16_modbus
from .utils import memoize_analysis, some

_END, _ESCAPE = 0xF6, 0xF0
_LONGEST = 1_100
_ACKNOWLEDGE, _INDICATION, _CHECKBACK, _COMMON, _POLL, _CONTROL, _EXECUTE = 0xF1, 0xF2, 0xF3, 0xF9, 0xFB, 0xFC, 0xFE
_FUNCTIONS = {
    # from the field unit
    _ACKNOWLEDGE: ("Acknowledge", ""), _INDICATION: ("Indication data", ""), _CHECKBACK: ("Control checkback", ""),
    # from the office
    _COMMON: ("Common control", "control"), 0xFA: ("Acknowledge and poll", "read"), _POLL: ("Poll", "read"), _CONTROL: ("Control data", "control"),
    0xFD: ("Recall", "read"), _EXECUTE: ("Execute controls", "control"),
}
_MODE = 0xE0  # the address of the byte that says how a station works
_TO_ALL = Act("HIGH", "Command to all stations over Genisys", "Command to all stations", "T1692.001")


class GenisysFrame(NamedTuple):
    function: int
    station: int
    values: tuple[tuple[int, int], ...]  # (address of a byte, value)


def _plain(data: bytes) -> Optional[bytes]:
    """Between the first and the last byte of a frame, 0xF0 to 0xFF go as 0xF0
    and their low four bits. None for bytes that don't."""
    body, escaped = bytearray(), False
    for byte in data:
        if escaped:
            if byte > 0x0F:
                return None
            body.append(_ESCAPE | byte)
            escaped = False
        elif byte == _ESCAPE:
            escaped = True
        elif byte > _ESCAPE:
            return None
        else:
            body.append(byte)
    return None if escaped else bytes(body)


def _frame(raw: bytes) -> Optional[GenisysFrame]:
    """A function byte, the station, (address, value) pairs, a CRC-16 and 0xF6.
    An acknowledgement, and a poll of nothing but the station, have no CRC. In
    CISA's capture it starts with 0xFFFF and its bytes go as they are; others
    start with 0, and write them like the rest."""
    function, data = raw[0], raw[1:-1]
    body = _plain(data)
    if body is not None and len(body) == 1 and function in (_ACKNOWLEDGE, _POLL):
        return GenisysFrame(function, body[0], ())
    if function in _FUNCTIONS and function != _ACKNOWLEDGE:
        for said, check in ((body or b"")[:-2], (body or b"")[-2:]), (_plain(data[:-2]), data[-2:]):
            if said and len(check) == 2:
                text = bytes((function, *said))
                if int.from_bytes(check, "little") in (crc16_modbus(text), crc16_modbus(text, 0)):
                    return GenisysFrame(function, said[0], tuple(zip(said[1::2], said[2::2])))
    return None


def _size(data: bytes) -> Optional[int]:
    """The length of the frame that ``data`` opens with: 0 for none, None for
    one whose end has not come."""
    if data[0] not in _FUNCTIONS:
        return 0
    first = data.find(_END, 1)
    if first < 0:
        return None if len(data) < _LONGEST else 0
    for end in range(first, min(first + 3, len(data))):  # a CRC may hold the byte that ends a frame
        if data[end] == _END and _frame(data[: end + 1]) is not None:
            return end + 1
    return None if len(data) < first + 3 else 0


def parse_genisys(payload: bytes) -> list[GenisysFrame]:
    """The frames that fill ``payload``; none when anything else is in it."""
    frames: list[GenisysFrame] = []
    at = 0
    while at < len(payload):
        size = _size(payload[at:])
        frame = _frame(payload[at : at + size]) if size else None
        if frame is None or not size:
            return []
        frames.append(frame)
        at += size
    return frames


def _signature(payload: bytes) -> bool:
    return payload[:1] != b"" and payload[0] in _FUNCTIONS and payload[-1] == _END and bool(parse_genisys(payload))


class _Order(NamedTuple):
    values: tuple[tuple[int, int], ...]
    origin: Any


class _Reader(Exchanges):
    protocol = "Genisys"

    def __init__(self) -> None:
        super().__init__()
        self.values = Values(lambda station, what, address: f"station {station} {what} byte {address}")
        self.points = PointOrders("Genisys")
        self.orders: dict[tuple[Talk, int], _Order] = {}  # that wait for the station's answer
        self.armed: dict[tuple[tuple[str, str], int], dict[int, int]] = {}  # controls that a station repeated, and waits to execute
        self.stations: dict[tuple[tuple[str, str], int], Tally] = {}  # by client, device and station: what was asked
        self.heard: dict[tuple[str, str], set[int]] = {}  # the stations that answered

    def size(self, data: bytes) -> Optional[int]:
        return _size(data)

    def role(self, payload: bytes) -> Optional[bool]:
        return payload[0] >= _COMMON

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        frame = _frame(raw)
        assert frame is not None  # size() took it
        station, key = frame.station, (talk, frame.station)
        name, kind = _FUNCTIONS[frame.function]
        if not kind:
            self.answered(talk, station)
            self._ordered(key, "", frame.function == _CHECKBACK)
            self.heard.setdefault(talk.pair, set()).add(station)
            if frame.function == _INDICATION:
                for address, value in frame.values:
                    if address != _MODE:
                        self.values.saw((talk.server, station, "indication", address), value, origin[1])
            return [name]
        self._ordered(key, None)
        if frame.function == _COMMON:  # none answers
            self.done(talk, name, kind, origin, _TO_ALL, ", ".join(f"byte {address}: {value:02x}" for address, value in frame.values[:8]))
            return [name]
        self.asked(talk, station, name, kind, origin)
        self.stations.setdefault((talk.pair, station), Tally()).add(origin, None)
        if kind == "control":
            values = frame.values if frame.function == _CONTROL else tuple(self.armed.pop((talk.pair, station), {}).items())
            self.orders[key] = _Order(values, origin)
        return [name]

    def _ordered(self, key: tuple[Talk, int], refusal: Optional[str], repeated: bool = False) -> None:
        """What came of the last order to a station; ``repeated`` when it said
        the controls back, to have them confirmed."""
        order = self.orders.pop(key, None)
        if order is None:
            return
        talk, station = key
        places = [Place(station, "byte", address) for address, _value in order.values] or [Place(station)]
        self.points.settle(talk.pair, "switch", " ".join(f"{value:02x}" for _address, value in order.values), places, order.origin, refusal,
                           select=repeated)
        if repeated:
            self.armed.setdefault((talk.pair, station), {}).update(order.values)
        elif refusal is not None:
            for address, value in order.values:
                self.values.wrote((talk.server, station, "control", address), value, talk.client, order.origin)

    def tell(self) -> None:
        for key in list(self.orders):
            self._ordered(key, None)
        for (pair, station), tally in self.stations.items():
            if station not in self.heard.get(pair, ()):
                self.points.vain(pair, "stations", [Place(station)], (tally.packet, tally.first), None)
        super().tell()
        self.points.tell(self)
        for (client, device), stations in self.heard.items():
            self.artifact("device", f"{'stations' if len(stations) > 1 else 'station'} {some(sorted(stations), 10)}", device, client, (0, None))


@memoize_analysis
def analyze_genisys(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(port_key="genisys", path=path, protocol_name="Genisys", signature_matcher=_signature, reader=_Reader(),
                                 show_status=show_status)
