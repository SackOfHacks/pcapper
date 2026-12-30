"""IEC 60870-5-104: what a control center commanded at which points of which
stations, and whether they confirmed it."""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Iterable, Optional

from . import iec_wire as wire
from .industrial_helpers import IndustrialAnalysis, analyze_port_protocol
from .ot_acts import OtReader, Place, PointOrders, Talk
from .utils import memoize_analysis

IEC104_PORT = 2404
ACKNOWLEDGED = "Acknowledgement (S-frame)"
_WAITING = 50_000


class Orders:
    """The commands of a control station with the answers to them, for -104 and
    -101: both carry the same data units. In -101 the size of a point's address
    isn't on the wire (``numbered`` False): there only the station is told."""

    def __init__(self, protocol: str, reader: OtReader, numbered: bool = True) -> None:
        self.protocol, self.reader, self.numbered = protocol, reader, numbered
        self.waiting: OrderedDict[tuple, list[tuple[wire.Asdu, Any]]] = OrderedDict()
        self.points = PointOrders(protocol)

    def order(self, unit: wire.Asdu, talk: Talk, origin: Any) -> str:
        """A unit in control direction; the name it counts under."""
        self.waiting.setdefault((talk, unit.type, unit.station), []).append((unit, origin))
        if len(self.waiting) > _WAITING:
            (old, *_rest), left = self.waiting.popitem(last=False)
            for one, at in left:
                self.settle(one, old, at, None)
        return self.name(unit)

    @staticmethod
    def selects(unit: wire.Asdu) -> bool:
        """The command arms a point for the one that switches it."""
        return unit.type in wire.SWITCHING | wire.SETPOINTS and bool(unit.points) and wire.is_select(unit.type, unit.points[0][1])

    def name(self, unit: wire.Asdu) -> str:
        return wire.type_name(unit.type) + (", cancel" if unit.cause == wire.DEACTIVATION else "") + (", select" if self.selects(unit) else "")

    def answer(self, unit: wire.Asdu, talk: Talk) -> bool:
        """A unit from the station; whether it answers an order."""
        queue = self.waiting.get((talk, unit.type, unit.station))
        if unit.refusal is None or not queue:
            return False
        selects = bool(unit.points) and wire.is_select(unit.type, unit.points[0][1])
        first = unit.points[0][0] if unit.points else None
        for number, (asked, origin) in enumerate(queue):
            if (asked.points[0][0] if asked.points else None) == first and (
                    not asked.points or wire.is_select(asked.type, asked.points[0][1]) == selects):
                del queue[number]
                if not queue:
                    del self.waiting[(talk, unit.type, unit.station)]
                self.settle(asked, talk, origin, unit.refusal)
                return True
        return False

    def report(self, unit: wire.Asdu, talk: Talk, origin: Any) -> None:
        """What the station says its points stand at."""
        for address, element in unit.points if unit.type < 45 and self.numbered else ():
            value = wire.number(unit.type, element)
            if value is not None:
                self.reader.values.saw((talk.server, f"station {unit.station} point {address}"), value, origin[1])

    def finish(self) -> None:
        for (talk, *_rest), queue in self.waiting.items():
            for unit, origin in queue:
                self.settle(unit, talk, origin, None)
        self.waiting.clear()

    def settle(self, unit: wire.Asdu, talk: Talk, origin: Any, refusal: Optional[str]) -> None:
        code, pair = unit.type, talk.pair
        words, _, how = self.name(unit).partition(" (")
        kind = "read" if code not in wire.COMMANDED or unit.test else "setup" if self.selects(unit) else (
            "write" if code in wire.PARAMETERS | wire.SETPOINTS else "control")
        self.reader.operation(words + how.partition(")")[2], kind, talk, refusal, origin)
        whole = code in (wire.CLOCK, wire.RESET) or not unit.points or not self.numbered  # the first two go to the station, their point is always 0
        places = [Place(unit.station)] if whole else [Place(unit.station, "point", address) for address, _element in unit.points]
        if refusal == "unknown station address":
            self.points.vain(pair, "stations", [Place(unit.station)], origin, refusal)
        elif refusal == "unknown point address":
            self.points.vain(pair, "points", places, origin, refusal)
        if kind == "read" or unit.cause != wire.ACTIVATION:
            return
        about = "switch" if code in wire.SWITCHING else "setpoint" if code in wire.SETPOINTS else "parameter" if (
            code in wire.PARAMETERS) else "clock" if code == wire.CLOCK else "reset"
        self.points.settle(pair, about, wire.value_text(code, unit.points[0][1]) if unit.points else "", places, origin, refusal, self.selects(unit))
        for address, element in unit.points if self.numbered and not refusal and not self.selects(unit) else ():
            value = wire.number(code, element)
            if value is not None:
                self.reader.values.wrote((talk.server, f"station {unit.station} point {address}"), value, talk.client, origin)


class _Reader(OtReader):
    size = staticmethod(wire.apdu_size)
    home = frozenset({IEC104_PORT})

    def __init__(self) -> None:
        super().__init__()
        self.orders = Orders("IEC-104", self)

    def message(self, raw: bytes, talk: Talk, asks: bool, origin: Any) -> Iterable[str]:
        supervises = raw[2] & 3
        if supervises == 3:
            name = wire.LINK[raw[2]]
            return [name]
        if supervises == 1:
            return [ACKNOWLEDGED]
        unit = wire.read_asdu(raw[6:])
        if unit is None:
            return []
        if asks:
            return [self.orders.order(unit, talk, origin)]
        self.orders.answer(unit, talk)
        self.orders.report(unit, talk, origin)
        return [f"{wire.type_name(unit.type)}: {wire.CAUSES.get(unit.cause, f'cause {unit.cause}')}"]

    def tell(self) -> None:
        self.orders.finish()
        self.orders.points.tell(self)


@memoize_analysis
def analyze_iec104(path: Path, show_status: bool = True) -> IndustrialAnalysis:
    return analyze_port_protocol(
        port_key="iec104", path=path, protocol_name="IEC-104", tcp_ports={IEC104_PORT}, reader=_Reader(), show_status=show_status)
