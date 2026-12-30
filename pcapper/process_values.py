"""The values of a process as a capture shows them: what each register, tag or
point of a station stood at whenever it was read, reported or written."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Optional

from .utils import env_int

_MOST_WRITES = env_int("PCAPPER_MAX_VALUE_CHANGES", 20_000, minimum=1)


@dataclass
class ProcessValue:
    """A value that moved, or that somebody wrote."""

    device: str
    place: str  # "unit 1 holding register 5"
    min_value: float
    max_value: float
    last_value: float
    seen_count: int = 0  # how often it was read, reported or written
    change_count: int = 0  # how often it was not what it had been
    write_count: int = 0
    writers: Counter[str] = field(default_factory=Counter)
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    protocol: str = ""


@dataclass
class ValueWrite:
    """A write that moved a value, with what was known of it until then."""

    ts: Optional[float]
    packet: int
    client: str
    device: str
    place: str
    old: Optional[float]  # None when it had not been seen before
    new: float
    min_value: Optional[float]  # of all that it stood at before
    max_value: Optional[float]
    seen_count: int
    protocol: str = ""


class _Point:
    __slots__ = ("last", "low", "high", "seen", "changed", "first_ts", "last_ts", "low_ts", "high_ts")

    def __init__(self, value: float, ts: Optional[float]) -> None:
        self.last = self.low = self.high = value
        self.seen, self.changed = 1, 0
        self.first_ts = self.last_ts = self.low_ts = self.high_ts = ts


class Values:
    """Follows the points of a protocol's devices. A key begins with the
    device; ``name`` puts the rest of it into words."""

    def __init__(self, name: Callable[..., str] = str, most: int = 200_000) -> None:
        self.name, self.most = name, most
        self.points: dict[tuple, _Point] = {}
        self.writers: dict[tuple, Counter[str]] = {}
        self.writes: list[ValueWrite] = []
        self.full = False  # not all that was seen could be kept

    def saw(self, key: tuple, value: float, ts: Optional[float]) -> None:
        """A value that was read or reported."""
        if value != value:  # not a number
            return
        point = self.points.get(key)
        if point is None:
            if len(self.points) < self.most:
                self.points[key] = _Point(value, ts)
            else:
                self.full = True
            return
        point.seen += 1
        point.last_ts = ts
        if value == point.last:
            return
        point.changed += 1
        point.last = value
        if value < point.low:
            point.low, point.low_ts = value, ts
        elif value > point.high:
            point.high, point.high_ts = value, ts

    def wrote(self, key: tuple, value: float, client: str, origin: Any) -> None:
        """A value that a client wrote and the device did not refuse;
        ``origin`` is the number and time of the packet."""
        if value != value:
            return
        point = self.points.get(key)
        if point is None or point.last != value:
            if len(self.writes) < _MOST_WRITES:
                known = (point.last, value, point.low, point.high, point.seen) if point is not None else (None, value, None, None, 0)
                self.writes.append(ValueWrite(origin[1], origin[0], client, key[0], self.name(*key[1:]), *known))
            else:
                self.full = True
        self.saw(key, value, origin[1])
        if key in self.points:
            self.writers.setdefault(key, Counter())[client] += 1

    def rows(self) -> list[ProcessValue]:
        """Those that were written or moved, see :func:`in_order`."""
        rows = []
        for key, point in self.points.items():
            writers = self.writers.get(key)
            if writers or point.changed:
                rows.append(ProcessValue(
                    key[0], self.name(*key[1:]), point.low, point.high, point.last, point.seen, point.changed,
                    sum(writers.values()) if writers else 0, writers or Counter(), point.first_ts, point.last_ts))
        return sorted(rows, key=in_order)


def in_order(row: ProcessValue) -> tuple:
    """Those written first, then those that moved most; "coil 9" before "coil 10"."""
    words = [(len(part.lstrip("0")), part.lstrip("0")) if at % 2 else part for at, part in enumerate(re.split(r"([0-9]+)", row.place))]
    return not row.write_count, -row.change_count, -row.write_count, row.device, words
