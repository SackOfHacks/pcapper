"""How regular a series of events is: the one measure every report uses for
traffic that repeats on a schedule.

A check-in rarely keeps perfect time. It starts irregularly and then settles,
takes two connections instead of one, skips a turn, or is spread on purpose.
So the intervals are not averaged. :func:`cadence` looks for the largest group
of equal ones, and works out how likely events that have nothing to do with
each other are to be spaced like that.

Regular is not yet malicious: a PLC is polled, a clock is set and a mailbox is
read on a schedule too. Whose schedule it is, :mod:`pcapper.beacon` judges.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable, Optional, Sequence

# Faster than this is polling or streaming, and less time shows no schedule yet.
MIN_INTERVAL = 2.0
MIN_SPAN = 40.0
MIN_REGULAR = 4
# Events closer together than this are one check-in: a request with its result
# posted back, a page with its parts, a name looked up twice.
_TOGETHER = (1.0, 3.0, 10.0, 30.0)
# How far intervals may stray to count as equal, and how many then have to.
# Half of an interval is as far as implants are usually told to spread it.
_WIDTHS = ((0.02, MIN_REGULAR, 0.5), (0.05, MIN_REGULAR, 0.5), (0.10, MIN_REGULAR, 0.5), (0.25, 10, 0.75))
# One in 10,000: a capture holds that many series of events.
_CHANCE = -4.0
# How much of the time a schedule has to be kept: a handful of attempts now
# and another handful an hour later are none. Long runs make up for pauses,
# since a laptop is asleep at night.
_KEPT = 0.25
_WELL_KEPT = 20
_LONG_RUN = 4


@dataclass(frozen=True)
class Cadence:
    interval: float  # seconds from one check-in to the next
    jitter: float  # how far the regular intervals stray from it, as a share of it
    regular: int  # intervals that keep to it
    intervals: int  # all there are from the first of these to the last
    first: float  # when the schedule starts and ends: the events may not
    last: float
    chance: float  # log10 of how likely unrelated events are to do this

    @property
    def count(self) -> int:
        """Check-ins, however many connections or packets each one took."""
        return self.intervals + 1

    @property
    def span(self) -> float:
        return self.last - self.first


def _check_ins(times: Sequence[float], together: float) -> list[float]:
    """The start of each group of ``times`` (sorted) with no longer pause than
    ``together`` in it."""
    starts: list[float] = []
    previous = -math.inf
    for moment in times:
        if moment - previous > together:
            starts.append(moment)
        previous = moment
    return starts


def _largest_group(intervals: Sequence[float], width: float) -> tuple[int, int]:
    """``(size, index of its first)`` of the largest group of ``intervals``
    (sorted) that all lie within ``width`` of its middle."""
    reach = (1 + width) / (1 - width)
    size = start = end = 0
    for i, shortest in enumerate(intervals):
        while end < len(intervals) and intervals[end] <= shortest * reach:
            end += 1
        if end - i > size:
            size, start = end - i, i
    return size, start


def _log_choices(n: int, k: int) -> float:
    return (math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)) / math.log(10)


def cadence(times: Iterable[float]) -> Optional[Cadence]:
    """The schedule that events at ``times`` keep, or None."""
    moments = sorted(times)
    if len(moments) <= MIN_REGULAR or moments[-1] - moments[0] < MIN_SPAN:
        return None
    found: list[tuple[bool, float, Cadence]] = []
    for together in _TOGETHER:
        starts = _check_ins(moments, together)
        if len(starts) <= MIN_REGULAR:
            break  # a longer pause only leaves fewer
        intervals = [b - a for a, b in zip(starts, starts[1:])]
        ranked = sorted(intervals)
        for width, least, share in _WIDTHS:
            regular, at = _largest_group(ranked, width)
            if regular < least or regular < share * len(intervals):
                continue
            shortest, middle, longest = ranked[at], ranked[at + regular // 2], ranked[at + regular - 1]
            # Unrelated events that never follow each other within ``together``
            # keep within ``width`` of an interval at most this often. The
            # first interval sets it, the others have to follow.
            odds = 2 * width / math.e * middle / (middle - together)
            if middle < MIN_INTERVAL or odds >= 1:
                continue
            chance = _log_choices(len(intervals), regular) + (regular - 1) * math.log10(odds)
            if chance > _CHANCE:
                continue
            kept = [i for i, interval in enumerate(intervals) if shortest <= interval <= longest]
            first, last = starts[kept[0]], starts[kept[-1] + 1]
            steady = sum(intervals[i] for i in kept) >= _KEPT * (last - first)
            runs = 1 + sum(b - a > 1 for a, b in zip(kept, kept[1:]))
            if last - first < MIN_SPAN or not (steady or regular >= max(_WELL_KEPT, _LONG_RUN * runs)):
                continue
            found.append((not steady, chance, Cadence(
                middle, (longest - shortest) / 2 / middle, regular, kept[-1] - kept[0] + 1, first, last, chance)))
    return min(found, key=lambda each: each[:2])[2] if found else None
