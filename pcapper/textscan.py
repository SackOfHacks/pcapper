"""Text searches whose cost stays linear in what the wire supplies.

Python's ``re`` backtracks. A search such as ``[\\w. -]+\\.(?:exe|dll)`` over a
run of n characters that never reaches ``.exe`` tries every start and, from
each, gives back every character: n * n steps. One 60 KB datagram of the
letter "a" took over a minute per pattern, and a dozen analyses each looked
for file names that way. The bytes are the adversary's to choose, so that is
a way to keep a capture from being read at all.
"""

from __future__ import annotations

import re


class SuffixedRun:
    """``re.compile(run + suffix).findall`` in linear time.

    ``run`` is a greedy run of a character class (with whatever may start it)
    and ``suffix`` a pattern that starts with a literal and whose characters
    all belong to that class: a file name and its extension, a host name and
    its top-level domain. The greedy match from a run's first character ends
    at the last suffix in the run; when there is none, no later start in the
    run can match either. So one pass over the runs and one over the suffixes
    find what the backtracking search finds, in the same order.

    ``min_run`` is the least number of characters before the suffix.
    """

    def __init__(self, run: str, suffix: str, flags: int = 0, *, min_run: int = 1) -> None:
        self.pattern = run + suffix
        self._run = re.compile(run, flags)
        self._suffix = re.compile(suffix, flags)
        self._min_run = min_run

    def findall(self, text: str) -> list[str]:
        out: list[str] = []
        suffixes = self._suffix.finditer(text)
        hit = next(suffixes, None)
        if hit is None:  # nearly every payload: no extension anywhere
            return out
        for run in self._run.finditer(text):
            start, end = run.span()
            last = None
            while hit is not None and hit.start() < end:
                if hit.start() >= start + self._min_run:
                    last = hit
                hit = next(suffixes, None)
            if last is not None:
                out.append(text[start : last.end()])
            if hit is None:
                break
        return out
