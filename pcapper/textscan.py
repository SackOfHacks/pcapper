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


# Bytes of suffix copies handed out before records are cut short: this many
# times the payload, and no more than the limit beyond its own size.
_RECORD_COPY_FACTOR = 8
_RECORD_COPY_LIMIT = 64 * 1024 * 1024


def magic_suffixes(payload: bytes, magics: tuple[bytes, ...]) -> list[bytes]:
    """``payload`` from each occurrence of each magic to its end.

    The fallback for a segment that starts mid-stream. Every occurrence used
    to copy the whole rest, so a 64 KB frame of nothing but ``\\xfeSMB``
    became half a gigabyte, and a 50 MB file copied over SMB, captured from
    its middle, twenty. The copies are budgeted; past that, a record ends
    where the next one starts.
    """
    budget = len(payload) + min((_RECORD_COPY_FACTOR - 1) * len(payload), _RECORD_COPY_LIMIT)
    records: list[bytes] = []
    for magic in magics:
        at = payload.find(magic)
        while at != -1:
            following = payload.find(magic, at + len(magic))
            end = len(payload)
            if end - at > budget and following != -1:
                end = following
            budget -= end - at
            records.append(payload[at:end])
            at = following
    return records
