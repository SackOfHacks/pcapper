"""Arithmetic on TCP sequence numbers, which start over behind 2**32."""

from __future__ import annotations

SEQ_MODULO = 1 << 32
_SEQ_HALF = SEQ_MODULO >> 1


def relative_seq(seq: int, base: int) -> int:
    """How far ``seq`` lies behind ``base``: negative when it lies before it.
    Of the two ways round, the shorter one counts, as in TCP itself, so a
    transfer that passes 2**32 stays in order."""
    return ((seq - base + _SEQ_HALF) % SEQ_MODULO) - _SEQ_HALF
