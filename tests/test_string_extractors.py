"""The C-speed string extractors return exactly what the byte loops they
replaced returned (copied below as the reference), for every buffer shape."""

from __future__ import annotations

import random

from pcapper.utils import extract_ascii_strings


def _ascii_ref(data: bytes, min_len: int, max_len: int) -> list[str]:
    results, current = [], bytearray()
    for b in data:
        if 32 <= b <= 126:
            current.append(b)
        else:
            if len(current) >= min_len:
                results.append(current.decode("latin-1", errors="ignore")[:max_len])
            current = bytearray()
    if len(current) >= min_len:
        results.append(current.decode("latin-1", errors="ignore")[:max_len])
    return results


def _buffers(seed: int = 1337, count: int = 3000):
    rng = random.Random(seed)
    for n in range(count):
        parts = []
        for _ in range(rng.randint(0, 12)):
            kind = rng.random()
            text = bytes(rng.choice(b"abcXYZ019 .:/\\-_~") for _ in range(rng.randint(0, 9)))
            if kind < 0.3:
                parts.append(b"".join(bytes([c, 0]) for c in text))  # a wide string
            elif kind < 0.45:
                parts.append(b"\x00" + b"".join(bytes([c, 0]) for c in text))  # shifted by one
            elif kind < 0.7:
                parts.append(text)
            else:
                parts.append(bytes(rng.randrange(256) for _ in range(rng.randint(0, 7))))
        data = b"".join(parts)
        yield (bytearray(data) if n % 7 == 0 else data), rng.choice((1, 2, 3, 4, 5)), rng.choice((3, 4, 200))


def test_ascii_runs_match_the_byte_loop() -> None:
    for data, min_len, max_len in _buffers():
        assert extract_ascii_strings(data, min_len, max_len) == _ascii_ref(bytes(data), min_len, max_len), data


def test_nothing_has_no_strings() -> None:
    assert extract_ascii_strings(b"", 4, 200) == []
