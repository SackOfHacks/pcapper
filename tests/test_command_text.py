"""Which part of a line for cmd.exe is run, and which is only said."""

from __future__ import annotations

import pytest

from pcapper.command_lines import only_said


@pytest.mark.parametrize("line, said", [
    ("rem hostname", "rem hostname"), ("REM a & hostname", "REM a & hostname"), ("hostname", ""), ("echo hostname", "echo hostname"),
    ("echo a & hostname", "echo a "), ("hostname & echo b", " echo b"), ("echo a > run.bat", ""), ("echo a | more", ""), ('cmd /c "echo a"', "echo a"),
    ('echo "a & b"', 'echo "a & b"'), ("echo a^&b", "echo a^&b"), ("", ""),
])
def test_what_a_line_only_says(line: str, said: str) -> None:
    assert "".join(line[begin:end] for begin, end in only_said(line)).strip('"') == said.strip('"')


def test_long_lines_take_no_long_time() -> None:
    import time

    began = time.process_time()
    for line in ("echo " + "a&" * 50_000, '"' * 100_000, "rem" * 40_000, "^" * 100_000, "echo a>" * 20_000):
        only_said(line)
    assert time.process_time() - began < 3
