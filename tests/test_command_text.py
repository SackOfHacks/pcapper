"""Which part of a line for cmd.exe is run, and which is only said."""

from __future__ import annotations

import pytest

from pcapper.command_lines import CommandLine, acts_in, besides, command_findings, only_said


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


def test_a_line_that_does_several_things() -> None:
    assert [what for what, _attack in acts_in("wbadmin delete catalog & bcdedit /set recoveryenabled no")] == [
        "Backup deletion command", "Recovery disabling command"]
    assert [what for what, _attack in acts_in("wbadmin delete catalog & rem bcdedit /set recoveryenabled no")] == ["Backup deletion command"]
    assert acts_in("hostname & cmd /q /c hostname") == []


def test_what_else_a_line_does_is_told_with_it_or_apart() -> None:
    line = "wbadmin delete catalog & bcdedit /set recoveryenabled no & wevtutil cl made-up"
    alike, others = besides(line, "Backup deletion command", "T1490")
    assert (alike, [what for what, _attack in others]) == (", also switches off recovery", ["Event log clearing command"])
    assert besides(line, "Windows shell command", "T1059.003") == ("", [])
    command = CommandLine("high", "Backup deletion command", "T1490", line, "10.0.0.5", "10.0.0.9", "TCP", 40_000, 5_000, 1, 1.0)
    assert [(row["summary"], row["attack"]) for row in command_findings([command])] == [
        ("Backup deletion command", "T1490"), ("Event log clearing command", "T1685.005")]
