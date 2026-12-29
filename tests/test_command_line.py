"""What pcapper answers to a command line that can't work."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import pcapper
from pcapper import cli

CAPTURE = str(Path(__file__).parent / "data" / "modbus.pcap")
PARSER = cli.build_parser()
BELONGING = {
    action.option_strings[0]: [name for found in cli._BELONGS_TO_RE.findall(" ".join(action.help.split())) for name in found if name]
    for action in PARSER._actions if action.help and cli._BELONGS_TO_RE.search(" ".join(action.help.split()))
}
VALUES = {"--ot-commands-sessions": "3", "--correlate-min": "3", "--timeline-bins": "9", "-categories": "DNS", "-hash": "", "-view": ""}


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *arguments: str) -> tuple[object, str]:
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)  # pytest's own -q looks like pcapper's
    monkeypatch.setattr("sys.argv", ["pcapper", CAPTURE, *arguments])
    monkeypatch.setenv("NO_COLOR", "1")
    try:
        code: object = cli.main()
    except SystemExit as exc:
        code = exc.code
    return code, capsys.readouterr().err


def test_the_help_names_options_that_exist() -> None:
    assert len(BELONGING) > 25
    for option, wanted in BELONGING.items():
        assert wanted and all(name in PARSER._option_string_actions for name in wanted), option
    # Whoever adds an option and says "With --x" gets the check for free.
    named = {action.option_strings[0] for action in PARSER._actions if action.option_strings and re.match(r"With -", " ".join((action.help or "").split()))}
    assert named <= set(BELONGING)


@pytest.mark.parametrize("option", sorted(BELONGING))
def test_an_option_without_the_one_it_belongs_to(option: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """It was ignored without a word: -extract NAME printed a summary and extracted nothing."""
    takes_value = PARSER._option_string_actions[option].nargs != 0
    value = [VALUES.get(option, "x")] if takes_value and VALUES.get(option, "x") else []
    code, said = _run(monkeypatch, capsys, option, *value)
    assert code == 2
    if option == "-not":
        assert "-not requires -categories" in said
    else:
        assert f"{option} requires {' or '.join(BELONGING[option])}." in said


def test_an_option_from_the_configuration_is_no_mistake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A list of indicators kept in the configuration for the runs with --ioc."""
    config = tmp_path / "pcapper.toml"
    config.write_text('[defaults]\nioc_file = "list.txt"\n')
    code, said = _run(monkeypatch, capsys, "--config", str(config), "--modbus", "--no-status")
    assert code == 0 and "requires" not in said


def test_a_mistake_is_answered_in_a_few_lines(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, said = _run(monkeypatch, capsys, "--dnss")
    lines = said.strip().split("\n")
    assert code == 2 and "--dnss -> --dns" in said and lines[-1] == "All options: pcapper --help"
    assert len(lines) <= 5 and all(len(line) < 120 for line in lines)


@pytest.mark.parametrize(("typed", "hint"), [(["--ip", "10.1.17.215"], "-ip 10.1.17.215"), (["--mac", "00:11:22:33:44:55"], "-mac 00:11:22:33:44:55"), (["--dns", "no.pcap"], "")])
def test_an_address_where_a_capture_was_expected(typed: list[str], hint: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, said = _run(monkeypatch, capsys, *typed)
    assert code == 2 and said.strip().endswith(f"Target not found: {typed[1]}" + (f" (did you mean {hint}?)" if hint else ""))


def test_captures_may_stand_between_the_options(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["pcapper", CAPTURE, "--modbus", "--no-status", str(Path(CAPTURE).with_name("dns.pcap")), "-summarize", "--dns", str(Path(CAPTURE).with_name("http.pcap"))])
    assert cli.main() == 0
    assert "all captures (3)" in capsys.readouterr().out


def test_the_help_begins_with_a_short_usage() -> None:
    usage = PARSER.format_usage()
    assert usage.count("\n") == 1 and "capture" in usage
