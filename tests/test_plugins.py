"""Reports that other packages add: what goes wrong in them is said, and costs
no other report."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import pytest

import pcapper
from pcapper import cli, plugins
from pcapper.plugins import PluginSpec, load_plugins

CAPTURE = str(Path(__file__).parent / "data" / "modbus.pcap")


@dataclass
class _Summary:
    path: Path
    total_packets: int = 7
    detections: list = field(default_factory=lambda: [{"severity": "high", "summary": "Something of mine", "details": "x", "src": "10.0.0.1", "dst": "10.0.0.2"}])


def _analyze(path: Path, **_how: object) -> _Summary:
    return _Summary(path)


def _spec(**other: object) -> PluginSpec:
    return PluginSpec(**{"name": "mine", "flag": "--mine", "help": "What it shows", "analyze": _analyze,  # type: ignore[arg-type]
                         "render": lambda summary: f"MY REPORT: {summary.total_packets}", **other})


def _installed(monkeypatch: pytest.MonkeyPatch, factory: object) -> None:
    class Entry:
        name = "made"

        def load(self) -> object:
            return factory

    class Entries(list):
        def select(self, group: str) -> list:
            return self if group == "pcapper.plugins" else []

    monkeypatch.setattr(plugins.metadata, "entry_points", lambda: Entries([Entry()]))
    monkeypatch.setattr(cli, "_PLUGIN_SPECS", None)
    monkeypatch.setattr(cli, "_PLUGIN_ERRORS", [])


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *arguments: str) -> tuple[object, str, str]:
    monkeypatch.setattr(pcapper, "_PCAPPER_REAL_STDERR", None)  # pytest's own -q looks like pcapper's
    monkeypatch.setattr("sys.argv", ["pcapper", CAPTURE, "--no-status", "--no-color", *arguments])
    try:
        code: object = cli.main()
    except SystemExit as exc:
        code = exc.code
    said = capsys.readouterr()
    return code, said.out, said.err


@pytest.mark.parametrize(("made", "fault"), [
    (None, "made: gave NoneType instead of a PluginSpec"),
    ([_spec(), "x"], "made: gave str instead of a PluginSpec"),
    (_spec(flag="mine"), "made: needs a name and a flag that begins with --, has 'mine' and 'mine'"),
    (_spec(analyze=None), "made: --mine has no analyze function"),
])
def test_what_is_no_plugin(monkeypatch: pytest.MonkeyPatch, made: object, fault: str) -> None:
    _installed(monkeypatch, lambda: made)
    found = load_plugins()
    assert found.errors == [fault] and len(found.plugins) == isinstance(made, list)


def test_a_plugin_that_does_not_load(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def factory() -> None:
        raise RuntimeError("no licence")

    _installed(monkeypatch, factory)
    code, _out, said = _run(monkeypatch, capsys, "--enable-plugins", "--mine")
    assert code == 2 and "Plugin left out: made: RuntimeError: no licence" in said and "unrecognized arguments: --mine" in said


@pytest.mark.parametrize(("made", "fault"), [
    (_spec(flag="--dns"), "Plugin left out: mine: --dns is a flag already"), (_spec(name="dns"), "Plugin left out: dns: --mine has the name of another report")])
def test_a_flag_or_a_name_that_is_taken(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], made: PluginSpec, fault: str) -> None:
    _installed(monkeypatch, lambda: made)
    code, _out, said = _run(monkeypatch, capsys, "--enable-plugins", "--modbus")
    assert code == 0 and fault in said


def test_a_plugin_that_fails_costs_no_other_report(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def broken(path: Path, **_how: object) -> None:
        raise RuntimeError("the plugin failed")

    _installed(monkeypatch, lambda: _spec(analyze=broken))
    code, out, said = _run(monkeypatch, capsys, "--enable-plugins", "--mine", "--modbus")
    assert code == 1 and "Plugin --mine failed on modbus.pcap: RuntimeError: the plugin failed" in said and "MODBUS" in out


def test_plugins_need_to_be_asked_for(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _installed(monkeypatch, _spec)
    assert _run(monkeypatch, capsys, "--mine")[0] == 2
    code, out, said = _run(monkeypatch, capsys, "--enable-plugins", "--mine")
    assert code == 0 and "MY REPORT: 7" in out and not said
    code, out, _said = _run(monkeypatch, capsys, "--list-plugins")
    assert code == 0 and "--mine  What it shows" in out


def test_a_plugin_without_a_renderer(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Its report for one capture was titled "ROLLUP · all captures (1)"."""
    _installed(monkeypatch, lambda: _spec(render=None, title="Mine"))
    code, out, _said = _run(monkeypatch, capsys, "--enable-plugins", "--mine")
    assert code == 0 and "MINE · modbus.pcap" in out and "Something of mine" in out and "7 packets" in out and "all captures" not in out
    code, out, _said = _run(monkeypatch, capsys, str(Path(CAPTURE).with_name("dns.pcap")), "-summarize", "--enable-plugins", "--mine")
    assert code == 0 and "MINE · all captures (2)" in out and "14 packets" in out
