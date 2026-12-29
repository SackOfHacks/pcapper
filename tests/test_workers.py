"""Workers where the system can't fork: the report is the same with and
without them, also when they are lost on the way."""

from __future__ import annotations

import contextlib
import io
import pickle
import sys
from pathlib import Path

import ot_talk
import pytest
from ot_talk import tcp

from pcapper import beacon, cli, pcap_cache, port_heuristics, port_overrides, sharedpass, utils, workers

DATA = Path(__file__).parent / "data"
started = pytest.mark.skipif(not workers.available(), reason="this system forks its workers")


@pytest.fixture(autouse=True)
def _fresh():
    yield
    utils._FAN_OUT_HOOK = utils._STORE_HOOK = None
    sharedpass.set_jobs(1)
    beacon.set_strict(False)
    _forget()


def _forget() -> None:
    utils.clear_analysis_memo()
    for cache in (pcap_cache._PACKET_CACHE, pcap_cache._HASH_CACHE, pcap_cache._PCAPNG_META):
        cache.clear()
    pcap_cache.discard_primed()
    port_heuristics.clear_detections()
    port_overrides.clear()


def _report(path: Path, monkeypatch: pytest.MonkeyPatch, *flags: str) -> str:
    monkeypatch.setenv("PCAPPER_LITE_STREAM", "1")  # small as it is: read from disk
    monkeypatch.setattr(sys, "argv", ["pcapper", str(path), *flags, "--quiet", "--no-status"])
    _forget()
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        cli.main()
    return said.getvalue()


@pytest.fixture
def counted(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """How many results came from workers, run by run."""
    results: list[int] = []
    real = workers.run

    def run(*args: object, **kwargs: object) -> int:
        results.append(real(*args, **kwargs))  # type: ignore[arg-type]
        return results[-1]

    monkeypatch.setattr(workers, "run", run)
    return results


@started
@pytest.mark.parametrize("flags", [("--overview",), ("--threats", "--http", "--creds")])
def test_the_report_is_the_same(monkeypatch: pytest.MonkeyPatch, counted: list[int], flags: tuple[str, ...]) -> None:
    alone = _report(DATA / "http.pcap", monkeypatch, *flags, "--jobs", "1")
    assert counted == [] and "Findings" in alone or "no findings" in alone
    assert _report(DATA / "http.pcap", monkeypatch, *flags, "--jobs", "3") == alone
    assert len(counted) == 1 and counted[0] > 20


@started
def test_what_the_results_depend_on_travels_along(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, counted: list[int]) -> None:
    """Modbus on a port that --decode-as names: a worker that didn't know of
    it would find nothing, and its results would be of no use to the run."""
    request = bytes.fromhex("000100000006010500 03ff00".replace(" ", ""))
    path = ot_talk.save(tmp_path, tcp(15_020, [("c", request), ("d", request)]))
    alone = _report(path, monkeypatch, "--threats", "--decode-as", "tcp/15020=modbus", "--jobs", "1")
    assert "Coils written over Modbus" in alone and "Coils written" not in _report(path, monkeypatch, "--threats", "--no-auto-decode", "--jobs", "1")
    assert _report(path, monkeypatch, "--threats", "--decode-as", "tcp/15020=modbus", "--jobs", "2") == alone
    assert counted[0] > 20


@started
@pytest.mark.parametrize("lost", [
    "import sys; sys.exit(3)", "import os; os.write(1, bytes(4))",
    "import sys; sys.path[:] = {path!r}; import pcapper.workers as w; w.pickle.loads = None; w.serve()",
])
def test_workers_that_get_lost_change_nothing(monkeypatch: pytest.MonkeyPatch, counted: list[int], lost: str) -> None:
    alone = _report(DATA / "http.pcap", monkeypatch, "--overview", "--jobs", "1")
    monkeypatch.setattr(workers, "_START", lost)
    assert _report(DATA / "http.pcap", monkeypatch, "--overview", "--jobs", "2") == alone and counted == [0]


def test_settings_go_there_and_back() -> None:
    beacon.set_strict(True)
    port_overrides.register("tcp", 15_020, "modbus")
    settings = pickle.loads(pickle.dumps(workers._settings()))
    beacon.set_strict(False)
    port_overrides._OVERRIDES.clear()
    workers._apply(settings)
    assert beacon._strict and port_overrides.extra_ports("modbus", "tcp") == {15_020} and port_overrides.generation() == settings["generation"]


def test_only_a_long_run_gets_workers(monkeypatch: pytest.MonkeyPatch) -> None:
    plan, path = sharedpass.Plan(), DATA / "http.pcap"
    plan.keys = [("pcapper.x", str(n)) for n in range(100)]
    monkeypatch.setattr(workers, "available", lambda: True)
    monkeypatch.setattr(sharedpass, "usable_cpus", lambda: 32)
    packets, free = [100_000], [64 << 30]
    monkeypatch.setattr(pcap_cache, "estimated_packets", lambda _path: packets[0])
    monkeypatch.setattr(pcap_cache, "_available_memory", lambda: free[0])
    counts = {}
    for name, jobs, size, memory in (("auto", None, 100_000, 64 << 30), ("short", None, 1_000, 64 << 30), ("little memory", None, 100_000, 1 << 30),
                                     ("none", None, 100_000, 1 << 20), ("one", 1, 100_000, 64 << 30), ("given", 12, 10, 64 << 30), ("many", 500, 10, 640 << 30)):
        sharedpass.set_jobs(jobs)
        packets[0], free[0] = size, memory
        counts[name] = workers.count_for(path, plan)
    assert counts == {"auto": 12, "short": 1, "little memory": 1, "none": 1, "one": 1, "given": 12, "many": 100}
    monkeypatch.setattr(workers, "available", lambda: False)
    assert workers.count_for(path, plan) == 1
