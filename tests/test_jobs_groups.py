"""--jobs workers compute groups of analyses -- dependent ones included --
passing results to each other through the parent, and the per-packet fast
paths that keep the heaviest analyses short give the answers they replaced."""

from __future__ import annotations

import contextlib
import io
import shutil
import sys
from pathlib import Path

import pytest

pytest.importorskip("scapy")

from scapy.all import IP  # noqa: E402

from pcapper import cli, pcap_cache, port_heuristics, port_overrides, sharedpass, utils  # noqa: E402
from pcapper.rawcap import LiteStream  # noqa: E402

DATA = Path(__file__).parent / "data"


@pytest.fixture(autouse=True)
def _reset_state():
    yield
    utils._FAN_OUT_HOOK = None
    utils._STORE_HOOK = None
    sharedpass.set_jobs(1)
    pcap_cache._PACKET_CACHE.clear()
    pcap_cache._HASH_CACHE.clear()
    pcap_cache._PCAPNG_META.clear()
    pcap_cache.discard_primed()
    utils.clear_analysis_memo()


def _run(path: Path, flags: list[str], monkeypatch: pytest.MonkeyPatch, **env: str) -> str:
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(sys, "argv", ["pcapper", str(path), *flags, "--quiet", "--no-status"])
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()
    pcap_cache._HASH_CACHE.clear()
    pcap_cache._PCAPNG_META.clear()
    port_heuristics.clear_detections()
    port_overrides.clear()
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        cli.main()
    return buffer.getvalue()


@pytest.mark.parametrize("disk", [False, True])
def test_workers_take_dependent_analyses_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, disk: bool) -> None:
    """Every analysis but the ones reporting the capture's hashes (from disk)
    runs in a worker -- orchestrators and analyses needing others' results
    as well, which wait for them to be passed on -- and the report is the
    one a single process makes."""
    if not sharedpass.parallel_available():
        pytest.skip("needs fork()")
    path = tmp_path / "mixed.pcap"
    shutil.copy(DATA / "mixed.pcap", path)
    env = {"PCAPPER_CACHE_ENABLED": "0"} if disk else {}
    single = _run(path, ["--overview", "--jobs", "1"], monkeypatch, **env)
    seen: list[tuple[sharedpass.Plan, list[list[int]]]] = []
    real_balance = sharedpass._balanced_groups

    def _recording_balance(indices, workers, plan, **kwargs):  # type: ignore[no-untyped-def]
        groups = real_balance(indices, workers, plan, **kwargs)
        seen.append((plan, groups))
        return groups

    returned: list[int] = []
    real_groups = sharedpass._run_groups

    def _counting_groups(*args, **kwargs):  # type: ignore[no-untyped-def]
        count = real_groups(*args, **kwargs)
        returned.append(count)
        return count

    monkeypatch.setattr(sharedpass, "_balanced_groups", _recording_balance)
    monkeypatch.setattr(sharedpass, "_run_groups", _counting_groups)
    parallel = _run(path, ["--overview", "--jobs", "4"], monkeypatch, **env)
    assert parallel == single
    assert seen and sum(returned) > 10
    plan, groups = seen[0]
    in_workers = {i for group in groups for i in group}
    here = [i for i in range(len(plan)) if i not in in_workers]
    assert all(getattr(plan.calls[i][0], "reports_hashes", False) for i in here)
    assert any(plan.levels[i] > 0 for i in in_workers)  # orchestrators run in workers
    # Some analysis waits for a result another worker computes.
    owner = {i: w for w, group in enumerate(groups) for i in group}
    assert any(owner.get(kid, owner[i]) != owner[i] for i in in_workers for kid in plan.needs(i))


def test_frames_carry_results_and_say_when_none_came() -> None:
    stream = sharedpass._frame(("a", 1), {"x": [1, 2]}) + sharedpass._frame(("b",), lambda: None)
    frames = sharedpass._Frames()
    payloads: list[bytes] = []
    for offset in range(len(stream)):  # one byte at a time: frames complete in order
        payloads.extend(frames.feed(stream[offset:offset + 1]))
    assert [sharedpass._unframe(p) for p in payloads] == [(("a", 1), {"x": [1, 2]}), (("b",), sharedpass._MISSING)]
    assert sharedpass._frame(("c",), lambda: None, required=False) is None  # not sendable: nothing to send


def _fake_plan(specs: list[tuple[str, str]]) -> sharedpass.Plan:
    """A plan of analyses from modules (by their cost) reading lite records or packets."""
    plan = sharedpass.Plan()
    for index, (module, reads) in enumerate(specs):
        def analysis(path):  # type: ignore[no-untyped-def]
            return None

        analysis.__module__ = f"pcapper.{module}"
        analysis.__qualname__ = f"analysis{index}"
        plan.calls.append((analysis, (), {}))
        plan.keys.append((module, index))
        plan.reads.append(reads)
        plan.children.append(set())
        plan.levels.append(0)
    return plan


def test_lite_analyses_gather_where_nothing_is_dissected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sharedpass, "_COSTS", {"analyzer": 20.5, "ips": 13.8, "routing": 11.8, "beacon": 11.4})
    plan = _fake_plan([("analyzer", "packets"), ("ips", "lite"), ("routing", "lite"), ("beacon", "lite")])
    indices = list(range(len(plan)))
    # In memory nothing is dissected: the last lite analysis joins the
    # packet analysis' worker, the less loaded one.
    assert sharedpass._balanced_groups(indices, 2, plan) == [[0, 3], [1, 2]]
    # From disk that worker also dissects the capture: it goes with the
    # other lite ones, and one worker never dissects.
    assert sharedpass._balanced_groups(indices, 2, plan, from_disk=True) == [[0], [1, 2, 3]]
    for from_disk in (False, True):
        for workers in (1, 2, 3, 7):
            groups = sharedpass._balanced_groups(indices, workers, plan, from_disk=from_disk)
            assert sorted(i for group in groups for i in group) == indices  # each analysis once


def test_the_plan_knows_what_each_analysis_reads(tmp_path: Path) -> None:
    path = tmp_path / "mixed.pcap"
    shutil.copy(DATA / "mixed.pcap", path)
    from pcapper.compromised import analyze_compromised
    from pcapper.overview import analyze_overview
    from pcapper.threats import analyze_threats

    plan = sharedpass.discover(path, [(analyze_compromised, (), {})])
    assert len(plan.reads) == len(plan)
    reads = dict(zip((call[0].__module__.rsplit(".", 1)[-1] for call in plan.calls), plan.reads))
    assert reads["http"] == reads["creds"] == reads["dns"] == "lite"
    assert pcap_cache._READ_NOTE is None  # only while planning
    # Every analysis that they start reads lightweight records: none of these
    # runs dissects every packet of a capture.
    for root in (analyze_threats, analyze_overview, analyze_compromised):
        reads = sharedpass.discover(path, [(root, (), {})]).reads
        assert reads and "packets" not in reads and "lite" in reads


def test_packets_built_from_disk_records_keep_their_layer_lookups(tmp_path: Path) -> None:
    path = tmp_path / "mixed.pcap"
    shutil.copy(DATA / "mixed.pcap", path)
    pcap_cache.install_layer_memo()
    stream = LiteStream(path)
    try:
        record = next(iter(stream))
        pkt = record.materialize()
    finally:
        stream.close()
    store = pkt.__dict__[pcap_cache._LAYER_MEMO_KEY]
    assert store[0] == id(pkt)
    layer = pkt.getlayer(IP)
    assert store[1][IP] is layer and pkt.getlayer(IP) is layer


def _dissected(packet):  # type: ignore[no-untyped-def]
    return packet.__class__(bytes(packet))


def test_a_plan_is_made_once(tmp_path: Path) -> None:
    """The progress bar and the run ask for the same one."""
    from pcapper.http import analyze_http

    path = Path(shutil.copy(DATA / "http.pcap", tmp_path))
    sharedpass._PLANS.clear()
    first = sharedpass.discover(path, [(analyze_http, (), {})])
    assert sharedpass.discover(path, [(analyze_http, (), {"vt_lookup": False, "show_status": True})]) is first  # defaults, and what changes no result
    assert sharedpass.discover(path, [(analyze_http, (), {"target_ip": "10.0.0.5"})]) is not first
    port_overrides.register("tcp", 15_020, "modbus")
    assert sharedpass.discover(path, [(analyze_http, (), {})]) is not first  # its keys would be others
    for n in range(20):
        sharedpass.discover(path, [(analyze_http, (), {"target_ip": f"10.0.0.{n}"})])
    assert len(sharedpass._PLANS) <= sharedpass._MOST_PLANS


def test_every_costly_analysis_has_a_cost() -> None:
    """Without one it counts as an ordinary one, and two of them end up in one worker."""
    assert {"creds", "secrets", "files", "command_lines", "health", "webrequests", "http2", "carving"} <= set(sharedpass._COSTS)
    assert min(sharedpass._COSTS.values()) > 0  # the progress bar divides by their sum
