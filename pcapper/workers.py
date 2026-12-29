"""Worker processes where the system can't fork (Windows).

``sharedpass`` spreads a plan over forked processes, which have everything that
their parent has. Here a worker is a fresh interpreter. Its job comes down its
standard input: the analyses, and the settings that their results depend on;
behind it the results of other workers that it waits for. It reads the capture
itself and sends each result up its standard output, in the frames that
``sharedpass`` uses. What can't travel, fails or never comes is computed by the
run itself, so the report is the same with and without workers.

A worker takes about two seconds until it computes: only a long run gets any."""

from __future__ import annotations

import os
import pickle
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional

from . import beacon, pcap_cache, port_heuristics, port_overrides, progress, sharedpass, utils

# Packets x analyses from which workers pay: --overview of 27,000 packets.
_MIN_WORK = 3_000_000
_MOST = 12  # that a run gets by itself
_WORKER_BYTES = 300 * 1024 * 1024  # what one takes, with room to spare
_MEMORY_SHARE = 0.5  # of the free memory that they may take together
# What an analysis asks for only where the capture gives it a reason to. The plan, made without looking at it, doesn't know; a
# worker that isn't handed the result computes it once more.
_PERHAPS = {
    "analyze_beacons": ("analyze_dns_traffic",),
    "analyze_creds": ("analyze_logon_tokens", "analyze_ldap", "analyze_kerberos", "analyze_routing", "analyze_voip", "analyze_wlan", "analyze_snmp",
                      "analyze_http2", "analyze_socks", "analyze_vnc", "analyze_ntlm"),
    "analyze_wmi": ("analyze_smb", "analyze_tcp"),
}
_START = "import sys; sys.path[:] = {path!r}; from pcapper.workers import serve; serve()"


def available() -> bool:
    return sys.platform.startswith("win") and bool(sys.executable)


def count_for(path: Path, plan: sharedpass.Plan) -> int:
    """How many workers compute ``plan``: the --jobs given, else as many as
    pay; 1 means none."""
    asked = sharedpass._JOBS
    if asked == 1 or not available() or os.getpid() != sharedpass._MAIN_PID:
        return 1
    todo = sum(key not in utils._ANALYSIS_MEMO for key in plan.keys)
    if asked is None:
        packets = None if sharedpass._looks_up(plan) else pcap_cache.estimated_packets(path)
        if not packets or packets * todo < _MIN_WORK:
            return 1
    return min(usual_count(asked), todo)


def usual_count(asked: Optional[int] = None) -> int:
    """How many a long run gets: ``asked`` for or as many as pay, and no more
    than the free memory allows."""
    wanted = asked or min(_MOST, sharedpass.usable_cpus())
    free = pcap_cache._available_memory()
    return max(1, min(wanted, int(free * _MEMORY_SHARE // _WORKER_BYTES)) if free else wanted)


# ---- what a worker is told ---------------------------------------------------------


def _settings() -> dict[str, Any]:
    """What a result depends on beside the capture, the arguments of its
    analysis and the environment, which a worker inherits."""
    return {
        "strict": beacon._strict, "auto_decode": port_heuristics.auto_decode_enabled(), "detected": dict(port_heuristics._DETECTED),
        "overrides": dict(port_overrides._OVERRIDES), "generation": port_overrides.generation(), "redact": utils.output_redaction_enabled()}


def _apply(settings: dict[str, Any]) -> None:
    beacon.set_strict(settings["strict"])
    port_heuristics.set_auto_decode_enabled(settings["auto_decode"])
    port_heuristics._DETECTED.update(settings["detected"])
    port_overrides._OVERRIDES.update(settings["overrides"])
    port_overrides._GENERATION = settings["generation"]  # stands in the key of every result
    utils.set_output_redaction(settings["redact"])


def _packed(value: Any) -> Optional[bytes]:
    try:
        return pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL)
    except Exception:  # noqa: BLE001 - it stays here
        return None


# ---- a worker ----------------------------------------------------------------------


def _read(fd: int, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        piece = os.read(fd, size - len(data))
        if not piece:
            raise EOFError
        data += piece
    return bytes(data)


def serve() -> None:
    """What a worker runs. Never returns."""
    try:
        inbox, result = os.dup(0), os.dup(1)
        nowhere = os.open(os.devnull, os.O_RDWR)
        os.dup2(nowhere, 0)
        os.dup2(nowhere, 1)  # what an analysis prints must not get between the frames
        if sys.platform.startswith("win"):
            import msvcrt

            for fd in (inbox, result):
                msvcrt.setmode(fd, os.O_BINARY)
        (size,) = sharedpass._FRAME_HEADER.unpack(_read(inbox, sharedpass._FRAME_HEADER.size))
        job = pickle.loads(_read(inbox, size))
        _apply(job["settings"])
        sharedpass._MAIN_PID = 0  # it starts no workers itself
        sharedpass.install()
        plan = sharedpass.Plan()
        for blob in job["calls"]:
            call, key = pickle.loads(blob)
            plan.calls.append(call)
            plan.keys.append(key)
    except BaseException:  # noqa: BLE001 - the run computes it itself
        os._exit(1)
    sharedpass._group_worker(
        Path(job["path"]), plan, list(range(len(plan))), job["needs"], None, result, inbox, resume=False, in_memory=False)


# ---- the run -----------------------------------------------------------------------


class _Run:
    """The results of the workers on their way: into this process's memo, and
    on to the workers that wait for them."""

    def __init__(self, processes: list[subprocess.Popen], needed_by: dict[tuple, list[int]], keys: list[tuple]) -> None:
        self.processes = processes
        self.needed_by = needed_by
        self.returned = 0
        self.lock = threading.Lock()
        self.passed_on: set[tuple] = set()
        self.arrived: set[tuple] = set()
        self.outbox: queue.SimpleQueue[Optional[tuple[tuple, bytes]]] = queue.SimpleQueue()
        self.flights: dict[tuple, utils._Flight] = {}
        with utils._MEMO_LOCK:
            for key in keys:
                if key not in utils._IN_FLIGHT:
                    self.flights[key] = utils._IN_FLIGHT[key] = utils._Flight()

    def land(self, key: tuple) -> None:
        """A result came, or never will: wake whoever waits for it here."""
        with utils._MEMO_LOCK:
            flight = self.flights.pop(key, None)
            if flight is not None and utils._IN_FLIGHT.get(key) is flight:
                del utils._IN_FLIGHT[key]
        if flight is not None:
            flight.event.set()

    def pass_on(self, key: tuple, frame: Optional[bytes] = None) -> None:
        with self.lock:
            if key not in self.needed_by or key in self.passed_on:
                return
            self.passed_on.add(key)
        self.outbox.put((key, frame or sharedpass._frame(key, utils._ANALYSIS_MEMO.get(key, sharedpass._MISSING)) or b""))

    def forward(self) -> None:
        """Writes to the workers, on a thread of its own: neither who collects
        nor an analysis here ever waits for a worker to read."""
        while (item := self.outbox.get()) is not None:
            for index in self.needed_by.get(item[0], ()):
                try:
                    sharedpass._write_all(self.processes[index].stdin.fileno(), item[1])  # type: ignore[union-attr]
                except (OSError, ValueError):  # it is gone
                    pass
        for process in self.processes:
            try:
                process.stdin.close()  # type: ignore[union-attr]
            except OSError:
                pass

    def collect(self, index: int, keys: list[tuple]) -> None:
        """Takes what worker ``index`` sends until it ends."""
        frames, process = sharedpass._Frames(), self.processes[index]
        try:
            while data := os.read(process.stdout.fileno(), 1 << 20):  # type: ignore[union-attr]
                for payload in frames.feed(data):
                    key, value = sharedpass._unframe(payload)
                    self.arrived.add(key)
                    if value is not sharedpass._MISSING:
                        with utils._MEMO_LOCK:
                            fresh = key not in utils._ANALYSIS_MEMO
                            if fresh:
                                utils._ANALYSIS_MEMO_MAX = max(utils._ANALYSIS_MEMO_MAX, len(utils._ANALYSIS_MEMO) + 64)
                                utils._ANALYSIS_MEMO[key] = value
                                self.returned += 1
                        if fresh:
                            progress.subtask_done(module=str(key[0]))
                    self.land(key)
                    self.pass_on(key, sharedpass._FRAME_HEADER.pack(len(payload)) + payload)
        except (OSError, ValueError):
            pass
        finally:
            for key in keys:  # what never came is computed by who needs it
                if key not in self.arrived:
                    self.land(key)
                    self.pass_on(key, sharedpass._frame(key, sharedpass._MISSING))


def run(path: Path, plan: sharedpass.Plan, count: int, *, show_status: bool = False) -> int:
    """Computes ``plan`` with ``count`` workers. Returns how many results came
    from them; the rest is computed here."""
    started = time.monotonic()
    memo = utils._ANALYSIS_MEMO
    todo = [i for i, key in enumerate(plan.keys) if key not in memo]
    # The hashes of the capture come from this process's read; what only puts others' results together is computed where they all arrive.
    packed = {i: blob for i in todo if plan.reads[i] is not None and not getattr(plan.calls[i][0], "reports_hashes", False)
              and (blob := _packed((plan.calls[i], plan.keys[i]))) is not None}
    if len(packed) < 2:
        return 0
    groups = sharedpass._balanced_groups(list(packed), min(count, len(packed)), plan, from_disk=True)
    keys = [[plan.keys[i] for i in group] for group in groups]
    waited_for = {plan.keys[i] for i in todo}
    by_name: dict[str, set[int]] = {}
    for i in todo:
        by_name.setdefault(plan.calls[i][0].__name__, set()).add(i)
    needs = []
    for group, own in zip(groups, keys):
        asked = {k for i in group for k in plan.needs(i)}
        asked |= {k for i in group for name in _PERHAPS.get(plan.calls[i][0].__name__, ()) for k in by_name.get(name, ())}
        needs.append(({plan.keys[k] for k in asked} & waited_for) - set(own))
    needed_by: dict[tuple, list[int]] = {}
    for index, wanted in enumerate(needs):
        for key in wanted:
            needed_by.setdefault(key, []).append(index)
    local = [i for i in todo if i not in packed and (plan.reads[i] is not None or plan.keys[i] in needed_by)]
    local_keys = {plan.keys[i] for i in local}
    settings = _settings()
    home = str(Path(__file__).resolve().parent.parent)
    command = [sys.executable, "-c", _START.format(path=[home, *(entry for entry in sys.path if entry != home)])]
    debug = os.environ.get("PCAPPER_SHARED_PASS_DEBUG") == "1"
    processes: list[subprocess.Popen] = []
    saved_hook, finished = utils._STORE_HOOK, False
    threads: list[threading.Thread] = []
    state: Optional[_Run] = None
    try:
        for group, wanted in zip(groups, needs):
            process = subprocess.Popen(  # noqa: S603 - this interpreter with this package
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None if debug else subprocess.DEVNULL, bufsize=0)
            processes.append(process)
            job = pickle.dumps({"path": str(path), "calls": [packed[i] for i in group], "needs": wanted, "settings": settings},
                               protocol=pickle.HIGHEST_PROTOCOL)
            try:
                sharedpass._write_all(process.stdin.fileno(), sharedpass._FRAME_HEADER.pack(len(job)) + job)  # type: ignore[union-attr]
            except OSError:  # it ended before it began: its analyses are done here
                pass
        state = _Run(processes, needed_by, [key for own in keys for key in own])
        forwarder = threading.Thread(target=state.forward, name="pcapper-workers-forward", daemon=True)
        threads = [threading.Thread(target=state.collect, args=(index, own), name="pcapper-workers-results", daemon=True) for index, own in enumerate(keys)]
        for thread in (forwarder, *threads):
            thread.start()
        utils._STORE_HOOK = lambda key: state.pass_on(key) if key in local_keys else None
        if local:
            sharedpass.prefetch(path, [plan.calls[i] for i in local], show_status=show_status)
            for i in local:
                if plan.keys[i] not in memo:  # a lone one, or a pass that failed
                    sharedpass._call_quietly(path, plan.calls[i])
            for key in local_keys:  # failed ones too: who waits for them computes them
                state.pass_on(key)
        for thread in threads:
            thread.join()
        finished = True
    finally:
        utils._STORE_HOOK = saved_hook
        if not finished:
            for process in processes:
                process.kill()
        if state is not None:
            for key in list(state.flights):
                state.land(key)
            state.outbox.put(None)
        for process in processes:
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
            process.stdout.close()  # type: ignore[union-attr]
    left = [plan.calls[i] for i in packed if plan.keys[i] not in memo]
    if debug:
        sys.stderr.write(f"[pcapper] {len(packed)} analyses in {len(groups)} workers, {len(local)} here, {state.returned if state else 0} results, "
                         f"{len(left)} left, {time.monotonic() - started:.1f}s\n")
    if left:
        sharedpass.prefetch(path, left, show_status=show_status)
    return state.returned if state else 0
