"""The output contract every report keeps: a report answers its own question
and chains to the function that holds the rest ("Next"), within the terminal
width its default view promises."""

from __future__ import annotations

import contextlib
import io
import re
import sys
from pathlib import Path

import pytest

from pcapper import cli, pcap_cache, port_heuristics, port_overrides, utils
from pcapper.reporting import _style as st
from pcapper.reporting import set_verbose_output

DATA = Path(__file__).parent / "data"
_SECTION_RE = re.compile(r"^(\S.*?) ─{3,}$")


def _plain(text: str) -> list[str]:
    return [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in text.splitlines()]


def _cli(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(sys, "argv", ["pcapper", *argv, "--quiet", "--no-status", "--no-auto-decode"])
    monkeypatch.setenv("PCAPPER_QUOTE", "q")
    utils.clear_analysis_memo()
    pcap_cache._PACKET_CACHE.clear()
    pcap_cache._HASH_CACHE.clear()
    pcap_cache._PCAPNG_META.clear()
    port_heuristics.clear_detections()
    port_overrides.clear()
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        cli.main()
    set_verbose_output(False)
    return "\n".join(_plain(buffer.getvalue()))


def _sections(text: str) -> list[str]:
    return [m.group(1) for m in (_SECTION_RE.match(line) for line in text.splitlines()) if m]


def _report(rollup: bool = False) -> st.Report:
    rep = st.Report("DNS", "ALL_PCAPS_3" if rollup else "cap.pcap")
    rep.headline("medium", "1 finding · tunnelling to review")
    rep.section("Findings", ["  MEDIUM    Long query names  10.0.0.5 -> 10.0.0.2"])
    return rep


def test_next_closes_the_report_with_aligned_chained_commands() -> None:
    rep = _report()
    rep.chain(("--dnsqueries -ip 10.0.0.5", "every lookup the host made"),
              ("--hostdetails -ip 10.0.0.5", "the host behind the finding"))
    lines = _plain(rep.render())
    at = lines.index(next(ln for ln in lines if ln.startswith("Next ")))
    assert lines[at + 1] == "  pcapper <capture> --dnsqueries -ip 10.0.0.5   every lookup the host made"
    assert lines[at + 2] == "  pcapper <capture> --hostdetails -ip 10.0.0.5  the host behind the finding"
    assert at + 3 == len(lines)  # last section


def test_next_drops_repeats_and_empty_steps_and_keeps_three_by_default() -> None:
    rep = _report()
    rep.chain("--files", ("--files", "again"), ("", "no flags"), None,
              ("--http -ip 10.0.0.5", ""), "--tls", "--certificates")
    assert [flags for flags, _ in rep._next] == ["--files", "--http -ip 10.0.0.5", "--tls", "--certificates"]
    lines = _plain(rep.render())
    assert [ln for ln in lines if ln.startswith("  pcapper ")] == [
        "  pcapper <capture> --files", "  pcapper <capture> --http -ip 10.0.0.5", "  pcapper <capture> --tls"]
    set_verbose_output(True)
    try:
        assert len([ln for ln in _plain(rep.render()) if ln.startswith("  pcapper ")]) == 4
    finally:
        set_verbose_output(False)


def test_next_comes_before_the_v_footer_and_names_the_rollup_form() -> None:
    rep = _report(rollup=True)
    rep.section("Statistics", ["  a"], detail=True)
    rep.chain(("--dnsqueries", "every lookup"))
    lines = _plain(rep.render())
    assert lines[-1].strip().startswith("-v adds")
    assert "  pcapper -summarize <captures> --dnsqueries  every lookup" in lines


def test_next_fits_the_default_width() -> None:
    rep = _report()
    rep.chain(("--hostdetails -ip 2001:db8:1234:5678:9abc:def0:1234:5678", "x" * 200))
    assert max(len(ln) for ln in _plain(rep.render())) <= st.LINE_WIDTH


def test_a_report_without_next_steps_has_no_next_section() -> None:
    assert not any(ln.startswith("Next ") for ln in _plain(_report().render()))


# --- --overview: the entry point answers "what happened", the inventories
# are the chained reports' (--ips, --protocols, --services) and -v's.

_INVENTORIES = ("Hosts", "Devices", "Protocols", "Services", "Notable flows", "Recommended actions", "False-positive context")


def test_overview_is_a_short_view_that_chains_to_the_reports(monkeypatch: pytest.MonkeyPatch) -> None:
    capture = str(DATA / "mixed.pcap")
    assert _sections(_cli([capture, "--overview"], monkeypatch)) == ["What happened", "Findings", "Hosts to look at", "Protocols", "Next"]
    text = _cli([capture, "--overview", "-v"], monkeypatch)
    assert "pcapper <capture> --ips" in text and "pcapper <capture> --threats" in text


# --- --threats: within a severity, what was observed outranks what was
# inferred, and a detection names its flow even when only its text does.

def test_threats_rank_what_was_done_above_what_is_weak() -> None:
    from pcapper.threats import _ranked

    weak = {"source": "SMB", "severity": "high", "summary": "A weakness", "src": "10.0.0.5", "ts": 1.0}
    late, early = ({"source": "Files", "severity": "high", "summary": "Executable received", "src": "8.211.5.232", "dst": "10.0.0.101",
                    "attack": "T1105", "ts": ts} for ts in (9.0, 3.0))
    on_controller = {**weak, "summary": "A weakness of the controller", "src": "10.0.0.2", "ts": 5.0}
    worst = {**weak, "severity": "critical", "summary": "Worse", "ts": 20.0}
    assert _ranked([weak, late, worst, early, on_controller], ["10.0.0.2"]) == [worst, on_controller, early, late, weak]


def test_long_addresses_and_notes_stay_within_the_width() -> None:
    """Two full IPv6 addresses leave a finding's text no room beside them."""
    one, other = "2401:4900:1c94:925e:858a:de:52e0:59f9", "2600:1406:3a00:21::173e:2e66"
    items = [st.finding({"severity": "warning", "summary": "Regular check-ins", "details": "every 60.9 s, 12 times", "src": one, "dst": f"{other[:-1]}{n}", "ts": 1.7e9})
             for n in range(4)]
    lines = _plain("\n".join(st.findings_block(items)))
    assert max(map(len, lines)) <= st.LINE_WIDTH and lines[-1].strip() == "every 60.9 s, 12 times" and one in lines[-2] and other[:-1] in lines[-2]
    rep = st.Report("Test", Path("x.pcap")).note("DC", "domain controller 10.0.0.2 (a.long.name.example.org) stands in 3 findings, " * 3)
    noted = [line for line in _plain(rep.render()) if "stands" in line or "findings" in line]
    assert len(noted) > 1 and max(map(len, noted)) <= st.LINE_WIDTH and {line[:12] for line in noted} == {"  DC        ", " " * 12}


# --- Width: a default view fits a 120-column terminal (LINE_WIDTH). A ratchet
# over every analysis and every fixture capture. The list of reports allowed
# wider is empty: every default view fits, and none may grow past it.

_WIDER_THAN_THE_TERMINAL: set[str] = set()
_NOT_IN_A_BULK_RUN = {"search", "decode", "packet", "carve", "suricata", "ioc", "hostdetails", "timeline", "ip_lookup"}


def _report_widths(text: str) -> dict[str, int]:
    lines = text.splitlines()
    rule = "═" * 80
    starts = [i - 1 for i in range(1, len(lines)) if lines[i] == rule and " · " in lines[i - 1]]
    widths: dict[str, int] = {}
    for n, start in enumerate(starts):
        end = starts[n + 1] if n + 1 < len(starts) else len(lines)
        name = lines[start].split(" · ")[0].strip()
        widths[name] = max(widths.get(name, 0), max(len(line) for line in lines[start:end]))
    return widths


@pytest.mark.slow
def test_every_default_view_fits_the_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    first: dict[str, str] = {}
    for flag, step in cli._builtin_flag_map().items():
        first.setdefault(step, flag)
    flags = sorted(f for s, f in first.items() if s not in _NOT_IN_A_BULK_RUN)
    worst: dict[str, int] = {}
    for capture in sorted(DATA.glob("*.pcap*")):
        if capture.name == "truncated.pcap":
            continue
        for name, width in _report_widths(_cli([str(capture), *flags], monkeypatch)).items():
            worst[name] = max(worst.get(name, 0), width)
    too_wide = {name for name, width in worst.items() if width > st.LINE_WIDTH}
    assert too_wide <= _WIDER_THAN_THE_TERMINAL, f"newly wider than {st.LINE_WIDTH}: {sorted(too_wide - _WIDER_THAN_THE_TERMINAL)}"
    assert not _WIDER_THAN_THE_TERMINAL - too_wide, f"fit now, take off the list: {sorted(_WIDER_THAN_THE_TERMINAL - too_wide)}"
