"""``--suricata``: the alerts of a Suricata run over the capture, one finding
per signature. ``-v`` adds the earliest packets of each, and the run itself."""

from __future__ import annotations

from ..suricata import SuricataSummary
from . import _style as st
from ._kv import findings_for


def render_suricata_summary(summary: SuricataSummary) -> str:
    rep = st.Report("Suricata", summary.path)
    findings = findings_for(summary)
    if summary.scanned or summary.detections:
        severity, text = st.verdict(
            findings, high="alerts to investigate", medium="alerts to review", low="low-priority alerts only", clean="no alerts")
        rep.headline(severity, text, st.join([
            f"{st.plural(summary.alert_count, 'alert')} from {st.plural(len(summary.detections), 'signature')}",
            st.ts_range(summary.first_seen, summary.last_seen) if summary.first_seen else "",
        ]))
    else:
        rep.headline(False, "Suricata did not scan this capture")
    rep.errors(summary.errors)
    rep.findings(findings)
    rep.section("Events", st.kv([("By type", st.top(summary.event_counts, None))]) if summary.event_counts else [], detail=True)
    engine = summary.engine
    rep.section("Engine", st.kv([
        ("Version", engine.get("version")),
        ("Rules", st.join([engine.get("rules"), f"written {engine['rules_written']}" if engine.get("rules_written") else ""], ", ")),
        ("Configuration", engine.get("configuration")),
        ("Capture SHA-256", engine.get("sha256")),
    ]), detail=True)
    rep.chain(
        ("--threats", "what pcapper's own reports find"),
        (f"--timeline -ip {st.focus_host(findings)}", "what the host in most alerts did") if st.focus_host(findings) else None,
    )
    return rep.render()
