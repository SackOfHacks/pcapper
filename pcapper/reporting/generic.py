"""Rendered output for a summary without a renderer of its own, as a plugin's
may be: its findings, numbers and counters."""

from __future__ import annotations

from collections import Counter

from . import _style as st
from ._kv import findings_for, window


def _words(name: str) -> str:
    return name.replace("_", " ").strip()


def _number(name: str, value: float) -> str:
    return st.size(value) if name.endswith("bytes") else st.duration(value) if "duration" in name or name.endswith("seconds") else st.count(value)


def render_generic(title: str, summary: object) -> str:
    rep = st.Report(title, getattr(summary, "path", "") or "")
    fields = vars(summary) if hasattr(summary, "__dict__") else {}
    numbers = {name: value for name, value in fields.items() if isinstance(value, (int, float)) and not isinstance(value, bool) and name not in ("first_seen", "last_seen")}
    counters = {name: value for name, value in fields.items() if isinstance(value, Counter) and value}
    findings = findings_for(summary)
    severity, text = st.verdict(findings, high="high-severity findings to investigate", medium="findings to review")
    rep.headline(severity, text, st.join([*(f"{_number(name, value)} {_words(name).removeprefix('total ')}" for name, value in list(numbers.items())[:3]), window(summary)]))
    rep.errors(getattr(summary, "errors", None))
    rep.findings(findings)
    rep.section("Counters", st.kv([(_words(name).capitalize(), st.top(value, 6)) for name, value in counters.items()]))
    rep.section("Numbers", st.kv([(_words(name).capitalize(), _number(name, value)) for name, value in numbers.items()]), detail=len(numbers) <= 3)
    return rep.render()
