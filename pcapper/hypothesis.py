"""Findings weighed against the analyst's hypothesis (``--hypothesis REGEX``).

A finding is *relevant* when the expression matches what a report says of it --
its title, detail, evidence and hosts, the report's name, the ATT&CK technique
by id or by name -- and *adjacent* when it shows a technique of the same tactic
as one the expression names by id. The reports mark both and list them first
within their grade. Nothing is hidden: what speaks against the hypothesis
stays in sight."""

from __future__ import annotations

import re
from typing import Optional

from . import attack
from .findings import Finding, is_endpoint, read

RELEVANT, ADJACENT, UNRELATED = "relevant", "adjacent", "unrelated"
_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)


def _tactics(text: str) -> set[str]:
    """The tactics of every technique a text names by id."""
    known = (attack.technique(technique_id) for technique_id in _ID_RE.findall(text))
    return {tactic for technique in known if technique is not None for tactic in technique.tactic_ids}


class HypothesisLens:
    """One hypothesis: its expression, and the tactics it names."""

    def __init__(self, pattern: str) -> None:
        # A retired id stands for the one that replaced it, which is what
        # findings are tagged with.
        self.pattern = attack.update_ids(pattern)
        self._regex = re.compile(self.pattern, re.IGNORECASE)
        self._tactics = _tactics(self.pattern)

    def classify(self, finding: Finding, report: str = "") -> str:
        told = [
            finding.title, finding.detail, *finding.evidence, attack.label(finding.attack), report,
            finding.src, finding.dst, *(host for host, _n in finding.sources + finding.destinations),
        ]
        if self._regex.search("\n".join(told)):
            return RELEVANT
        return ADJACENT if self._tactics & _tactics(finding.attack) else UNRELATED


_LENS: Optional[HypothesisLens] = None


def set_active_lens(pattern: Optional[str]) -> None:
    """The hypothesis of this run (None: there is none). Raises ``re.error``
    for an expression Python cannot compile."""
    global _LENS
    _LENS = HypothesisLens(pattern) if pattern else None


def get_active_lens() -> Optional[HypothesisLens]:
    return _LENS


def relevance(finding: Finding, record: object = None) -> str:
    """How a finding stands to the hypothesis, "" without one. ``record`` is
    the analyzer's own, which may name its report under "source"."""
    if _LENS is None:
        return ""
    report = record.get("source") if isinstance(record, dict) else ""
    return _LENS.classify(finding, "" if is_endpoint(report) else str(report or ""))


def annotate(detection: dict[str, object]) -> dict[str, object]:
    """A finding with its ``hypothesis_relevance``, for an export; as it is
    when there is no hypothesis."""
    return {**detection, "hypothesis_relevance": relevance(read(detection), detection)} if _LENS else detection
