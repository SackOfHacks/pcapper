"""What a reviewer has to decide about each finding, as the JSON export lists
it: one row for the same finding of one report, however many hosts it names.

* ``TP_MALICIOUS_CANDIDATE``: somebody did something (the finding carries an
  ATT&CK technique), and it is HIGH or worse. Look at it and confirm it.
* ``TP_HARDENING``: a weakness or an opening. Nobody was seen using it.
* ``INCONCLUSIVE``: something was done that has everyday reasons as well.
"""

from __future__ import annotations

from typing import Any, Iterable

from .attack import technique
from .coloring import severity_rank
from .hypothesis import annotate

MALICIOUS, HARDENING, INCONCLUSIVE = "TP_MALICIOUS_CANDIDATE", "TP_HARDENING", "INCONCLUSIVE"
_ORDER = (MALICIOUS, HARDENING, INCONCLUSIVE)
OPENINGS = frozenset({"T1040", "T0883"})  # techniques that a finding names for what could be done, not for what was
_EXAMPLES = 3
_RELEVANCE = ("", "unrelated", "adjacent", "relevant")


def category_of(row: dict[str, Any]) -> str:
    tag, rank = str(row.get("attack") or "").split(" ")[0].strip(";,"), severity_rank(row.get("severity"))
    known = technique(tag) if tag else None
    if known is None or known.id in OPENINGS:
        return HARDENING if rank > 0 else INCONCLUSIVE
    return MALICIOUS if rank >= 3 else INCONCLUSIVE


def summarize(rows: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """The rows to decide on, what an attacker did first, the gravest first."""
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    total = 0
    for row in rows:
        total += 1
        groups.setdefault((category_of(row), str(row.get("summary", "")), str(row.get("source", ""))), []).append(annotate(row))
    candidates = [
        {
            "category": category,
            "summary": title,
            "source": source,
            "severity": max((str(row.get("severity", "")) for row in found), key=severity_rank),
            "count": len(found),
            "hypothesis_relevance": max((str(row.get("hypothesis_relevance") or "") for row in found), key=_RELEVANCE.index),
            "examples": [str(row["details"])[:120] for row in found if row.get("details")][:_EXAMPLES],
        }
        for (category, title, source), found in groups.items()
    ]
    candidates.sort(key=lambda row: (_ORDER.index(row["category"]), -severity_rank(row["severity"]), row["summary"], row["source"]))
    return {"total_detections": total, "candidates": candidates}
