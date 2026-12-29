"""MITRE ATT&CK names: one table for every report.

``attack_techniques.json`` holds the current techniques of ATT&CK for
Enterprise and for ICS (id, name, tactics) and the ids ATT&CK has retired with
their replacements; ``tests/make_attack_table.py`` writes it from MITRE's own
data. Analyzers tag a finding with an id, and the name printed beside it comes
from here, so an id reads the same in every report. A retired id -- in a rule
pack or a hypothesis written against an older release -- resolves to the
technique that replaced it.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple, Optional

_ID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
_TAG_RE = re.compile(r"^\s*(T\d{4}(?:\.\d{3})?)\b(.*)$", re.IGNORECASE | re.DOTALL)
_NOTE_RE = re.compile(r"\s*(\([^()]*\))\s*$")


class Technique(NamedTuple):
    id: str
    framework: str  # "enterprise" or "ics"
    name: str  # a sub-technique as "Parent: Name"
    tactic_ids: tuple[str, ...]


@lru_cache(maxsize=1)
def _table() -> dict:
    return json.loads((Path(__file__).with_name("attack_techniques.json")).read_text(encoding="utf-8"))


def version(framework: str) -> str:
    """The ATT&CK release the names come from, e.g. ``20.2``."""
    return str(_table()["versions"][framework])


def tactics(framework: str) -> dict[str, str]:
    """Tactic id -> name."""
    return dict(_table()["tactics"][framework])


def current_id(technique_id: object) -> str:
    """The id in use today: a retired id's replacement, else the id itself."""
    tid = str(technique_id or "").strip().upper()
    return str(_table()["replaced"].get(tid, tid))


def technique(technique_id: object) -> Optional[Technique]:
    """The technique an id names, following a retired id; None when ATT&CK
    has no such technique."""
    tid = current_id(technique_id)
    row = _table()["techniques"].get(tid)
    return Technique(tid, row[0], row[1], tuple(row[2])) if row else None


def update_ids(text: str) -> str:
    """``text`` with every retired id replaced by the current one."""
    return _ID_RE.sub(lambda m: current_id(m.group(0)), text)


@lru_cache(maxsize=2048)
def label(text: str) -> str:
    """An ATT&CK tag as reports print it: ``T1046 Network Service Discovery``,
    several separated by ``; ``. Accepts bare ids and ids with any name; a
    closing note ("(CVE-2023-48795)") is kept, and an id ATT&CK does not have
    is printed as given."""
    out: list[str] = []
    for part in re.split(r"[;,](?=\s*T\d{4})", str(text or "")):
        match = _TAG_RE.match(part)
        known = technique(match.group(1)) if match else None
        if known is None or match is None:
            entry = part.strip()
        else:
            note = _NOTE_RE.search(match.group(2))
            entry = f"{known.id} {known.name}" + (f" {note.group(1)}" if note else "")
        if entry and entry not in out:
            out.append(entry)
    return "; ".join(out)
