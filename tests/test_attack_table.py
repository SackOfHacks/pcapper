"""Every ATT&CK id pcapper cites is one ATT&CK has today, under the name
ATT&CK gives it. pcapper/attack.py is the one lookup; see
tests/make_attack_table.py for where its table comes from."""

from __future__ import annotations

import io
import re
import tokenize
from pathlib import Path

import pytest

from pcapper import attack

PACKAGE = Path(attack.__file__).parent
# "T1046 Network Service Discovery": an id and the capitalised name after it.
_CITED = re.compile(r"\b(T[01]\d{3}(?:\.\d{3})?)\b(?: ([A-Z][A-Za-z/&'-]+(?:[ :]+[A-Za-z/&'-]+)*))?")


def _strings(path: Path):
    """(line, text) of every string in a module; comments are not output."""
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.STRING or tokenize.tok_name[token.type] == "FSTRING_MIDDLE":
            yield token.start[0], token.string


def test_cited_techniques_exist_under_their_current_name() -> None:
    wrong = []
    for path in sorted(PACKAGE.rglob("*.py")):
        for line, text in _strings(path):
            for match in _CITED.finditer(text):
                tid, name = match.groups()
                known = attack.technique(tid)
                where = f"{path.relative_to(PACKAGE).as_posix()}:{line} {match.group(0)}"
                if known is None:
                    wrong.append(f"{where}: no such technique")
                elif known.id != tid:
                    wrong.append(f"{where}: retired, now {known.id}")
                elif name and not (name.startswith((known.name, known.name.rpartition(": ")[2]))
                                   # a name wrapped onto the next source line
                                   or (known.name.startswith(name) and match.end() >= len(text.rstrip(' "')))):
                    wrong.append(f"{where}: named {known.name}")
    assert not wrong, "\n".join(wrong)


@pytest.mark.parametrize("given, printed", [
    ("T1046", "T1046 Network Service Discovery"),
    ("T1046 any name", "T1046 Network Service Discovery"),
    # Retired ids read as the technique that replaced them.
    ("T0855 Unauthorized Command Message", "T1692.001 Unauthorized Message: Command Message"),
    ("T1046; T1046 Network Service Discovery", "T1046 Network Service Discovery"),
    ("T9999 Not a technique", "T9999 Not a technique"),
    ("", ""),
])
def test_label(given: str, printed: str) -> None:
    assert attack.label(given) == printed
