"""docs/reference.md and the README agree with the code: every option, its
help and every variable, and nothing that isn't there."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from pcapper.cli import build_parser

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = (ROOT / "docs" / "reference.md").read_text(encoding="utf-8")
VARIABLE = re.compile(r"PCAPPER_[A-Z0-9_]+|VT_API_KEY")


def _known() -> set[str]:
    return {option for action in build_parser()._actions for option in action.option_strings}


def test_every_option_stands_in_the_reference_with_its_help() -> None:
    rows = dict(re.findall(r"^\| (`-[^|]*`) \| (.*) \|$", REFERENCE, re.M))
    documented = {option for cell in rows for option in re.findall(r"`(-[\w-]+)", cell)}
    assert documented == _known()
    said = {option: text for cell, text in rows.items() for option in re.findall(r"`(-[\w-]+)", cell)}
    stale = [action.option_strings[0] for action in build_parser()._actions if action.option_strings
             and said[action.option_strings[0]] != " ".join((action.help or "").replace("%%", "%").replace("|", "\\|").split())]
    assert not stale, f"the help of these has changed since: {stale}"


def test_options_in_the_text_exist() -> None:
    shown = set(re.findall(r"(?<![\w/.-])(--[a-z][a-z0-9-]+)(?![\w-])", re.sub(r"```bash.*?```", "", REFERENCE, flags=re.S)))
    assert sorted(option for option in shown - _known() if option not in ("--x", "--my-analyzer")) == []


def _variables() -> set[str]:
    """Those that the code reads: names that stand alone in it."""
    found = set()
    for path in (ROOT / "pcapper").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and VARIABLE.fullmatch(node.value):
                found.add(node.value)
    return found


def test_every_variable_stands_in_the_reference() -> None:
    documented = set(re.findall(r"^\| `(PCAPPER_[A-Z0-9_]+|VT_API_KEY)` \|", REFERENCE, re.M))
    assert sorted(_variables() - documented) == [] and sorted(documented - _variables()) == []


def test_links_inside_the_reference_lead_somewhere() -> None:
    places = {re.sub(r"[^a-z0-9 -]", "", line.lstrip("# ").lower()).replace(" ", "-") for line in REFERENCE.split("\n") if line.startswith("#")}
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert sorted(set(re.findall(r"\]\(#([^)]+)\)", REFERENCE)) - places) == []
    assert sorted(set(re.findall(r"docs/reference\.md#([\w-]+)", readme)) - places) == []


def test_readme_flags_exist() -> None:
    """Every flag the README shows in an example or the flag table is one the
    CLI accepts -- a renamed or retired flag would otherwise linger there."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    # The Development section shows git, pip and ruff command lines.
    readme = readme.split("\n## Development", 1)[0]
    shown = set(re.findall(r"(?<![\w/.-])(--[a-z][a-z0-9-]+|-(?:summarize|ip|vt|v|r))(?![\w-])", readme))
    assert len(shown) > 40  # the examples and the flag table are still there
    assert sorted(shown - _known()) == []
