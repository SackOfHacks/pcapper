"""The repository never carries evidence, key material or build output.

`.gitignore` is an allow-list; these tests pin what that list is allowed to
let through, so a widened rule or a `git add -f` shows up in CI rather than
in a public commit.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).parent.parent

# Single files, by exact path: a README.md in any other directory is not ours.
ALLOWED_FILES = {
    Path(name)
    for name in (
        ".gitattributes",
        ".github/dependabot.yml",
        ".gitignore",
        ".mailmap",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "README.md",
        "SECURITY.md",
        "docs/reference.md",
        "pyproject.toml",
    )
}
WORKFLOW_DIR = Path(".github/workflows")
SOURCE_DIRS = {Path("pcapper"), Path("pcapper/reporting"), Path("tests")}
FIXTURE_DIR = Path("tests/data")
GOLDEN_DIR = Path("tests/data/golden")
DATA_TABLE_DIR = Path("pcapper")
# A synthetic fixture is tiny; a real capture is not.
MAX_FIXTURE_BYTES = 256 * 1024


def _tracked_files() -> list[Path]:
    if shutil.which("git") is None or not (REPO / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True
    ).stdout
    # One that was removed is listed until the removal is committed.
    return [path for path in (Path(p.decode("utf-8")) for p in out.split(b"\0") if p) if (REPO / path).exists()]


def _classify(path: Path) -> str | None:
    """None when the file is allowed, else why it is not."""
    if path in ALLOWED_FILES:
        return None
    if path.suffix == ".py":
        return None if path.parent in SOURCE_DIRS else "Python file outside the source directories"
    if path.suffix == ".yml":
        return None if path.parent == WORKFLOW_DIR else "YAML outside .github/workflows"
    if path.suffix == ".json":
        return None if path.parent == DATA_TABLE_DIR else "JSON outside the package data tables"
    if path.suffix == ".txt":
        if path.parent == GOLDEN_DIR:  # pyproject.toml is the only dependency manifest
            return None
        return "text file outside tests/data/golden"
    if path.suffix in {".pcap", ".pcapng"}:
        if path.parent != FIXTURE_DIR:
            return "capture outside tests/data"
        if (REPO / path).stat().st_size > MAX_FIXTURE_BYTES:
            return f"capture larger than {MAX_FIXTURE_BYTES} bytes (not a synthetic fixture)"
        return None
    return f"unexpected file {path.name!r}"


def _ignore_rules() -> list[str]:
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _ignored(paths: list[str]) -> set[str]:
    """The paths .gitignore holds back; they need not exist."""
    out = subprocess.run(
        ["git", "check-ignore", "--no-index", "--stdin", "-z"],
        cwd=REPO,
        input="\0".join(paths).encode("utf-8"),
        capture_output=True,
    )
    assert out.returncode in (0, 1), out.stderr.decode("utf-8", "replace")
    return {p.decode("utf-8") for p in out.stdout.split(b"\0") if p}


def test_every_tracked_file_is_an_allowed_kind() -> None:
    offenders = [f"{p.as_posix()}: {why}" for p in _tracked_files() if (why := _classify(p))]
    assert not offenders, "tracked files that should not be in the repository:\n  " + "\n  ".join(offenders)


def test_gitignore_is_an_allow_list() -> None:
    rules = _ignore_rules()
    assert rules[:2] == ["*", "!*/"], "the ignore file must start by ignoring everything"
    unanchored = [r for r in rules[2:] if r.startswith("!") and not r.startswith("!/")]
    assert not unanchored, f"allow rules that match in any directory: {unanchored}"


def test_stray_files_stay_ignored() -> None:
    """What a user working in the checkout could leave behind."""
    _tracked_files()  # skips when this is not a git checkout
    strays = [
        "case/README.md",
        "case/LICENSE",
        "case/pyproject.toml",
        "case/.gitignore",
        "case/pcapper/report.py",
        "docs/case/notes.md",
        "docs/notes.md",
        "notes.md",
        "report.json",
        "report.txt",
        "capture.pcap",
        "pcapper/report.json",
        "pcapper/extracted/dropper.py",
        "pcapper/capture.pcapng",
        "tests/data/capture.pcap",
        "tests/data/report.txt",
        "tests/data/extracted.py",
        ".env",
        "pcapper.toml",
        "server.key",
    ]
    assert sorted(set(strays) - _ignored(strays)) == []


def test_no_tracked_file_is_ignored() -> None:
    tracked = [p.as_posix() for p in _tracked_files()]
    assert sorted(_ignored(tracked)) == []


def test_tracked_fixtures_are_the_ones_the_ignore_file_names() -> None:
    """Every committed capture and data table must be individually named in
    .gitignore, so a new one is a deliberate, reviewed allow entry."""
    rules = set(_ignore_rules())
    named = [p for p in _tracked_files() if p.suffix in {".pcap", ".pcapng", ".json"}]
    unnamed = [p.as_posix() for p in named if f"!/{p.as_posix()}" not in rules]
    assert not unnamed, "files tracked but not allow-listed by name:\n  " + "\n  ".join(unnamed)


def test_building_a_packet_asks_the_network_for_nothing(monkeypatch):
    """Without a MAC address scapy sends ARP requests or neighbour
    solicitations: a test run must not (see conftest)."""
    from scapy.config import conf
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import Ether

    asked = []

    def refused(*args, **_kwargs):
        asked.append(args)
        raise OSError("a test tried to send")

    for name in ("L2socket", "L3socket", "L2listen"):
        monkeypatch.setattr(conf, name, refused)
    for packet in (Ether() / IP(dst="10.98.76.54"), Ether() / IP(dst="93.184.216.34"), Ether() / IPv6(dst="2001:db8::98")):
        assert len(bytes(packet)[:6]) == 6
    assert asked == []
