"""Guards on the version and on what actually ends up in the distribution.

Both defects these pin were invisible from the source tree and from CI:

* the version was declared twice — once in ``pcapper/__init__.py`` and once in
  ``pyproject.toml`` — and drifted, so ``pip install`` reported 2.2.0 while the
  banner still printed 2.1.0;
* ``[tool.setuptools] packages`` listed only ``pcapper``, so once ``reporting``
  became a subpackage the built wheel contained none of it and ``pcapper.cli``
  could not be imported at all. ``twine check`` passed the whole time, because
  it validates metadata rather than contents.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

try:  # 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.9/3.10
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:  # pragma: no cover
        tomllib = None  # type: ignore[assignment]

import pcapper

REPO_ROOT = Path(__file__).parent.parent
PYPROJECT = REPO_ROOT / "pyproject.toml"
PACKAGE_ROOT = Path(pcapper.__file__).parent


def _pyproject() -> dict:
    if tomllib is None:  # pragma: no cover
        pytest.skip("no TOML parser available on this interpreter")
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


class TestVersionHasOneSource:
    def test_pyproject_does_not_hardcode_a_version(self) -> None:
        """A literal here is a second source of truth, and it drifted once."""
        project = _pyproject()["project"]
        assert "version" not in project, (
            "pyproject.toml declares its own version again. It must stay "
            'dynamic and read pcapper.__version__ instead.'
        )
        assert "version" in project.get("dynamic", [])

    def test_pyproject_reads_the_package_attribute(self) -> None:
        dynamic = _pyproject().get("tool", {}).get("setuptools", {}).get("dynamic", {})
        assert dynamic.get("version", {}).get("attr") == "pcapper.__version__"

    def test_version_is_a_plain_literal_setuptools_can_read_statically(self) -> None:
        """setuptools resolves ``attr:`` by parsing the module when it can. A
        computed value would force it to import pcapper at build time."""
        tree = ast.parse((PACKAGE_ROOT / "__init__.py").read_text(encoding="utf-8"))
        literals = [
            node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(t, ast.Name) and t.id == "__version__"
                for t in node.targets
            )
            and isinstance(node.value, ast.Constant)
        ]
        assert literals == [pcapper.__version__]

    def test_version_looks_like_semver(self) -> None:
        assert re.fullmatch(r"\d+\.\d+\.\d+([-.].+)?", pcapper.__version__)

    def test_the_version_is_written_once(self) -> None:
        """Every copy of the version is a line two release branches both edit:
        the README badge and "Current Release" section and the requirements.txt
        header each conflicted when PRs came from two machines. The version
        lives in pcapper/__init__.py; the changelog names releases."""
        version = pcapper.__version__
        docs = [REPO_ROOT / "README.md", REPO_ROOT / "SECURITY.md", PYPROJECT,
                *sorted((REPO_ROOT / "docs").glob("**/*.md")),
                *sorted((REPO_ROOT / ".github").glob("**/*.yml"))]
        # "pytest-cov>=4.1.0": what is asked of another package may be the same number
        others = re.compile(r"\b(?!pcapper\b)[\w.-]+ *(?:[<>=~!]=|[<>]) *[\d.]+")
        copies = [str(path.relative_to(REPO_ROOT)) for path in docs
                  if path.is_file() and re.search(rf"(?<![\d.]){re.escape(version)}(?![\d.])",
                                                  others.sub("", path.read_text(encoding="utf-8")))]
        assert copies == [], f"the version {version} is copied into {copies}; name it only in pcapper/__init__.py"

    def test_the_changelog_names_this_release_below_unreleased(self) -> None:
        """Branches add entries under "## Unreleased", which stays the top
        heading; a release adds its own heading directly below it. Renaming
        Unreleased instead would let a branch opened before the release merge
        its entries, without a conflict, into the release that shipped without
        them. The release below Unreleased is the version the package declares,
        so a version bump without its changelog heading (or the reverse) fails."""
        text = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        headings = re.findall(r"^## (\S+)", text, re.MULTILINE)
        assert headings[:1] == ["Unreleased"], "CHANGELOG.md must start with ## Unreleased"
        assert headings[1:2] == [pcapper.__version__], (
            f"the newest release in CHANGELOG.md is {headings[1:2]}, the package is {pcapper.__version__}"
        )

    def test_cli_banner_uses_the_package_version(self) -> None:
        cli = (PACKAGE_ROOT / "cli.py").read_text(encoding="utf-8")
        assert "PCAPPER v{__version__}" in cli


class TestEverySubpackageIsDistributed:
    def test_declared_packages_cover_the_tree(self) -> None:
        """The wheel ships exactly what ``packages`` lists. When ``reporting``
        became a subpackage and this list was not updated, the built wheel had
        no renderers in it and ``import pcapper.cli`` raised
        ``ModuleNotFoundError`` — while CI stayed green, because ``twine check``
        inspects metadata, not contents."""
        declared = set(_pyproject()["tool"]["setuptools"]["packages"])
        found = {"pcapper"}
        for init in PACKAGE_ROOT.rglob("__init__.py"):
            relative = init.parent.relative_to(PACKAGE_ROOT)
            if relative == Path("."):
                continue
            if any(part.startswith((".", "__")) for part in relative.parts):
                continue
            found.add("pcapper." + ".".join(relative.parts))
        missing = found - declared
        assert not missing, (
            f"subpackages exist but are not declared in pyproject.toml: "
            f"{sorted(missing)}. They would be missing from the wheel."
        )

    def test_reporting_is_declared(self) -> None:
        declared = set(_pyproject()["tool"]["setuptools"]["packages"])
        assert "pcapper.reporting" in declared


class TestOneDependencyManifest:
    """pyproject.toml is the only dependency manifest. requirements.txt
    repeated its list (and the version) by hand and needed a test to keep the
    copies agreeing; installs resolve from pyproject.toml, and so does
    Dependabot."""

    def test_no_second_manifest(self) -> None:
        assert sorted(p.name for p in REPO_ROOT.glob("requirements*.txt")) == []

    def test_runtime_dependencies_are_declared(self) -> None:
        declared = {re.split(r"[<>=;\s]", d, maxsplit=1)[0] for d in _pyproject()["project"]["dependencies"]}
        assert {"scapy", "cryptography"} <= declared
