"""--case-dir: a folder for the results of a case, and the record of what was
done for it."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pcapper import cli
from pcapper.cli import _sanitize_case_name

DATA = Path(__file__).parent / "data"


def _run(monkeypatch: pytest.MonkeyPatch, *arguments: str) -> int:
    monkeypatch.setattr("sys.argv", ["pcapper", *arguments, "--no-status"])
    return cli.main()


def test_every_run_is_added(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The second run used to take the place of the first in the record."""
    case = tmp_path / "cases"
    monkeypatch.chdir(DATA)
    first = ["--case-dir", str(case), "--case-name", "Pump 3", "--case-id", "7", "--case-analyst", "A. N.", "--case-notes", "first look"]
    assert _run(monkeypatch, "http.pcap", "--http", *first, "--json", "http.json") == 0
    assert _run(monkeypatch, "modbus.pcap", "--modbus", "--case-dir", str(case), "--case-name", "Pump 3", "--json", "modbus.json") == 0
    record = json.loads((case / "Pump_3" / "case.json").read_text(encoding="utf-8"))
    one, two = record["runs"]
    assert (one["analyst"], one["notes"], one["exit_code"], one["working_directory"]) == ("A. N.", "first look", 0, str(DATA))
    capture, = one["inputs"]
    assert Path(capture["path"]) == DATA / "http.pcap" and capture["sha256"] == hashlib.sha256((DATA / "http.pcap").read_bytes()).hexdigest()
    assert [[Path(item["path"]).name for item in run["inputs"]] for run in (one, two)] == [["http.pcap"], ["modbus.pcap"]]
    # What each run wrote, and nothing of the other.
    assert [[item["path"] for item in run["outputs"]] for run in (one, two)] == [["http.json"], ["modbus.json"]]
    assert two["outputs"][0]["sha256"] == hashlib.sha256((case / "Pump_3" / "modbus.json").read_bytes()).hexdigest()


def test_the_record_of_an_older_version_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "case.json").write_text(json.dumps({"case_id": "7", "analyst": "B", "argv": ["pcapper"], "inputs": []}), encoding="utf-8")
    assert _run(monkeypatch, str(DATA / "dns.pcap"), "--dns", "--case-dir", str(tmp_path)) == 0
    record = json.loads((tmp_path / "case.json").read_text(encoding="utf-8"))
    assert record["case_id"] == "7" and record["runs"][0]["analyst"] == "B" and "--dns" in record["runs"][1]["argv"]


def test_a_record_that_is_broken_is_not_overwritten(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "case.json").write_text('{"runs": [', encoding="utf-8")
    assert _run(monkeypatch, str(DATA / "dns.pcap"), "--dns", "--case-dir", str(tmp_path)) == 0
    assert (tmp_path / "case.json").read_text(encoding="utf-8") == '{"runs": ['
    other, = tmp_path.glob("case-*.json")
    assert len(json.loads(other.read_text(encoding="utf-8"))["runs"]) == 1


@pytest.mark.parametrize(("name", "folder"), [
    ("My case/1", "My_case_1"), ("../../etc", "etc"), ("a:b*c?", "a_b_c"), ("Anlage Süd (2)", "Anlage_Süd_(2)"), ("con", "con_"), ("NUL.txt", "NUL_.txt"),
    (" . ", "case"), ("x" * 200, "x" * 80), ("v1.2", "v1.2"),
])
def test_the_folder_of_a_case(name: str, folder: str) -> None:
    assert _sanitize_case_name(name) == folder
