"""--json, --csv, --sqlite: the same findings, files, changes, events and hosts
as the reports, in tables whose columns don't depend on the capture."""

from __future__ import annotations

import contextlib
import csv
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

from ot_talk import CLIENT, DEVICE, dnp3_ask, dnp3_say, save, tcp

from pcapper.dnp3 import analyze_dnp3
from pcapper.exporting import ExportBundle, export_csv, export_json, export_sqlite
from pcapper.files import analyze_files
from pcapper.hosts import analyze_hosts
from pcapper.timeline import analyze_timeline
from pcapper.utils import set_output_redaction

LATCH_ON = b"\x0c\x01\x17\x01\x05\x03\x01" + bytes(9)


def _bundle(folder: Path) -> ExportBundle:
    page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
    path = save(folder, tcp(20000, [dnp3_ask(0, 5, LATCH_ON), dnp3_say(0, LATCH_ON)]),
                tcp(80, [("c", b"GET /note.txt HTTP/1.1\r\nHost: a.example\r\n\r\n"), ("d", page)], sport=41_000, at=1_600_000_100.0))
    quiet = {"show_status": False}
    return ExportBundle(path, {"dnp3": analyze_dnp3(path, **quiet), "files": analyze_files(path, **quiet), "hosts": analyze_hosts(path, **quiet),
                               "timeline": analyze_timeline(path, CLIENT, **quiet)}, limited_to=f"only {CLIENT}")


def _read(path: Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_csv_has_a_file_for_each_table(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    export_csv(bundle, tmp_path / "out.csv")
    (finding,) = [row for row in _read(tmp_path / "out.csv") if row["module"] == "dnp3"]
    assert (finding["severity"], finding["title"], finding["src"], finding["dst"], finding["technique"], finding["technique_name"]) == (
        "MEDIUM", "Points switched over DNP3", CLIENT, DEVICE, "T1692.001", "Unauthorized Message: Command Message")
    assert finding["time"].startswith("2020-09-13T12:26:4") and finding["capture"].endswith("talk.pcap")
    (change,) = _read(tmp_path / "out_changes.csv")
    assert (change["client"], change["device"], change["action"], change["outcome"]) == (CLIENT, DEVICE, "Point switched", "accepted")
    (file,) = _read(tmp_path / "out_files.csv")
    assert (file["filename"], file["src"], file["dst"], file["size_bytes"]) == ("note.txt", DEVICE, CLIENT, "5") and len(file["sha256"]) == 64
    assert {row["ip"] for row in _read(tmp_path / "out_hosts.csv")} == {CLIENT, DEVICE}
    events = _read(tmp_path / "out_events.csv")
    assert ("Point switched", "to", DEVICE) in {(row["what"], row["direction"], row["peer"]) for row in events}
    assert [row["time"] for row in events] == sorted(row["time"] for row in events)


def test_sqlite_has_the_same_rows(tmp_path: Path) -> None:
    bundle = _bundle(tmp_path)
    export_csv(bundle, tmp_path / "out.csv")
    export_sqlite(bundle, tmp_path / "out.db")
    with contextlib.closing(sqlite3.connect(tmp_path / "out.db")) as conn:
        conn.row_factory = sqlite3.Row
        for table in ("changes", "files", "hosts", "events"):
            assert [{key: str(row[key]) for key in row.keys()} for row in conn.execute(f"SELECT * FROM {table}")] == _read(tmp_path / f"out_{table}.csv")
        rows = conn.execute("SELECT title, data FROM detections WHERE module = 'dnp3'").fetchall()
    assert [row["title"] for row in rows] == ["Points switched over DNP3"] and json.loads(rows[0]["data"])["src"] == CLIENT


def test_a_run_without_findings_still_has_its_columns(tmp_path: Path) -> None:
    export_csv(ExportBundle(Path("empty.pcap"), {"dns": SimpleNamespace(detections=[])}), tmp_path / "out.csv")
    assert (tmp_path / "out.csv").read_text(encoding="utf-8").startswith("capture,module,source,severity,title,")
    assert [path.name for path in tmp_path.iterdir()] == ["out.csv"]


def test_captured_text_is_no_formula_and_secrets_can_be_masked(tmp_path: Path) -> None:
    record = {"severity": "high", "summary": "=cmd()", "details": "password=made-up-word", "src": "10.0.0.5", "evidence": ["@SUM(1)", "b"]}
    bundle = ExportBundle(Path("a.pcap"), {"dns": SimpleNamespace(detections=[record])})
    export_csv(bundle, tmp_path / "out.csv")
    (row,) = _read(tmp_path / "out.csv")
    assert row["title"] == "'=cmd()" and row["evidence"].startswith("'@SUM(1)") and "made-up-word" in row["detail"]
    set_output_redaction(True)
    try:
        for write, name in ((export_csv, "masked.csv"), (export_json, "masked.json"), (export_sqlite, "masked.db")):
            write(bundle, tmp_path / name)
            assert b"made-up-word" not in (tmp_path / name).read_bytes(), name
    finally:
        set_output_redaction(False)


def test_json_says_what_it_is_limited_to(tmp_path: Path) -> None:
    export_json(_bundle(tmp_path), tmp_path / "out.json")
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["limited_to"] == f"only {CLIENT}" and set(data["summaries"]) == {"dnp3", "files", "hosts", "timeline"}


def test_sets_are_written_in_order() -> None:
    """Two runs over one capture write the same file."""
    from pcapper.utils import to_serializable

    names = {f"host-{n:02}" for n in range(30)}
    assert to_serializable({"names": names, "ports": frozenset({443, 80, 8080}), "mixed": {"b", 1}}) == {
        "names": sorted(names), "ports": [80, 443, 8080], "mixed": [1, "b"]}
