"""Write pcapper/attack_techniques.json from MITRE's ATT&CK STIX data -- a
developer tool, not shipped with pcapper and not collected by pytest.

    python tests/make_attack_table.py DIR

DIR holds enterprise-attack.json and ics-attack.json from
https://github.com/mitre-attack/attack-stix-data. After an ATT&CK release, run
it, read the diff and run the tests: tests/test_attack_table.py names every
technique the analyzers cite that the release retired or renamed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "pcapper" / "attack_techniques.json"
LICENSE = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of "
    "The MITRE Corporation. ATT&CK is a registered trademark of The MITRE Corporation."
)


def _attack_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if str(ref.get("source_name", "")).startswith("mitre"):
            return str(ref.get("external_id", ""))
    return ""


def _retired(obj: dict) -> bool:
    return bool(obj.get("revoked") or obj.get("x_mitre_deprecated"))


def main(folder: Path) -> None:
    versions: dict[str, str] = {}
    tactics: dict[str, dict[str, str]] = {}
    techniques: dict[str, list] = {}
    replaced: dict[str, str] = {}
    for framework in ("enterprise", "ics"):
        objects = json.loads((folder / f"{framework}-attack.json").read_text(encoding="utf-8"))["objects"]
        by_id = {o["id"]: o for o in objects}
        versions[framework] = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
        phases = {o["x_mitre_shortname"]: _attack_id(o) for o in objects if o["type"] == "x-mitre-tactic" and not _retired(o)}
        tactics[framework] = {_attack_id(o): o["name"] for o in objects if o["type"] == "x-mitre-tactic" and not _retired(o)}
        tactics[framework] = dict(sorted(tactics[framework].items()))
        current = {_attack_id(o): o for o in objects if o["type"] == "attack-pattern" and not _retired(o)}
        for tid, obj in current.items():
            name = obj["name"]
            if "." in tid:
                name = f"{current[tid.split('.')[0]]['name']}: {name}"
            techniques[tid] = [framework, name, sorted(phases[p["phase_name"]] for p in obj["kill_chain_phases"])]
        for rel in objects:
            if rel["type"] == "relationship" and rel["relationship_type"] == "revoked-by":
                old, new = by_id.get(rel["source_ref"]), by_id.get(rel["target_ref"])
                if old and new and old["type"] == "attack-pattern" and _attack_id(old) != _attack_id(new):
                    replaced[_attack_id(old)] = _attack_id(new)
    for old in list(replaced):  # follow chains; an id in use again is not retired
        new = replaced[old]
        while new in replaced and new not in techniques:
            new = replaced[new]
        if old in techniques or new not in techniques:
            del replaced[old]
        else:
            replaced[old] = new
    rows = ",\n".join(f"  {json.dumps(t)}: {json.dumps(techniques[t])}" for t in sorted(techniques))
    olds = ",\n".join(f"  {json.dumps(t)}: {json.dumps(replaced[t])}" for t in sorted(replaced))
    text = (
        "{\n"
        f' "license": {json.dumps(LICENSE, ensure_ascii=False)},\n'
        f' "versions": {json.dumps(versions)},\n'
        f' "tactics": {json.dumps(tactics)},\n'
        f' "techniques": {{\n{rows}\n }},\n'
        f' "replaced": {{\n{olds}\n }}\n'
        "}\n"
    )
    json.loads(text)
    OUT.write_bytes(text.encode("utf-8"))
    print(f"{len(techniques)} techniques, {len(replaced)} retired ids, ATT&CK {versions}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
