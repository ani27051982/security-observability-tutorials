"""Re-record the scanner outputs the regression test replays (``make record``; needs the tools and network).

Author: Animesh Kumar Dubey

Only the fields the normaliser reads are kept, so the files stay small and diffs stay readable.
Re-record deliberately (a new scanner version, a new database), review the golden diff, commit both.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

LESSON = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(LESSON / "python"))

from supplychain_depscan.scan import scan  # noqa: E402


def trim_osv(report: dict) -> dict:
    results = []
    for r in report["results"]:
        pkgs = []
        for p in r["packages"]:
            vulns = [{"id": v["id"], "aliases": v.get("aliases", []),
                      "affected": [{"package": a["package"], "ranges": a.get("ranges", [])} for a in v.get("affected", [])]}
                     for v in p.get("vulnerabilities", [])]
            pkgs.append({"package": p["package"], "groups": p.get("groups", []), "vulnerabilities": vulns})
        results.append({"source": {"path": str(Path(r["source"]["path"]).relative_to(LESSON / "targets"))},
                        "packages": pkgs})
    return {"results": results}


def trim_pip_audit(report: dict) -> dict:
    return {"dependencies": [{"name": d["name"], "version": d["version"],
                              "vulns": [{k: v[k] for k in ("id", "fix_versions", "aliases")} for v in d["vulns"]]}
                             for d in report["dependencies"]]}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as db:
        _, osv, pa = scan(LESSON / "targets", Path(db))
    out = LESSON / "tests" / "regression" / "recorded"
    (out / "osv-scanner.json").write_text(json.dumps(trim_osv(osv), indent=1, sort_keys=True) + "\n")
    (out / "pip-audit.json").write_text(json.dumps(trim_pip_audit(pa), indent=1, sort_keys=True) + "\n")
    print("recorded", out)
