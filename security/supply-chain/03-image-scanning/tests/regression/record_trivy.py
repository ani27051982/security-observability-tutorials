"""Re-record the Trivy report the regression test replays (``make record``; needs docker, trivy and network).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

LESSON = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(LESSON / "python"))

from supplychain_imagescan import trivy  # noqa: E402
from supplychain_imagescan.target import write_context  # noqa: E402

KEEP = ("VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        ctx = write_context(Path(tmp) / "ctx", LESSON / "image" / "Dockerfile")
        subprocess.run(["docker", "build", "-q", "-t", "secobs-supply-chain/scan-target:03", str(ctx)], check=True)
        tar = Path(tmp) / "image.tar"
        subprocess.run(["docker", "save", "secobs-supply-chain/scan-target:03", "-o", str(tar)], check=True)
        report, _ = trivy.run(trivy.command(tar, Path(tmp) / "cache"))
    trimmed = {"Results": [{"Target": r["Target"], "Type": r.get("Type"),
                            "Vulnerabilities": [{k: v[k] for k in KEEP if k in v} for v in r.get("Vulnerabilities") or []]}
                           for r in report.get("Results", [])]}
    out = LESSON / "tests" / "regression" / "recorded" / "trivy.json"
    out.write_text(json.dumps(trimmed, indent=1, sort_keys=True) + "\n")
    print("recorded", out)
