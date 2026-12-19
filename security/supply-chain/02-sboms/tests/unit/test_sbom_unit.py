"""Unit tests for reading, comparing and diffing CycloneDX SBOMs (hand-made documents, no tools).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import stat
import sys

import pytest
from fastapi.testclient import TestClient

from supplychain_sbom import generate, sbom
from supplychain_sbom.app import app


def bom(*purls, nested=()):
    comps = [{"type": "library", "name": p.split("/")[-1].split("@")[0], "version": p.split("@")[1], "purl": p}
             for p in purls]
    if nested:
        comps.append({"type": "framework", "name": "outer", "version": "1", "purl": "pkg:maven/o/outer@1",
                      "components": [{"type": "library", "name": "n", "version": "2", "purl": p} for p in nested]})
    comps.append({"type": "file", "name": "/requirements.txt"})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps}


def test_purls_are_normalised():
    assert sbom.parse_purl("pkg:pypi/Pydantic_Core@2.50.5") == sbom.Component("pypi", "pydantic-core", "2.50.5")
    assert sbom.parse_purl("pkg:maven/org.springframework/spring-core@7.0.3?type=jar").name == "org.springframework:spring-core"
    assert sbom.parse_purl("pkg:npm/%40scope/pkg@1.0.0").name == "@scope/pkg"
    assert str(sbom.parse_purl("pkg:pypi/idna@3.22")) == "pypi/idna@3.22"
    with pytest.raises(ValueError):
        sbom.parse_purl("pkg:pypi/no-version")


def test_components_skip_files_and_include_nested(tmp_path):
    doc = bom("pkg:pypi/idna@3.22", nested=["pkg:maven/g/inner@2"])
    path = tmp_path / "b.json"
    path.write_text(json.dumps(doc))
    found = sbom.components(sbom.load(path))
    assert {str(c) for c in found} == {"pypi/idna@3.22", "maven/o:outer@1", "maven/g:inner@2"}
    with pytest.raises(ValueError, match="CycloneDX"):
        sbom.load({"spdxVersion": "SPDX-2.3"})


def test_quality_problems():
    assert sbom.problems(bom("pkg:pypi/idna@3.22")) == []
    bad = {"bomFormat": "CycloneDX", "components": [{"type": "library", "name": "mystery"}]}
    assert sbom.problems(bad) == ["missing specVersion", "component mystery has no purl or version"]


def test_compare_two_tools():
    a = sbom.components(bom("pkg:pypi/idna@3.22", "pkg:pypi/h11@0.16.0", "pkg:maven/org.x/lib@1"))
    b = sbom.components(bom("pkg:pypi/IDNA@3.22", "pkg:pypi/h11@0.14.0", "pkg:maven/lib/lib@1", "pkg:pypi/extra@1"))
    c = sbom.compare(a, b)
    assert c == {"both": ["pypi/idna@3.22"], "only_first": ["maven/org.x:lib@1"],
                 "only_second": ["maven/lib:lib@1", "pypi/extra@1"], "version_differs": ["pypi/h11@0.16.0 vs 0.14.0"]}
    by_artifact = sbom.compare(a, b, by_artifact=True)
    assert "maven/org.x:lib@1" in by_artifact["both"] and by_artifact["only_first"] == []


def test_diff_releases():
    old = sbom.components(bom("pkg:pypi/uvicorn@0.57.0", "pkg:pypi/click@8.5.1", "pkg:pypi/gone@1"))
    new = sbom.components(bom("pkg:pypi/uvicorn@0.58.0", "pkg:pypi/click@8.5.1", "pkg:pypi/httpx@0.29.0"))
    assert sbom.diff(old, new) == {"added": ["pypi/httpx@0.29.0"], "removed": ["pypi/gone@1"],
                                   "changed": ["pypi/uvicorn: 0.57.0 -> 0.58.0"]}


def test_commands_and_runner(tmp_path, monkeypatch):
    assert generate.syft_command("dir:x") == ["syft", "scan", "dir:x", "-o", "cyclonedx-json", "-q"]
    assert "--output-reproducible" in generate.cyclonedx_py_command(tmp_path / "r.txt")
    tool = tmp_path / "syft"
    tool.write_text(f"#!{sys.executable}\nimport os,sys,json\n"
                    "print(json.dumps({'update_check': os.environ.get('SYFT_CHECK_FOR_APP_UPDATE')}))\n"
                    "sys.exit(0 if sys.argv[2] == 'dir:ok' else 3)\n")
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{__import__('os').environ['PATH']}")
    assert generate.run(generate.syft_command("dir:ok")) == {"update_check": "false"}
    with pytest.raises(RuntimeError, match="syft failed"):
        generate.run(generate.syft_command("dir:bad"))


def test_the_app_described_by_the_sbom():
    client = TestClient(app)
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/orders/3").json() == {"id": 3, "status": "shipped"}


def test_release_pins_are_complete_locks(pins):
    for release in ("v1", "v2"):
        lines = [x for x in (pins / release / "requirements.txt").read_text().splitlines() if x and not x.startswith("#")]
        assert all("==" in x for x in lines) and len(lines) >= 14
