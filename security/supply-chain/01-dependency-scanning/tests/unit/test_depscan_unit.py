"""Unit tests for normalising, merging and gating scanner findings (recorded outputs, no network).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import datetime as dt
import stat
import sys
from pathlib import Path

import pytest
import yaml

from supplychain_depscan import gate, scan
from supplychain_depscan.normalise import Finding, from_osv, from_pip_audit, merge, package_key, primary_id, summary

TODAY = dt.date(2026, 12, 19)


def test_primary_id_prefers_cve_then_ghsa():
    assert primary_id({"PYSEC-2018-28", "GHSA-x84v-xcm2-53pg", "CVE-2018-18074"}) == "CVE-2018-18074"
    assert primary_id({"PYSEC-1", "GHSA-aaaa"}) == "GHSA-aaaa"
    assert primary_id({"PYSEC-2", "OSV-1"}) == "OSV-1"


def test_pypi_names_are_normalised():
    assert package_key("PyPI", "PyYAML") == package_key("PyPI", "pyyaml") == "pyyaml"
    assert package_key("PyPI", "zope.interface") == "zope-interface"
    assert package_key("Maven", "org.Apache:X") == "org.Apache:X"


def test_osv_findings_have_ids_fixes_and_scores(recorded):
    found = from_osv(recorded["osv-scanner"])
    log4shell = next(f for f in found if "CVE-2021-44228" in f.ids)
    assert (log4shell.ecosystem, log4shell.package, log4shell.version) == ("Maven", "org.apache.logging.log4j:log4j-core",
                                                                          "2.14.1")
    assert log4shell.severity == 10.0 and "2.15.0" in log4shell.fixed and log4shell.primary == "CVE-2021-44228"


def test_pip_audit_findings(recorded):
    found = from_pip_audit(recorded["pip-audit"])
    req = next(f for f in found if "CVE-2018-18074" in f.ids)
    assert req.package == "requests" and req.fixed == ("2.20.0",) and req.severity is None
    assert {f.package for f in found} == {"requests", "urllib3", "pyyaml", "jinja2", "cryptography"}


def test_merge_joins_the_same_advisory_from_both_tools(recorded, watchlist):
    merged = merge(from_osv(recorded["osv-scanner"]) + from_pip_audit(recorded["pip-audit"]))
    by_pkg = {(f"{m.ecosystem}/{m.package}", m.primary): m for m in merged}
    for pkg, cve in watchlist.items():
        assert (pkg, cve) in by_pkg, (pkg, cve)
    assert by_pkg[("PyPI/pyyaml", "CVE-2020-14343")].tools == {"osv-scanner", "pip-audit"}
    assert by_pkg[("Maven/org.apache.logging.log4j:log4j-core", "CVE-2021-44228")].tools == {"osv-scanner"}
    s = summary(merged)
    assert s["advisories"] == len(merged) and sum(s["found_by"].values()) == len(merged)


def test_merge_bridges_two_groups_through_a_shared_alias():
    a = Finding("osv-scanner", "PyPI", "x", "1", frozenset({"GHSA-1"}), ("2",), 7.5)
    b = Finding("osv-scanner", "PyPI", "x", "1", frozenset({"CVE-1"}), ("3",), None)
    c = Finding("pip-audit", "PyPI", "x", "1", frozenset({"GHSA-1", "CVE-1"}), ("2",))
    d = Finding("pip-audit", "PyPI", "x", "2", frozenset({"CVE-1"}))  # another version: separate
    merged = merge([a, b, c, d])
    assert len(merged) == 2
    m = merged[0]
    assert m.ids == {"GHSA-1", "CVE-1"} and m.tools == {"osv-scanner", "pip-audit"} and m.fixed == {"2", "3"}
    assert m.severity == 7.5 and m.row()["package"] == "PyPI/x@1" and m.row()["id"] == "CVE-1"


def test_gate_blocks_critical_and_must_fix_unless_accepted_until_a_date(recorded):
    merged = merge(from_osv(recorded["osv-scanner"]) + from_pip_audit(recorded["pip-audit"]))
    blocked = gate.blocking(merged, [], TODAY)
    ids = {m.primary for m in blocked}
    assert "CVE-2021-44228" in ids and "CVE-2022-42889" in ids and "CVE-2020-14343" in ids
    assert all((m.severity or 0) >= 9.0 or m.ids & gate.KNOWN_EXPLOITED for m in blocked)
    assert len(blocked) < len(merged) / 3  # the gate is narrow on purpose
    acc = gate.load_acceptances(yaml.safe_dump([
        {"id": "CVE-2020-14343", "reason": "yaml.load never called on input", "expires": "2027-01-31"},
        {"id": "CVE-2022-42889", "reason": "expired acceptance", "expires": "2026-12-01"}]))
    after = {m.primary for m in gate.blocking(merged, acc, TODAY)}
    assert "CVE-2020-14343" not in after and "CVE-2022-42889" in after
    with pytest.raises(ValueError, match="needs a reason and an expiry"):
        gate.load_acceptances("- {id: CVE-1}")
    assert gate.load_acceptances("") == []


def test_the_must_fix_list_blocks_whatever_the_score_and_an_acceptance_ends_after_its_date():
    for score in (5.0, None):  # e.g. an exploited bug that scores low, or one found by pip-audit only
        m = merge([Finding("osv-scanner", "Maven", "x", "1", frozenset({"CVE-2022-42889"}), (), score)])
        assert gate.blocking(m, [], TODAY) == m
    acc = gate.load_acceptances("- {id: CVE-2022-42889, reason: r, expires: 2026-12-19}")
    assert gate.blocking(m, acc, TODAY) == [] and gate.blocking(m, acc, TODAY + dt.timedelta(days=1)) == m


def test_commands():
    cmd = scan.osv_command([Path("a/requirements.txt"), Path("b/pom.xml")])
    assert cmd[:3] == ["osv-scanner", "scan", "source"] and "--no-resolve" in cmd and "--offline-vulnerabilities" in cmd
    assert cmd.count("--lockfile") == 2
    pa = scan.pip_audit_command(Path("r.txt"))
    assert "--disable-pip" in pa and "--no-deps" in pa


def fake_tool(tmp_path, name, payload: dict, code: int):
    script = tmp_path / name
    script.write_text(f"#!{sys.executable}\nimport json,sys\nprint(json.dumps({payload!r}))\nsys.stderr.write('err')\n"
                      f"sys.exit({code})\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)


def test_scan_with_stand_in_tools(tmp_path, monkeypatch, recorded):
    fake_tool(tmp_path, "osv-scanner", recorded["osv-scanner"], 1)
    fake_tool(tmp_path, "pip-audit", recorded["pip-audit"], 1)
    monkeypatch.setenv("PATH", f"{tmp_path}:{__import__('os').environ['PATH']}")
    findings, osv, pa = scan.scan(Path("targets"), tmp_path / "db")
    assert len(findings) == len(from_osv(osv)) + len(from_pip_audit(pa))
    fake_tool(tmp_path, "pip-audit", {}, 2)
    with pytest.raises(RuntimeError, match="pip-audit failed"):
        scan.scan(Path("targets"), tmp_path / "db")


def test_targets_are_only_scanned_never_built(lesson):
    assert not list(lesson.rglob("java/pom.xml")), "a java/pom.xml would be built by tools/java_section.sh"
    reqs = (lesson / "targets" / "python" / "requirements.txt").read_text().splitlines()
    pins = [line for line in reqs if line and not line.startswith("#")]
    assert pins and all("==" in line for line in pins)  # fully pinned: pip-audit --no-deps is exact
