"""Unit tests: reading Trivy reports, the severity gate, the acceptance file and its lint (no Trivy needed).

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import datetime as dt
import stat
import sys

import pytest

from supplychain_imagescan import policy, trivy
from supplychain_imagescan.target import OLD_PACKAGES, write_context

TODAY = dt.date(2026, 12, 19)


def test_findings_and_counts(recorded):
    found = trivy.findings(recorded)
    assert {f.package for f in found} == {"requests", "PyYAML", "urllib3"}
    yaml_crit = [f for f in found if f.id == "CVE-2020-14343"]
    assert yaml_crit and yaml_crit[0].severity == "CRITICAL" and yaml_crit[0].fixed.startswith("5.4")
    c = trivy.counts(found)
    assert c["CRITICAL"] == 1 and sum(c.values()) == len(found) and list(c) == sorted(c, key=trivy.SEVERITIES.index)
    assert trivy.findings({"Results": [{"Target": "x", "Vulnerabilities": None}]}) == []


def test_gate_by_severity(recorded):
    found = trivy.findings(recorded)
    assert [f.id for f in policy.blocking(found, [], TODAY)] == ["CVE-2020-14343"]
    high = policy.blocking(found, [], TODAY, fail_on="HIGH")
    assert len(high) > 1 and all(f.severity in ("HIGH", "CRITICAL") for f in high)


def test_acceptances_expire(recorded):
    found = trivy.findings(recorded)
    live = policy.load("vulnerabilities:\n  - {id: CVE-2020-14343, statement: not reachable, expired_at: 2027-01-31}\n")
    assert policy.blocking(found, live, TODAY) == []
    assert policy.blocking(found, live, dt.date(2027, 1, 30)) == []
    # Trivy reads the date as midnight UTC, so the acceptance is over on the day itself, not the day after.
    assert [f.id for f in policy.blocking(found, live, dt.date(2027, 1, 31))] == ["CVE-2020-14343"]
    assert policy.lint(live, dt.date(2027, 1, 31)) == ["CVE-2020-14343: expired on 2027-01-31"]
    forever = policy.load("vulnerabilities:\n  - {id: CVE-2020-14343}\n")
    assert policy.blocking(found, forever, TODAY) == []  # Trivy honours it forever...
    assert policy.lint(forever, TODAY) == ["CVE-2020-14343: no statement", "CVE-2020-14343: no expired_at"]  # ...lint does not
    assert policy.load("") == []


def test_lint_rules():
    a = policy.load("""vulnerabilities:
  - {id: CVE-1, statement: ok, expired_at: 2027-01-15}
  - {id: CVE-2, statement: ok, expired_at: 2026-12-01}
  - {id: CVE-3, statement: ok, expired_at: 2028-01-01}
  - {id: CVE-4, statement: '  ', expired_at: 2027-01-15}
""")
    assert policy.lint(a, TODAY) == ["CVE-2: expired on 2026-12-01", "CVE-3: expires more than 90 days ahead",
                                     "CVE-4: no statement"]


def test_committed_ignore_file_is_well_formed(lesson):
    accepted = policy.load((lesson / ".trivyignore.yaml").read_text())
    assert [a.id for a in accepted] == ["CVE-2020-14343"]
    assert policy.lint(accepted, dt.date(2026, 12, 19)) == []  # written on this date; it is meant to expire


def test_command_flags(tmp_path):
    cmd = trivy.command(tmp_path / "i.tar", tmp_path / "c", ignorefile=tmp_path / "x.yaml", severity="CRITICAL",
                        exit_code=1)
    assert cmd[:4] == ["trivy", "image", "--input", str(tmp_path / "i.tar")]
    assert cmd[cmd.index("--exit-code") + 1] == "1" and "--ignorefile" in cmd and "--severity" in cmd
    plain = trivy.command(tmp_path / "i.tar", tmp_path / "c")
    assert "--ignorefile" not in plain and "--severity" not in plain


def test_run_with_a_stand_in(tmp_path, monkeypatch):
    tool = tmp_path / "trivy"
    tool.write_text(f"#!{sys.executable}\nimport sys,json\nprint(json.dumps({{'Results': []}}))\n"
                    "sys.exit(int(sys.argv[sys.argv.index('--exit-code')+1]))\n")
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{__import__('os').environ['PATH']}")
    assert trivy.run(trivy.command(tmp_path / "i", tmp_path / "c")) == ({"Results": []}, 0)
    assert trivy.run(trivy.command(tmp_path / "i", tmp_path / "c", exit_code=1))[1] == 1
    with pytest.raises(RuntimeError, match="trivy failed"):
        trivy.run(trivy.command(tmp_path / "i", tmp_path / "c", exit_code=2))


def test_build_context(tmp_path, lesson):
    ctx = write_context(tmp_path / "ctx", lesson / "image" / "Dockerfile")
    meta = (ctx / "site-packages" / "PyYAML-5.3.1.dist-info" / "METADATA").read_text()
    assert "Name: PyYAML\nVersion: 5.3.1" in meta and len(list((ctx / "site-packages").iterdir())) == len(OLD_PACKAGES)
    assert "USER 65532" in (ctx / "Dockerfile").read_text()
