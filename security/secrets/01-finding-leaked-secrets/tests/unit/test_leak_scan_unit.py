"""Unit tests for the leak scanner: report parsing, triage, the gate, and the committed configs.

Author: Animesh Kumar Dubey

No gitleaks needed: reports are built here in gitleaks' JSON shape, and scan() runs a stand-in
binary. The tests with the real gitleaks are in test_leak_scan_gitleaks.py.
"""

from __future__ import annotations

import json
import re
import stat
import sys
import tomllib

import pytest
import yaml

from secrets_leak_scan import __main__ as cli
from secrets_leak_scan import gitleaks as gl
from secrets_leak_scan import triage as tr


def item(rule, file, line, commit, secret):
    return {"RuleID": rule, "File": file, "StartLine": line, "Commit": commit, "Secret": secret, "Match": secret,
            "Fingerprint": f"{commit}:{file}:{rule}:{line}"}


@pytest.fixture()
def report(values):
    return [
        item("aws-access-token", "settings.py", 1, "c2", values["aws_key_id"]),
        item("orders-service-key", "settings.py", 3, "c2", values["orders_key"]),
        item("github-pat", "ci/release.env", 1, "c4", values["github_pat"]),
        item("orders-service-key", "old.py", 9, "c1", values["orders_key"]),
    ]


def test_parse_report_hashes_every_secret_and_sorts(report, values):
    found = gl.parse_report(json.dumps(report))
    assert [f.file for f in found] == ["ci/release.env", "old.py", "settings.py", "settings.py"]
    text = repr(found) + json.dumps([f.__dict__ for f in found])
    for secret in (values["aws_key_id"], values["orders_key"], values["github_pat"]):
        assert secret not in text
    assert found[1].secret_sha256 == gl.secret_id(values["orders_key"]) == found[3].secret_sha256
    assert len(found[0].secret_sha256) == 16
    assert gl.parse_report([]) == []


def test_build_command_flags(tmp_path):
    cmd = gl.build_command("git", tmp_path, tmp_path / "r.json", config="c.toml", baseline="b.json")
    assert cmd[:3] == ["gitleaks", "git", str(tmp_path)]
    assert cmd[cmd.index("--config") + 1] == "c.toml"
    assert cmd[cmd.index("--baseline-path") + 1] == "b.json"
    assert "--redact" not in cmd and "--verbose" not in cmd  # the raw report never reaches stdout
    plain = gl.build_command("dir", ".", "r.json")
    assert "--config" not in plain and "--baseline-path" not in plain
    with pytest.raises(ValueError):
        gl.build_command("stdin", ".", "r.json")


def fake_gitleaks(tmp_path, report: list, code: int):
    """A stand-in gitleaks that writes ``report`` to --report-path and exits with ``code``."""
    script = tmp_path / "fake-gitleaks"
    script.write_text(
        f"#!{sys.executable}\nimport json,sys\nargs=sys.argv\n"
        f"open(args[args.index('--report-path')+1],'w').write(json.dumps({report!r}))\n"
        f"sys.stderr.write('boom')\nsys.exit({code})\n")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


def test_scan_reads_and_deletes_the_raw_report(tmp_path, report):
    result = gl.scan(tmp_path, "git", binary=fake_gitleaks(tmp_path, report, 1))
    assert result.exit_code == 1 and len(result.findings) == 4
    assert not list(tmp_path.glob("leakscan-*"))


def test_scan_raises_when_gitleaks_errors(tmp_path):
    with pytest.raises(RuntimeError, match="boom"):
        gl.scan(tmp_path, "dir", binary=fake_gitleaks(tmp_path, [], 2))


def test_scan_without_a_report_means_no_findings(tmp_path):
    script = tmp_path / "quiet"
    script.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(0)\n")
    script.chmod(0o755)
    assert gl.scan(tmp_path, "dir", binary=str(script)) == gl.ScanResult([], 0)


def test_triage_marks_live_and_history_only(report):
    history = gl.parse_report(report)
    head = [f for f in history if f.rule == "github-pat"]
    exposures = tr.triage(history, head)
    assert [(e.rule, e.live) for e in exposures] == [
        ("github-pat", True), ("aws-access-token", False), ("orders-service-key", False)]
    orders = exposures[2]
    assert orders.files == ("old.py", "settings.py") and orders.commits == ("c1", "c2")
    assert "rotate now, then move it" in exposures[0].action
    assert "rewriting history alone does not help" in orders.action
    lines = tr.report_lines(exposures)
    assert lines[0].startswith("LIVE") and lines[1].startswith("HISTORY")


def test_gate_and_ignore_file(tmp_path, report):
    findings = gl.parse_report(report)
    ignore = tmp_path / ".gitleaksignore"
    ignore.write_text("# accepted: test fixture\nc1:old.py:orders-service-key:9  # rotated 2026-01-05\n\n")
    accepted = tr.read_ignore(ignore)
    assert accepted == {"c1:old.py:orders-service-key:9"}
    assert len(tr.gate(findings, accepted)) == 3
    assert tr.read_ignore(tmp_path / "missing") == set()


def test_normalise_numbers_commits(report):
    rows = tr.normalise(gl.parse_report(report) + [gl.Finding("x", "f", 1, "", "fp", "s")], ["c1", "c2", "c3", "c4"])
    assert rows[0] == {"rule": "github-pat", "file": "ci/release.env", "line": 1, "commit": "#4"}
    assert rows[-1]["commit"] == "HEAD"


def test_commit_order_is_oldest_first(leaky_repo, gitops):
    order = gl.commit_order(leaky_repo)
    assert len(order) == 4
    assert gitops.git(leaky_repo, "log", "-1", "--format=%s", order[0]).stdout.strip() == "orders service skeleton"


def test_cli_prints_triage_and_fails_when_anything_leaked(monkeypatch, capsys, report):
    findings = gl.parse_report(report)
    calls = []

    def fake_scan(repo, mode, config):
        calls.append(mode)
        return gl.ScanResult(findings if mode == "git" else findings[:1], 1)

    monkeypatch.setattr(cli, "scan", fake_scan)
    assert cli.main(["repo", "--config", "c.toml"]) == 1
    assert calls == ["git", "dir"]
    assert "3 secret(s) committed, 1 still in HEAD" in capsys.readouterr().out
    monkeypatch.setattr(cli, "scan", lambda *a: gl.ScanResult([], 0))
    assert cli.main(["repo"]) == 0


def test_custom_rule_matches_our_key_format_only(lesson, values):
    cfg = tomllib.loads((lesson / ".gitleaks.toml").read_text())
    assert cfg["extend"]["useDefault"] is True
    rule = next(r for r in cfg["rules"] if r["id"] == "orders-service-key")
    rx = re.compile(rule["regex"])
    assert rx.search(f'KEY = "{values["orders_key"]}"').group(1) == values["orders_key"]
    assert not rx.search("osk_live_TOO_SHORT")
    assert all(k in values["orders_key"] for k in rule["keywords"])
    allow = cfg["allowlists"][0]
    assert re.search(allow["regexes"][0], values["placeholder"])
    assert not re.search(allow["regexes"][0], values["orders_key"])
    assert re.search(allow["paths"][0], "docs/api.md") and not re.search(allow["paths"][0], "src/docsy.py")


def test_pre_commit_hook_scans_only_the_staged_diff(lesson):
    cfg = yaml.safe_load((lesson / ".pre-commit-config.yaml").read_text())
    hook = cfg["repos"][0]["hooks"][0]
    assert hook["id"] == "gitleaks" and hook["language"] == "system" and hook["pass_filenames"] is False
    assert "--pre-commit" in hook["entry"] and "--staged" in hook["entry"] and "--redact" in hook["entry"]
