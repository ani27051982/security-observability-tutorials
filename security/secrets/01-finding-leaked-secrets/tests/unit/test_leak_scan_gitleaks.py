"""The real gitleaks against the throwaway repository: history vs HEAD, our rule, allowlists, baseline, hook.

Author: Animesh Kumar Dubey

gitleaks is a single static binary and these scans take well under a second, so they run with the
unit tests (skipped on a laptop without gitleaks, required in CI).
"""

from __future__ import annotations

import json
import shutil

import pytest
from testkit import need, sh

from secrets_leak_scan import __main__ as cli
from secrets_leak_scan import gitleaks as gl
from secrets_leak_scan import triage as tr


@pytest.fixture(scope="module")
def binary():
    return need("gitleaks")


@pytest.fixture(scope="module")
def config(lesson):
    return lesson / ".gitleaks.toml"


def rules(findings):
    return sorted(f.rule for f in findings)


def test_history_scan_finds_every_secret_ever_committed(binary, leaky_repo, config):
    result = gl.scan(leaky_repo, "git", config)
    assert result.exit_code == 1
    assert rules(result.findings) == ["aws-access-token", "generic-api-key", "github-pat", "orders-service-key", "orders-service-key"]
    # docs/ and the all-zero placeholder are allowlisted; the same real key in docs/ is not reported there
    assert {f.file for f in result.findings} == {"settings.py", "scripts/smoke.sh", "ci/release.env"}


def test_head_scan_misses_the_removed_keys(binary, leaky_repo, config):
    head = gl.scan(leaky_repo, "dir", config).findings
    assert rules(head) == ["github-pat"]
    exposures = tr.triage(gl.scan(leaky_repo, "git", config).findings, head)
    assert [(e.rule, e.live) for e in exposures] == [
        ("github-pat", True), ("aws-access-token", False), ("generic-api-key", False), ("orders-service-key", False)]


def test_without_our_rule_the_orders_key_is_caught_only_by_luck(binary, leaky_repo, config):
    default_only = gl.scan(leaky_repo, "git").findings
    # the generic rule fires on `ORDERS_API_KEY = "..."` because the name contains "key" ...
    assert ("settings.py", 3, "generic-api-key") in {(f.file, f.line, f.rule) for f in default_only}
    # ... but not on the same key in a curl header, and it cannot tell which service the key belongs to
    assert "scripts/smoke.sh" not in {f.file for f in default_only}
    ours = gl.scan(leaky_repo, "git", config).findings
    assert ("scripts/smoke.sh", "orders-service-key") in {(f.file, f.rule) for f in ours}


def test_baseline_reports_only_new_leaks(binary, repo_copy, config, values, gitops, tmp_path):
    baseline = tmp_path / "baseline.json"
    sh([binary, "git", str(repo_copy), "-c", str(config), "-f", "json", "-r", str(baseline), "--exit-code", "0",
        "--no-banner"])
    assert gl.scan(repo_copy, "git", config, baseline=baseline) == gl.ScanResult([], 0)
    gitops.commit(repo_copy, "hotfix", {"hotfix.py": f'KEY = "{values["orders_key_new"]}"\n'}, 5)
    new = gl.scan(repo_copy, "git", config, baseline=baseline)
    assert new.exit_code == 1 and rules(new.findings) == ["orders-service-key"]
    assert new.findings[0].secret_sha256 == gl.secret_id(values["orders_key_new"])


def test_gitleaksignore_accepts_one_fingerprint(binary, repo_copy, config):
    findings = gl.scan(repo_copy, "git", config).findings
    pat = next(f for f in findings if f.rule == "github-pat")
    (repo_copy / ".gitleaksignore").write_text(f"{pat.fingerprint}\n")
    after = gl.scan(repo_copy, "git", config).findings  # gitleaks reads <repo>/.gitleaksignore itself
    assert rules(after) == ["aws-access-token", "generic-api-key", "orders-service-key", "orders-service-key"]
    assert tr.gate(findings, tr.read_ignore(repo_copy / ".gitleaksignore")) == after


def test_redact_keeps_secrets_out_of_the_report(binary, leaky_repo, config, values):
    out = sh([binary, "git", str(leaky_repo), "-c", str(config), "-f", "json", "-r", "-", "--redact",
              "--exit-code", "0", "--no-banner", "--log-level", "error"]).stdout
    assert json.loads(out) and "REDACTED" in out
    for key in ("aws_key_id", "aws_secret", "orders_key", "github_pat"):
        assert values[key] not in out


def test_pre_commit_hook_blocks_a_staged_secret(binary, repo_copy, lesson, values, gitops):
    need("pre-commit")
    for name in (".pre-commit-config.yaml", ".gitleaks.toml"):
        shutil.copy(lesson / name, repo_copy / name)
    gitops.commit(repo_copy, "add hooks", {}, 5)  # the configs themselves
    sh(["pre-commit", "install"], cwd=repo_copy, env=gitops.env)
    head = gitops.git(repo_copy, "rev-parse", "HEAD").stdout
    (repo_copy / "payments.py").write_text(f'KEY = "{values["orders_key_new"]}"\n')
    gitops.git(repo_copy, "add", "payments.py")
    blocked = gitops.git(repo_copy, "commit", "-m", "payments", check=False)
    assert blocked.returncode != 0
    assert "orders-service-key" in blocked.stdout + blocked.stderr
    assert values["orders_key_new"] not in blocked.stdout + blocked.stderr  # --redact in the hook
    assert gitops.git(repo_copy, "rev-parse", "HEAD").stdout == head
    (repo_copy / "payments.py").write_text('import os\nKEY = os.environ["ORDERS_API_KEY"]\n')
    gitops.git(repo_copy, "add", "payments.py")
    assert gitops.git(repo_copy, "commit", "-m", "payments", check=False).returncode == 0


def test_cli_against_the_real_repo(binary, leaky_repo, config, capsys):
    assert cli.main([str(leaky_repo), "--config", str(config)]) == 1
    out = capsys.readouterr().out
    assert "4 secret(s) committed, 1 still in HEAD" in out and out.splitlines()[0].startswith("LIVE")
