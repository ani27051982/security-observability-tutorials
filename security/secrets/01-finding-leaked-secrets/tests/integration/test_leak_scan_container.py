"""gitleaks from its pinned container image, the way a CI job without the binary runs it.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import os

from testkit import need, sh

from secrets_leak_scan import gitleaks as gl

IMAGE = "zricethezav/gitleaks:v8.30.1"


def test_container_finds_what_the_binary_finds(leaky_repo, lesson):
    need("docker")
    out = sh(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--network", "none",
              "-v", f"{leaky_repo}:/repo:ro", "-v", f"{lesson / '.gitleaks.toml'}:/cfg/gitleaks.toml:ro",
              IMAGE, "git", "/repo", "--config", "/cfg/gitleaks.toml", "--report-format", "json",
              "--report-path", "-", "--exit-code", "0", "--no-banner", "--log-level", "error"]).stdout
    found = gl.parse_report(out)
    assert sorted(f.rule for f in found) == ["aws-access-token", "generic-api-key", "github-pat", "orders-service-key", "orders-service-key"]
    exit_code = sh(["docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}", "--network", "none",
                    "-v", f"{leaky_repo}:/repo:ro", IMAGE, "git", "/repo", "--no-banner", "--log-level", "error"],
                   check=False).returncode
    assert exit_code == 1  # what fails the CI job
    assert json.loads(out)[0]["Commit"]  # history mode: every finding names its commit
