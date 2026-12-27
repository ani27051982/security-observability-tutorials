"""Trivy on an image built in the test: the severity gate's exit code, and an acceptance before and after expiry.

Author: Animesh Kumar Dubey

Trivy's own gate (``--severity CRITICAL --exit-code 1 --ignorefile ...``) must agree with the
lesson's policy code. Acceptance files are written here with dates relative to today, so the test
never ages.
"""

from __future__ import annotations

import datetime as dt

import pytest
from testkit import need

from supplychain_imagescan import policy, trivy


@pytest.fixture(scope="module")
def cache(tmp_path_factory):
    need("trivy")
    return tmp_path_factory.mktemp("trivy-cache")


def today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()  # Trivy compares with midnight UTC


def ignore_file(tmp_path, days: int):
    expires = today() + dt.timedelta(days=days)
    path = tmp_path / ".trivyignore.yaml"
    path.write_text(f"vulnerabilities:\n  - id: CVE-2020-14343\n    statement: test acceptance\n"
                    f"    expired_at: {expires.isoformat()}\n")
    return path


def test_trivy_reports_the_old_packages(image_tar, cache):
    report, code = trivy.run(trivy.command(image_tar, cache))
    found = trivy.findings(report)
    assert code == 0 and {f.package for f in found} == {"requests", "PyYAML", "urllib3"}
    assert ("CVE-2020-14343", "CRITICAL") in {(f.id, f.severity) for f in found}
    assert {"CVE-2018-18074", "CVE-2019-11324"} <= {f.id for f in found}


def test_gate_exit_code_and_acceptance_expiry(image_tar, cache, tmp_path):
    _, code = trivy.run(trivy.command(image_tar, cache, severity="CRITICAL", exit_code=1))
    assert code == 1  # the critical PyYAML finding fails the build
    live = ignore_file(tmp_path, days=30)
    report, code = trivy.run(trivy.command(image_tar, cache, ignorefile=live, severity="CRITICAL", exit_code=1))
    assert code == 0 and trivy.findings(report) == []
    assert policy.blocking(trivy.findings(trivy.run(trivy.command(image_tar, cache))[0]),
                           policy.load(live.read_text()), today()) == []
    for days in (0, -1):  # on the expiry date already, and after it
        expired = ignore_file(tmp_path, days=days)
        report, code = trivy.run(trivy.command(image_tar, cache, ignorefile=expired, severity="CRITICAL", exit_code=1))
        assert code == 1 and [f.id for f in trivy.findings(report)] == ["CVE-2020-14343"]
        assert policy.blocking(trivy.findings(report), policy.load(expired.read_text()), today()) != []
