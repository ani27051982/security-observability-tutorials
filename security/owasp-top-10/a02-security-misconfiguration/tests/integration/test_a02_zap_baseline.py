"""Both apps as real uvicorn servers: the check matrix over HTTP, then an OWASP ZAP baseline scan of each.

Author: Animesh Kumar Dubey

ZAP (zaproxy/zap-stable:2.17.1) spiders the landing page and runs its passive rules. The
alert ids it raises are recorded in ``zap_alerts.json``: four warnings on the vulnerable app,
one on the fixed app (rule 90022 fires on any HTTP 500, whatever the body says). Newer ZAP
rules may add informational or low alerts on both; the test checks the recorded ones still fire
and that the fixed app raises no header alert and nothing above low risk. The ZAP
baseline does not find the CORS reflection, the debug route, the default password or the XXE;
the check matrix does, which is the point of the comparison.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import httpx
import owasp_a02_attacks as attacks
import pytest
from testkit import need, serve_python, sh

LESSON = Path(__file__).resolve().parents[2]
GOLDEN = LESSON / "tests" / "regression" / "golden"
ZAP_IMAGE = "zaproxy/zap-stable:2.17.1"
APPS = {"vulnerable": "owasp_a02_vuln.main:app", "fixed": "owasp_a02_fixed.main:app"}


@pytest.fixture(scope="module")
def servers(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("a02")
    secret = tmp / "secret.txt"
    secret.write_text("db_password=dev-only-not-a-secret\n")
    ctx = {"secret_file": secret, "payment_key": "pk_test_" + secrets.token_hex(12)}
    env = {"OWASP_A02_PAYMENT_API_KEY": ctx["payment_key"], "OWASP_A02_ADMIN_PASSWORD": secrets.token_urlsafe(24)}
    vuln_env = {k: v for k, v in env.items() if k != "OWASP_A02_ADMIN_PASSWORD"}
    with serve_python(APPS["vulnerable"], cwd=LESSON / "vulnerable" / "python", env=vuln_env) as v, \
            serve_python(APPS["fixed"], cwd=LESSON / "fixed" / "python", env=env) as f:
        yield {"vulnerable": v, "fixed": f}, ctx, tmp


@pytest.mark.parametrize("kind", APPS)
def test_check_matrix_over_http(servers, kind):
    bases, ctx, _ = servers
    expected = json.loads((GOLDEN / "check_matrix.json").read_text())[kind]
    # No keep-alive: after an unhandled error uvicorn closes the connection it answered on.
    no_reuse = httpx.Limits(max_keepalive_connections=0)
    with httpx.Client(base_url=bases[kind], timeout=10, trust_env=False, limits=no_reuse) as client:
        assert attacks.run_all(client, ctx) == expected


def zap_baseline(base: str, workdir: Path, name: str) -> dict[str, int]:
    """Run zap-baseline.py on the host network; return {plugin id: risk code} from its JSON report."""
    need("docker")
    # Now and then ZAP stops before the scan: exit code 3, no report, and the script drops ZAP's own error output.
    # Only that is tried once more, in a new container with an empty folder. A scan that wrote its report is never
    # repeated, whatever its alerts are.
    for attempt in (1, 2):
        out = workdir / f"scan-{attempt}"
        out.mkdir(parents=True)
        out.chmod(0o777)
        scan = sh(["docker", "run", "--rm", "--name", f"{name}-{attempt}", "--network", "host", "-v", f"{out}:/zap/wrk:rw",
                   ZAP_IMAGE, "zap-baseline.py", "-t", base + "/", "-J", "report.json", "-I", "-m", "1"], check=False, timeout=600)
        if scan.returncode != 3 or (out / "report.json").exists():
            break
    assert scan.returncode == 0, f"zap-baseline.py ended with {scan.returncode}\n{scan.stdout}\n{scan.stderr}"
    report = json.loads((out / "report.json").read_text())
    return {a["pluginid"]: int(a["riskcode"]) for site in report["site"] for a in site["alerts"]}


def test_zap_baseline_alerts(servers):
    bases, _, tmp = servers
    found = {kind: dict(sorted(zap_baseline(base, tmp / f"zap-{kind}", f"owasp-a02-zap-{kind}-{secrets.token_hex(3)}").items()))
             for kind, base in bases.items()}
    expected = json.loads((GOLDEN / "zap_alerts.json").read_text())
    # ZAP's passive rules change with its add-on updates, so newer rules may add informational or low
    # alerts on both apps (10049 cacheable content and 90004 site isolation appeared on GitHub's runner).
    # The lesson's claims are what must hold: every recorded alert still fires on the vulnerable app,
    # none of the header rules fires on the fixed one, and nothing above low risk does either.
    for kind in APPS:
        missing = set(expected[kind]) - set(found[kind])
        assert not missing, f"{kind}: recorded ZAP alerts no longer raised: {sorted(missing)}; found {found[kind]}"
    header_rules = {"10020", "10021", "10038", "10063"}
    assert not header_rules & set(found["fixed"]), found["fixed"]
    assert max(found["fixed"].values(), default=0) <= 1, found["fixed"]
    assert header_rules - {"10063"} <= set(found["vulnerable"]), found["vulnerable"]
