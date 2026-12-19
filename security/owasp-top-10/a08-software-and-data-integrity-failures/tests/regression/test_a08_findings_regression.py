"""Records the CI audit findings and the A08 attack outcomes and compares them with golden/.

Author: Animesh Kumar Dubey
"""

import base64
import hashlib
import json
import pickle
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from testkit import golden

import owasp_a08_fixed.app as fixed_app
import owasp_a08_fixed.ci_audit as ci_audit
import owasp_a08_fixed.updater as fixed_updater
import owasp_a08_vuln.app as vuln_app
import owasp_a08_vuln.updater as vuln_updater

LESSON = Path(__file__).resolve().parents[2]
SECRET, NOW = b"whsec-test-only-not-a-secret", 1_767_225_600


class Harmless:
    def __reduce__(self):
        return eval, ("{'theme': 'from-eval'}",)  # proves eval ran, touches nothing


def test_ci_audit_findings_match_golden():
    golden(__file__, "ci_audit_findings.json", {
        name: ci_audit.as_dicts(ci_audit.audit_file(LESSON / "ci" / f"{name}-release.yml"))
        for name in ("vulnerable", "fixed")})


def outcomes(client):
    body = json.dumps({"id": "evt_1", "order_id": 1, "status": "paid"}).encode()
    headers = {"Content-Type": "application/json"}
    client.cookies.clear()
    pickled = client.get("/prefs", headers={"Cookie": "prefs=" + base64.b64encode(pickle.dumps(Harmless())).decode()})
    forged = client.post("/webhooks/payment", content=body, headers=headers)
    signed = client.post("/webhooks/payment", content=body,
                         headers={**headers, "X-Signature": fixed_app.webhook_signature(SECRET, NOW, body)})
    replay = client.post("/webhooks/payment", content=body,
                         headers={**headers, "X-Signature": fixed_app.webhook_signature(SECRET, NOW, body)})
    return {"pickle_cookie": [pickled.status_code, pickled.json()],
            "unsigned_webhook": forged.status_code,
            "signed_webhook": signed.status_code,
            "replayed_webhook": replay.json()}


def updates(tmp_path):
    key = Ed25519PrivateKey.generate()
    evil = b"print('evil')\n"
    manifest = {"name": "reports", "version": 2, "sha256": hashlib.sha256(evil).hexdigest()}
    result = {}
    vuln_updater.apply_update(manifest, evil, tmp_path, installed_version=1)
    result["vulnerable"] = "installed"
    try:
        fixed_updater.apply_update({**manifest, "signature": "00" * 64}, evil, tmp_path, 1, key.public_key())
    except fixed_updater.UpdateRejected as e:
        result["fixed"] = str(e)
    return result


def test_attack_outcomes_match_golden(tmp_path):
    golden(__file__, "attack_outcomes.json", {
        "vulnerable": outcomes(TestClient(vuln_app.create_app())),
        "fixed": outcomes(TestClient(fixed_app.create_app(prefs_key=b"k" * 32, webhook_secret=SECRET,
                                                          clock=lambda: NOW))),
        "mirror_swaps_artifact_and_sha256": updates(tmp_path),
    })
