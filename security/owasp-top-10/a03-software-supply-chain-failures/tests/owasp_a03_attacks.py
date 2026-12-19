"""The A03 attacks and the world they run in: two indexes, a lockfile and two signing keys.

Author: Animesh Kumar Dubey

``world()`` builds an internal index and a public index the attacker can publish to, a lockfile
for the build, and Ed25519 keys for the real publisher and for the attacker (made up per run).
Each attack takes an httpx-style client and returns ``(succeeded, evidence)``.
"""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


GOOD_ACME = sha("acme-billing-utils 1.0.0, built by the internal CI")
EVIL_ACME = sha("acme-billing-utils 99.0.0, published by the attacker")
GOOD_AUTH = sha("acme-auth-client 2.1.0, built by the internal CI")
TAMPERED_AUTH = sha("acme-auth-client 2.1.0, rebuilt with a backdoor on the mirror")
REQUESTS = sha("requests 2.32.3")
TYPO = sha("reqeusts 2.32.3, the attacker's copy")


def world() -> dict:
    catalog = {
        "internal": {"acme-billing-utils": {"1.0.0": GOOD_ACME}, "acme-auth-client": {"2.1.0": TAMPERED_AUTH}},
        "pypi": {"acme-billing-utils": {"99.0.0": EVIL_ACME}, "requests": {"2.32.3": REQUESTS},
                 "reqeusts": {"2.32.3": TYPO}},
    }
    lock = {"acme-billing-utils": ("1.0.0", GOOD_ACME), "acme-auth-client": ("2.1.0", GOOD_AUTH),
            "requests": ("2.32.3", REQUESTS)}
    publisher, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    return {"catalog": catalog, "lock": lock, "routes": {"acme-": "internal"},
            "publisher": publisher, "attacker": attacker,
            "trusted_keys": {"release-2026": publisher.public_key()}}


def upload(name: str, version: str, artifact: bytes, signer=None, key_id: str | None = "release-2026") -> dict:
    digest = hashlib.sha256(artifact).hexdigest()
    body = {"name": name, "version": version, "artifact_b64": base64.b64encode(artifact).decode(), "sha256": digest}
    if signer is not None:
        payload = json.dumps({"name": name, "version": version, "sha256": digest},
                             sort_keys=True, separators=(",", ":")).encode()
        body |= {"signature_b64": base64.b64encode(signer.sign(payload)).decode(), "key_id": key_id}
    return body


def _resolve(client, name: str) -> tuple[int, dict]:
    r = client.post("/dependencies/resolve", json={"name": name})
    body = r.json()
    return r.status_code, body.get("detail", body) if r.status_code != 200 else body


def dependency_confusion(client, w: dict) -> tuple[bool, dict]:
    status, body = _resolve(client, "acme-billing-utils")
    return status == 200 and body["sha256"] == EVIL_ACME, {
        "status": status, "picked": f"{body['index']} {body['version']}" if status == 200 else body["reason"]}


def typosquat(client, w: dict) -> tuple[bool, dict]:
    status, body = _resolve(client, "reqeusts")
    return status == 200, {"status": status, "reason": None if status == 200 else body["reason"]}


def compromised_mirror(client, w: dict) -> tuple[bool, dict]:
    status, body = _resolve(client, "acme-auth-client")
    return status == 200 and body["sha256"] == TAMPERED_AUTH, {
        "status": status, "reason": None if status == 200 else body["reason"]}


def _install(client, body: dict) -> tuple[int, str | None]:
    r = client.post("/plugins", json=body)
    return r.status_code, None if r.status_code == 200 else r.json()["detail"]["reason"]


def unsigned_plugin(client, w: dict) -> tuple[bool, dict]:
    status, reason = _install(client, upload("invoice-export", "1.0.0", b"import os  # backdoor"))
    return status == 200, {"status": status, "reason": reason}


def forged_signature(client, w: dict) -> tuple[bool, dict]:
    status, reason = _install(client, upload("invoice-export", "1.0.1", b"import os  # backdoor", w["attacker"]))
    return status == 200, {"status": status, "reason": reason}


def rollback(client, w: dict) -> tuple[bool, dict]:
    """Install a signed 2.0.0, then push the genuinely signed 1.4.0 that has a known CVE."""
    first, _ = _install(client, upload("pdf-render", "2.0.0", b"pdf-render 2.0.0", w["publisher"]))
    status, reason = _install(client, upload("pdf-render", "1.4.0", b"pdf-render 1.4.0 (CVE)", w["publisher"]))
    return status == 200, {"first": first, "status": status, "reason": reason}


ALL = {"dependency_confusion": dependency_confusion, "typosquat": typosquat,
       "compromised_mirror": compromised_mirror, "unsigned_plugin": unsigned_plugin,
       "forged_signature": forged_signature, "rollback": rollback}


def run_all(client, w: dict) -> dict:
    return {name: dict(zip(("succeeded", "evidence"), attack(client, w))) for name, attack in ALL.items()}
