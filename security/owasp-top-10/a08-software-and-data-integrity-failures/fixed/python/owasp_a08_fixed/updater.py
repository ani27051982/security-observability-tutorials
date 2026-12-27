"""A plugin updater that verifies an Ed25519 signature with a pinned public key before installing.

Author: Animesh Kumar Dubey

The manifest ``{"name", "version", "sha256"}`` is signed by the release key, which never lives on
the download server. The updater ships with the public key (pinned), verifies the signature over
the canonical manifest bytes, then the artifact's SHA-256 against the *signed* manifest, then
refuses any version that is not newer than the installed one (rollback protection, as in TUF and
Android's verified boot). Only then is anything written to disk.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class UpdateRejected(Exception):
    pass


def canonical(manifest: dict) -> bytes:
    fields = {k: manifest[k] for k in ("name", "version", "sha256")}
    return json.dumps(fields, separators=(",", ":"), sort_keys=True).encode()


def sign_manifest(private_key: Ed25519PrivateKey, manifest: dict) -> dict:
    """What the release pipeline does, with a key held in a KMS or HSM."""
    return {**manifest, "signature": private_key.sign(canonical(manifest)).hex()}


def apply_update(manifest: dict, artifact: bytes, install_dir: Path, installed_version: int,
                 trusted_key: Ed25519PublicKey) -> Path:
    try:
        trusted_key.verify(bytes.fromhex(manifest.get("signature", "")), canonical(manifest))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        raise UpdateRejected("manifest signature invalid") from None
    if hashlib.sha256(artifact).hexdigest() != manifest["sha256"]:
        raise UpdateRejected("artifact does not match the signed manifest")
    if not isinstance(manifest["version"], int) or manifest["version"] <= installed_version:
        raise UpdateRejected(f"version {manifest['version']} is not newer than {installed_version}")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,40}", manifest["name"]):
        raise UpdateRejected("bad plugin name")
    target = install_dir / f"{manifest['name']}-{manifest['version']}.py"
    target.write_bytes(artifact)
    return target
