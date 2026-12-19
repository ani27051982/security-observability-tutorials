"""The cosign commands for key-pair signing with no Sigstore services (no Fulcio, no Rekor, no network).

Author: Animesh Kumar Dubey

cosign 3 signs with Sigstore's public services by default. For a private key pair and a private
registry the lesson turns them off: ``--use-signing-config=false --tlog-upload=false`` when signing,
``--insecure-ignore-tlog=true`` when verifying. The trade-off is in the README: without a
transparency log nobody else can audit that a signature was made, and key custody is all yours.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

OFFLINE_SIGN = ["--use-signing-config=false", "--tlog-upload=false", "--yes"]
OFFLINE_VERIFY = ["--insecure-ignore-tlog=true"]


def generate_key_pair(folder: Path, password: str) -> tuple[Path, Path]:
    run(["cosign", "generate-key-pair"], cwd=folder, password=password)
    return folder / "cosign.key", folder / "cosign.pub"


def sign(key: Path, image: str, password: str) -> None:
    run(["cosign", "sign", "--key", str(key), *OFFLINE_SIGN, image], password=password)


def attest(key: Path, image: str, predicate: Path, password: str, predicate_type: str = "slsaprovenance1") -> None:
    run(["cosign", "attest", "--key", str(key), *OFFLINE_SIGN, "--type", predicate_type, "--predicate", str(predicate),
         image], password=password)


def verify(pub: Path, image: str) -> subprocess.CompletedProcess:
    return run(["cosign", "verify", "--key", str(pub), *OFFLINE_VERIFY, image], check=False)


def verify_attestation(pub: Path, image: str, policy: Path | None = None,
                       predicate_type: str = "slsaprovenance1") -> subprocess.CompletedProcess:
    cmd = ["cosign", "verify-attestation", "--key", str(pub), *OFFLINE_VERIFY, "--type", predicate_type]
    if policy:
        cmd += ["--policy", str(policy)]
    return run([*cmd, image], check=False)


def run(cmd: list[str], cwd: Path | None = None, password: str = "", check: bool = True) -> subprocess.CompletedProcess:
    # The key password goes in the environment of this one process only, never on a command line.
    env = {**os.environ, "COSIGN_PASSWORD": password}
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    if check and proc.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:2])} failed ({proc.returncode}): {proc.stderr[-2000:]}")
    return proc
