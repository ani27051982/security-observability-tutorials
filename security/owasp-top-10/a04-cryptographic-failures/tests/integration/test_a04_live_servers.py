"""The A04 attacks over real HTTP against four live servers: uvicorn and Spring Boot, vulnerable and fixed.

Author: Animesh Kumar Dubey

The attacker does not know the language: the reset-token attack tries java.util.Random first
(2 outputs) and falls back to cloning Python's Mersenne Twister (624 outputs). Every server must
match the recorded outcome of ``attack_matrix.json``.
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import subprocess
from pathlib import Path

import httpx
import owasp_a04_attacks as attacks
import pytest
from testkit import free_port, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
GOLDEN = json.loads((LESSON / "tests/regression/golden/attack_matrix.json").read_text())


@contextlib.contextmanager
def spring_boot(kind: str, args: list[str]):
    need("java")
    need("mvn")
    module = LESSON / kind / "java"
    jar = module / "target" / f"owasp-a04-{kind}-1.0.0.jar"
    if not jar.exists():
        sh(["mvn", "-B", "-q", "-ntp", "-f", str(module / "pom.xml"), "package", "-DskipTests"], timeout=900)
    port = free_port()
    proc = subprocess.Popen(["java", "-jar", str(jar), f"--server.port={port}", *args],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_http(f"http://127.0.0.1:{port}/healthz", timeout=120)
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(15)
        if proc.poll() is None:
            proc.kill()


def run(base: str) -> dict:
    return attacks.run_http(lambda: httpx.Client(base_url=base, timeout=30, trust_env=False), {})


def outcome(matrix: dict) -> dict:
    return {name: r["succeeded"] for name, r in matrix.items()}


KEY = base64.b64encode(os.urandom(32)).decode()


def test_uvicorn_vulnerable():
    with serve_python("owasp_a04_vuln.app:app", cwd=LESSON / "vulnerable" / "python") as base:
        assert run(base) == GOLDEN["vulnerable"]


def test_uvicorn_fixed():
    with serve_python("owasp_a04_fixed.main:app", cwd=LESSON / "fixed" / "python", env={"OWASP_A04_PROFILE_KEY": KEY}) as base:
        assert outcome(run(base)) == outcome(GOLDEN["fixed"])


@pytest.mark.parametrize("kind", ["vulnerable", "fixed"])
def test_spring_boot(kind):
    with spring_boot(kind, [f"--lesson.profile-key={KEY}"]) as base:
        result = run(base)
    assert outcome(result) == outcome(GOLDEN[kind])
    if kind == "vulnerable":
        assert result["predict_reset_token"]["method"] == "java.util.Random"
