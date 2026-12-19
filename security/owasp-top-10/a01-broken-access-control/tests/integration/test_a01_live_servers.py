"""The same A01 attacks over real HTTP against four live servers: uvicorn and Spring Boot, vulnerable and fixed.

Author: Animesh Kumar Dubey

Each server is a real process on 127.0.0.1 with its own users and documents folder. The
results must equal the recorded ``attack_matrix.json``, so the Java and Python versions are
proven to have the same holes and the same fixes.
"""

from __future__ import annotations

import contextlib
import json
import secrets
import subprocess
from pathlib import Path

import httpx
import owasp_a01_attacks as attacks
import pytest
from testkit import free_port, need, serve_python, sh, wait_http

LESSON = Path(__file__).resolve().parents[2]
GOLDEN = json.loads((LESSON / "tests/regression/golden/attack_matrix.json").read_text())


@pytest.fixture
def world(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "welcome.txt").write_text("Public help text.\n")
    (tmp_path / "secret.txt").write_text("db_password=dev-only-not-a-secret\n")
    pw = {n: secrets.token_urlsafe(12) for n in ("alice", "bob", "carol", "admin")}
    return {"docs": docs, "pw": pw}


def users_spec(pw: dict, user_role: str, admin_role: str) -> str:
    return ",".join(f"{n}:{p}:{admin_role if n == 'admin' else user_role}" for n, p in pw.items())


@contextlib.contextmanager
def spring_boot(kind: str, args: list[str]):
    """Package the module once (tests skipped: JUnit already ran them) and run the jar on a free port."""
    need("java")
    need("mvn")
    module = LESSON / kind / "java"
    jar = module / "target" / f"owasp-a01-{kind}-1.0.0.jar"
    if not jar.exists():
        sh(["mvn", "-B", "-q", "-ntp", "-f", str(module / "pom.xml"), "package", "-DskipTests"], timeout=900)
    port = free_port()
    proc = subprocess.Popen(["java", "-jar", str(jar), f"--server.port={port}", *args],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        wait_http(f"http://127.0.0.1:{port}/healthz", timeout=120)
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(15)
        if proc.poll() is None:
            proc.kill()


@pytest.mark.parametrize("kind,package", [("vulnerable", "owasp_a01_vuln"), ("fixed", "owasp_a01_fixed")])
def test_uvicorn_matches_the_recorded_matrix(kind, package, world):
    env = {"OWASP_A01_USERS": users_spec(world["pw"], "user", "admin"), "OWASP_A01_DOCS": str(world["docs"])}
    with serve_python(f"{package}.app:app", cwd=LESSON / kind / "python", env=env) as base:
        result = attacks.run_all(lambda: httpx.Client(base_url=base, timeout=10, trust_env=False), ("alice", world["pw"]["alice"]))
    assert result == GOLDEN[kind]


@pytest.mark.parametrize("kind", ["vulnerable", "fixed"])
def test_spring_boot_matches_the_recorded_matrix(kind, world):
    args = [f"--lesson.users={users_spec(world['pw'], 'USER', 'ADMIN')}", f"--lesson.docs-dir={world['docs']}"]
    with spring_boot(kind, args) as base:
        result = attacks.run_all(lambda: httpx.Client(base_url=base, timeout=10, trust_env=False), ("alice", world["pw"]["alice"]))
    assert result == GOLDEN[kind]
