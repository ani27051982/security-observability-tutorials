"""Test-only helpers for the API security lessons: run a lesson's Spring Boot app as a real process.

Author: Animesh Kumar Dubey

Integration tests use ``serve_java(lesson_dir)`` next to ``testkit.serve_python`` so the same
attack or the same token travels over real HTTP to both implementations. The jar is built once
per lesson and test session (``mvn package`` without tests; the unit level already ran them).
"""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from pathlib import Path
from typing import Iterator

from testkit import ROOT, free_port, need, sh, wait_http

_BUILT: dict[Path, Path] = {}


def lesson_python(test_file: str) -> Path:
    """The ``python/`` folder of the lesson that holds ``test_file``."""
    path = Path(test_file).resolve()
    while path.name != "tests":
        path = path.parent
    return path.parent / "python"


def build_jar(lesson: Path) -> Path:
    """Package the lesson's Spring Boot jar once per session and return its path."""
    lesson = lesson.resolve()
    if lesson in _BUILT:
        return _BUILT[lesson]
    need("java")
    need("mvn")
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(ROOT / "java-parent" / "pom.xml"), "install"], timeout=900)
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(lesson / "java" / "pom.xml"), "package", "-DskipTests",
        "-Djacoco.skip=true"], timeout=900)
    jars = [j for j in (lesson / "java" / "target").glob("*.jar") if not j.name.endswith(".original")]
    assert len(jars) == 1, f"expected one jar in {lesson}/java/target, found {jars}"
    _BUILT[lesson] = jars[0]
    return jars[0]


@contextlib.contextmanager
def serve_java(lesson: Path, props: dict | None = None, health: str = "/healthz",
               timeout: float = 120) -> Iterator[str]:
    """Run the lesson's jar on 127.0.0.1 and a free port; yield the base URL; stop it afterwards."""
    jar = build_jar(lesson)
    port = free_port()
    args = [f"--server.port={port}", "--server.address=127.0.0.1"]
    args += [f"--{k}={v}" for k, v in (props or {}).items()]
    proc = subprocess.Popen(["java", "-jar", str(jar), *args], text=True, env=os.environ.copy(),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        wait_http(base + health, timeout=timeout)
    except Exception:
        proc.terminate()
        out = proc.communicate(timeout=20)[0]
        raise AssertionError(f"{jar.name} did not become healthy:\n{out[-4000:]}")
    try:
        yield base
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()


def python_exe() -> str:
    return sys.executable
