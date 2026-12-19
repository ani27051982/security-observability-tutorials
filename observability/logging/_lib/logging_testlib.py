"""Test-only helpers for the logging lessons: build and run a lesson's Spring Boot jar, read log files.

Author: Animesh Kumar Dubey

Lesson logic does not live here (coverage skips ``_lib``); this is plumbing the integration tests share.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Iterator

from testkit import ROOT, free_port, need, sh, wait_http


@functools.cache
def spring_boot_jar(java_dir: str) -> Path:
    """Package the lesson's Spring Boot app once per test session and return the jar."""
    need("mvn")
    need("java")
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(ROOT / "java-parent" / "pom.xml"), "install"], timeout=900)
    sh(["mvn", "-B", "-q", "-ntp", "-f", str(Path(java_dir) / "pom.xml"), "-DskipTests", "package"], timeout=900)
    jars = [j for j in (Path(java_dir) / "target").glob("*.jar") if not j.name.endswith("-plain.jar")]
    assert len(jars) == 1, jars
    return jars[0]


@contextlib.contextmanager
def run_jar(java_dir: Path | str, stdout_path: Path, args: list[str] | None = None, env: dict | None = None,
            health: str = "/healthz", timeout: float = 120) -> Iterator[str]:
    """Run the lesson's jar on a free port, stdout in ``stdout_path`` (stderr next to it); yield the base URL.

    The JVM writes its own notices (``Picked up JAVA_TOOL_OPTIONS``, crash hints) to stderr, so only
    stdout is the log stream, exactly as a container runtime keeps the two apart.
    """
    jar = spring_boot_jar(str(java_dir))
    port = free_port()
    err_path = Path(str(stdout_path) + ".stderr")
    with open(stdout_path, "w", encoding="utf-8") as out, open(err_path, "w", encoding="utf-8") as err:
        proc = subprocess.Popen(["java", "-jar", str(jar), f"--server.port={port}", "--server.address=127.0.0.1",
                                 *(args or [])], stdout=out, stderr=err,
                                env={**os.environ, **(env or {})})
    base = f"http://127.0.0.1:{port}"
    try:
        try:
            wait_http(base + health, timeout=timeout)
        except AssertionError:
            raise AssertionError(f"jar did not start:\n{Path(stdout_path).read_text()[-3000:]}\n"
                                 f"{err_path.read_text()[-1000:]}") from None
        yield base
    finally:
        proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=20)
        if proc.poll() is None:
            proc.kill()


def json_lines(path: Path) -> tuple[list[dict], list[str]]:
    """(parsed JSON objects, lines that were not JSON objects) of a log file."""
    parsed, raw = [], []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            raw.append(line)
            continue
        (parsed if isinstance(value, dict) else raw).append(value if isinstance(value, dict) else line)
    return parsed, raw


def wait_until(predicate, timeout: float = 30, interval: float = 0.5, what: str = "condition"):
    """Poll ``predicate`` until it returns a truthy value; return that value."""
    deadline, last = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as e:  # noqa: BLE001 - keep polling, report the last error
            last = e
        time.sleep(interval)
    raise AssertionError(f"timed out after {timeout}s waiting for {what} (last: {last!r})")
