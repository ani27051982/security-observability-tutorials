"""Shared test helpers for every lesson: tools, shell, YAML, golden files, Docker and Kubernetes.

Author: Animesh Kumar Dubey

Every lesson's tests import from here (the root ``conftest.py`` puts ``tools/`` on
``sys.path``). The helpers are deliberately thin wrappers around the real CLIs
(``docker``, ``kind``, ``kubectl``, ``mvn``), so a test reads like
the commands you would type, and a failure prints the command and its output.

Missing tools: on a laptop a test that needs a tool you have not installed is
*skipped* with the reason; in CI (``CI=true``) it *fails*, so nothing is silently
skipped on GitHub.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Iterable, Iterator

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
IN_CI = os.environ.get("CI", "").lower() == "true"


# ---------------------------------------------------------------------------
# tools and shell
# ---------------------------------------------------------------------------
def need(tool: str) -> str:
    """Return the path of ``tool``; skip the test locally (fail in CI) if it is missing."""
    path = shutil.which(tool)
    if path:
        return path
    msg = f"{tool} is not installed"
    if IN_CI:
        pytest.fail(msg + " (CI must install it)")
    pytest.skip(msg)
    raise AssertionError("unreachable")


def sh(cmd: list[str] | str, cwd: Path | str | None = None, check: bool = True, env: dict | None = None,
       timeout: float = 600, input: str | None = None) -> subprocess.CompletedProcess:
    """Run a command, capture text output, and raise with the full output when ``check`` fails."""
    shell = isinstance(cmd, str)
    full_env = {**os.environ, **(env or {})}
    proc = subprocess.run(cmd, cwd=cwd, shell=shell, env=full_env, text=True, capture_output=True,
                          timeout=timeout, input=input)
    if check and proc.returncode != 0:
        shown = cmd if shell else " ".join(map(str, cmd))
        raise AssertionError(f"command failed ({proc.returncode}): {shown}\n--- stdout\n{proc.stdout}\n"
                             f"--- stderr\n{proc.stderr}")
    return proc


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_http(url: str, timeout: float = 60, status: int | None = 200) -> tuple[int, str]:
    """Poll ``url`` until it answers (with ``status`` when given); return (status, body)."""
    deadline, last = time.monotonic() + timeout, ""
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                body = r.read().decode()
                if status is None or r.status == status:
                    return r.status, body
                last = f"status {r.status}"
        except urllib.error.HTTPError as e:
            if status is None or e.code == status:
                return e.code, e.read().decode()
            last = f"status {e.code}"
        except (urllib.error.URLError, ConnectionError, OSError) as e:
            last = str(e)
        time.sleep(0.5)
    raise AssertionError(f"{url} did not answer in {timeout}s (last: {last})")


def http(method: str, url: str, body: Any = None, headers: dict | None = None, timeout: float = 10) -> tuple[int, Any]:
    """One HTTP call with a JSON body; returns (status, parsed JSON or text)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, code = r.read().decode(), r.status
    except urllib.error.HTTPError as e:
        raw, code = e.read().decode(), e.code
    try:
        return code, json.loads(raw)
    except ValueError:
        return code, raw


# ---------------------------------------------------------------------------
# files: YAML documents and golden files
# ---------------------------------------------------------------------------
def load_docs(*paths: Path | str) -> list[dict]:
    """All YAML documents in the given files or folders (folders: every *.yaml/*.yml, sorted)."""
    docs: list[dict] = []
    for p in map(Path, paths):
        files = sorted([*p.rglob("*.yaml"), *p.rglob("*.yml")]) if p.is_dir() else [p]
        for f in files:
            docs.extend(d for d in yaml.safe_load_all(f.read_text(encoding="utf-8")) if d)
    return docs


def parse_docs(text: str) -> list[dict]:
    return [d for d in yaml.safe_load_all(text) if d]


def by_kind(docs: Iterable[dict], kind: str) -> list[dict]:
    return [d for d in docs if d.get("kind") == kind]


def one(docs: Iterable[dict], kind: str, name: str | None = None) -> dict:
    found = [d for d in docs if d.get("kind") == kind and (name is None or d["metadata"]["name"] == name)]
    assert len(found) == 1, f"expected one {kind} {name or ''}, found {len(found)}"
    return found[0]


def golden(test_file: str, name: str, actual: Any) -> None:
    """Compare ``actual`` with ``tests/regression/golden/<name>`` next to ``test_file``.

    JSON-able values are stored as pretty JSON, strings as text. Run with
    ``UPDATE_GOLDEN=1`` to (re)write the file after a deliberate change.
    """
    gdir = Path(test_file).resolve().parent / "golden"
    path = gdir / name
    text = actual if isinstance(actual, str) else json.dumps(actual, indent=2, sort_keys=True) + "\n"
    if os.environ.get("UPDATE_GOLDEN") == "1":
        gdir.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return
    assert path.exists(), f"missing golden file {path}; run with UPDATE_GOLDEN=1 once"
    expected = path.read_text(encoding="utf-8")
    assert text == expected, f"{path.name} changed; review the diff and rerun with UPDATE_GOLDEN=1 if intended"


# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------
def docker_build(tag: str, context: Path | str, dockerfile: Path | str | None = None, target: str | None = None,
                 build_args: dict | None = None, extra: list[str] | None = None, timeout: float = 1200) -> str:
    need("docker")
    cmd = ["docker", "build", "-t", tag]
    if dockerfile:
        cmd += ["-f", str(dockerfile)]
    if target:
        cmd += ["--target", target]
    for k, v in (build_args or {}).items():
        cmd += ["--build-arg", f"{k}={v}"]
    cmd += [*(extra or []), *_local_proxy_args(), str(context)]
    sh(cmd, timeout=timeout, env={"DOCKER_BUILDKIT": "1"})
    return tag


def _local_proxy_args() -> list[str]:
    """Builds behind a TLS-inspecting proxy (LOCAL_PROXY_BUILD=1): host network and proxy build args.

    Not used in CI. Base images must also trust the proxy's CA on such a machine.
    """
    if os.environ.get("LOCAL_PROXY_BUILD") != "1":
        return []
    args = ["--network", "host"]
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"):
        if os.environ.get(key):
            args += ["--build-arg", f"{key}={os.environ[key]}"]
    return args


def image_inspect(tag: str) -> dict:
    return json.loads(sh(["docker", "image", "inspect", tag]).stdout)[0]


def image_size_mb(tag: str) -> float:
    return image_inspect(tag)["Size"] / 1_000_000


@contextlib.contextmanager
def docker_run(image: str, port: int | None = None, env: dict | None = None, args: list[str] | None = None,
               name: str | None = None, cmd: list[str] | None = None) -> Iterator[dict]:
    """Run a container in the background; yield {"id", "name", "port"}; always remove it."""
    need("docker")
    name = name or f"cdt-{uuid.uuid4().hex[:8]}"
    host_port = free_port() if port else None
    run = ["docker", "run", "-d", "--name", name]
    if port:
        run += ["-p", f"127.0.0.1:{host_port}:{port}"]
    for k, v in (env or {}).items():
        run += ["-e", f"{k}={v}"]
    run += [*(args or []), image, *(cmd or [])]
    cid = sh(run).stdout.strip()
    try:
        yield {"id": cid, "name": name, "port": host_port}
    finally:
        sh(["docker", "rm", "-f", name], check=False)


def docker_logs(name: str) -> str:
    p = sh(["docker", "logs", name], check=False)
    return p.stdout + p.stderr


# ---------------------------------------------------------------------------
# Kubernetes (kind)
# ---------------------------------------------------------------------------
def kubectl(*args: str, check: bool = True, input: str | None = None, timeout: float = 300) -> subprocess.CompletedProcess:
    need("kubectl")
    return sh(["kubectl", *args], check=check, input=input, timeout=timeout)


def kubectl_json(*args: str) -> dict:
    return json.loads(kubectl(*args, "-o", "json").stdout)


def kind_cluster_name() -> str:
    """The cluster the integration tests use: $KIND_CLUSTER, created by the Makefile or CI."""
    return os.environ.get("KIND_CLUSTER", "sot")


def require_cluster() -> str:
    """Fail (CI) or skip (laptop) unless kubectl reaches a cluster."""
    need("kubectl")
    if sh(["kubectl", "cluster-info"], check=False, timeout=30).returncode != 0:
        msg = "no Kubernetes cluster; run `make cluster` (kind) first"
        if IN_CI:
            pytest.fail(msg)
        pytest.skip(msg)
    return kind_cluster_name()


def kind_load(image: str, cluster: str | None = None) -> None:
    need("kind")
    sh(["kind", "load", "docker-image", image, "--name", cluster or kind_cluster_name()], timeout=600)


@contextlib.contextmanager
def namespace(prefix: str = "lesson") -> Iterator[str]:
    """A fresh namespace for one test, deleted afterwards (without waiting)."""
    ns = f"{prefix}-{uuid.uuid4().hex[:6]}"
    kubectl("create", "namespace", ns)
    try:
        yield ns
    finally:
        kubectl("delete", "namespace", ns, "--wait=false", check=False)


def apply(ns: str, *paths: Path | str, kustomize: bool = False) -> None:
    for p in paths:
        kubectl("apply", "-n", ns, "-k" if kustomize else "-f", str(p))


def apply_text(ns: str, manifest: str) -> None:
    kubectl("apply", "-n", ns, "-f", "-", input=manifest)


def rollout(ns: str, kind_name: str, timeout: str = "180s") -> None:
    kubectl("rollout", "status", "-n", ns, kind_name, f"--timeout={timeout}", timeout=400)


def wait_for(ns: str, what: str, condition: str, timeout: str = "180s") -> None:
    kubectl("wait", "-n", ns, what, f"--for={condition}", f"--timeout={timeout}", timeout=400)


@contextlib.contextmanager
def port_forward(ns: str, target: str, remote_port: int) -> Iterator[int]:
    """``kubectl port-forward`` in the background; yields the local port."""
    need("kubectl")
    local = free_port()
    proc = subprocess.Popen(["kubectl", "port-forward", "-n", ns, target, f"{local}:{remote_port}"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", local), timeout=1):
                break
            if proc.poll() is not None:
                raise AssertionError(f"port-forward exited: {proc.stdout.read() if proc.stdout else ''}")
            time.sleep(0.3)
        yield local
    finally:
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(5)


def kubectl_run_curl(ns: str, url: str, labels: dict | None = None, timeout_s: int = 5) -> int:
    """Run a one-off curl pod in ``ns`` and return curl's exit code (0 = reached, 28 = timed out)."""
    lab = ",".join(f"{k}={v}" for k, v in (labels or {}).items())
    name = f"curl-{uuid.uuid4().hex[:6]}"
    args = ["run", name, "-n", ns, "--rm", "-i", "--restart=Never", "--image=curlimages/curl:8.11.1"]
    if lab:
        args += ["--labels", lab]
    args += ["--command", "--", "curl", "-s", "-o", "/dev/null", "-m", str(timeout_s), url]
    return kubectl(*args, check=False, timeout=180).returncode


# ---------------------------------------------------------------------------
# lesson apps as real processes
# ---------------------------------------------------------------------------
@contextlib.contextmanager
def serve_python(app: str, cwd: Path | str, env: dict | None = None, health: str = "/healthz",
                 timeout: float = 60) -> Iterator[str]:
    """Run ``uvicorn <app>`` (e.g. ``"jwt_pitfalls.api:app"``) from ``cwd`` on a free port.

    Yields the base URL and stops the process afterwards. Use it in integration tests where the
    app has to talk to a real container (Keycloak, OpenBao, the Collector) over the network.
    """
    import sys

    import tempfile

    port = free_port()
    # Output goes to a file, never a pipe: a chatty app would fill a 64 KB pipe and hang.
    log = tempfile.NamedTemporaryFile(prefix="serve-", suffix=".log", delete=False)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(port)],
                            cwd=cwd, env={**os.environ, **(env or {})}, stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        wait_http(base + health, timeout=timeout)
    except Exception:
        proc.terminate()
        proc.wait(timeout=10)
        out = Path(log.name).read_text(errors="replace")
        raise AssertionError(f"{app} did not become healthy:\n{out[-4000:]}")
    try:
        yield base
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        log.close()
        Path(log.name).unlink(missing_ok=True)
