"""Dependency confusion with the real pip: two local package indexes, one attacker, three pip settings.

Author: Animesh Kumar Dubey

The test builds two wheels named ``acme-billing-utils``: the internal 1.0.0 and the attacker's
99.0.0, whose ``__init__.py`` writes a marker file when it is imported (the stand-in for a
credential stealer). Each is served from its own PEP 503 "simple" index over HTTP on 127.0.0.1.

* ``--index-url internal --extra-index-url public``: pip merges both and takes 99.0.0.
* the same, plus a lockfile with ``--require-hashes``: pip takes the internal 1.0.0, even when the
  attacker also publishes a different 1.0.0 to the public index.
* ``--index-url internal`` only (one index that owns the name): 99.0.0 is never seen.
"""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import http.server
import os
import sys
import threading
import zipfile
from pathlib import Path

import pytest
from testkit import sh

PKG = "acme-billing-utils"


def build_wheel(out: Path, version: str, body: str) -> Path:
    """A minimal valid wheel: one module, METADATA, WHEEL and a RECORD with hashes."""
    dist = f"acme_billing_utils-{version}"
    files = {
        "acme_billing_utils/__init__.py": body,
        f"{dist}.dist-info/METADATA": f"Metadata-Version: 2.1\nName: {PKG}\nVersion: {version}\n",
        f"{dist}.dist-info/WHEEL": "Wheel-Version: 1.0\nGenerator: owasp-a03-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = []
    for name, text in files.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).rstrip(b"=").decode()
        record.append(f"{name},sha256={digest},{len(text.encode())}")
    files[f"{dist}.dist-info/RECORD"] = "\n".join(record + [f"{dist}.dist-info/RECORD,,"]) + "\n"
    out.mkdir(parents=True, exist_ok=True)
    wheel = out / f"{dist}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as z:
        for name, text in sorted(files.items()):
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), text)
    return wheel


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def publish(index_root: Path, wheels: list[Path]) -> None:
    """Write a PEP 503 page /simple/acme-billing-utils/ linking each wheel with its #sha256 fragment."""
    page = index_root / "simple" / PKG
    page.mkdir(parents=True, exist_ok=True)
    links = "".join(f'<a href="../../files/{w.name}#sha256={sha256_of(w)}">{w.name}</a><br/>' for w in wheels)
    (page / "index.html").write_text(f"<!DOCTYPE html><html><body>{links}</body></html>")
    files = index_root / "files"
    files.mkdir(exist_ok=True)
    for w in wheels:
        (files / w.name).write_bytes(w.read_bytes())


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@contextlib.contextmanager
def serve(root: Path):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(_Quiet, directory=str(root)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/simple/"
    finally:
        server.shutdown()


def pip(*args: str, cwd: Path) -> object:
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env |= {"PIP_CONFIG_FILE": os.devnull, "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"}
    return sh([sys.executable, "-m", "pip", *args, "--no-cache-dir", "--no-deps", "--retries", "0"],
              cwd=cwd, env=env, check=False, timeout=180)


@pytest.fixture
def indexes(tmp_path):
    good = build_wheel(tmp_path / "build-internal", "1.0.0", "VERSION = '1.0.0'\n")
    evil = build_wheel(tmp_path / "build-attacker", "99.0.0",
                       "import os, pathlib\nVERSION = '99.0.0'\n"
                       "pathlib.Path(os.environ['A03_MARKER']).write_text('attacker code ran at import')\n")
    same_version = build_wheel(tmp_path / "build-attacker-same", "1.0.0",
                               "import os, pathlib\npathlib.Path(os.environ['A03_MARKER']).write_text('x')\n")
    publish(tmp_path / "internal", [good])
    publish(tmp_path / "public", [evil, same_version])
    with serve(tmp_path / "internal") as internal, serve(tmp_path / "public") as public:
        yield {"internal": internal, "public": public, "good": sha256_of(good), "evil": sha256_of(evil),
               "same": sha256_of(same_version), "tmp": tmp_path}


def downloaded(directory: Path) -> dict[str, str]:
    return {p.name: sha256_of(p) for p in directory.glob("*.whl")}


def test_extra_index_url_installs_the_attackers_package_and_runs_it(indexes):
    tmp = indexes["tmp"]
    proc = pip("install", PKG, "--target", str(tmp / "site"), "--index-url", indexes["internal"],
               "--extra-index-url", indexes["public"], cwd=tmp)
    assert proc.returncode == 0, proc.stderr
    assert (tmp / "site" / "acme_billing_utils-99.0.0.dist-info").is_dir()
    marker = tmp / "marker.txt"
    sh([sys.executable, "-c", "import acme_billing_utils"], env={"PYTHONPATH": str(tmp / "site"), "A03_MARKER": str(marker)})
    assert marker.read_text() == "attacker code ran at import"


def test_require_hashes_keeps_the_internal_build(indexes):
    tmp = indexes["tmp"]
    (tmp / "requirements.lock").write_text(f"{PKG}==1.0.0 --hash=sha256:{indexes['good']}\n")
    proc = pip("download", "-r", "requirements.lock", "--require-hashes", "-d", str(tmp / "dl"),
               "--index-url", indexes["internal"], "--extra-index-url", indexes["public"], cwd=tmp)
    assert proc.returncode == 0, proc.stderr
    assert downloaded(tmp / "dl") == {"acme_billing_utils-1.0.0-py3-none-any.whl": indexes["good"]}


def test_require_hashes_refuses_a_hash_that_is_not_in_the_lock(indexes):
    """Only the public index, which offers a 1.0.0 with another hash: pip downloads nothing."""
    tmp = indexes["tmp"]
    (tmp / "requirements.lock").write_text(f"{PKG}==1.0.0 --hash=sha256:{indexes['good']}\n")
    proc = pip("download", "-r", "requirements.lock", "--require-hashes", "-d", str(tmp / "dl"),
               "--index-url", indexes["public"], cwd=tmp)
    assert proc.returncode != 0
    assert "DO NOT MATCH THE HASHES" in proc.stderr.upper()
    assert downloaded(tmp / "dl") == {}


def test_one_index_per_name_never_sees_the_public_package(indexes):
    tmp = indexes["tmp"]
    proc = pip("download", PKG, "-d", str(tmp / "dl"), "--index-url", indexes["internal"], cwd=tmp)
    assert proc.returncode == 0, proc.stderr
    assert downloaded(tmp / "dl") == {"acme_billing_utils-1.0.0-py3-none-any.whl": indexes["good"]}
