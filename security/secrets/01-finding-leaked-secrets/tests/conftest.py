"""Fixtures for the leaked-secrets lesson: python/ on sys.path and a throwaway leaky git repository.

Author: Animesh Kumar Dubey

The fake secrets are built here, at test time, from a seeded generator: nothing that looks like a
key is ever written to a file in this repository, and the values are the same on every run so the
golden files stay stable.
"""

from __future__ import annotations

import os
import random
import shutil
import string
import subprocess
import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Dev One", "GIT_AUTHOR_EMAIL": "dev1@example.test",
    "GIT_COMMITTER_NAME": "Dev One", "GIT_COMMITTER_EMAIL": "dev1@example.test",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}


def fake_values(seed: int = 20261219) -> dict[str, str]:
    """Secrets with the right shape for each gitleaks rule, generated (never stored)."""
    rng = random.Random(seed)

    def pick(alphabet: str, n: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(n))

    alnum = string.ascii_letters + string.digits
    return {
        "aws_key_id": "AKIA" + pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16),
        "aws_secret": pick(alnum + "/+", 40),
        "orders_key": "osk_" + "live_" + pick(string.ascii_lowercase + string.digits, 32),
        "orders_key_new": "osk_" + "live_" + pick(string.ascii_lowercase + string.digits, 32),
        "github_pat": "ghp_" + pick(alnum, 36),
        "placeholder": "osk_" + "live_" + "0" * 32,
    }


def git(repo: Path, *args: str, check: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=check,
                          env={**os.environ, **GIT_ENV, **(env or {})})


def commit(repo: Path, message: str, files: dict[str, str], day: int) -> None:
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    stamp = f"2026-01-{day:02d}T10:00:00+00:00"
    git(repo, "commit", "-q", "-m", message, env={"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp})


def build_leaky_repo(repo: Path, v: dict[str, str]) -> Path:
    """Four commits: clean, leak, "remove" the leak, leak a CI token that stays in HEAD."""
    repo.mkdir(parents=True)
    git(repo, "init", "-q", "-b", "main")
    commit(repo, "orders service skeleton", {"app.py": "def handler(event):\n    return {'ok': True}\n"}, 1)
    commit(repo, "configure AWS and the orders key", {
        "settings.py": (f'AWS_ACCESS_KEY_ID = "{v["aws_key_id"]}"\n'
                        f'AWS_SECRET_ACCESS_KEY = "{v["aws_secret"]}"\n'
                        f'ORDERS_API_KEY = "{v["orders_key"]}"\n'
                        f'EXAMPLE_KEY = "{v["placeholder"]}"\n'),
        "scripts/smoke.sh": f'curl -fsS -H "X-Orders: {v["orders_key"]}" http://127.0.0.1:8080/orders\n',
        "docs/api.md": f"Send the key in a header: X-Api-Key: {v['orders_key']}\n",
    }, 2)
    commit(repo, "move credentials to the environment", {
        "settings.py": ('import os\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n'
                        'ORDERS_API_KEY = os.environ["ORDERS_API_KEY"]\n'),
        "scripts/smoke.sh": 'curl -fsS -H "X-Orders: $ORDERS_API_KEY" http://127.0.0.1:8080/orders\n',
    }, 3)
    commit(repo, "CI release job", {"ci/release.env": f"GITHUB_TOKEN={v['github_pat']}\n"}, 4)
    return repo


@pytest.fixture(scope="module")
def values() -> dict[str, str]:
    return fake_values()


@pytest.fixture(scope="module")
def leaky_repo(tmp_path_factory, values) -> Path:
    return build_leaky_repo(tmp_path_factory.mktemp("leaky") / "orders", values)


@pytest.fixture()
def repo_copy(leaky_repo, tmp_path) -> Path:
    """A private copy for tests that add commits."""
    dest = tmp_path / "orders"
    shutil.copytree(leaky_repo, dest)
    return dest


@pytest.fixture(scope="session")
def gitops():
    """The helpers above, for tests that add commits (conftest modules are not importable by name)."""
    from types import SimpleNamespace

    return SimpleNamespace(git=git, commit=commit, env=GIT_ENV, build=build_leaky_repo, fake_values=fake_values)


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON
