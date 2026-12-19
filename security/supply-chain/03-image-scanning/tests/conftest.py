"""Fixtures for the image-scanning lesson: python/ on sys.path, the recorded Trivy report, the built image.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

LESSON = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LESSON / "python"))
IMAGE = "secobs-supply-chain/scan-target:03"


@pytest.fixture(scope="session")
def lesson() -> Path:
    return LESSON


@pytest.fixture(scope="session")
def recorded() -> dict:
    return json.loads((LESSON / "tests" / "regression" / "recorded" / "trivy.json").read_text())


@pytest.fixture(scope="session")
def image_tar(tmp_path_factory) -> Path:
    """Build the scan target from a generated context and save it as an archive for `trivy --input`."""
    from testkit import docker_build, need, sh

    from supplychain_imagescan.target import write_context

    need("docker")
    ctx = write_context(tmp_path_factory.mktemp("ctx"), LESSON / "image" / "Dockerfile")
    docker_build(IMAGE, ctx)
    tar = tmp_path_factory.mktemp("img") / "image.tar"
    sh(["docker", "save", IMAGE, "-o", str(tar)])
    return tar
