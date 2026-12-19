"""Build the scan target's context: Python package metadata, the only thing Trivy needs to see a package.

Author: Animesh Kumar Dubey

Trivy's language analyzers read ``*.dist-info/METADATA`` (and ``egg-info``, ``pom.properties``,
``package.json``, ...) wherever they are in the image. The image never needs Python to be "vulnerable":
what is reported is what the metadata says is installed. The same is true of every copied-in
dependency, which is why images must be scanned even when the lockfile was.
"""

from __future__ import annotations

import shutil
from pathlib import Path

OLD_PACKAGES = {"requests": "2.19.1", "PyYAML": "5.3.1", "urllib3": "1.24.1"}


def write_context(dest: Path, dockerfile: Path, packages: dict[str, str] = OLD_PACKAGES) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy(dockerfile, dest / "Dockerfile")
    for name, version in packages.items():
        info = dest / "site-packages" / f"{name}-{version}.dist-info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    return dest
