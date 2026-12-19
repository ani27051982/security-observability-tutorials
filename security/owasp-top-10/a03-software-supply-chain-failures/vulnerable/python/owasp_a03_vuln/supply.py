"""How a build picks dependencies and how an app installs plugins, done the trusting way.

Author: Animesh Kumar Dubey

* ``resolve``: ask every index and take the highest version anywhere. That is what
  ``pip install --extra-index-url`` does, and it is the whole of a dependency confusion attack:
  publish ``acme-billing-utils 99.0.0`` on the public index and every build takes it.
* ``install_plugin``: the "checksum" travels with the upload, so whoever sends the artifact also
  sends the hash that "verifies" it. Any name is accepted, typos included.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

Catalog = dict[str, dict[str, dict[str, str]]]  # index -> package -> version -> sha256


def normalize(name: str) -> str:
    """PEP 503 name normalisation: ``Acme_Billing.Utils`` -> ``acme-billing-utils``."""
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version))


@dataclass(frozen=True)
class Resolved:
    name: str
    version: str
    index: str
    sha256: str


def resolve(name: str, catalog: Catalog) -> Resolved:
    name = normalize(name)
    found = [Resolved(name, v, index, sha) for index, pkgs in catalog.items()
             for v, sha in pkgs.get(name, {}).items()]
    if not found:
        raise LookupError(f"{name} is on no index")
    return max(found, key=lambda r: version_key(r.version))  # BUG: any index may win


def install_plugin(registry: dict, name: str, version: str, artifact: bytes, sha256: str) -> dict:
    if hashlib.sha256(artifact).hexdigest() != sha256:  # BUG: the hash came with the artifact
        raise ValueError("checksum mismatch")
    registry[normalize(name)] = {"version": version, "sha256": sha256}
    return {"installed": normalize(name), "version": version}
