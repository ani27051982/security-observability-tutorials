"""Dependency resolution and plugin installation with three independent controls.

Author: Animesh Kumar Dubey

1. **Routing**: every package name belongs to exactly one index. ``acme-*`` comes from the
   internal index and nowhere else, so a public ``acme-billing-utils 99.0.0`` is never a candidate.
2. **Lock with hashes**: the build installs only names in the lockfile, at the locked version,
   with the locked SHA-256. A name that is not locked but is one or two edits away from a locked
   one is reported as a typosquat.
3. **Signatures**: a plugin is installed only when an Ed25519 key we trust signed
   ``{name, version, sha256}``; the digest is computed here, never taken from the upload, and
   a version lower than or equal to the installed one is a rollback. Versions are plain numbers
   (``2.0.0``): a pre-release such as ``2.0.0-rc1`` is refused, because it is older than ``2.0.0``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NAME = re.compile(r"[A-Za-z0-9._-]+")               # the characters PEP 508 allows in a name
RELEASE = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9})*")  # a final release; 9 digits fit Java's int

Catalog = dict[str, dict[str, dict[str, str]]]  # index -> package -> version -> sha256


class SupplyChainError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in version.split("."))


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment): insert, delete, substitute, swap neighbours."""
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def typosquat_of(name: str, known) -> str | None:
    """The known name that ``name`` imitates (one or two edits, or the same without separators)."""
    flat = name.replace("-", "")
    for k in sorted(known):
        near = abs(len(name) - len(k)) <= 2 and edit_distance(name, k) <= 2  # no table for a huge name
        if k != name and (near or flat == k.replace("-", "")):
            return k
    return None


@dataclass(frozen=True)
class Resolved:
    name: str
    version: str
    index: str
    sha256: str


@dataclass(frozen=True)
class Policy:
    routes: dict[str, str]                     # name prefix -> the one index allowed to serve it
    lock: dict[str, tuple[str, str]]           # name -> (version, sha256)
    default_index: str = "pypi"

    def index_for(self, name: str) -> str:
        for prefix, index in sorted(self.routes.items(), key=lambda kv: -len(kv[0])):
            if name.startswith(prefix):
                return index
        return self.default_index


def resolve(name: str, catalog: Catalog, policy: Policy) -> Resolved:
    name = normalize(name)
    if name not in policy.lock:
        near = typosquat_of(name, policy.lock)
        if near:
            raise SupplyChainError("typosquat", f"{name} is not locked and looks like {near}")
        raise SupplyChainError("not_locked", f"{name} is not in the lockfile")
    version, sha256 = policy.lock[name]
    index = policy.index_for(name)
    offered = catalog.get(index, {}).get(name, {})
    if version not in offered:
        raise SupplyChainError("missing", f"{name}=={version} is not on {index}")
    if offered[version] != sha256:
        raise SupplyChainError("hash_mismatch", f"{name}=={version} on {index} does not match the lockfile hash")
    return Resolved(name, version, index, sha256)


def signed_payload(name: str, version: str, sha256: str) -> bytes:
    """The exact bytes the publisher signs: name and version are bound to the digest."""
    return json.dumps({"name": normalize(name), "version": version, "sha256": sha256},
                      sort_keys=True, separators=(",", ":")).encode()


@dataclass
class PluginStore:
    trusted_keys: dict[str, Ed25519PublicKey]
    installed: dict[str, dict] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def install(self, name: str, version: str, artifact: bytes, signature_b64: str | None, key_id: str | None) -> dict:
        if not NAME.fullmatch(name):
            raise SupplyChainError("bad_name", "a plugin name has only letters, digits, '.', '_' and '-'")
        if not RELEASE.fullmatch(version):
            raise SupplyChainError("bad_version", "a plugin version is a plain release such as 2.0.0")
        name = normalize(name)
        sha256 = hashlib.sha256(artifact).hexdigest()  # computed here, never taken from the upload
        if not signature_b64:
            raise SupplyChainError("unsigned", f"{name} {version} has no signature")
        key = self.trusted_keys.get(key_id or "")
        if key is None:
            raise SupplyChainError("unknown_key", f"key {key_id!r} is not trusted")
        try:
            key.verify(base64.b64decode(signature_b64), signed_payload(name, version, sha256))
        except (InvalidSignature, ValueError):
            raise SupplyChainError("bad_signature", f"signature does not match {name} {version}") from None
        with self.lock:  # compare and write in one step, or two uploads at once can end on the older one
            current = self.installed.get(name)
            if current and version_key(version) <= version_key(current["version"]):
                raise SupplyChainError("rollback", f"{name} {version} is not newer than {current['version']}")
            self.installed[name] = {"version": version, "sha256": sha256, "key_id": key_id}
        return {"installed": name, "version": version}
