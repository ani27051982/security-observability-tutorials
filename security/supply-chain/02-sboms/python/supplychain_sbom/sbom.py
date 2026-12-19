"""Read CycloneDX JSON from any generator into one comparable shape, then compare and diff.

Author: Animesh Kumar Dubey

Generators disagree on the details: Syft adds ``file`` components and dozens of CPE properties,
cyclonedx-py keeps the requirement line as ``bom-ref``, the Maven plugin nests by ``group``. What
they share is the package URL (purl): ``pkg:pypi/pydantic-core@2.50.5``, ``pkg:maven/org.springframework/
spring-core@7.0.3``. A component is therefore keyed by purl type and normalised name, and carries
its version; everything else (serial numbers, timestamps, tool names) is ignored, so two SBOMs of
the same software compare equal whichever tool produced them.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote


@dataclass(frozen=True, order=True)
class Component:
    type: str  # purl type: pypi, maven, npm, ...
    name: str  # normalised: pypi per PEP 503, maven as group:artifact
    version: str

    @property
    def key(self) -> tuple[str, str]:
        return self.type, self.name

    def __str__(self) -> str:
        return f"{self.type}/{self.name}@{self.version}"


def parse_purl(purl: str) -> Component:
    m = re.match(r"pkg:([^/]+)/(.+)@([^?#]+)", purl)
    if not m:
        raise ValueError(f"not a versioned purl: {purl!r}")
    ptype, path, version = m.group(1), unquote(m.group(2)), unquote(m.group(3))
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", path).lower()
    elif ptype == "maven":
        name = path.replace("/", ":")
    else:
        name = path
    return Component(ptype, name, version)


def load(source: str | Path | dict) -> dict:
    bom = source if isinstance(source, dict) else json.loads(Path(source).read_text(encoding="utf-8"))
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX JSON document")
    return bom


def components(bom: dict) -> set[Component]:
    """Every component with a versioned purl, nested components included; files and the root skipped."""
    out: set[Component] = set()

    def walk(items):
        for c in items or []:
            if c.get("purl") and "@" in c["purl"]:
                out.add(parse_purl(c["purl"]))
            walk(c.get("components"))

    walk(bom.get("components"))
    return out


def problems(bom: dict) -> list[str]:
    """Minimum quality bar: a spec version, and a purl and version on every library."""
    issues = []
    if not str(bom.get("specVersion", "")).startswith("1."):
        issues.append("missing specVersion")
    for c in bom.get("components", []):
        if c.get("type") in ("library", "framework") and not (c.get("purl") and c.get("version")):
            issues.append(f"component {c.get('name')} has no purl or version")
    return issues


def artifact_key(c: Component) -> tuple[str, str]:
    """Maven without the group: what is left to match when a tool had to guess the groupId."""
    return c.type, c.name.split(":")[-1]


def compare(a: set[Component], b: set[Component], by_artifact: bool = False) -> dict:
    """Two tools on the same software: what only one saw, and where versions disagree.

    ``by_artifact`` ignores Maven groupIds, which Syft has to guess for jars without pom.properties.
    """
    key = artifact_key if by_artifact else (lambda c: c.key)
    ka, kb = {key(c): c for c in a}, {key(c): c for c in b}
    return {
        "both": sorted(str(ka[k]) for k in ka.keys() & kb.keys() if ka[k].version == kb[k].version),
        "only_first": sorted(str(ka[k]) for k in ka.keys() - kb.keys()),
        "only_second": sorted(str(kb[k]) for k in kb.keys() - ka.keys()),
        "version_differs": sorted(f"{ka[k]} vs {kb[k].version}" for k in ka.keys() & kb.keys()
                                  if ka[k].version != kb[k].version),
    }


def diff(old: set[Component], new: set[Component]) -> dict:
    """Release to release: added, removed, and changed versions (what a reviewer must look at)."""
    ko, kn = {c.key: c for c in old}, {c.key: c for c in new}
    return {
        "added": sorted(str(kn[k]) for k in kn.keys() - ko.keys()),
        "removed": sorted(str(ko[k]) for k in ko.keys() - kn.keys()),
        "changed": sorted(f"{ko[k].type}/{ko[k].name}: {ko[k].version} -> {kn[k].version}"
                          for k in ko.keys() & kn.keys() if ko[k].version != kn[k].version),
    }
