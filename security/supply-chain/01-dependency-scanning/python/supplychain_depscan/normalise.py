"""Turn OSV-Scanner and pip-audit JSON into one shape, and merge the same advisory found by both.

Author: Animesh Kumar Dubey

The same vulnerability has several names: a GitHub advisory (GHSA-...), a CVE, a PyPA id (PYSEC-...),
an OSV id. Tools pick different primary ids, so counting findings per tool double-counts and
comparing tools by id says they disagree when they do not. Here a finding carries *all* its names,
and two findings for the same package and version are the same advisory when their name sets overlap.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    tool: str
    ecosystem: str
    package: str
    version: str
    ids: frozenset[str]
    fixed: tuple[str, ...] = ()
    severity: float | None = None  # highest CVSS base score the tool reports, if any

    @property
    def primary(self) -> str:
        return primary_id(self.ids)


def primary_id(ids) -> str:
    """CVE first (what security teams search for), then GHSA, then anything else; stable order."""
    for prefix in ("CVE-", "GHSA-"):
        named = sorted(i for i in ids if i.startswith(prefix))
        if named:
            return named[0]
    return sorted(ids)[0]


def package_key(ecosystem: str, name: str) -> str:
    """PyPI names are case-insensitive and treat -, _ and . alike (PEP 503)."""
    if ecosystem == "PyPI":
        import re

        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def _fixed_versions(vulns: list[dict], ids: set[str], name: str) -> tuple[str, ...]:
    fixed = set()
    for v in vulns:
        if v["id"] not in ids:
            continue
        for aff in v.get("affected", []):
            if aff.get("package", {}).get("name", "").lower() != name.lower():
                continue
            for rng in aff.get("ranges", []):
                fixed.update(e["fixed"] for e in rng.get("events", []) if "fixed" in e)
    return tuple(sorted(fixed))


def from_osv(report: dict) -> list[Finding]:
    """One finding per OSV-Scanner *group* (a group already collapses aliases of one advisory)."""
    out = []
    for result in report.get("results", []):
        for pkg in result.get("packages", []):
            p = pkg["package"]
            for g in pkg.get("groups", []):
                ids = set(g.get("ids", [])) | set(g.get("aliases", []))
                sev = g.get("max_severity")
                out.append(Finding("osv-scanner", p["ecosystem"], package_key(p["ecosystem"], p["name"]), p["version"],
                                   frozenset(ids), _fixed_versions(pkg.get("vulnerabilities", []), ids, p["name"]),
                                   float(sev) if sev else None))
    return out


def from_pip_audit(report: dict) -> list[Finding]:
    out = []
    for dep in report.get("dependencies", []):
        for v in dep.get("vulns", []):
            out.append(Finding("pip-audit", "PyPI", package_key("PyPI", dep["name"]), dep["version"],
                               frozenset({v["id"], *v.get("aliases", [])}), tuple(sorted(v.get("fix_versions", [])))))
    return out


@dataclass
class Merged:
    ecosystem: str
    package: str
    version: str
    ids: set[str] = field(default_factory=set)
    tools: set[str] = field(default_factory=set)
    fixed: set[str] = field(default_factory=set)
    severity: float | None = None

    @property
    def primary(self) -> str:
        return primary_id(self.ids)

    def row(self) -> dict:
        return {"package": f"{self.ecosystem}/{self.package}@{self.version}", "id": self.primary,
                "tools": sorted(self.tools), "fixed": sorted(self.fixed), "severity": self.severity}


def merge(findings: list[Finding]) -> list[Merged]:
    """Union findings of the same package and version whose id sets overlap (transitively)."""
    merged: list[Merged] = []
    for f in findings:
        hits = [m for m in merged if (m.ecosystem, m.package, m.version) == (f.ecosystem, f.package, f.version)
                and m.ids & f.ids]
        target = hits[0] if hits else Merged(f.ecosystem, f.package, f.version)
        if not hits:
            merged.append(target)
        for other in hits[1:]:  # f bridges two earlier groups: fold them together
            target.ids |= other.ids
            target.tools |= other.tools
            target.fixed |= other.fixed
            target.severity = _max(target.severity, other.severity)
            merged.remove(other)
        target.ids |= f.ids
        target.tools.add(f.tool)
        target.fixed |= set(f.fixed)
        target.severity = _max(target.severity, f.severity)
    return sorted(merged, key=lambda m: (m.ecosystem, m.package, m.primary))


def _max(a: float | None, b: float | None) -> float | None:
    return b if a is None else a if b is None else max(a, b)


def summary(merged: list[Merged]) -> dict:
    packages: dict[str, int] = {}
    tools: dict[str, int] = {}
    for m in merged:
        key = f"{m.ecosystem}/{m.package}@{m.version}"
        packages[key] = packages.get(key, 0) + 1
        tools["+".join(sorted(m.tools))] = tools.get("+".join(sorted(m.tools)), 0) + 1
    return {"advisories": len(merged), "by_package": dict(sorted(packages.items())), "found_by": dict(sorted(tools.items()))}
