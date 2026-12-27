# Dependency scanning: OSV-Scanner and pip-audit on an old lockfile, findings merged by alias, a narrow gate

Author: Animesh Kumar Dubey

> OSV-Scanner 2.8.0 (offline databases), pip-audit 2.10.1, Python 3.13. From this folder: `make test`; `make scan` to see the raw tool output.

First lesson of [security/supply-chain](../). The same targets are inventoried in [02-sboms](../02-sboms/); [03-image-scanning](../03-image-scanning/) finds the same packages inside an image. Secrets scanning is in [secrets/01](../../secrets/01-finding-leaked-secrets/).

![Two targets (a pinned requirements.txt and a pom.xml) feed OSV-Scanner and pip-audit; their findings are normalised with all aliases, merged when aliases overlap, and a gate fails only on critical or must-fix advisories](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  R["targets/python/requirements.txt"] --> O[OSV-Scanner]
  P["targets/maven/pom.xml"] --> O
  R --> A[pip-audit]
  O --> N["normalise: every alias (CVE, GHSA, PYSEC)"]
  A --> N
  N --> M["merge on overlapping aliases: 108 advisories"]
  M --> G{"gate: CVSS >= 9.0 or must-fix,<br/>unless accepted until a date"}
```

## The problem

[targets/](targets/) holds a deliberately old dependency set, **only ever scanned, never installed or built** (the Maven file sits in `targets/maven/`, not `java/`, so the repository's Java build never picks it up): five PyPI pins from 2018-2021 and three Maven artifacts including log4j-core 2.14.1.

What the scanners say, from the recorded run ([tests/regression/recorded](tests/regression/recorded)):

| Tool | Raw entries | After merging aliases |
|---|---|---|
| OSV-Scanner (groups) | 108 groups from 141 OSV records | 108 advisories |
| pip-audit (PyPI only) | 71 entries | all 71 fall into 39 of the same advisories |
| Both, merged | | **108 advisories**: 39 found by both, 69 by OSV-Scanner only (Maven) |

Two lessons hide in those numbers. First, tools name the same advisory differently: pip-audit reports `PYSEC-2018-28` where OSV-Scanner groups `GHSA-x84v-xcm2-53pg`; both mean `CVE-2018-18074`. Counting or comparing by id says the tools disagree when they do not. Second, 108 findings is a backlog, not a gate: a build that fails on all of them is turned off in a week. The gate here blocks **17**: CVSS ≥ 9.0 (jackson-databind's gadget chains, PyYAML's `full_load`, cryptography) and a must-fix list (Log4Shell, Text4Shell, Spring4Shell), whatever their score.

## When to use it and when not to

**Use OSV-Scanner** as the default: one tool for lockfiles and manifests of every ecosystem, backed by OSV (which aggregates GitHub advisories, PyPA, Go, RustSec and others), with offline databases for reproducible CI.

**Add pip-audit** for Python projects that want PyPA's own database and `--fix` support, or that audit an installed environment instead of a file.

**OWASP Dependency-Check is not used here.** It matches JARs to CPEs and needs the full NVD database locally: without an NVD API key the API is heavily rate-limited, and the initial download of every CVE takes a long time even with one, which makes it impractical for a pull-request gate in this repository (no secrets in CI). Its CPE matching also produces more false positives than ecosystem-native advisories. Teams that use it cache the database between runs and run it nightly, not per pull request.

**Do not** scan only manifests with ranges (`requests>=2.0`): the version that ships is decided at install time. Scan a lockfile, or the installed environment, or the image ([03](../03-image-scanning/)).

## Requirements

**Functional**

- OSV-Scanner runs with `--offline-vulnerabilities --download-offline-databases --no-resolve`; pip-audit with `--no-deps --disable-pip` (it never creates a virtualenv or installs anything).
- Every finding carries all its names and the fixed versions; PyPI names are normalised (PEP 503).
- Findings for the same package and version whose alias sets overlap merge into one advisory, transitively.
- The gate blocks advisories with CVSS ≥ 9.0 or on the must-fix list, unless an acceptance with a reason and a future expiry date names them; an acceptance without either is rejected.
- A live scan reports every advisory on the watch list: Log4Shell, Text4Shell, CVE-2020-14343 (PyYAML), CVE-2018-18074 (requests), CVE-2019-10906 (Jinja2), CVE-2019-11324 (urllib3).

**Non-functional**

- The regression test replays trimmed real outputs, so it stays stable while databases grow; the live test asserts a lower bound (the watch list), not counts.
- The scan targets are never installed or executed.

## How it works

[normalise.py](python/supplychain_depscan/normalise.py) keeps every alias and merges on overlap:

```python
def merge(findings):
    for f in findings:
        hits = [m for m in merged if (m.ecosystem, m.package, m.version) == (f.ecosystem, f.package, f.version)
                and m.ids & f.ids]
        ...  # join f into the first hit, fold any other hits into it (f bridged them)
```

The primary id is chosen for humans: CVE first, then GHSA, then the rest. OSV-Scanner's `groups` already collapse aliases within one tool and carry `max_severity`; pip-audit has no severity, so a PyPI advisory found only by pip-audit could never trip the CVSS rule (in practice OSV-Scanner always sees the same PyPA records).

[gate.py](python/supplychain_depscan/gate.py):

```python
def blocking(merged, accepted, today, min_severity=9.0):
    live = {a.id for a in accepted if a.expires >= today}
    ...
    must_fix = bool(m.ids & KNOWN_EXPLOITED) or (m.severity is not None and m.severity >= min_severity)
```

Acceptances live in a reviewed YAML file (`id`, `reason`, `expires`); an expired one silently stops counting, so the build fails again the day after `expires`.

## Run it

```bash
make scan          # raw tool output
make unit regression integration
make record        # re-record after a tool or database update, then UPDATE_GOLDEN=1 make regression
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_depscan_unit.py](tests/unit/test_depscan_unit.py) | id preference, PEP 503 names, OSV fixes and scores (Log4Shell 10.0, fixed in 2.15.0), pip-audit parsing, merge across tools and transitively, the gate with live and expired acceptances and a must-fix advisory with a low score, command flags, scanning with stand-in tools, targets are pinned and never built |
| regression | [tests/regression/test_depscan_golden.py](tests/regression/test_depscan_golden.py) | the 108 merged advisories, which tool found each, and the 17 blocking ones vs [golden/findings.json](tests/regression/golden/findings.json) |
| integration | [tests/integration/test_depscan_live.py](tests/integration/test_depscan_live.py) | live OSV-Scanner and pip-audit find the watch list; ≥80% of PyPI advisories are confirmed by both tools; Log4Shell and Text4Shell block |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Duplicate and "disagreeing" findings | 71 pip-audit entries are 39 advisories | merge on aliases, report CVE ids |
| Gate fails on everything and gets disabled | 108 findings | gate on severity and exploitation, track the rest as backlog |
| Accepted risk becomes permanent | expired acceptance blocks again | reason + expiry, reviewed like code |
| Transitive dependencies missed | `--no-resolve` scans the file as written | lock the full tree (pip-compile, Maven dependency:tree, a lockfile) or scan the image |
| Different answers per run | online API and new advisories | pinned tool versions, offline databases, golden on recorded output |
| Severity-only gates miss exploited bugs | the must-fix list blocks whatever the score (unit test; the four listed here also score 9.0 or more) | feed a must-fix list from KEV or EPSS |

## Real-world notes

- Most findings in old dependencies are not reachable from your code. OSV-Scanner's call analysis (Go, Rust) and tools with reachability for Java cut noise; until then, "upgrade" is cheaper than "prove unreachable" for anything critical.
- Renovate or Dependabot plus a scanner gate is the working pattern: the bot keeps the backlog small, the gate stops new critical findings, and acceptances cover the rest with dates.
- Scan where versions are decided: lockfiles in pull requests, images before deploy ([03](../03-image-scanning/)), and the running inventory nightly from SBOMs ([02](../02-sboms/)), because new advisories arrive for code that has not changed.
