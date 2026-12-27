# Image scanning: Trivy on an image built in the test, a severity gate, and acceptances that expire

Author: Animesh Kumar Dubey

> Trivy 0.77.0, busybox 1.37.0, Python 3.13. From this folder: `make test`; `make scan` builds the target and runs the gate.

Third lesson of [security/supply-chain](../). The same old packages were found in a lockfile in [01-dependency-scanning](../01-dependency-scanning/); here they are found in an image, which is what actually runs. [04-signing-and-provenance](../04-signing-and-provenance/) signs the image once it passes.

![A generated build context with three dist-info METADATA files becomes a busybox image; Trivy scans the saved archive with a cached database, finds 19 vulnerabilities; the CRITICAL gate fails on PyYAML unless .trivyignore.yaml accepts it until a date](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  C["context: *.dist-info/METADATA<br/>requests 2.19.1, PyYAML 5.3.1, urllib3 1.24.1"] --> I["image: busybox + metadata"]
  I -->|docker save| T["trivy image --input"]
  DB[(trivy DB cache)] --> T
  T --> G{"--severity CRITICAL --exit-code 1"}
  Y[".trivyignore.yaml<br/>statement + expired_at"] -. until expiry .-> G
```

## The problem

The image in this lesson contains no Python and no code: busybox plus three `METADATA` files that say requests 2.19.1, PyYAML 5.3.1 and urllib3 1.24.1 are installed. Trivy reports **19 vulnerabilities: 1 CRITICAL, 8 HIGH, 10 MEDIUM** ([golden](tests/regression/golden/trivy_findings.json)). That is the point: scanners report what package metadata says, wherever it is in the filesystem. A dependency copied in by a `COPY`, a vendored wheel, a base image's leftovers: if the metadata ships, the finding ships, whether or not the lockfile was scanned.

The second problem is the gate. "Fail on HIGH" blocks this image on 9 findings, most of which need an upgrade nobody has scheduled; teams respond with an ignore file that grows forever. The gate here fails on CRITICAL only, and every acceptance carries a statement and an expiry date: the test proves Trivy reports the finding again, and fails the build, from that date on.

## When to use it and when not to

**Scan every image before it is pushed or promoted**, with the same Trivy version and a cached database, and again on a schedule for images that are running (new advisories arrive for unchanged images).

**Gate narrowly** (CRITICAL, or known-exploited) and report the rest; let the base-image update bot and the dependency bot work the backlog.

**Do not** use `--ignore-unfixed` as a silent default (it hides findings with no fix, which may still need mitigation), and do not accept findings without an end date.

## Requirements

**Functional**

- The scan target is built by the test from a generated context (no network inside the build) and runs as a non-root user.
- Trivy scans the `docker save` archive with `--input` and a dedicated `--cache-dir`; it reports requests, PyYAML and urllib3, including CVE-2020-14343 (CRITICAL), CVE-2018-18074 and CVE-2019-11324.
- `--severity CRITICAL --exit-code 1` exits 1; with an acceptance that expires in 30 days it exits 0; with one whose date is today or yesterday it exits 1 again and reports only that finding.
- `policy.blocking` gives the same answer as Trivy's exit code; `policy.lint` rejects acceptances without a statement, without `expired_at`, already expired, or more than 90 days ahead.

**Non-functional**

- The regression test replays a recorded, trimmed Trivy report, so it does not change when the database does; the integration test runs live Trivy with dates relative to today.

## How it works

The target context ([target.py](python/supplychain_imagescan/target.py)) is three files:

```python
(info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
```

The scan ([trivy.py](python/supplychain_imagescan/trivy.py)) runs on the archive, so it needs no Docker socket:

```python
["trivy", "image", "--input", image_tar, "--cache-dir", cache, "--scanners", "vuln", "--format", "json",
 "--quiet", "--exit-code", "1", "--severity", "CRITICAL", "--ignorefile", ".trivyignore.yaml"]
```

The acceptance file ([.trivyignore.yaml](.trivyignore.yaml)) uses Trivy's YAML format, which, unlike the plain `.trivyignore`, has room for a reason:

```yaml
vulnerabilities:
  - id: CVE-2020-14343
    statement: "PyYAML full_load/unsafe load is never called on untrusted input in this image (scan target only)"
    expired_at: 2027-03-01
```

Trivy honours an entry without `expired_at` forever; [policy.py](python/supplychain_imagescan/policy.py) mirrors that for the gate and rejects it in `lint`, which runs in review. The committed entry was written on 2026-12-19 and expires on 2027-03-01: Trivy reads the date as midnight UTC, so from that day on `make scan` fails until someone upgrades PyYAML or renews the acceptance with a new statement.

## Run it

```bash
make image           # secobs-supply-chain/scan-target:03
make scan            # the table, then the gate
make unit regression integration
make record          # after a Trivy upgrade, then UPDATE_GOLDEN=1 make regression
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_imagescan_unit.py](tests/unit/test_imagescan_unit.py) | report parsing and counts; the CRITICAL gate blocks only CVE-2020-14343, HIGH blocks more; an acceptance works until its date and ends on it; a dateless one passes the gate but fails lint; lint rules; the committed file is well formed; command flags; exit-code handling; the build context |
| regression | [tests/regression/test_imagescan_golden.py](tests/regression/test_imagescan_golden.py) | the 19 findings with fixed versions, severity counts and the gate with and without the committed acceptance vs [golden](tests/regression/golden/trivy_findings.json) |
| integration | [tests/integration/test_imagescan_trivy.py](tests/integration/test_imagescan_trivy.py) | an image built in the test; live Trivy finds the old packages; exit code 1, 0 with a live acceptance, 1 again after expiry; the policy code agrees |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Lockfile clean, image vulnerable | metadata copied into the image is reported | scan the image, not only the source |
| Gate too wide, gets bypassed | 9 findings at HIGH | gate on CRITICAL or known-exploited; report the rest |
| Acceptances never revisited | dateless entry passes forever in Trivy | `expired_at` required by lint, at most 90 days |
| Flaky results between runs | database updated mid-pipeline | pin Trivy, cache the DB per pipeline run, record outputs for regression tests |
| Scanner needs the Docker socket | — | `docker save` + `--input`, or scan the registry reference |
| Scratch images, or images whose package database was deleted, look clean | no OS package DB (distroless images keep theirs, and Trivy reads it) | language metadata is still scanned; SBOMs from the build ([02](../02-sboms/)) cover the rest |

## Real-world notes

- Base images contribute most OS-package findings; the cheapest fix is a smaller base (distroless, Chainguard, Alpine) rebuilt often, not individual acceptances.
- Trivy's database comes from `mirror.gcr.io` (or `ghcr.io`) and updates every few hours; mirror it internally in air-gapped or rate-limited CI with `--db-repository`.
- Many teams scan in the registry (Harbor, ECR, Artifact Registry) as well as in CI, and use an admission policy so only images that passed (and were signed, [04](../04-signing-and-provenance/)) can run.
