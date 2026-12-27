# SBOMs: Syft, cyclonedx-py and the CycloneDX Maven plugin on the same software, compared and diffed

Author: Animesh Kumar Dubey

> Syft 1.58.0, cyclonedx-py 9.0.2, cyclonedx-maven-plugin 2.9.3 (managed by Spring Boot 4.2.1), CycloneDX 1.6, Python 3.13. From this folder: `make test`; `make java`; `make sboms diff`.

Second lesson of [security/supply-chain](../). Builds on [01-dependency-scanning](../01-dependency-scanning/) (scanning needs an accurate inventory); [03-image-scanning](../03-image-scanning/) inventories an image, [04-signing-and-provenance](../04-signing-and-provenance/) attaches attestations like an SBOM to it.

![The orders app's Python pins go through Syft and cyclonedx-py, the Spring Boot jar through the CycloneDX Maven plugin and Syft; supplychain_sbom compares tools and diffs releases](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  L["orders-py lock v1, v2"] --> S[Syft]
  L --> C[cyclonedx-py]
  D["direct pins only"] --> S
  J["Spring Boot jar"] --> M["cyclonedx-maven-plugin<br/>(META-INF/sbom in the jar)"]
  J --> S
  S --> K["compare by purl"]
  C --> K
  M --> K
  S --> X["diff v1 -> v2"]
```

## The problem

An SBOM is only as good as what its generator could see. The tests generate SBOMs for the same software in several ways and compare them by package URL:

| Same software, two views | Result |
|---|---|
| Python lock (v1): Syft vs cyclonedx-py | 14 = 14, identical names and versions |
| Python, direct pins only vs the lock | 2 vs 14: **12 packages missing**, including pydantic and starlette, which do the actual parsing |
| Spring Boot jar (42 libraries): Maven plugin vs Syft on the jar | 49 vs 43 components, **31 exact matches**; 0 version disagreements |

The jar differences are the useful part. The Maven SBOM lists 8 Spring Boot **starters**: dependency-only artifacts that ship no code and are not in the jar. Syft, reading the jar, finds Spring Boot's own modules (`spring-boot-webmvc`, `spring-boot-tomcat`, ...) but those jars carry no `pom.properties`, so it **guesses the groupId**: `pkg:maven/spring-boot-webmvc/spring-boot-webmvc@4.2.1`. A vulnerability database keyed by `org.springframework.boot:spring-boot-webmvc` will never match that purl. Ignoring groups, the two views agree on every shipped library: 41 in both, Maven adds only the 8 starters, Syft only the app itself and the `spring-boot-jarmode-tools` jar the Boot repackager adds.

And SBOMs change with every release: v1 → v2 of the Python app adds httpx, httpcore and certifi and moves uvicorn from 0.57.0 to 0.58.0; a diff is what a reviewer needs, not two 17-line lists.

## When to use it and when not to

**Generate from the build tool** (Maven, Gradle, a lockfile) for the most accurate identities: it knows the coordinates, the scopes and the resolution. Spring Boot has it prepared: its parent configures the CycloneDX plugin, and once your POM lists that plugin the jar contains `META-INF/sbom/application.cdx.json` and Actuator serves it at `/actuator/sbom/application`. A POM that does not list it builds a jar without an SBOM.

**Generate from the artifact** (Syft on the jar or the image) to see what actually ships: OS packages, vendored files, anything copied in by hand. Compare it with the build SBOM; the differences are findings.

**Do not** generate an SBOM from a list of direct dependencies; it looks complete and is not. **Do not** treat an SBOM as a one-off compliance file: keep one per release, diff them, and re-scan them when new advisories arrive.

## Requirements

**Functional**

- `sbom.components` reads CycloneDX JSON from any generator, nested components included, files and the root skipped; purls are normalised (PEP 503 for PyPI, `group:artifact` for Maven, percent-decoding).
- `compare` lists what both, only the first and only the second generator saw, and version disagreements; `by_artifact=True` ignores guessed Maven groups.
- `diff` lists added, removed and changed components between two releases.
- `problems` rejects documents without a spec version or with libraries lacking a purl or version.
- The Spring Boot app's jar contains its CycloneDX 1.6 SBOM (no random serial number) and serves it at `/actuator/sbom/application`.

**Non-functional**

- Generators run offline: Syft's update check is off; cyclonedx-py uses `--output-reproducible`.
- The comparison ignores timestamps, serial numbers and tool properties, so two runs over the same software give the same golden file.

## How it works

Every comparison is by purl ([sbom.py](python/supplychain_sbom/sbom.py)):

```python
def parse_purl(purl):
    ptype, path, version = re.match(r"pkg:([^/]+)/(.+)@([^?#]+)", purl).groups()
    if ptype == "pypi":
        name = re.sub(r"[-_.]+", "-", path).lower()     # pydantic_core == pydantic-core
    elif ptype == "maven":
        name = path.replace("/", ":")                   # org.springframework/spring-core -> group:artifact
```

The generator commands ([generate.py](python/supplychain_sbom/generate.py)):

```python
["syft", "scan", "dir:apps/orders-py/v1", "-o", "cyclonedx-json", "-q"]          # SYFT_CHECK_FOR_APP_UPDATE=false
["cyclonedx-py", "requirements", "apps/orders-py/v1/requirements.txt", "--of", "JSON", "--sv", "1.6",
 "--output-reproducible", "-o", "-"]
```

On the Java side there is almost nothing to write ([java/pom.xml](java/pom.xml)): Spring Boot's parent has the plugin in its `pluginManagement`, with `makeAggregateBom` bound to `generate-resources` and pointed at `META-INF/sbom`; the lesson lists the plugin, pins the schema, drops the serial number, and exposes the Actuator endpoint ([application.yaml](java/src/main/resources/application.yaml)). The jar's manifest says where it is: `Sbom-Location: META-INF/sbom/application.cdx.json`.

## Run it

```bash
make sboms         # out/py-v1.syft.cdx.json, out/py-v1.cyclonedx-py.cdx.json, out/java.maven.cdx.json, out/java.syft.cdx.json
make diff          # v1 -> v2 of the Python app
make unit regression integration java
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_sbom_unit.py](tests/unit/test_sbom_unit.py) | purl normalisation (PyPI, Maven, npm scopes); nested components, files skipped; quality problems; compare with version disagreement and by artifact; diff; commands and the runner (update check off); the app; release pins are complete locks |
| regression | [tests/regression/test_sbom_tools.py](tests/regression/test_sbom_tools.py) | Syft and cyclonedx-py agree on the v1 lock; the 12 packages a direct-pins SBOM misses; the v1 → v2 diff, vs [golden/python_sboms.json](tests/regression/golden/python_sboms.json) |
| integration | [tests/integration/test_sbom_java.py](tests/integration/test_sbom_java.py) | `mvn package` embeds the SBOM in the jar; Syft vs Maven: no version disagreements, starters only in Maven, guessed groupIds only in Syft; ignoring groups, 41 libraries agree and the only differences are the starters, the app and jarmode-tools |
| java | [SbomAppTest.java](java/src/test/java/dev/animesh/secobs/supplychain/sbomapp/SbomAppTest.java) | the API answers and `/actuator/sbom/application` serves the CycloneDX document Maven built |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| SBOM misses transitive dependencies | direct pins: 2 of 14 | generate from a lock, the build tool or the artifact |
| Wrong purls, so scanners miss advisories | Syft's guessed `spring-boot-webmvc/spring-boot-webmvc` | prefer build-tool SBOMs for identity; publish `pom.properties` in your jars |
| SBOM lists things that do not ship | 8 starters | scope-aware generation; compare with an artifact SBOM |
| Two runs differ for no reason | serial numbers, timestamps | `--output-reproducible`, no serial; compare by purl, not by file hash |
| Nobody reads the SBOM | — | diff per release in the pull request; re-scan stored SBOMs nightly |

## Real-world notes

- Keep SBOMs next to the artifact (embedded like Spring Boot, or as a registry attestation signed with cosign, [04](../04-signing-and-provenance/)) and index them centrally (Dependency-Track, GUAC) so "where do we run log4j-core 2.14.1?" is a query, not a search.
- CycloneDX and SPDX both carry the same core data; pick one per organisation and convert at the edges. Purl is what makes either useful.
- Regulation now asks for SBOMs (US EO 14028 for federal suppliers, the EU Cyber Resilience Act); the accuracy problems above are why "we produce an SBOM" and "our SBOM is right" are different claims.
