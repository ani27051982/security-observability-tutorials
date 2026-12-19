# Supply chain: scan dependencies, inventory them, scan the image, sign it and prove how it was built

Author: Animesh Kumar Dubey

> OSV-Scanner 2.8.0, pip-audit 2.10.1, Syft 1.58.0, cyclonedx-py 9.0.2, cyclonedx-maven-plugin 2.9.3, Trivy 0.77.0, cosign 3.1.7, `registry:3`, Python 3.13, Spring Boot 4.2. CI: [supply-chain.yml](../../.github/workflows/supply-chain.yml).

| Lesson | What it proves |
|---|---|
| [01-dependency-scanning](01-dependency-scanning/) | on a deliberately old lockfile and pom.xml (scanned, never installed), OSV-Scanner and pip-audit report 108 advisories once aliases are merged (pip-audit's 71 entries are 39 of them); a gate on CVSS ≥ 9.0 and a must-fix list blocks 17; acceptances need a reason and expire; why Dependency-Check is left out |
| [02-sboms](02-sboms/) | Syft and cyclonedx-py agree on a lock (14 = 14); a direct-pins SBOM misses 12 of 14 packages; on a Spring Boot jar, Maven's SBOM lists starters that do not ship and Syft guesses wrong groupIds, so purls differ; a release diff shows +3 packages and one upgrade |
| [03-image-scanning](03-image-scanning/) | an image with only package metadata in it has 19 findings (1 CRITICAL); Trivy's severity gate fails, passes with a dated acceptance, and fails again the day after it expires; the policy code agrees with Trivy's exit code |
| [04-signing-and-provenance](04-signing-and-provenance/) | cosign key-pair signatures with no Sigstore services: a re-pushed tag and another key fail verification; SLSA v1 provenance passes a Rego policy for the CI builder and fails for a laptop builder with a valid signature |
