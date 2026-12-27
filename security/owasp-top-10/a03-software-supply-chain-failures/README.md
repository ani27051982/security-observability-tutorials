# A03:2025 Software Supply Chain Failures: dependency confusion with the real pip, typosquats, a tampered mirror and unsigned plugins

Author: Animesh Kumar Dubey

> Python 3.13 (FastAPI 0.168, cryptography 51 for Ed25519, pip), Java 21 (Spring Boot 4.2.1, JDK Ed25519), pytest 9, JUnit 5.
> `make test` from inside this folder (the integration level runs the real pip against two local indexes, no internet); `make java` for both Spring Boot modules.

Part of [OWASP Top 10](../). Follows [A02 Security Misconfiguration](../a02-security-misconfiguration/) (a wrong setting in your app; here a wrong setting in your build). [A04 Cryptographic Failures](../a04-cryptographic-failures/) covers the primitives the fix relies on: SHA-256 and Ed25519 signatures. Related in engineering-tutorials: [Spring Boot 4](https://github.com/ani27051982/engineering-tutorials/tree/main/spring/spring-boot/spring-boot-4).

![A03 architecture: on the left the sources (a public index with the attacker's acme-billing-utils 99.0.0 and the typosquat reqeusts, an internal index whose acme-auth-client 2.1.0 was tampered with on the mirror, and plugin uploads that are unsigned, signed by the attacker or old). In the middle the vulnerable build picks the highest version on any index and trusts the checksum sent with the upload: 6 of 6 attacks succeed. On the right the fixed build routes acme-* to the internal index, takes name, version and SHA-256 from the lock, flags near-miss names, and verifies Ed25519 signatures over name, version and digest with rollback protection: 0 of 6 succeed.](docs/architecture.png)

*Rendered by [`tools/render_diagrams.py`](../../../tools/render_diagrams.py) from [`docs/architecture.yaml`](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
flowchart LR
  subgraph Sources
    PUB[public index<br/>acme-billing-utils 99.0.0 attacker<br/>reqeusts typosquat]
    INT[internal index<br/>acme-billing-utils 1.0.0<br/>acme-auth-client tampered]
    UP[plugin uploads<br/>unsigned, forged, old]
  end
  PUB --> V[vulnerable<br/>max version on any index<br/>checksum from the uploader]
  INT --> V
  UP --> V
  PUB --> F[fixed<br/>route acme-* to internal<br/>lock: version + sha256<br/>Ed25519 over name, version, sha256]
  INT --> F
  UP --> F
  V --> VR[6 of 6 succeed]
  F --> FR[0 of 6 succeed<br/>422 + reason]
```

## The problem

Your build runs code from people you have never met, and it decides *which* code with a few lines of configuration. The most common of those lines is `pip install --extra-index-url https://pypi.acme.internal/simple`: pip then treats the internal index and PyPI as **one pool** and takes the highest version of a name from either. If your internal package is `acme-billing-utils 1.0.0` and anyone publishes `acme-billing-utils 99.0.0` on PyPI, every build that runs `pip install` takes the public one and runs its code. This is dependency confusion; in 2021 it got code execution inside the builds of dozens of large companies with nothing more than a public upload.

The integration test reproduces it with the real pip and two PEP 503 indexes on 127.0.0.1:

| pip invocation | What lands in the build |
|---|---|
| `--index-url internal --extra-index-url public` | `acme_billing_utils-99.0.0`; `import acme_billing_utils` runs the attacker's `__init__.py` (it writes a marker file) |
| same, plus `-r requirements.lock --require-hashes` | the internal 1.0.0, byte for byte, even though the public index also offers an attacker's **1.0.0** with another hash |
| only the public index, with the lock | nothing: `THESE PACKAGES DO NOT MATCH THE HASHES` |
| `--index-url internal` only | the internal 1.0.0; 99.0.0 is never a candidate |

The service-level checks in [`tests/owasp_a03_attacks.py`](tests/owasp_a03_attacks.py) cover the rest of the chain ([`golden/attack_matrix.json`](tests/regression/golden/attack_matrix.json)):

| Attack | Vulnerable | Fixed |
|---|---|---|
| Dependency confusion: resolve `acme-billing-utils` | `pypi 99.0.0` | `internal 1.0.0` |
| Typosquat: resolve `reqeusts` | 200, the attacker's package | 422 `typosquat` (one swap from `requests`) |
| Tampered mirror: internal `acme-auth-client 2.1.0` with a different hash | 200 | 422 `hash_mismatch` |
| Unsigned plugin (with a matching "checksum" in the upload) | installed | 422 `unsigned` |
| Plugin signed by the attacker's key under the release key id | installed | 422 `bad_signature` |
| Rollback: a genuinely signed 1.4.0 over the installed 2.0.0 | installed | 422 `rollback` |

## When to use it and when not to

**Use these controls when** a build or a running service pulls code from more than one place: an internal index next to a public one, a mirror, an artifact store, a plugin upload, a container registry. That is every company with internal packages.

- Give every package name exactly one source (index routing, scoped registries, namespaces you own on the public index).
- Lock versions **and hashes** for every dependency, direct and transitive, and install with hash checking on.
- Sign what you publish and verify the signature, bound to the name and version, where you install it; refuse older versions.

**Not enough on their own**

- A checksum that comes from the same place as the file. The vulnerable plugin endpoint "verifies" SHA-256, and the attacker simply sends the matching SHA-256 with the upload.
- Signatures without rollback protection: an old, genuinely signed release with a known CVE is still a valid signature.
- Name-similarity checks alone. Edit distance catches `reqeusts` and `acme-biling-utils`; it does not catch a plausible new name like `python-requests` ([`golden/typosquat_verdicts.json`](tests/regression/golden/typosquat_verdicts.json)). Locking every dependency is the control; the typosquat check only explains the refusal.

## Requirements

**Functional (checked by the tests)**

- Six attacks succeed against both vulnerable services and are refused (422 with a reason code) by both fixed services.
- The fixed resolver serves a locked name only from its routed index, at the locked version, with the locked SHA-256; an unlocked name is `not_locked`, or `typosquat` when it is at most two edits (Damerau-Levenshtein, a swap counts once) or only separators away from a locked name.
- The fixed plugin store computes the digest itself, requires a signature from a trusted key id over `{"name","sha256","version"}` (sorted keys, no spaces: the same bytes in Python and Java), and only installs a newer version. A name may hold only letters, digits, `.`, `_` and `-` (`bad_name`), a version only numbers and dots (`bad_version`).
- Real pip: `--extra-index-url` installs and runs 99.0.0; `--require-hashes` with a lock installs the internal build or nothing.
- Every fixed refusal writes one `security_event` JSON line.

**Non-functional**

- No network beyond 127.0.0.1; keys are generated per test run; wheels are built by the test, byte-reproducible (fixed timestamps).
- Python unit and regression tests in under 1 s with 100% line coverage of both packages; Java modules at least 90%; the pip integration test in about 4 s.

## How it works

**1. The vulnerable resolver is one `max`.**

```python
# vulnerable/python/owasp_a03_vuln/supply.py
found = [Resolved(name, v, index, sha) for index, pkgs in catalog.items() for v, sha in pkgs.get(name, {}).items()]
return max(found, key=lambda r: version_key(r.version))  # BUG: any index may win
```

```java
// vulnerable/java/.../Supply.java
.max(Comparator.comparing(Resolved::version, VERSIONS)) // BUG: any index may win
```

**2. The fixed resolver: route, lock, hash, in that order.**

```python
# fixed/python/owasp_a03_fixed/supply.py
if name not in policy.lock:
    near = typosquat_of(name, policy.lock)
    raise SupplyChainError("typosquat" if near else "not_locked", ...)
version, sha256 = policy.lock[name]
index = policy.index_for(name)                 # longest matching prefix: "acme-" -> "internal"
offered = catalog.get(index, {}).get(name, {})
if offered[version] != sha256:
    raise SupplyChainError("hash_mismatch", ...)
```

Routing alone stops the public 99.0.0. The hash alone stops the tampered mirror build, which routing cannot (it comes from the right index). The lock alone stops the typosquat. Each control covers a different attack; the tests break each one.

**3. Signatures that mean something.** The signature covers name, version and the digest the service computes itself, so a valid signature cannot be moved to another plugin or another version, and the upload's own `sha256` field is ignored:

```python
sha256 = hashlib.sha256(artifact).hexdigest()           # computed here, never taken from the upload
key.verify(base64.b64decode(signature_b64), signed_payload(name, version, sha256))
with self.lock:                                         # compare and write in one step
    if current and version_key(version) <= version_key(current["version"]):
        raise SupplyChainError("rollback", ...)
```

```java
String digest = sha256(artifact);
Signature verifier = Signature.getInstance("Ed25519");     // in the JDK since 15
verifier.initVerify(key);
verifier.update(signedPayload(name, version, digest));
```

`signedPayload` produces `{"name":"pdf-render","sha256":"...","version":"2.0.0"}` in both languages, so a publisher signs once for both services. `theSignatureBindsNameAndVersion` (JUnit) and `test_signature_binds_name_and_version` (pytest) take a real signature and change only the name or the version: `bad_signature`.

Two details decide whether the rollback rule holds. A pre-release such as `2.0.0-rc1` is older than `2.0.0`, but a comparison that only collects the digits reads it as `2.0.0.1`, which is newer; the stores accept plain releases only. And the comparison and the write happen under one lock (`ConcurrentHashMap.compute` in Java): otherwise two uploads at the same moment can both see "nothing installed", and the older one may be written last.

**4. Typosquats.** Damerau-Levenshtein with adjacent swaps, because the most common typo is a swap (`reqeusts` is one edit, not two), plus a separator-blind comparison for `acmebilling-utils`:

```python
near = abs(len(name) - len(k)) <= 2 and edit_distance(name, k) <= 2  # no table for a huge name
if k != name and (near or flat == k.replace("-", "")):
    return k
```

The edit distance fills a table of `len(a) x len(b)` cells, so the lengths are compared first: a requested name of a million characters would otherwise keep the service busy for seconds.

**5. The real pip.** The integration test writes two wheels with `zipfile` (METADATA, WHEEL, RECORD with hashes), publishes them as PEP 503 pages with `#sha256=` fragments, serves them with `http.server` on two ports and runs `python -m pip` with proxies and config files stripped from the environment. The lockfile is one line:

```text
acme-billing-utils==1.0.0 --hash=sha256:<sha256 of the internal wheel>
```

## Run it

| Target | What it does |
|---|---|
| `make test` | all Python tests |
| `make unit` / `make regression` | in-process attacks; recorded matrix and typosquat verdicts |
| `make integration` | the real pip against two local indexes |
| `make golden` | rewrite the golden files after a deliberate change |
| `make java` | `mvn verify` for both modules |
| `make run-vulnerable` / `make run-fixed` | the services on 127.0.0.1:8301 / 8302 (empty catalog) |

In your own projects the fixes are configuration:

```toml
# uv: the internal index is used only for the names routed to it, and uv's default
# index strategy ("first-index") never mixes versions across indexes.
[[tool.uv.index]]
name = "internal"
url = "https://pypi.acme.internal/simple"
explicit = true

[tool.uv.sources]
acme-billing-utils = { index = "internal" }
```

```bash
pip install --require-hashes -r requirements.lock     # pip-compile --generate-hashes writes the lock
```

## What the tests prove

| Test file | Level | What it proves |
|---|---|---|
| [`tests/unit/test_a03_exploits_unit.py`](tests/unit/test_a03_exploits_unit.py) | unit | 6 attacks x 2 services; routing, locked hash and signed installs work for honest inputs; a signature does not transfer to another name or version; 7 typosquat cases; pre-releases, odd names and two uploads at once cannot roll a plugin back; a huge name is answered quickly; one log line per refusal |
| [`tests/regression/test_a03_regression.py`](tests/regression/test_a03_regression.py) | regression | the attack matrix and the typosquat verdicts for 12 names equal the golden files |
| [`tests/integration/test_a03_pip_dependency_confusion.py`](tests/integration/test_a03_pip_dependency_confusion.py) | integration | real pip: `--extra-index-url` installs 99.0.0 and its import runs; `--require-hashes` keeps 1.0.0 or downloads nothing; a single index never sees 99.0.0 |
| [`vulnerable/java/.../A03VulnExploitTest.java`](vulnerable/java/src/test/java/dev/animesh/secobs/owasp/a03/vuln/A03VulnExploitTest.java) | JUnit | the six attacks succeed against the Spring Boot service |
| [`fixed/java/.../A03FixedExploitTest.java`](fixed/java/src/test/java/dev/animesh/secobs/owasp/a03/fixed/A03FixedExploitTest.java) | JUnit | the six attacks get their reason codes; unknown key ids and malformed signatures fail; signed upgrades install, pre-releases and two uploads at once do not roll back; edit distance and typosquat cases |

## Failure modes

| What breaks in production | How this lesson shows it | Fix |
|---|---|---|
| A public package shadows an internal name | `--extra-index-url` installs 99.0.0 | one index per name (uv sources, scoped npm registries, a proxy that blocks public copies of internal names); register your internal names publicly as placeholders |
| A mirror or cache serves a modified file | `acme-auth-client 2.1.0` with another hash on the internal index | hash-pinned lockfile; install with hash checking (`--require-hashes`, `npm ci`, Gradle dependency verification) |
| A typo installs someone else's package | `reqeusts` resolves on the vulnerable service | install only locked names; review lockfile diffs; flag near-misses in CI |
| "Verification" against a hash from the same source | the vulnerable upload passes its own checksum | verify against something the attacker cannot write: a lock in your repo or a signature from your key |
| Valid signature, wrong context | an old signed release, or a signature moved to another name | sign name + version + digest; refuse non-increasing versions |
| A trusted maintainer is the attacker | not testable here: the 2024 xz-utils backdoor shipped in properly signed releases | provenance (SLSA, Sigstore attestations), reproducible builds, a review delay before adopting new releases |

## Real-world notes

- **Locks are the cheapest control with the widest reach.** `pip-compile --generate-hashes`, `uv lock`, `package-lock.json`, `go.sum` and Gradle's `verification-metadata.xml` all pin hashes; the work is making CI install *only* from them (`npm ci`, `--require-hashes`, `--frozen`).
- **Routing beats ordering.** Index ordering ("try internal first") breaks the day a package is missing internally and the resolver falls through to the public index. Routing by name (uv `explicit` indexes, npm scopes, Artifactory or Nexus with "block external components matching internal namespaces") has no fallthrough.
- **Sign and attest.** PyPI and npm support Sigstore-based provenance attestations that tie a package to the CI workflow that built it; container images use cosign. The verifier's policy (which identities, which repositories) is where the security lives, exactly like the trusted key ids here.
- **Defend the namespace.** Publishing empty placeholder packages for internal names on the public index costs minutes and makes the dependency-confusion upload impossible.
- **Watch for change, not only for CVEs.** A dependency that suddenly gains an install script, a network call or a new maintainer is the signal; a CVE scanner only sees what was reported. A short cool-down before adopting brand-new releases trades a few days of latency for a lot of this risk.
