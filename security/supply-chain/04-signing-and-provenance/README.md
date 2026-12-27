# Signing and provenance: cosign key-pair signatures and SLSA provenance, verified against a policy before deploy

Author: Animesh Kumar Dubey

> cosign 3.1.7 (key pairs, no Sigstore services), `registry:3`, SLSA provenance v1, Rego policy, Python 3.13. From this folder: `make test`; `make registry keys release tamper` to do it by hand.

Last lesson of [security/supply-chain](../). The image that gets signed is the one that passed [03-image-scanning](../03-image-scanning/); the same mechanism attaches an SBOM from [02-sboms](../02-sboms/) as an attestation.

![CI builds and pushes orders:1.0.0, signs its digest and attests SLSA provenance into the registry; before deploy, cosign verify checks the signature and verify-attestation checks the provenance against a Rego policy; a moved tag, another key or an untrusted builder is rejected](docs/architecture.png)

*Rendered by `tools/render_diagrams.py` from [docs/architecture.yaml](docs/architecture.yaml) ([SVG](docs/architecture.svg)).*

```mermaid
sequenceDiagram
  participant CI
  participant R as registry:3
  participant D as Deploy gate
  CI->>R: push orders:1.0.0 (digest D1)
  CI->>R: cosign sign --key cosign.key orders@D1
  CI->>R: cosign attest --type slsaprovenance1 (builder, repo, ref, base image)
  Note over R: attacker pushes new content as orders:1.0.0 (D2)
  D->>R: cosign verify orders:1.0.0 -> D2: no signatures found
  D->>R: cosign verify orders@D1 -> ok
  D->>R: verify-attestation --policy slsa.rego -> builder trusted, ref is a release tag
```

## The problem

A registry stores whatever anyone with push rights sends it, and a tag is a mutable pointer. Without signatures, "orders:1.0.0" is whatever was pushed last: the integration test pushes a second image under the same tag, and only the signature check notices (`no signatures found` for the new digest, while the original digest still verifies).

A signature proves *who* signed, not *how* the artifact was made. A developer's laptop build signed with the CI key (keys leak) or a build from a fork looks identical. Provenance records the builder, the source repository, the ref and the inputs, signed with the artifact; a policy then decides which claims are acceptable. The test attests two images: one from the CI builder on a release tag passes `slsa.rego`, one claiming a laptop builder is rejected by the policy although its signature is valid.

## When to use it and when not to

**Sign every image you deploy, by digest**, in the same CI job that built it, and verify at admission (Kyverno, the Sigstore policy-controller, Connaisseur) so unsigned or re-tagged images never run.

**Use keyless signing (Fulcio + Rekor) where you can**: no long-lived key to protect, and the transparency log makes every signature auditable. Use key pairs (as here) for air-gapped or private environments, with the key in a KMS (`--key awskms://...`, `gcpkms://`, `hashivault://`), not in a file.

**Generate provenance with the builder, not the build**: SLSA Build L3 needs provenance written by a hardened builder the build steps cannot influence (the SLSA GitHub generator, or GitHub's `actions/attest-build-provenance` inside a reusable workflow; in an ordinary workflow that action gives Build L2). Provenance a build script writes about itself is only as trustworthy as that script.

## Requirements

**Functional**

- A key pair is generated per test run; the private key is encrypted with a per-run password that never appears on a command line.
- `cosign sign` signs the image by digest and stores the signature in the local registry; `cosign verify` with the public key passes and reports that digest.
- Verification fails with another key, and fails for the tag after different content is pushed under it; the original digest still verifies.
- `cosign attest` stores a SLSA v1 provenance predicate (builder, repository, ref, git commit, base image digest); `verify-attestation --policy policy/slsa.rego` passes for the CI builder on a release tag and fails for an untrusted builder.
- The Python check decodes the DSSE payload and rejects another digest, another predicate type, an untrusted builder, another repository and a non-tag ref; it agrees with the Rego policy.

**Non-functional**

- No calls to Sigstore's public services: signing uses `--use-signing-config=false --tlog-upload=false`, verification `--insecure-ignore-tlog=true` (`test_signing_needs_no_network` signs and verifies with every proxy variable pointing at a closed port; only localhost is reachable).

## How it works

[cosign.py](python/supplychain_signing/cosign.py) wraps four commands; the offline flags are the whole trick with cosign 3, which otherwise signs keyless and uploads to Rekor:

```python
OFFLINE_SIGN = ["--use-signing-config=false", "--tlog-upload=false", "--yes"]
OFFLINE_VERIFY = ["--insecure-ignore-tlog=true"]

run(["cosign", "sign", "--key", str(key), *OFFLINE_SIGN, image], password=password)   # COSIGN_PASSWORD in env
```

The predicate ([provenance.py](python/supplychain_signing/provenance.py)) follows SLSA v1: `buildDefinition` (build type, external parameters, resolved dependencies with digests) and `runDetails` (builder id, invocation). cosign wraps it in an in-toto statement whose `subject` is the image digest and signs it as a DSSE envelope.

The policy ([policy/slsa.rego](policy/slsa.rego)) is what an admission controller would run:

```rego
allow if {
	input.predicateType == "https://slsa.dev/provenance/v1"
	input.predicate.runDetails.builder.id in trusted_builders
	input.predicate.buildDefinition.externalParameters.repository == "https://git.example.test/orders"
	startswith(input.predicate.buildDefinition.externalParameters.ref, "refs/tags/v")
}
```

`provenance.problems` implements the same rules in Python so they are unit-tested and can explain *why* a statement fails (Rego only says allowed or not); a unit test keeps the two in step.

## Run it

```bash
make registry keys        # registry:3 on localhost:5000, a key pair in .keys/ (git-ignored)
make release              # build, push, sign by digest, verify
make tamper               # same tag, new content: verify fails
make registry-down
make unit regression integration
```

## What the tests prove

| Level | File | Proves |
|---|---|---|
| unit | [tests/unit/test_signing_unit.py](tests/unit/test_signing_unit.py) | predicate shape; a good statement passes; five ways a statement fails; DSSE decoding; the Rego file and the Python policy name the same builder, repository, ref rule and predicate type; commands are offline and keep the password off the command line; failures |
| regression | [tests/regression/test_signing_golden.py](tests/regression/test_signing_golden.py) | the attested predicate and the decisions for a CI release, a laptop build, a branch build and a fork vs [golden](tests/regression/golden/provenance.json) |
| integration | [tests/integration/test_signing_registry.py](tests/integration/test_signing_registry.py) | registry:3 with generated keys: the key is encrypted; sign and verify work with no network beyond localhost; unsigned fails, signed passes by digest; another key fails; a re-pushed tag fails while the digest passes; provenance passes the Rego policy and the Python check; an untrusted builder fails the policy with a valid signature |

## Failure modes

| What breaks | How the lesson shows it | Fix |
|---|---|---|
| Re-tagged or overwritten image deployed | new content under `orders:1.0.0` | sign and deploy by digest; verify at admission |
| Image signed by the wrong party | attacker's key fails | pin the public key (or keyless identity: issuer + subject) in the policy |
| Signed but built somewhere untrusted | laptop builder rejected by `slsa.rego` | provenance from a hardened builder, policy on builder, repo and ref |
| Signing key stolen | — | KMS-held keys or keyless; rotate; transparency log to detect misuse |
| No audit trail of signatures | `--tlog-upload=false` | Rekor (public or private) where the environment allows |
| Policy and code disagree | — | one test asserts both name the same rules |

## Real-world notes

- Keyless signing ties a signature to a CI identity (for GitHub: the workflow file, repository and ref in the OIDC token) recorded in Rekor; the verify policy then names that identity instead of a key. It removes key custody entirely and is the default for public projects.
- GitHub's `actions/attest-build-provenance` produces SLSA provenance signed with the workflow's own identity. By itself that is Build L2; the build reaches L3 when it runs in a [reusable workflow](https://docs.github.com/en/actions/concepts/security/artifact-attestations) the calling repository cannot change, and the verifier checks that workflow (`gh attestation verify --signer-workflow`, or the policy-controller).
- Signatures and attestations are OCI artifacts next to the image; copying images between registries (`cosign copy`, `crane`) must copy them too, or verification fails in the next environment.
- Start admission in audit mode, fix the unsigned images it reports, then enforce per namespace. An enforcing policy that blocks a hotfix at 2 a.m. gets disabled for good.
