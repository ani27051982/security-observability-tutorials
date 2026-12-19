"""Build a SLSA v1 provenance predicate and check a verified in-toto statement against a policy.

Author: Animesh Kumar Dubey

Provenance answers "which builder made this digest, from which source, with which inputs". cosign
wraps the predicate in an in-toto statement whose ``subject`` is the image digest, signs it (DSSE)
and stores it next to the image. Verifying the signature proves who signed; checking the statement
proves what they claimed: the right digest, a trusted builder, our repository, a release tag.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass

SLSA_V1 = "https://slsa.dev/provenance/v1"
BUILD_TYPE = "https://ci.example.test/orders/docker-build@v1"


def predicate(repository: str, ref: str, commit: str, builder_id: str, base_image: str, base_digest: str,
              invocation: str, started: str, finished: str) -> dict:
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {"repository": repository, "ref": ref, "dockerfile": "image/Dockerfile"},
            "internalParameters": {},
            "resolvedDependencies": [
                {"uri": f"git+{repository}@{ref}", "digest": {"gitCommit": commit}},
                {"uri": f"docker://{base_image}", "digest": {"sha256": base_digest.removeprefix("sha256:")}},
            ],
        },
        "runDetails": {
            "builder": {"id": builder_id},
            "metadata": {"invocationId": invocation, "startedOn": started, "finishedOn": finished},
        },
    }


@dataclass(frozen=True)
class Policy:
    builders: frozenset[str]
    repository: str
    ref_prefix: str = "refs/tags/v"


def decode_attestations(verify_output: str) -> list[dict]:
    """`cosign verify-attestation` prints one JSON object per line: a DSSE envelope with a base64 payload."""
    out = []
    for line in verify_output.splitlines():
        line = line.strip()
        if line.startswith("{"):
            out.append(json.loads(base64.b64decode(json.loads(line)["payload"])))
    return out


def problems(statement: dict, digest: str, policy: Policy) -> list[str]:
    issues = []
    want = digest.removeprefix("sha256:")
    if not any(s.get("digest", {}).get("sha256") == want for s in statement.get("subject", [])):
        issues.append("statement is about another digest")
    if statement.get("predicateType") != SLSA_V1:
        issues.append(f"predicate type {statement.get('predicateType')!r} is not SLSA v1")
        return issues
    pred = statement["predicate"]
    if pred["runDetails"]["builder"]["id"] not in policy.builders:
        issues.append(f"builder {pred['runDetails']['builder']['id']} is not trusted")
    params = pred["buildDefinition"]["externalParameters"]
    if params.get("repository") != policy.repository:
        issues.append(f"built from {params.get('repository')}, not {policy.repository}")
    if not str(params.get("ref", "")).startswith(policy.ref_prefix):
        issues.append(f"built from {params.get('ref')}, not a release tag")
    return issues
