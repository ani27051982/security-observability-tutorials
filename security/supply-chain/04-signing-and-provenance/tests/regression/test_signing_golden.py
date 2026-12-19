"""The provenance predicate the lesson attests, and the checks on a set of bad statements, vs golden files.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from testkit import golden

from supplychain_signing import provenance

POLICY = provenance.Policy(frozenset({"https://ci.example.test/orders/builder@v1"}), "https://git.example.test/orders")


def test_predicate_and_policy_decisions():
    def stmt(builder, ref, repo):
        return {"predicateType": provenance.SLSA_V1, "subject": [{"digest": {"sha256": "ab" * 32}}],
                "predicate": provenance.predicate(repo, ref, "0" * 40, builder, "busybox:1.37.0", "sha256:" + "1" * 64,
                                                  "run-42", "2026-12-19T10:00:00Z", "2026-12-19T10:01:30Z")}

    cases = {
        "release from CI": stmt("https://ci.example.test/orders/builder@v1", "refs/tags/v1.0.0", "https://git.example.test/orders"),
        "laptop build": stmt("https://laptop.example.test/dev", "refs/tags/v1.0.0", "https://git.example.test/orders"),
        "branch build": stmt("https://ci.example.test/orders/builder@v1", "refs/heads/main", "https://git.example.test/orders"),
        "fork": stmt("https://ci.example.test/orders/builder@v1", "refs/tags/v1.0.0", "https://git.example.test/fork"),
    }
    golden(__file__, "provenance.json", {
        "predicate": cases["release from CI"]["predicate"],
        "decisions": {name: provenance.problems(s, "sha256:" + "ab" * 32, POLICY) for name, s in cases.items()},
    })
