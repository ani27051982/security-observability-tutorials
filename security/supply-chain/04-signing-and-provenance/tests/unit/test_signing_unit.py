"""Unit tests: the provenance predicate, statement checks, DSSE decoding, the Rego policy file, cosign commands.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import base64
import json
import stat
import sys

import pytest

from supplychain_signing import cosign, provenance

DIGEST = "sha256:" + "ab" * 32
POLICY = provenance.Policy(frozenset({"https://ci.example.test/orders/builder@v1"}), "https://git.example.test/orders")


def statement(builder="https://ci.example.test/orders/builder@v1", ref="refs/tags/v1.0.0",
              repo="https://git.example.test/orders", digest=DIGEST, ptype=provenance.SLSA_V1):
    pred = provenance.predicate(repo, ref, "0" * 40, builder, "busybox:1.37.0", "sha256:" + "1" * 64, "run-1",
                                "2026-12-19T10:00:00Z", "2026-12-19T10:01:00Z")
    return {"_type": "https://in-toto.io/Statement/v1", "predicateType": ptype,
            "subject": [{"name": "localhost/orders", "digest": {"sha256": digest.removeprefix("sha256:")}}],
            "predicate": pred}


def test_predicate_shape():
    p = statement()["predicate"]
    assert p["buildDefinition"]["buildType"] == provenance.BUILD_TYPE
    deps = p["buildDefinition"]["resolvedDependencies"]
    assert deps[0]["uri"] == "git+https://git.example.test/orders@refs/tags/v1.0.0"
    assert deps[1]["digest"] == {"sha256": "1" * 64}


def test_a_good_statement_passes():
    assert provenance.problems(statement(), DIGEST, POLICY) == []


@pytest.mark.parametrize("kwargs, problem", [
    ({"digest": "sha256:" + "cd" * 32}, "statement is about another digest"),
    ({"builder": "https://laptop.example.test/dev"}, "builder https://laptop.example.test/dev is not trusted"),
    ({"repo": "https://git.example.test/fork"}, "built from https://git.example.test/fork, not https://git.example.test/orders"),
    ({"ref": "refs/heads/main"}, "built from refs/heads/main, not a release tag"),
    ({"ptype": "https://slsa.dev/provenance/v0.2"}, "predicate type 'https://slsa.dev/provenance/v0.2' is not SLSA v1"),
])
def test_each_check(kwargs, problem):
    assert problem in provenance.problems(statement(**kwargs), DIGEST, POLICY)


def test_decode_cosign_output():
    payload = base64.b64encode(json.dumps(statement()).encode()).decode()
    out = "Verification for x --\n" + json.dumps({"payloadType": "application/vnd.in-toto+json", "payload": payload,
                                                  "signatures": [{"sig": "x"}]}) + "\n"
    assert provenance.decode_attestations(out) == [statement()]


def test_rego_policy_matches_the_python_policy(lesson):
    rego = (lesson / "policy" / "slsa.rego").read_text()
    assert "package signature" in rego and "default allow := false" in rego
    for builder in POLICY.builders:
        assert builder in rego
    assert POLICY.repository in rego and f'"{POLICY.ref_prefix}"' in rego and provenance.SLSA_V1 in rego


def fake_cosign(tmp_path, monkeypatch, code=0):
    tool = tmp_path / "cosign"
    tool.write_text(f"#!{sys.executable}\nimport os,sys,json\n"
                    "print(json.dumps({'argv': sys.argv[1:], 'pw': bool(os.environ.get('COSIGN_PASSWORD'))}))\n"
                    f"sys.exit({code})\n")
    tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:{__import__('os').environ['PATH']}")


def test_commands_stay_offline_and_keep_the_password_off_the_command_line(tmp_path, monkeypatch):
    fake_cosign(tmp_path, monkeypatch)
    key, pub = cosign.generate_key_pair(tmp_path, "pw-test")
    assert (key.name, pub.name) == ("cosign.key", "cosign.pub")
    cosign.sign(key, "reg/orders@sha256:x", "pw-test")
    cosign.attest(key, "reg/orders@sha256:x", tmp_path / "p.json", "pw-test")
    v = json.loads(cosign.verify(pub, "reg/orders@sha256:x").stdout)
    assert "--insecure-ignore-tlog=true" in v["argv"] and "pw-test" not in v["argv"]
    a = json.loads(cosign.verify_attestation(pub, "img", policy=tmp_path / "p.rego").stdout)
    assert a["argv"][a["argv"].index("--type") + 1] == "slsaprovenance1" and "--policy" in a["argv"]
    assert "--policy" not in json.loads(cosign.verify_attestation(pub, "img").stdout)["argv"]
    assert cosign.OFFLINE_SIGN == ["--use-signing-config=false", "--tlog-upload=false", "--yes"]


def test_failures_raise_or_return(tmp_path, monkeypatch):
    fake_cosign(tmp_path, monkeypatch, code=1)
    with pytest.raises(RuntimeError, match="cosign sign failed"):
        cosign.sign(tmp_path / "k", "img", "pw")
    assert cosign.verify(tmp_path / "p", "img").returncode == 1
