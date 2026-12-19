"""cosign against a local registry:3: sign, verify, tamper, wrong key, SLSA provenance with a Rego policy.

Author: Animesh Kumar Dubey

Keys and their password are generated per run; nothing talks to Sigstore's public services
(no Fulcio, no Rekor): the signatures and attestations live in the local registry next to the image.
"""

from __future__ import annotations

import json
import re
import secrets

import pytest
from testkit import docker_build, docker_run, need, sh, wait_http

from supplychain_signing import cosign, provenance

BUILDER = "https://ci.example.test/orders/builder@v1"
REPO = "https://git.example.test/orders"
POLICY = provenance.Policy(frozenset({BUILDER}), REPO)


def push(lesson, registry: str, release: str, tag: str) -> str:
    ref = f"{registry}/orders:{tag}"
    docker_build(ref, lesson / "image", build_args={"RELEASE": release})
    out = sh(["docker", "push", ref]).stdout
    return re.findall(r"digest: (sha256:[0-9a-f]{64})", out)[-1]


@pytest.fixture(scope="module")
def env(lesson, tmp_path_factory):
    need("docker")
    need("cosign")
    with docker_run("registry:3", port=5000, name=f"secobs-supply-chain-reg-{secrets.token_hex(3)}") as reg:
        registry = f"localhost:{reg['port']}"
        wait_http(f"http://{registry}/v2/", timeout=30)
        keys = tmp_path_factory.mktemp("keys")
        password = secrets.token_urlsafe(16)
        key, pub = cosign.generate_key_pair(keys, password)
        attacker = tmp_path_factory.mktemp("attacker")
        _, attacker_pub = cosign.generate_key_pair(attacker, secrets.token_urlsafe(16))
        digest = push(lesson, registry, "1.0.0", "1.0.0")
        yield {"registry": registry, "key": key, "pub": pub, "password": password, "attacker_pub": attacker_pub,
               "digest": digest, "ref": f"{registry}/orders@{digest}", "tag": f"{registry}/orders:1.0.0",
               "tmp": tmp_path_factory.mktemp("work")}


def test_private_key_is_encrypted(env):
    text = env["key"].read_text()
    assert "ENCRYPTED SIGSTORE PRIVATE KEY" in text and env["password"] not in text


def test_sign_and_verify_by_digest(env):
    assert cosign.verify(env["pub"], env["ref"]).returncode != 0  # nothing signed yet
    cosign.sign(env["key"], env["ref"], env["password"])
    ok = cosign.verify(env["pub"], env["ref"])
    assert ok.returncode == 0, ok.stderr
    claims = json.loads(ok.stdout)
    assert claims[0]["critical"]["image"]["docker-manifest-digest"] == env["digest"]


def test_signing_needs_no_network(env, monkeypatch):
    dead = "http://127.0.0.1:9"  # nothing listens here: any call to Sigstore's services would fail
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        monkeypatch.setenv(var, dead)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1")
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1")
    cosign.sign(env["key"], env["ref"], env["password"])
    assert cosign.verify(env["pub"], env["ref"]).returncode == 0


def test_another_key_does_not_verify(env):
    assert cosign.verify(env["attacker_pub"], env["ref"]).returncode != 0


def test_tampered_image_under_the_same_tag_fails(env, lesson):
    cosign.sign(env["key"], env["ref"], env["password"])
    assert cosign.verify(env["pub"], env["tag"]).returncode == 0
    evil = push(lesson, env["registry"], "1.0.0-backdoored", "1.0.0")  # same tag, new content
    assert evil != env["digest"]
    bad = cosign.verify(env["pub"], env["tag"])
    assert bad.returncode != 0 and "no signatures found" in bad.stderr + bad.stdout
    assert cosign.verify(env["pub"], env["ref"]).returncode == 0  # the signed digest is still fine


def write_predicate(env, builder=BUILDER, ref="refs/tags/v1.0.0"):
    pred = provenance.predicate(REPO, ref, "0" * 40, builder, "busybox:1.37.0", "sha256:" + "1" * 64,
                                "run-42", "2026-12-19T10:00:00Z", "2026-12-19T10:01:30Z")
    path = env["tmp"] / f"prov-{secrets.token_hex(3)}.json"
    path.write_text(json.dumps(pred))
    return path


def test_slsa_provenance_attested_and_checked(env, lesson):
    cosign.attest(env["key"], env["ref"], write_predicate(env), env["password"])
    out = cosign.verify_attestation(env["pub"], env["ref"], policy=lesson / "policy" / "slsa.rego")
    assert out.returncode == 0, out.stderr
    statements = provenance.decode_attestations(out.stdout)
    assert statements and all(provenance.problems(s, env["digest"], POLICY) == [] for s in statements)
    assert cosign.verify_attestation(env["attacker_pub"], env["ref"]).returncode != 0


def test_provenance_from_an_untrusted_builder_fails_the_policy(env, lesson):
    other = push(lesson, env["registry"], "2.0.0", "2.0.0")
    ref = f"{env['registry']}/orders@{other}"
    cosign.attest(env["key"], ref, write_predicate(env, builder="https://laptop.example.test/dev"), env["password"])
    out = cosign.verify_attestation(env["pub"], ref, policy=lesson / "policy" / "slsa.rego")
    assert out.returncode != 0  # signature fine, claim rejected by the Rego policy
    plain = cosign.verify_attestation(env["pub"], ref)
    statement = provenance.decode_attestations(plain.stdout)[0]
    assert provenance.problems(statement, other, POLICY) == ["builder https://laptop.example.test/dev is not trusted"]
