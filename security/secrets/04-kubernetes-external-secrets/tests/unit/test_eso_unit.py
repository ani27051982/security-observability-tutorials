"""Unit tests: the mounted-secret reader against a simulated kubelet, and the manifest checks.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import copy
import secrets

import pytest
from testkit import need, sh

from secrets_eso import manifests
from secrets_eso.mounted import MountedSecret


def fresh():
    return {"db_password": "pw-" + secrets.token_urlsafe(12), "payments_api_key": "pk-" + secrets.token_hex(12)}


def test_reads_all_keys_and_reloads_only_when_the_version_moves(tmp_path, kubelet_writer):
    v1, v2 = fresh(), fresh()
    kubelet_writer(tmp_path, v1, "2026_12_19_10_00_00.1")
    m = MountedSecret(tmp_path)
    assert m.keys() == ["db_password", "payments_api_key"] and m.get("db_password") == v1["db_password"]
    assert m.version == "..2026_12_19_10_00_00.1" and m.refresh() is False
    before = m.fingerprint("db_password")
    kubelet_writer(tmp_path, v2, "2026_12_19_10_05_00.2")
    assert (tmp_path / "db_password").read_text() == v2["db_password"]  # the stable name now points at v2
    assert m.get("db_password") == v1["db_password"]  # until we refresh
    assert m.refresh() is True and m.reloads == 2
    assert m.get("payments_api_key") == v2["payments_api_key"] and m.fingerprint("db_password") != before
    assert v2["db_password"] not in m.fingerprint("db_password") and len(before) == 12


def test_a_snapshot_keeps_values_of_one_version_together(tmp_path, kubelet_writer):
    v1, v2 = fresh(), fresh()
    kubelet_writer(tmp_path, v1, "2026_12_19_10_00_00.1")
    m = MountedSecret(tmp_path)
    s = m.snapshot()
    kubelet_writer(tmp_path, v2, "2026_12_19_10_05_00.2")
    m.refresh()  # between two reads: two get() calls would return one key of v1 and one of v2
    assert s == v1 and m.snapshot() == v2


def test_plain_folder_without_kubelet_layout(tmp_path):
    (tmp_path / "db_password").write_text("x" * 20)
    (tmp_path / ".hidden").write_text("ignored")
    m = MountedSecret(tmp_path)
    assert m.version == "plain-files" and m.keys() == ["db_password"]


def test_a_swap_during_the_read_is_retried(tmp_path, kubelet_writer, monkeypatch):
    kubelet_writer(tmp_path, fresh(), "2026_12_19_10_00_00.1")
    m = MountedSecret(tmp_path)
    kubelet_writer(tmp_path, fresh(), "2026_12_19_10_05_00.2")
    seen = iter(["..2026_12_19_10_05_00.2", "..2026_12_19_10_09_00.3"])
    monkeypatch.setattr(m, "current_version", lambda: next(seen))
    assert m.refresh() is False and m.version == "..2026_12_19_10_00_00.1"


@pytest.fixture(scope="module")
def docs(lesson):
    return manifests.load(lesson / "k8s")


@pytest.fixture(scope="module")
def script(lesson):
    return (lesson / "k8s" / "configure-openbao.sh").read_text()


def test_committed_manifests_pass_every_check(docs, script):
    assert manifests.lint(docs, script) == []
    assert manifests.role_settings(script) == {
        "name": "orders", "bound_service_account_names": "orders-secrets-reader",
        "bound_service_account_namespaces": "orders", "audience": "openbao", "token_policies": "orders-read",
        "token_ttl": "10m"}
    assert manifests.role_settings("echo nothing") == {}


def find(docs, kind):
    return next(d for d in docs if d["kind"] == kind)


@pytest.mark.parametrize("mutate, problem", [
    (lambda d: d.append({"kind": "Secret", "metadata": {"name": "x"}, "data": {"k": "dg=="}}), "has data committed"),
    (lambda d: find(d, "SecretStore")["spec"]["provider"]["vault"].__setitem__("auth", {"tokenSecretRef": {}}),
     "use Kubernetes auth"),
    (lambda d: find(d, "SecretStore")["spec"]["provider"]["vault"]["auth"]["kubernetes"]["serviceAccountRef"]
     .__setitem__("name", "default"), "not defined"),
    (lambda d: find(d, "SecretStore")["spec"]["provider"]["vault"]["auth"]["kubernetes"]["serviceAccountRef"]
     .pop("audiences"), "set serviceAccountRef.audiences"),
    (lambda d: find(d, "SecretStore")["spec"]["provider"]["vault"]["auth"]["kubernetes"].__setitem__("role", "x"),
     "not the one the setup creates"),
    (lambda d: find(d, "ExternalSecret")["spec"]["secretStoreRef"].__setitem__("name", "vault"),
     "SecretStore vault not defined"),
    (lambda d: find(d, "ExternalSecret")["spec"].__setitem__("refreshInterval", "2h"), "refreshInterval above"),
    (lambda d: find(d, "Deployment")["spec"]["template"]["spec"]["volumes"][0]["secret"].__setitem__("defaultMode", 0o644),
     "world-readable"),
    (lambda d: find(d, "Deployment")["spec"]["template"]["spec"]["volumes"][0]["secret"].__setitem__("secretName", "db"),
     "is not synced"),
    (lambda d: find(d, "Deployment")["spec"]["template"]["spec"]["containers"][0]["volumeMounts"][0]
     .__setitem__("subPath", "db_password"), "subPath secret mounts never update"),
])
def test_each_rule_catches_its_mistake(docs, script, mutate, problem):
    broken = copy.deepcopy([d for d in docs if d["kind"] != "Deployment" or d["metadata"]["name"] == "orders-app"])
    mutate(broken)
    assert any(problem in p for p in manifests.lint(broken, script)), manifests.lint(broken, script)


def test_role_binding_and_audience_must_match_the_store(docs, script):
    other = script.replace("bound_service_account_names=orders-secrets-reader", "bound_service_account_names=default")
    assert any("bound to another service account" in p for p in manifests.lint(docs, other))
    assert any("audience vault not requested" in p for p in manifests.lint(docs, script.replace("audience=openbao", "audience=vault")))


def test_durations():
    assert manifests.seconds("10s") == 10 and manifests.seconds("1h30m") == 5400
    with pytest.raises(ValueError):
        manifests.seconds("1d")


def test_setup_script_is_valid_shell(lesson):
    sh(["sh", "-n", str(lesson / "k8s" / "configure-openbao.sh")])


def test_kubeconform_with_crd_schemas(lesson, tmp_path):
    """Every object against the Kubernetes schemas and the External Secrets CRD schemas (datreeio catalog)."""
    binary = need("kubeconform")
    out = sh([binary, "-strict", "-summary", "-output", "json", "-cache", str(tmp_path),
              "-schema-location", "default", "-schema-location",
              "https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json",
              str(lesson / "k8s")], timeout=180).stdout
    import json

    summary = json.loads(out)["summary"]
    assert summary["invalid"] == 0 and summary["errors"] == 0 and summary["skipped"] == 0
    assert summary["valid"] == 9
