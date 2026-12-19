"""Static checks for the External Secrets manifests that a schema cannot express.

Author: Animesh Kumar Dubey

kubeconform proves each object is valid on its own. These checks prove the objects fit together and
follow the rules of this lesson: every reference resolves, the auth is Kubernetes auth with an
explicit audience that matches the OpenBao role, the sync interval is bounded, the secret volume is
not world-readable, and no Secret with data is committed.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

MAX_REFRESH_SECONDS = 3600
UNITS = {"s": 1, "m": 60, "h": 3600}


def load(folder: str | Path) -> list[dict]:
    docs: list[dict] = []
    for f in sorted(Path(folder).glob("*.yaml")):
        docs.extend(d for d in yaml.safe_load_all(f.read_text(encoding="utf-8")) if d)
    return docs


def seconds(duration: str) -> int:
    parts = re.findall(r"(\d+)([smh])", duration)
    if not parts or "".join(n + u for n, u in parts) != duration:
        raise ValueError(f"unsupported duration {duration!r}")
    return sum(int(n) * UNITS[u] for n, u in parts)


def _named(docs, kind):
    return {(d["metadata"].get("namespace"), d["metadata"]["name"]): d for d in docs if d["kind"] == kind}


def role_settings(script: str) -> dict[str, str]:
    """key=value arguments of `bao write auth/kubernetes/role/...` in the setup script."""
    m = re.search(r"bao write auth/kubernetes/role/(\S+)((?:\s*\\?\n?\s*\w+=\S+)+)", script)
    if not m:
        return {}
    out = dict(re.findall(r"(\w+)=(\S+)", m.group(2)))
    out["name"] = m.group(1)
    return out


def lint(docs: list[dict], setup_script: str = "") -> list[str]:
    problems: list[str] = []
    stores = _named(docs, "SecretStore")
    accounts = _named(docs, "ServiceAccount")
    role = role_settings(setup_script) if setup_script else {}
    for d in docs:
        if d["kind"] == "Secret" and (d.get("data") or d.get("stringData")):
            problems.append(f"Secret {d['metadata']['name']} has data committed in a manifest")
    for (ns, name), s in stores.items():
        auth = s["spec"]["provider"].get("vault", {}).get("auth", {})
        k8s = auth.get("kubernetes")
        if not k8s:
            problems.append(f"SecretStore {name}: use Kubernetes auth, not {sorted(auth) or 'nothing'}")
            continue
        sa = k8s.get("serviceAccountRef", {})
        if (ns, sa.get("name")) not in accounts:
            problems.append(f"SecretStore {name}: service account {sa.get('name')} not defined")
        if not sa.get("audiences"):
            problems.append(f"SecretStore {name}: set serviceAccountRef.audiences so the token is only for OpenBao")
        if role:
            if role.get("name") != k8s.get("role"):
                problems.append(f"SecretStore {name}: role {k8s.get('role')} is not the one the setup creates")
            if role.get("bound_service_account_names") != sa.get("name") or role.get("bound_service_account_namespaces") != ns:
                problems.append(f"SecretStore {name}: OpenBao role is bound to another service account")
            if role.get("audience") not in (sa.get("audiences") or []):
                problems.append(f"SecretStore {name}: OpenBao role audience {role.get('audience')} not requested")
    targets = set()
    for d in docs:
        if d["kind"] != "ExternalSecret":
            continue
        ns, name, spec = d["metadata"].get("namespace"), d["metadata"]["name"], d["spec"]
        if (ns, spec["secretStoreRef"]["name"]) not in stores:
            problems.append(f"ExternalSecret {name}: SecretStore {spec['secretStoreRef']['name']} not defined")
        if seconds(spec.get("refreshInterval", "1h")) > MAX_REFRESH_SECONDS:
            problems.append(f"ExternalSecret {name}: refreshInterval above {MAX_REFRESH_SECONDS}s")
        targets.add((ns, spec["target"]["name"], tuple(x["secretKey"] for x in spec.get("data", []))))
    for d in docs:
        if d["kind"] != "Deployment":
            continue
        ns, pod = d["metadata"].get("namespace"), d["spec"]["template"]["spec"]
        for v in pod.get("volumes", []):
            if "secret" not in v:
                continue
            if not any(t[0] == ns and t[1] == v["secret"]["secretName"] for t in targets):
                problems.append(f"Deployment {d['metadata']['name']}: Secret {v['secret']['secretName']} is not synced")
            if v["secret"].get("defaultMode", 0o644) & 0o007:
                problems.append(f"Deployment {d['metadata']['name']}: secret volume {v['name']} is world-readable")
        for c in pod["containers"]:
            for m in c.get("volumeMounts", []):
                if m.get("subPath") and any(v["name"] == m["name"] and "secret" in v for v in pod.get("volumes", [])):
                    problems.append(f"Deployment {d['metadata']['name']}: subPath secret mounts never update")
    return problems
