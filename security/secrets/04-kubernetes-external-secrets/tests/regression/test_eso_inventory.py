"""What the manifests wire together (stores, refs, keys, modes) vs a golden file, so a change is reviewed.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

from testkit import golden

from secrets_eso import manifests


def test_inventory(lesson):
    docs = manifests.load(lesson / "k8s")
    inv = {"objects": sorted(f"{d['kind']}/{d['metadata'].get('namespace', '-')}/{d['metadata']['name']}" for d in docs)}
    for d in docs:
        if d["kind"] == "SecretStore":
            v = d["spec"]["provider"]["vault"]
            inv["store"] = {"server": v["server"], "path": v["path"], "version": v["version"],
                            "role": v["auth"]["kubernetes"]["role"],
                            "serviceAccount": v["auth"]["kubernetes"]["serviceAccountRef"]}
        if d["kind"] == "ExternalSecret":
            s = d["spec"]
            inv["externalSecret"] = {"refresh": s["refreshInterval"], "target": s["target"],
                                     "keys": {x["secretKey"]: x["remoteRef"] for x in s["data"]}}
        if d["kind"] == "Deployment" and d["metadata"]["name"] == "orders-app":
            pod = d["spec"]["template"]["spec"]
            inv["app"] = {"secretVolumes": {v["name"]: oct(v["secret"]["defaultMode"]) for v in pod["volumes"] if "secret" in v},
                          "envFromSecret": [e["name"] for e in pod["containers"][0]["env"] if "valueFrom" in e]}
    inv["openbaoRole"] = manifests.role_settings((lesson / "k8s" / "configure-openbao.sh").read_text())
    golden(__file__, "inventory.json", inv)
