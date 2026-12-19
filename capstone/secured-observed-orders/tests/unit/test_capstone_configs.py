"""Unit tests for the stack's configuration: SLO rules (promtool), the realm, the image pins, Compose.

Author: Animesh Kumar Dubey
"""

import json
import re
from pathlib import Path

import yaml
from testkit import ROOT, need, sh

LESSON = Path(__file__).resolve().parents[2]


def test_slo_rules_pass_promtool():
    promtool = need("promtool")
    sh([promtool, "check", "rules", "orders-slo-rules.yaml"], cwd=LESSON / "prometheus")
    assert "SUCCESS" in sh([promtool, "test", "rules", "orders-slo-rules.test.yaml"], cwd=LESSON / "prometheus").stdout


def test_python_image_pins_equal_the_repository_pins():
    repo = dict(re.findall(r"^([a-z0-9-]+)(?:\[\w+\])?==(\S+)", (ROOT / "requirements-lessons.txt").read_text(), re.M))
    image = dict(re.findall(r'"?([a-z0-9-]+)(?:\[\w+\])?==([\d.]+)"?', (LESSON / "Dockerfile.python").read_text()))
    assert image and all(repo[name] == version for name, version in image.items()), (image, repo)


def test_realm_has_brute_force_protection_audience_and_only_demo_secrets():
    realm = json.loads((LESSON / "compose/keycloak/orders-realm.json").read_text())
    assert realm["bruteForceProtected"] and realm["failureFactor"] == 5 and not realm["permanentLockout"]
    assert "LOGIN_ERROR" in realm["enabledEventTypes"]
    client = realm["clients"][0]
    assert client["publicClient"] and not client["standardFlowEnabled"]
    assert client["protocolMappers"][0]["config"]["included.custom.audience"] == "orders-api"
    passwords = {c["value"] for u in realm["users"] for c in u["credentials"]}
    assert passwords == {"dev-only-not-a-secret"}


def test_compose_publishes_ports_on_localhost_only_and_pins_images():
    compose = yaml.safe_load((LESSON / "compose/docker-compose.yml").read_text())
    for name, svc in compose["services"].items():
        assert ":" in svc["image"] and not svc["image"].endswith(":latest"), name
        for port in svc.get("ports", []):
            assert port.startswith("127.0.0.1:"), (name, port)
