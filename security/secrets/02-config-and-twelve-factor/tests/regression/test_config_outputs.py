"""The operator-facing output of the config lesson vs golden files: errors, masked config, redacted logs.

Author: Animesh Kumar Dubey

Fixed demo values (not secrets) keep the output stable; the checks that real generated values never
appear are in the unit tests.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from testkit import golden

from secrets_config12f import redact
from secrets_config12f.app import create_app
from secrets_config12f.settings import MissingSecrets, Settings, load_settings
from secrets_config12f.sources import EnvSource, FileSource

DEMO = {"db_password": "demo-password-not-real", "payments_api_key": "demo-key-0123456789abcdef"}


def test_missing_secret_message(tmp_path):
    env = {"ORDERS_DB_PASSWORD": DEMO["db_password"]}
    with pytest.raises(MissingSecrets) as e:
        load_settings([FileSource("/run/secrets", env), EnvSource(env)], env)
    golden(__file__, "missing_secrets.txt", str(e.value) + "\n")


def test_masked_config_and_redacted_log_lines():
    with TestClient(create_app(Settings(**DEMO))) as client:
        cfg = client.get("/config").json()
    lines = [
        f"connecting to postgresql://orders:{DEMO['db_password']}@db/orders",
        f"payments call failed: api_key={DEMO['payments_api_key']} status=401",
        "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
        "retrying with password = hunter2-demo",
    ]
    golden(__file__, "outputs.json", {"config": cfg, "logs": [redact.redact(x, DEMO.values()) for x in lines]})
    import logging

    for h in logging.getLogger().handlers:
        h.filters.clear()
    logging.getLogger().filters.clear()
