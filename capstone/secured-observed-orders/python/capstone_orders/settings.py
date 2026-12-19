"""Settings from the environment, read once at start-up.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    service: str = "orders-python"
    issuer: str = "http://127.0.0.1:18080/realms/orders"
    audience: str = "orders-api"
    jwks_uri: str = "http://127.0.0.1:18080/realms/orders/protocol/openid-connect/certs"
    leeway_s: int = 30
    otlp_endpoint: str = ""                # e.g. http://collector:4318; empty = no export
    log_file: str = ""                     # also write JSON logs here (the Collector tails it)
    faults_enabled: bool = False           # POST /admin/faults is a 404 unless this is true
    abuse_max_failures: int = 10           # failures per key in the window before a lock
    abuse_window_s: float = 60.0
    abuse_lock_s: float = 60.0

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        return cls(
            service=e("SERVICE_NAME", cls.service),
            issuer=e("OIDC_ISSUER", cls.issuer),
            audience=e("OIDC_AUDIENCE", cls.audience),
            jwks_uri=e("OIDC_JWKS_URI", cls.jwks_uri),
            otlp_endpoint=e("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
            log_file=e("LOG_FILE", ""),
            faults_enabled=e("FAULTS_ENABLED", "false").lower() == "true",
            abuse_max_failures=int(e("ABUSE_MAX_FAILURES", "10")),
            abuse_window_s=float(e("ABUSE_WINDOW_S", "60")),
            abuse_lock_s=float(e("ABUSE_LOCK_S", "60")),
        )
