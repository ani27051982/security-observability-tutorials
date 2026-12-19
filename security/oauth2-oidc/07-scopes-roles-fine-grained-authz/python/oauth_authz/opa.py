"""Ask OPA for a decision; fail closed when it cannot answer.

Author: Animesh Kumar Dubey

``POST {opa}/v1/data/orders/authz/decision`` with ``{"input": ...}`` returns
``{"result": {"allow": bool, "reasons": [...]}}``. If OPA is down, slow, or the policy is not
loaded (no ``result``), the answer is **deny**: an authorization check that fails open turns an
outage into a breach.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx

DECISION_PATH = "/v1/data/orders/authz/decision"


@dataclass(frozen=True)
class Decision:
    allow: bool
    reasons: list[str]
    source: str  # "opa" or "fail-closed"


class OpaClient:
    def __init__(self, url: str, http: httpx.AsyncClient | None = None, timeout_s: float = 2.0):
        self.url = url.rstrip("/")
        self.http = http or httpx.AsyncClient(timeout=timeout_s)

    async def decide(self, subject: dict, action: str, resource: dict) -> Decision:
        payload = {"input": {"subject": subject, "action": action, "resource": resource}}
        try:
            r = await self.http.post(self.url + DECISION_PATH, json=payload)
            result = r.json().get("result") if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError) as e:
            return Decision(False, [f"policy engine unavailable: {type(e).__name__}"], "fail-closed")
        if not isinstance(result, dict) or "allow" not in result:
            return Decision(False, [f"no decision from the policy engine (HTTP {r.status_code})"], "fail-closed")
        return Decision(bool(result["allow"]), sorted(result.get("reasons", [])), "opa")
