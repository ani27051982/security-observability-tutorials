"""Records how both services behave on each exceptional condition and compares the table with golden/.

Author: Animesh Kumar Dubey

Stable fields only: status codes, the keys of error bodies, balances and pool usage.
"""

import httpx
from fastapi.testclient import TestClient
from testkit import golden

import owasp_a10_fixed.app as fixed_app
import owasp_a10_vuln.app as vuln_app


def transport(behaviour):
    def handler(request):
        if behaviour == "down":
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, json={} if behaviour == "no_field" else {"active": False})
    return httpx.MockTransport(handler)


def outcomes(module):
    row = {}
    for behaviour in ("inactive", "down", "no_field"):
        c = TestClient(module.create_app(transport=transport(behaviour)), raise_server_exceptions=False)
        row[f"bad_token_auth_{behaviour}"] = c.get("/reports/1", headers={"Authorization": "Bearer x"}).status_code
    c = TestClient(module.create_app(transport=transport("inactive")), raise_server_exceptions=False)
    err = c.post("/imports", json={})
    row["error_body_keys"] = sorted(err.json())
    row["error_leaks_password"] = "dev-only-not-a-secret" in err.text
    row["render_after_5_bad"] = [c.get("/render/x").status_code for _ in range(5)] + [c.get("/render/1").status_code]
    row["pool_in_use"] = c.app.state.pool.in_use
    row["transfer_to_unknown"] = c.post("/transfer", json={"source": "alice", "target": "carol", "amount": 300}).status_code
    row["balances_after"] = c.get("/accounts").json()
    return row


def test_outcomes_match_golden():
    golden(__file__, "outcomes.json", {"vulnerable": outcomes(vuln_app), "fixed": outcomes(fixed_app)})
