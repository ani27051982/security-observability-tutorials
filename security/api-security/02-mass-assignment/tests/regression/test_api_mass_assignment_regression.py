"""Regression: the account each sign-up path creates from the same malicious body.

Author: Animesh Kumar Dubey
"""

from fastapi.testclient import TestClient
from testkit import golden

from api_mass_assignment.api import create_app

BODY = {"email": "eve@example.test", "display_name": "Eve", "role": "admin", "is_verified": True,
        "credit_cents": 1_000_000, "org_id": 2}


def test_signup_outcomes():
    client = TestClient(create_app())
    vuln = client.post("/vulnerable/signup", json=BODY).json()["account"]
    fixed = client.post("/fixed/signup", json=BODY)
    golden(__file__, "signup_outcomes.json", {
        "vulnerable": {"status": 200, "account": {k: v for k, v in vuln.items() if k != "id"}},
        "fixed": {"status": fixed.status_code, "rejected_fields": sorted(e["loc"][-1] for e in fixed.json()["detail"])},
    })
