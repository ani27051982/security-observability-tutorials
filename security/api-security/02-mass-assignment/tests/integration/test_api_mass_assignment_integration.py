"""Integration: the privilege escalation over real HTTP against the Python and Java apps.

Author: Animesh Kumar Dubey
"""

from pathlib import Path

import pytest
from testkit import http, serve_python

from apisec_lab_support import lesson_python, serve_java

LESSON = Path(__file__).resolve().parents[2]
ATTACK = {"role": "admin", "is_verified": True, "credit_cents": 1_000_000, "org_id": 2}


@pytest.fixture(scope="module", params=["python", "java"])
def app(request):
    if request.param == "python":
        with serve_python("api_mass_assignment.api:app", cwd=lesson_python(__file__)) as base:
            yield base
    else:
        with serve_java(LESSON) as base:
            yield base


def test_escalation_through_profile_update(app):
    code, created = http("POST", f"{app}/fixed/signup", {"email": "eve@example.test", "display_name": "Eve"})
    assert code == 200 and created["account"]["role"] == "user"
    auth = {"Authorization": f"Bearer {created['token']}"}
    assert http("PATCH", f"{app}/fixed/users/me", ATTACK, headers=auth)[0] == 422
    assert http("GET", f"{app}/users/me", headers=auth)[1]["role"] == "user"
    code, after = http("PATCH", f"{app}/vulnerable/users/me", ATTACK, headers=auth)
    assert code == 200 and {k: after[k] for k in ATTACK} == ATTACK


def test_escalation_at_signup(app):
    body = {"email": "mallory@example.test", "display_name": "M", **ATTACK}
    assert http("POST", f"{app}/vulnerable/signup", body)[1]["account"]["role"] == "admin"
    assert http("POST", f"{app}/fixed/signup", body)[0] == 422
