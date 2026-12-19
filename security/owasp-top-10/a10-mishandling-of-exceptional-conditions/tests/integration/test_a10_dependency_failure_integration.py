"""A10 over real processes: the introspection service is a separate uvicorn process that gets slow, then dies.

Author: Animesh Kumar Dubey

Nothing is mocked: the failure is a real read timeout and then a real connection refused, exactly
what an outage of the authorization dependency looks like from the service.
"""

import contextlib
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from testkit import serve_python

LESSON = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
APPS = {"vulnerable": "owasp_a10_vuln.app:app", "fixed": "owasp_a10_fixed.app:app"}


def status(url, token):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


@pytest.mark.parametrize("side,expected", [
    ("vulnerable", {"up": (200, 401), "slow": 200, "down": 200}),
    ("fixed", {"up": (200, 401), "slow": 503, "down": 503}),
])
def test_bad_token_during_an_auth_outage(side, expected):
    with contextlib.ExitStack() as auth:
        auth_base = auth.enter_context(serve_python("stub_authserver:app", cwd=HERE))
        with serve_python(APPS[side], cwd=LESSON / side / "python", env={"A10_AUTH_URL": auth_base + "/introspect"}) as app:
            assert (status(app + "/reports/1", "good-token"), status(app + "/reports/1", "expired")) == expected["up"]
            auth.close()  # the introspection service goes away
            assert status(app + "/reports/1", "expired") == expected["down"]
    with serve_python("stub_authserver:app", cwd=HERE) as auth_base:
        with serve_python(APPS[side], cwd=LESSON / side / "python", env={"A10_AUTH_URL": auth_base + "/slow"}) as app:
            assert status(app + "/reports/1", "expired") == expected["slow"]
