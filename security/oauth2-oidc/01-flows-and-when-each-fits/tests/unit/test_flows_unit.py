"""Unit tests for lesson 01: the decision table, the request builders and the device-flow poller.

Author: Animesh Kumar Dubey
"""

import urllib.parse

import pytest
from fastapi.testclient import TestClient

from oauth_flows import grants
from oauth_flows.api import app
from oauth_flows.decision import (AUTH_CODE_PKCE, CLIENT_CREDENTIALS, DEVICE_CODE, EXAMPLES, FLOWS, IMPLICIT,
                                  PASSWORD, REFUSED, ClientProfile, advise)
from oauth_flows.device import DeviceFlowError, poll_for_token


# --- the decision table -----------------------------------------------------------------------
@pytest.mark.parametrize("profile, flow, client_type", [
    (ClientProfile("web", True, True), AUTH_CODE_PKCE, "confidential"),
    (ClientProfile("spa", True, False), AUTH_CODE_PKCE, "public"),
    (ClientProfile("job", False, True), CLIENT_CREDENTIALS, "confidential"),
    (ClientProfile("tv", True, False, has_browser=False), DEVICE_CODE, "public"),
    (ClientProfile("kiosk", True, True, has_browser=False), DEVICE_CODE, "confidential"),
])
def test_each_client_gets_the_grant_that_fits(profile, flow, client_type):
    a = advise(profile)
    assert (a.flow, a.client_type) == (flow, client_type)


def test_public_clients_are_told_pkce_is_their_only_binding():
    assert "only binding" in advise(ClientProfile("spa", True, False)).reason
    assert "only binding" not in advise(ClientProfile("web", True, True)).reason


@pytest.mark.parametrize("requested", [IMPLICIT, PASSWORD])
def test_removed_grants_are_refused_with_the_replacement(requested):
    a = advise(ClientProfile("legacy", True, True, requested=requested))
    assert a.flow == REFUSED and a.instead == AUTH_CODE_PKCE


def test_a_backend_without_a_credential_gets_no_grant():
    a = advise(ClientProfile("script", False, False))
    assert a.flow == REFUSED and "workload identity" in a.instead


def test_the_table_marks_implicit_and_password_removed_and_pkce_mandatory():
    status = {row["flow"]: row["oauth_2_1"] for row in FLOWS}
    assert status[IMPLICIT] == status[PASSWORD] == "removed"
    assert "PKCE mandatory" in status[AUTH_CODE_PKCE]
    assert {row["flow"] for row in FLOWS} >= {AUTH_CODE_PKCE, CLIENT_CREDENTIALS, DEVICE_CODE}


def test_every_example_profile_gets_advice():
    assert len({advise(p).flow for p in EXAMPLES}) == 4  # pkce, client credentials, device, refused


# --- what goes on the wire ----------------------------------------------------------------------
def test_authorize_url_carries_state_and_the_s256_challenge():
    url = grants.authorize_url("https://idp/auth", "app", "http://127.0.0.1/cb", "openid", "st",
                               code_challenge="ch", nonce="n1")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    assert q == {"response_type": "code", "client_id": "app", "redirect_uri": "http://127.0.0.1/cb",
                 "scope": "openid", "state": "st", "code_challenge": "ch", "code_challenge_method": "S256",
                 "nonce": "n1"}


def test_bodies_for_each_grant():
    assert grants.code_exchange("c", "r", "app", "v")["code_verifier"] == "v"
    assert grants.client_credentials() == {"grant_type": "client_credentials"}
    assert grants.client_credentials("orders.read")["scope"] == "orders.read"
    assert grants.device_authorization("tv", "openid") == {"client_id": "tv", "scope": "openid"}
    assert grants.device_token("tv", "d")["grant_type"] == grants.DEVICE_GRANT
    assert grants.password("app", "alice", "pw")["grant_type"] == "password"


# --- the device-flow poller, on a fake clock ----------------------------------------------------------
class FakeServer:
    """Answers the polls from a script and records how long the client waited before each."""

    def __init__(self, script):
        self.script = list(script)
        self.now = 0.0
        self.waits = []

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds

    def clock(self):
        return self.now

    def post(self, form):
        assert form["grant_type"] == grants.DEVICE_GRANT and form["device_code"] == "dc"
        error = self.script.pop(0)
        return (200, {"access_token": "at"}) if error is None else (400, {"error": error})


def test_slow_down_adds_five_seconds_to_every_later_poll():
    srv = FakeServer(["authorization_pending", "slow_down", "authorization_pending", "slow_down", None])
    result = poll_for_token(srv.post, "tv", "dc", interval=5, sleep=srv.sleep, clock=srv.clock)
    assert result.tokens == {"access_token": "at"}
    assert srv.waits == [5, 5, 10, 10, 15]
    assert result.waited == 45 and len(result.polls) == 5


def test_access_denied_ends_the_flow():
    srv = FakeServer(["authorization_pending", "access_denied"])
    with pytest.raises(DeviceFlowError) as e:
        poll_for_token(srv.post, "tv", "dc", sleep=srv.sleep, clock=srv.clock)
    assert e.value.error == "access_denied" and len(e.value.polls) == 2


def test_the_poller_stops_before_the_code_expires():
    srv = FakeServer(["authorization_pending"] * 100)
    with pytest.raises(DeviceFlowError) as e:
        poll_for_token(srv.post, "tv", "dc", interval=5, expires_in=30, sleep=srv.sleep, clock=srv.clock)
    assert e.value.error == "expired_token" and len(e.value.polls) == 6 and srv.now == 30


def test_an_error_without_a_code_is_reported_by_status():
    def post(form):
        return 500, {}
    with pytest.raises(DeviceFlowError, match="http 500"):
        poll_for_token(post, "tv", "dc", sleep=lambda s: None, clock=lambda: 0.0)


# --- the HTTP API ------------------------------------------------------------------------------------
def test_api_serves_the_table_and_advice():
    c = TestClient(app)
    assert c.get("/healthz").json() == {"status": "ok"}
    assert len(c.get("/flows").json()) == len(FLOWS)
    assert len(c.get("/examples").json()) == len(EXAMPLES)
    r = c.post("/advise", json={"user_present": True, "can_keep_secret": False, "has_browser": False})
    assert r.json()["flow"] == DEVICE_CODE
    r = c.post("/advise", json={"user_present": True, "can_keep_secret": True, "requested": "password"})
    assert r.json() | {"reason": ""} == {"flow": REFUSED, "client_type": "-", "reason": "", "instead": AUTH_CODE_PKCE}
