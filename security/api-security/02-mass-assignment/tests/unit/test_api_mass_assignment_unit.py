"""Unit: role, verification, credit and tenant are writable on /vulnerable, rejected on /fixed.

Author: Animesh Kumar Dubey
"""

import pytest
from fastapi.testclient import TestClient

from api_mass_assignment.api import create_app
from api_mass_assignment.models import SERVER_OWNED

ATTACK = {"role": "admin", "is_verified": True, "credit_cents": 1_000_000, "org_id": 2}


@pytest.fixture()
def client():
    return TestClient(create_app())


def signup(client, prefix, **extra):
    r = client.post(f"/{prefix}/signup", json={"email": "eve@example.test", "display_name": "Eve", **extra})
    return r


def test_signup_with_privileged_fields(client):
    vuln = signup(client, "vulnerable", **ATTACK).json()["account"]
    assert {k: vuln[k] for k in ATTACK} == ATTACK
    resp = signup(client, "fixed", **ATTACK)
    assert resp.status_code == 422
    assert sorted(e["loc"][-1] for e in resp.json()["detail"]) == sorted(ATTACK)
    ok = signup(client, "fixed").json()["account"]
    assert (ok["role"], ok["is_verified"], ok["credit_cents"], ok["org_id"]) == ("user", False, 0, 1)


def test_vulnerable_signup_can_even_choose_its_id(client):
    first = signup(client, "fixed").json()["account"]
    hijack = signup(client, "vulnerable", id=first["id"]).json()
    me = client.get("/users/me", headers={"Authorization": f"Bearer {hijack['token']}"}).json()
    assert me["id"] == first["id"]  # the new account replaced an existing one


@pytest.mark.parametrize("field,value", list(ATTACK.items()))
def test_profile_update_with_each_server_owned_field(client, field, value):
    token = signup(client, "fixed").json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    assert client.patch("/fixed/users/me", json={field: value}, headers=auth).status_code == 422
    assert client.get("/users/me", headers=auth).json()[field] != value
    assert client.patch("/vulnerable/users/me", json={field: value}, headers=auth).json()[field] == value


def test_fixed_update_changes_only_what_was_sent(client):
    token = signup(client, "fixed").json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    after = client.patch("/fixed/users/me", json={"display_name": "Eve A."}, headers=auth).json()
    assert after["display_name"] == "Eve A." and after["email"] == "eve@example.test"
    assert client.patch("/fixed/users/me", json={"email": "not-an-email"}, headers=auth).status_code == 422


@pytest.mark.parametrize("body", [{"email": None}, {"display_name": None}, {"display_name": "   "},
                                  {"display_name": "x" * 81}, {"email": "a@" + "b" * 253}])
def test_fixed_update_refuses_null_blank_and_too_long_values(client, body):
    auth = {"Authorization": f"Bearer {signup(client, 'fixed').json()['token']}"}
    assert client.patch("/fixed/users/me", json=body, headers=auth).status_code == 422
    me = client.get("/users/me", headers=auth).json()
    assert (me["email"], me["display_name"]) == ("eve@example.test", "Eve")


def test_unknown_fields_are_ignored_by_vulnerable_and_named_by_fixed(client):
    token = signup(client, "fixed").json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    assert client.patch("/vulnerable/users/me", json={"favourite_colour": "red"}, headers=auth).status_code == 200
    detail = client.patch("/fixed/users/me", json={"favourite_colour": "red"}, headers=auth).json()["detail"]
    assert detail[0]["type"] == "extra_forbidden" and detail[0]["loc"][-1] == "favourite_colour"


def test_auth_and_health(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/users/me").status_code == 401
    assert set(SERVER_OWNED) >= set(ATTACK)


def test_half_a_character_is_refused_before_it_is_stored():
    client = TestClient(create_app())
    for path in ("/vulnerable/signup", "/fixed/signup"):
        r = client.post(path, content=b'{"email": "a@shop.example", "display_name": "\\ud800"}',
                        headers={"content-type": "application/json"})
        assert r.status_code == 400
