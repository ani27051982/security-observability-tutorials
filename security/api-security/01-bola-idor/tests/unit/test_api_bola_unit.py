"""Unit: alice reads and changes bob's invoices on /vulnerable and cannot on /fixed.

Author: Animesh Kumar Dubey
"""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from api_bola.api import create_app
from api_bola.enumerate import enumerate_ids
from api_bola.store import Store


@pytest.fixture()
def env():
    client = TestClient(create_app(Store()))
    tokens = {u: client.post("/login", json={"user": u}).json()["token"] for u in ("alice", "bob", "carol")}
    return client, {u: {"Authorization": f"Bearer {t}"} for u, t in tokens.items()}


def bob_invoice(client, auth):
    return client.get("/fixed/invoices", headers=auth["bob"]).json()[0]


def test_authentication_is_required_everywhere(env):
    client, _ = env
    for path in ("/vulnerable/invoices/1001", "/fixed/invoices/1001", "/fixed/invoices"):
        assert client.get(path).status_code == 401
    assert client.post("/login", json={"user": "mallory"}).status_code == 401
    assert client.get("/healthz").json() == {"status": "ok"}


def test_read_someone_elses_invoice(env):
    client, auth = env
    inv = bob_invoice(client, auth)
    stolen = client.get(f"/vulnerable/invoices/{inv['id']}", headers=auth["alice"])
    assert stolen.status_code == 200 and stolen.json()["owner_id"] == 2
    assert client.get(f"/fixed/invoices/{inv['id']}", headers=auth["alice"]).status_code == 404


def test_not_yours_and_does_not_exist_look_the_same(env):
    client, auth = env
    inv = bob_invoice(client, auth)
    other = client.get(f"/fixed/invoices/{inv['id']}", headers=auth["alice"])
    missing = client.get("/fixed/invoices/999999", headers=auth["alice"])
    assert (other.status_code, other.json()) == (missing.status_code, missing.json())
    assert client.get("/vulnerable/invoices/999999", headers=auth["alice"]).status_code == 404


def test_owner_id_from_the_query_string_is_trusted_by_vulnerable_only(env):
    client, auth = env
    leaked = client.get("/vulnerable/invoices", params={"owner_id": 2}, headers=auth["alice"]).json()
    assert len(leaked) == 15 and {i["owner_id"] for i in leaked} == {2}
    mine = client.get("/fixed/invoices", params={"owner_id": 2}, headers=auth["alice"]).json()
    assert {i["owner_id"] for i in mine} == {1}


def test_unguessable_ids_do_not_fix_bola(env):
    client, auth = env
    leaked_link = bob_invoice(client, auth)["public_id"]  # e.g. from a forwarded e-mail
    assert client.get(f"/vulnerable/invoices/by-ref/{leaked_link}", headers=auth["alice"]).json()["owner_id"] == 2
    assert client.get("/vulnerable/invoices/by-ref/nope", headers=auth["alice"]).status_code == 404


def test_write_someone_elses_invoice(env):
    client, auth = env
    inv = bob_invoice(client, auth)
    assert client.patch(f"/fixed/invoices/{inv['id']}", json={"status": "void"}, headers=auth["alice"]).status_code == 404
    assert client.patch(f"/vulnerable/invoices/{inv['id']}", json={"status": "void"}, headers=auth["alice"]).status_code == 200
    assert client.get(f"/fixed/invoices/{inv['id']}", headers=auth["bob"]).json()["status"] == "void"
    assert client.patch(f"/fixed/invoices/{inv['id']}", json={"status": "paid"}, headers=auth["bob"]).json()["status"] == "paid"
    assert client.patch("/vulnerable/invoices/999999", json={"status": "x"}, headers=auth["alice"]).status_code == 404


def test_support_reads_everything_but_writes_nothing(env):
    client, auth = env
    inv = bob_invoice(client, auth)
    assert client.get(f"/fixed/invoices/{inv['id']}", headers=auth["carol"]).status_code == 200
    assert client.patch(f"/fixed/invoices/{inv['id']}", json={"status": "void"}, headers=auth["carol"]).status_code == 404


def test_enumeration_with_one_account(env):
    client, auth = env

    def getter(headers):
        def get(path):
            r = client.get(path, headers=headers)
            return r.status_code, r.json()
        return get

    vuln = enumerate_ids(getter(auth["alice"]), "/vulnerable", range(1000, 1040), my_id=1)
    fixed = enumerate_ids(getter(auth["alice"]), "/fixed", range(1000, 1040), my_id=1)
    assert vuln["foreign_invoices"] == 15 and vuln["foreign_cents"] > 0
    assert fixed["foreign_invoices"] == 0 and fixed["found"] == 15


def test_parallel_requests_never_get_each_others_rows():
    store = Store()
    users = [store.user_for(store.login(name)) for name in ("alice", "bob")]

    def ask(i: int) -> tuple:
        user, invoice_id = users[i % 2], 1001 + i % 30  # odd ids are alice's, even ids bob's
        row = store.invoice_for(user, invoice_id)
        listed = {r["owner_id"] for r in store.invoices_of(user.id)} if i % 20 < 2 else {user.id}
        return row and (row["id"], row["owner_id"]) == (invoice_id, user.id), listed == {user.id}

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert set(pool.map(ask, range(6000))) == {(True, True)}


def test_an_id_the_database_cannot_hold_is_a_client_error(env):
    client, auth = env
    for path in ("/vulnerable/invoices/", "/fixed/invoices/", "/fixed/invoices/-"):
        assert client.get(path + "9" * 30, headers=auth["alice"]).status_code == 422
        assert client.patch(path + "9" * 30, json={"status": "void"}, headers=auth["alice"]).status_code == 422


def test_half_a_character_is_refused_before_it_is_stored():
    client = TestClient(create_app(Store()))
    token = client.post("/login", json={"user": "alice"}).json()["token"]
    headers = {"authorization": f"Bearer {token}", "content-type": "application/json"}
    mine = client.get("/fixed/invoices", headers=headers).json()
    r = client.patch(f"/fixed/invoices/{mine[0]['id']}", content=b'{"status": "\\ud800"}', headers=headers)
    assert r.status_code == 400
    assert client.get("/fixed/invoices", headers=headers).json() == mine
