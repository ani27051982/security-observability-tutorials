"""OpenBao's transit engine as the KEK: wrap, rotate, re-wrap without touching data, retire old versions.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import hashlib
import os
import secrets

import hvac
import pytest
from testkit import http, need, serve_python

import secrets_testlib as lib
from secrets_envelope import envelope
from secrets_envelope.kek import KeyRetired, TransitKek
from secrets_envelope.store import RecordStore


@pytest.fixture(scope="module")
def bao():
    need("docker")
    with lib.openbao() as b:
        client = hvac.Client(url=b["url"], token=b["token"])
        client.sys.enable_secrets_engine("transit")
        client.secrets.transit.create_key(name="orders-kek", key_type="aes256-gcm96")
        yield {**b, "client": client}


def test_transit_kek_round_trip_and_context_binding(bao):
    kek = TransitKek(bao["client"])
    env = envelope.encrypt(kek, b"card ending 4242, ship to Berlin", b"order-1")
    assert env.wrapped_dek.startswith(b"vault:v1:") and env.kek_version == 1
    assert envelope.decrypt(kek, env, b"order-1") == b"card ending 4242, ship to Berlin"
    with pytest.raises(hvac.exceptions.InvalidRequest):
        envelope.decrypt(kek, env, b"order-2")  # AAD mismatch: OpenBao refuses to unwrap


def test_rotate_rewrap_retire(bao):
    kek = TransitKek(bao["client"])
    store = RecordStore(kek)
    for i in range(20):
        store.put(f"order-{i}", secrets.token_bytes(4096))
    before = {rid: envelope.Envelope.from_json(row) for rid, row in store.rows.items()}
    v_old = kek.primary()
    v_new = kek.rotate()
    assert v_new == v_old + 1 and store.kek_versions() == {v_old: 20}
    stats = store.rewrap_all()
    assert (stats.records, stats.rewrapped, stats.data_bytes_untouched) == (20, 20, 20 * (4096 + 16))
    assert store.kek_versions() == {v_new: 20}
    for rid, row in store.rows.items():
        after = envelope.Envelope.from_json(row)
        assert hashlib.sha256(after.ciphertext).digest() == hashlib.sha256(before[rid].ciphertext).digest()
        assert after.nonce == before[rid].nonce and after.wrapped_dek != before[rid].wrapped_dek
    kek.retire_below(v_new)
    assert all(len(store.get(rid)) == 4096 for rid in store.rows)  # everything readable on the new version
    with pytest.raises(KeyRetired):
        envelope.decrypt(kek, before["order-0"], b"order-0")  # a backup taken before the re-wrap


def test_app_on_transit(bao, lesson):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORDERS_")}
    env.update({"ORDERS_BAO_ADDR": bao["url"], "ORDERS_BAO_TOKEN": bao["token"]})
    with serve_python("secrets_envelope.app:app", cwd=lesson / "python", env=env) as base:
        assert http("PUT", base + "/records/o1", body=None)[0] == 422
        import urllib.request

        req = urllib.request.Request(base + "/records/o1", data=b"hello", method="PUT",
                                     headers={"Content-Type": "text/plain"})
        urllib.request.urlopen(req).read()
        status, rot = http("POST", base + "/admin/rotate")
        status, rw = http("POST", base + "/admin/rewrap")
        assert rw["rewrapped"] == 1 and list(rw["records_by_kek_version"]) == [str(rot["primary"])]
        assert http("GET", base + "/records/o1")[1]["text"] == "hello"
