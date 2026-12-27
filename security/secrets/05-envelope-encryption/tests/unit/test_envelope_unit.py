"""Unit tests for envelope encryption with a local key ring, the transit adapter (faked), and the API.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from types import SimpleNamespace

import hvac.exceptions
import pytest
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient

from secrets_envelope import app as app_mod
from secrets_envelope import envelope
from secrets_envelope.kek import KeyRetired, LocalKeyRing, TransitKek
from secrets_envelope.store import RecordStore


@pytest.fixture()
def ring():
    return LocalKeyRing()


def test_round_trip_and_a_fresh_dek_per_record(ring):
    a = envelope.encrypt(ring, b"same text", b"r1")
    b = envelope.encrypt(ring, b"same text", b"r2")
    assert envelope.decrypt(ring, a, b"r1") == b"same text"
    assert a.ciphertext != b.ciphertext and a.wrapped_dek != b.wrapped_dek  # different DEKs and nonces
    assert len(a.ciphertext) == len(b"same text") + 16 and len(a.wrapped_dek) == 12 + 32 + 16


def test_tampering_and_moving_a_ciphertext_fail(ring):
    env = envelope.encrypt(ring, b"iban DE89 ...", b"order-1")
    flipped = envelope.Envelope(env.kek_version, env.wrapped_dek, env.nonce,
                                bytes([env.ciphertext[0] ^ 1]) + env.ciphertext[1:])
    with pytest.raises(InvalidTag):
        envelope.decrypt(ring, flipped, b"order-1")
    with pytest.raises(InvalidTag):
        envelope.decrypt(ring, env, b"order-2")  # copied onto another record: AAD differs


def test_rotation_keeps_old_records_readable_and_rewrap_leaves_data_alone(ring):
    store = RecordStore(ring)
    for i in range(50):
        store.put(f"r{i}", secrets.token_bytes(10_000))
    snapshot = dict(store.rows)
    ring.rotate()
    store.put("new", b"after rotation")
    assert store.kek_versions() == {1: 50, 2: 1}
    assert len(store.get("r7")) == 10_000  # old version still unwraps
    stats = store.rewrap_all()
    assert (stats.records, stats.rewrapped) == (51, 50)
    assert stats.bytes_rewritten == 50 * 60 and stats.data_bytes_untouched == 50 * 10_016 + len(b"after rotation") + 16
    for rid, before in snapshot.items():
        old, new = envelope.Envelope.from_json(before), envelope.Envelope.from_json(store.rows[rid])
        assert hashlib.sha256(old.ciphertext).hexdigest() == hashlib.sha256(new.ciphertext).hexdigest()
        assert (old.kek_version, new.kek_version) == (1, 2)
    ring.retire_below(2)
    assert ring.versions() == [2] and len(store.get("r49")) == 10_000
    with pytest.raises(KeyRetired):
        envelope.decrypt(ring, envelope.Envelope.from_json(snapshot["r0"]), b"r0")  # old backups are shredded


def test_a_write_during_the_rewrap_is_not_lost():
    class WritesArriveDuringTheRewrap(LocalKeyRing):
        armed = False

        def unwrap(self, version, blob, aad):
            if self.armed:
                self.armed = False
                store.put("o1", b"new address")  # a request that lands between the job's read and its write
                store.put("o2", b"a new record")
            return super().unwrap(version, blob, aad)

    kek = WritesArriveDuringTheRewrap()
    store = RecordStore(kek)
    store.put("o1", b"old address")
    kek.rotate()
    kek.armed = True
    store.rewrap_all()
    assert store.get("o1") == b"new address" and store.get("o2") == b"a new record"
    assert store.kek_versions() == {2: 2}


def test_a_rotation_during_the_wrap_does_not_mislabel_the_record():
    class RotatesBetweenTwoReads(LocalKeyRing):
        armed = False

        @property
        def _primary(self):
            value = self.__dict__["primary_"]
            if self.armed:
                self.armed = False
                self.rotate()
            return value

        @_primary.setter
        def _primary(self, value):
            self.__dict__["primary_"] = value

    ring = RotatesBetweenTwoReads()
    ring.armed = True
    env = envelope.encrypt(ring, b"x", b"r")
    assert envelope.decrypt(ring, env, b"r") == b"x"  # the version stored with the DEK is the key that wrapped it


@pytest.mark.parametrize("make", [LocalKeyRing, lambda: TransitKek(FakeTransit())])
def test_the_primary_can_not_be_retired(make):
    kek = make()
    env = envelope.encrypt(kek, b"x", b"r")
    kek.rotate()
    with pytest.raises(ValueError, match="latest key version is 2"):
        kek.retire_below(3)  # one digit too many would destroy every key, the one in use included
    assert envelope.decrypt(kek, env, b"r") == b"x"


def test_two_retirements_at_once_are_not_an_error():
    class RetiredMeanwhile(dict):
        def __iter__(self):
            found = list(self.keys())
            self.pop(1, None)  # another request destroys version 1 while we look
            return iter(found)

    ring = LocalKeyRing()
    ring.rotate()
    ring._keys = RetiredMeanwhile(ring._keys)
    ring.retire_below(2)
    assert list(ring._keys.keys()) == [2]


def test_rewrap_of_a_current_record_is_a_no_op(ring):
    env = envelope.encrypt(ring, b"x", b"r")
    assert envelope.rewrap(ring, env, b"r") is env


def test_envelope_json_format(ring):
    env = envelope.encrypt(ring, b"x", b"r")
    d = json.loads(env.to_json())
    assert sorted(d) == ["ct", "dek", "kek", "nonce", "v"] and d["v"] == 1
    assert envelope.Envelope.from_json(env.to_json()) == env
    with pytest.raises(ValueError, match="unknown envelope format"):
        envelope.Envelope.from_json(json.dumps({**d, "v": 2}))


class FakeTransit:
    """The transit calls TransitKek makes, with OpenBao's ciphertext format and min_decryption_version rule."""

    def __init__(self):
        self.keys = {1: secrets.token_bytes(32)}
        self.min_decryption = 1
        self.secrets = SimpleNamespace(transit=self)

    def read_key(self, name, mount_point):
        return {"data": {"latest_version": max(self.keys)}}

    def rotate_key(self, name, mount_point):
        self.keys[max(self.keys) + 1] = secrets.token_bytes(32)

    def update_key_configuration(self, name, mount_point, min_decryption_version):
        if min_decryption_version > max(self.keys):  # OpenBao's own words
            raise hvac.exceptions.InvalidRequest(
                f"cannot set min decryption version of {min_decryption_version}, latest key version is {max(self.keys)}")
        self.min_decryption = min_decryption_version

    def encrypt_data(self, name, mount_point, plaintext, associated_data):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        v, nonce = max(self.keys), secrets.token_bytes(12)
        ct = AESGCM(self.keys[v]).encrypt(nonce, base64.b64decode(plaintext), base64.b64decode(associated_data))
        return {"data": {"ciphertext": f"vault:v{v}:" + base64.b64encode(nonce + ct).decode()}}

    def decrypt_data(self, name, mount_point, ciphertext, associated_data):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        _, v, body = ciphertext.split(":")
        v = int(v[1:])
        if v < self.min_decryption:
            raise hvac.exceptions.InvalidRequest("ciphertext or signature version is disallowed by policy (too old)")
        if body == "broken":
            raise hvac.exceptions.InvalidRequest("invalid ciphertext")
        raw = base64.b64decode(body)
        pt = AESGCM(self.keys[v]).decrypt(raw[:12], raw[12:], base64.b64decode(associated_data))
        return {"data": {"plaintext": base64.b64encode(pt).decode()}}


def test_transit_kek_adapter():
    kek = TransitKek(FakeTransit())
    store = RecordStore(kek)
    store.put("o1", b"hello")
    assert kek.primary() == 1 and kek.rotate() == 2
    assert store.rewrap_all().rewrapped == 1 and store.get("o1") == b"hello"
    old = envelope.encrypt(TransitKek(kek.client), b"x", b"o2")
    kek.rotate()
    kek.retire_below(3)
    with pytest.raises(KeyRetired):
        envelope.decrypt(kek, old, b"o2")
    with pytest.raises(hvac.exceptions.InvalidRequest):
        kek.unwrap(3, b"vault:v3:broken", b"o2")


def test_api_flow():
    client = TestClient(app_mod.create_app(LocalKeyRing()))
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.put("/records/o1", content="ship to Berlin", headers={"Content-Type": "text/plain"}).json() == \
        {"id": "o1", "kek_version": 1}
    raw = client.get("/records/o1/raw").json()["envelope"]
    assert "Berlin" not in raw and json.loads(raw)["kek"] == 1
    assert client.post("/admin/rotate").json() == {"primary": 2, "records_by_kek_version": {"1": 1}}
    rw = client.post("/admin/rewrap").json()
    assert rw["rewrapped"] == 1 and rw["records_by_kek_version"] == {"2": 1}
    assert client.post("/admin/retire-below/2").json() == {"retired_below": 2}
    assert client.get("/records/o1").json() == {"id": "o1", "text": "ship to Berlin"}
    assert client.get("/records/missing").status_code == 404
    assert client.get("/records/missing/raw").status_code == 404
    typo = client.post("/admin/retire-below/22")
    assert typo.status_code == 400 and "latest key version is 2" in typo.json()["detail"]
    assert client.get("/records/o1").status_code == 200


def test_api_reports_a_record_under_a_retired_key():
    client = TestClient(app_mod.create_app(LocalKeyRing()))
    client.put("/records/o1", content="x", headers={"Content-Type": "text/plain"})
    client.post("/admin/rotate")
    client.post("/admin/retire-below/2")  # retired without re-wrapping first
    r = client.get("/records/o1")
    assert r.status_code == 410 and "retired" in r.json()["detail"]


def test_default_kek_choice(monkeypatch):
    monkeypatch.delenv("ORDERS_BAO_ADDR", raising=False)
    assert isinstance(app_mod.default_kek(), LocalKeyRing)
    monkeypatch.setenv("ORDERS_BAO_ADDR", "http://127.0.0.1:1")
    monkeypatch.setenv("ORDERS_BAO_TOKEN", "t")
    assert isinstance(app_mod.default_kek(), TransitKek)
