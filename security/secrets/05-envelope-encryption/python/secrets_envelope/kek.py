"""Key-encryption keys (KEKs): a local versioned key ring, and OpenBao's transit engine.

Author: Animesh Kumar Dubey

A KEK only ever encrypts data keys (32 bytes), never data. Both implementations answer the same
three calls: ``wrap(dek, aad) -> (version, blob)``, ``unwrap(version, blob, aad) -> dek`` and
``rotate()``. Old versions stay usable for unwrapping until they are retired, which is what lets
you rotate the KEK without touching a single byte of data.
"""

from __future__ import annotations

import base64
import os
import threading
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KeyRetired(Exception):
    pass


class Kek(Protocol):
    def primary(self) -> int: ...

    def wrap(self, dek: bytes, aad: bytes) -> tuple[int, bytes]: ...

    def unwrap(self, version: int, blob: bytes, aad: bytes) -> bytes: ...

    def rotate(self) -> int: ...

    def retire_below(self, version: int) -> None: ...


class LocalKeyRing:
    """AES-256-GCM KEKs in memory (in production they live in a KMS or HSM and never leave it)."""

    def __init__(self) -> None:
        self._keys: dict[int, bytes] = {}
        self._primary = 0
        self._lock = threading.Lock()
        self.rotate()

    def primary(self) -> int:
        return self._primary

    def versions(self) -> list[int]:
        return sorted(self._keys)

    def rotate(self) -> int:
        with self._lock:
            version = self._primary + 1
            self._keys[version] = AESGCM.generate_key(bit_length=256)
            self._primary = version  # last: whoever reads the new version finds its key
            return version

    def retire_below(self, version: int) -> None:
        if version > self._primary:
            raise ValueError(f"cannot retire below {version}, latest key version is {self._primary}")
        for v in [v for v in list(self._keys) if v < version]:  # a copy: a rotation may add a key meanwhile
            self._keys.pop(v, None)  # destroyed: everything still wrapped by it is unreadable (crypto-shredding)

    def wrap(self, dek: bytes, aad: bytes) -> tuple[int, bytes]:
        version = self._primary  # read once: a rotation in between must not change the label
        nonce = os.urandom(12)
        return version, nonce + AESGCM(self._keys[version]).encrypt(nonce, dek, aad)

    def unwrap(self, version: int, blob: bytes, aad: bytes) -> bytes:
        if version not in self._keys:
            raise KeyRetired(f"KEK version {version} is retired")
        return AESGCM(self._keys[version]).decrypt(blob[:12], blob[12:], aad)


class TransitKek:
    """OpenBao's transit engine as the KEK: the key never leaves OpenBao, we send it 32-byte DEKs."""

    def __init__(self, client, name: str = "orders-kek", mount: str = "transit"):
        self.client, self.name, self.mount = client, name, mount

    def _key(self) -> dict:
        return self.client.secrets.transit.read_key(name=self.name, mount_point=self.mount)["data"]

    def primary(self) -> int:
        return int(self._key()["latest_version"])

    def rotate(self) -> int:
        self.client.secrets.transit.rotate_key(name=self.name, mount_point=self.mount)
        return self.primary()

    def retire_below(self, version: int) -> None:
        import hvac.exceptions

        try:
            self.client.secrets.transit.update_key_configuration(name=self.name, mount_point=self.mount,
                                                                 min_decryption_version=version)
        except hvac.exceptions.InvalidRequest as e:  # a version that does not exist yet
            raise ValueError(str(e)) from e

    @staticmethod
    def _version(ciphertext: str) -> int:
        return int(ciphertext.split(":")[1].removeprefix("v"))  # "vault:v3:..." (OpenBao keeps the prefix)

    def wrap(self, dek: bytes, aad: bytes) -> tuple[int, bytes]:
        r = self.client.secrets.transit.encrypt_data(
            name=self.name, mount_point=self.mount, plaintext=base64.b64encode(dek).decode(),
            associated_data=base64.b64encode(aad).decode())
        ct = r["data"]["ciphertext"]
        return self._version(ct), ct.encode()

    def unwrap(self, version: int, blob: bytes, aad: bytes) -> bytes:
        import hvac.exceptions

        try:
            r = self.client.secrets.transit.decrypt_data(
                name=self.name, mount_point=self.mount, ciphertext=blob.decode(),
                associated_data=base64.b64encode(aad).decode())
        except hvac.exceptions.InvalidRequest as e:
            if "disallowed by policy (too old)" in str(e):  # below min_decryption_version
                raise KeyRetired(str(e)) from e
            raise
        return base64.b64decode(r["data"]["plaintext"])
