"""Where a secret comes from: an environment variable, a file, or a secret store.

Author: Animesh Kumar Dubey

Each source answers ``get(name) -> str | None`` and says where it looked (``describe(name)``), so a
missing-secret error can tell the operator exactly what to fix without printing any value.

* ``EnvSource``: ``ORDERS_DB_PASSWORD``. Simple, but every child process inherits it, it is in
  ``/proc/<pid>/environ``, in ``docker inspect`` and in many crash reporters.
* ``FileSource``: ``ORDERS_DB_PASSWORD_FILE=/run/secrets/db_password`` (the Docker and Kubernetes
  convention), or a whole folder of files named after the setting. Readable only by the process's
  user, never inherited, and a mounted Kubernetes Secret updates in place.
* ``StoreSource``: a KV secret in OpenBao/Vault, read once at start with a short-lived token.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Callable, Mapping, Protocol


class Source(Protocol):
    def get(self, name: str) -> str | None: ...

    def describe(self, name: str) -> str: ...


class EnvSource:
    def __init__(self, environ: Mapping[str, str] | None = None, prefix: str = "ORDERS_"):
        self.environ = os.environ if environ is None else environ
        self.prefix = prefix

    def key(self, name: str) -> str:
        return self.prefix + name.upper()

    def get(self, name: str) -> str | None:
        return self.environ.get(self.key(name)) or None

    def describe(self, name: str) -> str:
        return f"env {self.key(name)}"


class InsecureSecretFile(Exception):
    pass


class FileSource:
    """``<PREFIX><NAME>_FILE`` pointing at a file, else ``<folder>/<name>`` (Docker/Kubernetes secrets)."""

    def __init__(self, folder: str | Path | None = None, environ: Mapping[str, str] | None = None,
                 prefix: str = "ORDERS_"):
        self.folder = Path(folder) if folder else None
        self.environ = os.environ if environ is None else environ
        self.prefix = prefix

    def path(self, name: str) -> Path | None:
        pointer = self.environ.get(f"{self.prefix}{name.upper()}_FILE")
        if pointer:
            return Path(pointer)
        return self.folder / name if self.folder else None

    def get(self, name: str) -> str | None:
        p = self.path(name)
        if p is None or not p.is_file():
            return None
        mode = p.stat().st_mode
        if mode & (stat.S_IROTH | stat.S_IWOTH):
            raise InsecureSecretFile(f"{p} is readable or writable by other users (mode {oct(mode & 0o777)})")
        return p.read_text(encoding="utf-8").strip() or None

    def describe(self, name: str) -> str:
        where = [f"file ${self.prefix}{name.upper()}_FILE"]
        if self.folder:
            where.append(f"file {self.folder / name}")
        return " or ".join(where)


class StoreSource:
    """A KV v2 secret: ``reader(path) -> dict`` (hvac in production, a dict in the unit tests)."""

    def __init__(self, reader: Callable[[str], Mapping[str, str]], path: str):
        self.reader, self.path = reader, path
        self._data: Mapping[str, str] | None = None

    def get(self, name: str) -> str | None:
        if self._data is None:
            self._data = self.reader(self.path)
        return self._data.get(name) or None

    def describe(self, name: str) -> str:
        return f"store {self.path}#{name}"


def openbao_reader(url: str, token: str, mount: str = "secret") -> Callable[[str], Mapping[str, str]]:
    """Read a KV v2 secret from OpenBao (or Vault) with hvac."""
    import hvac

    client = hvac.Client(url=url, token=token)

    def read(path: str) -> Mapping[str, str]:
        return client.secrets.kv.v2.read_secret_version(path=path, mount_point=mount,
                                                        raise_on_deleted_version=True)["data"]["data"]

    return read
