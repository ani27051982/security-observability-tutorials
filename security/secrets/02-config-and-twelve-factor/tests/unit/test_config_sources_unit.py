"""Unit tests for the secret sources, the settings loader and the refusal to start.

Author: Animesh Kumar Dubey
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from pydantic import BaseModel, Field, SecretStr, ValidationError

from secrets_config12f import __main__ as cli
from secrets_config12f import app as app_mod
from secrets_config12f.settings import MissingSecrets, Settings, load_settings, secret_values
from secrets_config12f.sources import EnvSource, FileSource, InsecureSecretFile, StoreSource


def write_secret(path, value, mode=0o400):
    path.write_text(value + "\n")
    path.chmod(mode)
    return path


def test_env_source_reads_prefixed_variables(fake):
    src = EnvSource({"ORDERS_DB_PASSWORD": fake["db_password"], "ORDERS_PAYMENTS_API_KEY": ""})
    assert src.get("db_password") == fake["db_password"]
    assert src.get("payments_api_key") is None  # empty counts as missing
    assert src.describe("db_password") == "env ORDERS_DB_PASSWORD"


def test_file_source_pointer_and_folder(tmp_path, fake):
    pointed = write_secret(tmp_path / "pw", fake["db_password"])
    folder = tmp_path / "run-secrets"
    folder.mkdir()
    write_secret(folder / "payments_api_key", fake["payments_api_key"])
    src = FileSource(folder, {"ORDERS_DB_PASSWORD_FILE": str(pointed)})
    assert src.get("db_password") == fake["db_password"]  # trailing newline stripped
    assert src.get("payments_api_key") == fake["payments_api_key"]
    assert src.get("other") is None
    assert FileSource(None, {}).get("db_password") is None
    assert src.describe("x") == f"file $ORDERS_X_FILE or file {folder / 'x'}"
    assert FileSource(None, {}).describe("x") == "file $ORDERS_X_FILE"
    write_secret(tmp_path / "empty", "")
    assert FileSource(None, {"ORDERS_E_FILE": str(tmp_path / "empty")}).get("e") is None


def test_file_source_refuses_a_world_readable_secret(tmp_path, fake):
    p = write_secret(tmp_path / "pw", fake["db_password"], mode=0o644)
    with pytest.raises(InsecureSecretFile, match="0o644"):
        FileSource(None, {"ORDERS_DB_PASSWORD_FILE": str(p)}).get("db_password")


def test_store_source_reads_once(fake):
    calls = []

    def reader(path):
        calls.append(path)
        return {"db_password": fake["db_password"]}

    src = StoreSource(reader, "orders")
    assert src.get("db_password") == fake["db_password"]
    assert src.get("payments_api_key") is None
    assert calls == ["orders"] and src.describe("x") == "store orders#x"


def test_files_win_over_environment(tmp_path, fake):
    folder = tmp_path / "s"
    folder.mkdir()
    write_secret(folder / "db_password", fake["db_password"])
    env = {"ORDERS_DB_PASSWORD": "from-env-" + fake["db_password"], "ORDERS_PAYMENTS_API_KEY": fake["payments_api_key"],
           "ORDERS_DB_HOST": "db.internal", "ORDERS_LOG_LEVEL": "DEBUG"}
    s = load_settings([FileSource(folder, env), EnvSource(env)], env)
    assert s.db_password.get_secret_value() == fake["db_password"]
    assert (s.db_host, s.db_user, s.log_level) == ("db.internal", "orders", "DEBUG")
    assert secret_values(s) == [fake["db_password"], fake["payments_api_key"]]
    assert fake["db_password"] not in repr(s) and fake["db_password"] not in s.model_dump_json()


def test_missing_secrets_are_all_named_and_no_value_is_shown(tmp_path, fake):
    env = {"ORDERS_DB_PASSWORD": fake["db_password"]}
    with pytest.raises(MissingSecrets) as e:
        load_settings([FileSource(tmp_path, env), EnvSource(env)], env)
    text = str(e.value)
    assert "payments_api_key: looked in file $ORDERS_PAYMENTS_API_KEY_FILE or file" in text
    assert "env ORDERS_PAYMENTS_API_KEY" in text and fake["db_password"] not in text
    assert list(e.value.missing) == ["payments_api_key"]


def test_validation_errors_do_not_echo_the_secret(fake):
    short = fake["payments_api_key"][:10]
    env = {"ORDERS_DB_PASSWORD": fake["db_password"], "ORDERS_PAYMENTS_API_KEY": short}
    with pytest.raises(ValidationError) as e:
        load_settings([EnvSource(env)], env)
    assert "at least 16" in str(e.value) and short not in str(e.value)

    class Naive(BaseModel):  # pydantic's default, without hide_input_in_errors
        key: SecretStr = Field(min_length=16)

    with pytest.raises(ValidationError) as leaked:
        Naive(key=short)
    assert f"input_value='{short}'" in str(leaked.value)


def test_environment_leaks_to_children_and_proc_files_do_not(tmp_path, fake):
    env = {**os.environ, "ORDERS_DB_PASSWORD": fake["db_password"]}
    child = subprocess.run([sys.executable, "-c", "import os;print(os.environ.get('ORDERS_DB_PASSWORD'))"],
                           env=env, capture_output=True, text=True).stdout.strip()
    assert child == fake["db_password"]  # every subprocess, every shell-out, every crash reporter
    environ = subprocess.run(["sh", "-c", "cat /proc/$$/environ | tr '\\0' '\\n'"], env=env,
                             capture_output=True, text=True).stdout
    assert f"ORDERS_DB_PASSWORD={fake['db_password']}" in environ
    p = write_secret(tmp_path / "pw", fake["db_password"])
    env2 = {**os.environ, "ORDERS_DB_PASSWORD_FILE": str(p)}
    child2 = subprocess.run([sys.executable, "-c", "import os;print(os.environ.get('ORDERS_DB_PASSWORD_FILE'))"],
                            env=env2, capture_output=True, text=True).stdout.strip()
    assert child2 == str(p) and fake["db_password"] not in child2  # only the path travels


def test_default_sources_order(monkeypatch, tmp_path):
    env = {"ORDERS_SECRETS_DIR": str(tmp_path), "ORDERS_BAO_ADDR": "http://127.0.0.1:1", "ORDERS_BAO_TOKEN": "t"}
    kinds = [type(s).__name__ for s in app_mod.default_sources(env)]
    assert kinds == ["FileSource", "StoreSource", "EnvSource"]
    assert [type(s).__name__ for s in app_mod.default_sources({})] == ["FileSource", "EnvSource"]


def test_cli_reports_where_each_secret_came_from(monkeypatch, capsys, tmp_path, fake):
    write_secret(tmp_path / "db_password", fake["db_password"])
    monkeypatch.setenv("ORDERS_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("ORDERS_PAYMENTS_API_KEY", fake["payments_api_key"])
    monkeypatch.delenv("ORDERS_BAO_ADDR", raising=False)
    assert cli.main() == 0
    out = capsys.readouterr().out
    assert out == f"db_password: file $ORDERS_DB_PASSWORD_FILE or file {tmp_path / 'db_password'}\n" \
                  "payments_api_key: env ORDERS_PAYMENTS_API_KEY\n"
    monkeypatch.delenv("ORDERS_PAYMENTS_API_KEY")
    assert cli.main() == 78
    assert "payments_api_key" in capsys.readouterr().err


def test_settings_type_is_strict():
    with pytest.raises(ValidationError):
        Settings(db_password="x" * 20, payments_api_key="y" * 20, unexpected="z")
