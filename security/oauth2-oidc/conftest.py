"""Fixtures shared by the OAuth2 and OIDC lessons: one Keycloak for the whole test session.

Author: Animesh Kumar Dubey

``_lib/`` goes on ``sys.path`` (``oauth_testkit``). The ``keycloak`` fixture starts
keycloak/keycloak:26.8.3 once per session with the shared realm in ``_realm/`` imported, so
running all eight lessons' integration tests pays the ~30 s start-up once.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "_lib"))

from oauth_testkit import keycloak as _keycloak  # noqa: E402


@pytest.fixture(scope="session")
def keycloak():
    with _keycloak() as kc:
        yield kc
