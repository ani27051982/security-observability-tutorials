"""Regression: what one customer account can enumerate through each path.

Author: Animesh Kumar Dubey
"""

from fastapi.testclient import TestClient
from testkit import golden

from api_bola.api import create_app
from api_bola.enumerate import enumerate_ids


def test_enumeration_report():
    client = TestClient(create_app())
    headers = {"Authorization": f"Bearer {client.post('/login', json={'user': 'alice'}).json()['token']}"}

    def get(path):
        r = client.get(path, headers=headers)
        return r.status_code, r.json()

    golden(__file__, "enumeration.json", {p: enumerate_ids(get, p, range(990, 1040), my_id=1)
                                          for p in ("/vulnerable", "/fixed")})
