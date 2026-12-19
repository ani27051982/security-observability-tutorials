"""Poll the token endpoint for the device authorization grant the way RFC 8628 section 3.5 says.

Author: Animesh Kumar Dubey

The rules a poller gets wrong:

* wait ``interval`` seconds (default 5) between polls, starting before the first one;
* ``authorization_pending``: the user has not approved yet; poll again after ``interval``;
* ``slow_down``: poll again, and add 5 seconds to the interval **for every later poll**;
* ``access_denied`` and ``expired_token`` end the flow; so does running past ``expires_in``.

``poll_for_token`` takes the HTTP call and the clock as arguments, so the unit tests run a full
transcript in microseconds and the integration test runs the same code against Keycloak.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .grants import device_token

# post(form) -> (status, json body)
Post = Callable[[dict], tuple[int, dict]]


class DeviceFlowError(Exception):
    def __init__(self, error: str, polls: list[dict]):
        super().__init__(error)
        self.error = error
        self.polls = polls


@dataclass
class PollResult:
    tokens: dict
    polls: list[dict] = field(default_factory=list)  # one entry per request: waited, status, error

    @property
    def waited(self) -> float:
        return sum(p["waited"] for p in self.polls)


def poll_for_token(post: Post, client_id: str, device_code: str, interval: int = 5, expires_in: int = 600,
                   sleep: Callable[[float], Any] = time.sleep,
                   clock: Callable[[], float] = time.monotonic) -> PollResult:
    """Poll until the user approves; raise ``DeviceFlowError`` when they deny or the code expires."""
    deadline = clock() + expires_in
    polls: list[dict] = []
    while True:
        if clock() + interval > deadline:
            raise DeviceFlowError("expired_token", polls)
        sleep(interval)
        status, body = post(device_token(client_id, device_code))
        error = body.get("error") if status != 200 else None
        polls.append({"waited": interval, "status": status, "error": error})
        if status == 200:
            return PollResult(body, polls)
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval += 5
            continue
        raise DeviceFlowError(error or f"http {status}", polls)
