"""A token bucket: ``capacity`` tokens, refilled at ``rate`` per second, one token per request.

Author: Animesh Kumar Dubey

The bucket allows a burst of ``capacity`` and then a sustained ``rate``. When it is empty the
answer carries the exact wait: ``retry_after = ceil((cost - tokens) / rate)`` seconds, which the
API returns as ``Retry-After`` with status 429. The state per key is two numbers (tokens and the
last refill time), so memory grows with active keys, not with requests.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Callable, Protocol


@dataclass(frozen=True)
class Decision:
    allowed: bool
    remaining: int
    retry_after: int      # whole seconds until a request would be allowed (0 when allowed)
    limit: int


def wait_seconds(missing: float, rate: float) -> int:
    """Whole seconds until ``missing`` tokens have refilled (the epsilon absorbs float noise)."""
    return max(1, math.ceil(missing / rate - 1e-9))


class Limiter(Protocol):
    def take(self, key: str, cost: int = 1) -> Decision: ...


class TokenBucket:
    def __init__(self, capacity: int, rate: float, clock: Callable[[], float] = time.monotonic) -> None:
        if capacity < 1 or rate <= 0:
            raise ValueError("capacity must be >= 1 and rate > 0")
        self.capacity, self.rate, self.clock = capacity, rate, clock
        self.state: dict[str, tuple[float, float]] = {}

    def take(self, key: str, cost: int = 1) -> Decision:
        now = self.clock()
        tokens, last = self.state.get(key, (float(self.capacity), now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens >= cost:
            tokens -= cost
            self.state[key] = (tokens, now)
            return Decision(True, int(tokens), 0, self.capacity)
        self.state[key] = (tokens, now)
        return Decision(False, int(tokens), wait_seconds(cost - tokens, self.rate), self.capacity)


# The same algorithm as one atomic Redis script, so every replica draws from one bucket per key.
REDIS_SCRIPT = """
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local state = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(state[1]) or capacity
local ts = tonumber(state[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now - ts) * rate)
local allowed = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('EXPIRE', KEYS[1], math.ceil(capacity / rate) + 1)
return {allowed, tostring(tokens)}
"""


class RedisTokenBucket:
    def __init__(self, client, capacity: int, rate: float, clock: Callable[[], float] = time.time,
                 prefix: str = "rl:") -> None:
        self.client, self.capacity, self.rate, self.clock, self.prefix = client, capacity, rate, clock, prefix
        self.script = client.register_script(REDIS_SCRIPT)

    def take(self, key: str, cost: int = 1) -> Decision:
        allowed, tokens = self.script(keys=[self.prefix + key], args=[self.capacity, self.rate, self.clock(), cost])
        tokens = float(tokens)
        if int(allowed):
            return Decision(True, int(tokens), 0, self.capacity)
        return Decision(False, int(tokens), wait_seconds(cost - tokens, self.rate), self.capacity)
