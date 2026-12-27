"""A token bucket: ``capacity`` tokens, refilled at ``rate`` per second, one token per request.

Author: Animesh Kumar Dubey

The bucket allows a burst of ``capacity`` and then a sustained ``rate``. When it is empty the
answer carries the exact wait: ``retry_after = ceil((cost - tokens) / rate)`` seconds, which the
API returns as ``Retry-After`` with status 429. The state per key is two numbers (tokens and the
last refill time). A bucket that has had time to fill up again is the same as no bucket, so it is
dropped: memory grows with the keys of the last few minutes, not with every name ever tried.
"""

from __future__ import annotations

import math
import threading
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
        self.lock = threading.Lock()  # two parallel requests must not both take the last token
        self.next_sweep = clock() + capacity / rate

    def _sweep(self, now: float) -> None:
        """Once per fill time, drop every bucket that is full again."""
        if now >= self.next_sweep:
            self.state = {k: (tokens, last) for k, (tokens, last) in self.state.items()
                          if tokens + (now - last) * self.rate < self.capacity}
            self.next_sweep = now + self.capacity / self.rate

    def take(self, key: str, cost: int = 1) -> Decision:
        with self.lock:
            now = self.clock()
            self._sweep(now)
            return self._take(key, cost, now)

    def _take(self, key: str, cost: int, now: float) -> Decision:
        tokens, last = self.state.get(key, (float(self.capacity), now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens >= cost:
            tokens -= cost
            self.state[key] = (tokens, now)
            return Decision(True, int(tokens), 0, self.capacity)
        self.state[key] = (tokens, now)
        return Decision(False, int(tokens), wait_seconds(cost - tokens, self.rate), self.capacity)


# The same algorithm as one atomic Redis script, so every replica draws from one bucket per key.
# The time comes from Redis too: with each replica's own clock, a few seconds of skew between two
# replicas would count as refill time on every switch from one to the other.
REDIS_SCRIPT = """
local capacity = tonumber(ARGV[1])
local rate = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local time = redis.call('TIME')
local now = tonumber(time[1]) + tonumber(time[2]) / 1000000
local state = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(state[1]) or capacity
local ts = tonumber(state[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now - ts) * rate)
local allowed = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', string.format('%.6f', now))
redis.call('EXPIRE', KEYS[1], math.ceil(capacity / rate) + 1)
return {allowed, tostring(tokens)}
"""


class RedisTokenBucket:
    def __init__(self, client, capacity: int, rate: float, prefix: str = "rl:") -> None:
        self.client, self.capacity, self.rate, self.prefix = client, capacity, rate, prefix
        self.script = client.register_script(REDIS_SCRIPT)

    def take(self, key: str, cost: int = 1) -> Decision:
        allowed, tokens = self.script(keys=[self.prefix + key], args=[self.capacity, self.rate, cost])
        tokens = float(tokens)
        if int(allowed):
            return Decision(True, int(tokens), 0, self.capacity)
        return Decision(False, int(tokens), wait_seconds(cost - tokens, self.rate), self.capacity)
