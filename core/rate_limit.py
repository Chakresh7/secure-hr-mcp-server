"""Rate limiting behind a backend-agnostic interface (risk register R-03).

v1 ships only the in-process backend: correct for ONE process. With several
workers or replicas each keeps its own counters, so the effective limit multiplies.
Phase 9 adds the startup guard that refuses that configuration in production, and
FR-SCALE-1 tracks a distributed backend implementing the same protocol.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    retry_after_s: int = 0


class RateLimiter(Protocol):
    async def hit(self, key: str, *, limit: int, window_s: float) -> RateLimitDecision:
        """Record one attempt for ``key``; deny when it exceeds ``limit`` per window."""
        ...


class InMemoryRateLimiter:
    """Sliding-window log per key, bounded in memory.

    ``max_keys`` caps memory under key-spraying attacks: the least recently used
    keys are evicted first. Eviction can only make limiting *more lenient* for the
    evicted keys, never block legitimate users.
    """

    def __init__(
        self, *, max_keys: int = 100_000, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._max_keys = max_keys
        self._clock = clock
        self._lock = asyncio.Lock()

    async def hit(self, key: str, *, limit: int, window_s: float) -> RateLimitDecision:
        async with self._lock:
            now = self._clock()
            events = self._events.get(key)
            if events is None:
                events = deque()
                self._events[key] = events
            else:
                self._events.move_to_end(key)
            while events and events[0] <= now - window_s:
                events.popleft()
            if len(events) >= limit:
                retry = math.ceil(events[0] + window_s - now)
                return RateLimitDecision(allowed=False, retry_after_s=max(retry, 1))
            events.append(now)
            while len(self._events) > self._max_keys:
                self._events.popitem(last=False)
            return RateLimitDecision(allowed=True)
