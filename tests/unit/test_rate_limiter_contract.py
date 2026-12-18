"""Risk register R-03: backend-agnostic contract for the RateLimiter interface.

Every backend (today InMemoryRateLimiter; FR-SCALE-1 adds a distributed one) must
pass these tests unchanged: add its factory to BACKENDS.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from core.rate_limit import InMemoryRateLimiter, RateLimiter

pytestmark = pytest.mark.security


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


Factory = Callable[[FakeClock], RateLimiter]
BACKENDS: dict[str, Factory] = {
    "memory": lambda clock: InMemoryRateLimiter(clock=clock),
}


@pytest.fixture(params=sorted(BACKENDS))
def make(request: pytest.FixtureRequest) -> tuple[RateLimiter, FakeClock]:
    clock = FakeClock()
    return BACKENDS[request.param](clock), clock


async def test_allows_up_to_the_limit_then_denies_with_retry_after(
    make: tuple[RateLimiter, FakeClock],
) -> None:
    limiter, _ = make
    for _ in range(5):
        assert (await limiter.hit("k", limit=5, window_s=60)).allowed
    denied = await limiter.hit("k", limit=5, window_s=60)
    assert not denied.allowed
    assert 1 <= denied.retry_after_s <= 60


async def test_keys_are_independent(make: tuple[RateLimiter, FakeClock]) -> None:
    limiter, _ = make
    for _ in range(3):
        await limiter.hit("user-a", limit=3, window_s=60)
    assert not (await limiter.hit("user-a", limit=3, window_s=60)).allowed
    assert (await limiter.hit("user-b", limit=3, window_s=60)).allowed


async def test_window_expiry_restores_capacity(make: tuple[RateLimiter, FakeClock]) -> None:
    limiter, clock = make
    for _ in range(2):
        await limiter.hit("k", limit=2, window_s=60)
    assert not (await limiter.hit("k", limit=2, window_s=60)).allowed
    clock.now += 61
    assert (await limiter.hit("k", limit=2, window_s=60)).allowed


async def test_denied_attempts_do_not_extend_the_window(
    make: tuple[RateLimiter, FakeClock],
) -> None:
    limiter, clock = make
    await limiter.hit("k", limit=1, window_s=60)
    for _ in range(10):
        clock.now += 5
        assert not (await limiter.hit("k", limit=1, window_s=60)).allowed
    clock.now += 11  # 61 s after the only counted attempt
    assert (await limiter.hit("k", limit=1, window_s=60)).allowed
