"""JWKS cache for the MCP resource server (public keys only; ADR-02).

* The URL comes from configuration only. Token headers (`jku`, `x5u`) are never
  followed (they are rejected by the validator anyway).
* Keys are cached for ``ttl_s``. An unknown `kid` triggers at most one refetch per
  ``min_refresh_interval_s``, so attackers spraying random `kid`s cannot turn the
  MCP server into a DoS amplifier against the authorization server.
* On a failed refresh the last good keys stay usable for ``max_stale_s``. After
  that, or if no keys were ever loaded, verification fails closed.
* Only P-256 signing keys whose `kid` equals their RFC 7638 thumbprint are kept.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric import ec

from core.security import public_keys_from_jwks

logger = logging.getLogger("hr.mcp.jwks")

_MAX_JWKS_BYTES = 64 * 1024

Fetcher = Callable[[], Awaitable[Mapping[str, Any]]]
Keys = Mapping[str, ec.EllipticCurvePublicKey]


class JwksUnavailable(Exception):
    """No usable verification keys (fail closed)."""


def http_fetcher(url: str, *, timeout_s: float = 5.0) -> Fetcher:
    async def fetch() -> Mapping[str, Any]:
        async with httpx.AsyncClient(timeout=timeout_s, follow_redirects=False) as client:
            response = await client.get(url, headers={"Accept": "application/json"})
        if response.status_code != 200:
            raise JwksUnavailable(f"JWKS endpoint returned {response.status_code}")
        if len(response.content) > _MAX_JWKS_BYTES:
            raise JwksUnavailable("JWKS document too large")
        document = response.json()
        if not isinstance(document, dict):
            raise JwksUnavailable("JWKS document is not an object")
        return document

    return fetch


class JwksCache:
    def __init__(
        self,
        fetch: Fetcher,
        *,
        ttl_s: float,
        min_refresh_interval_s: float,
        max_stale_s: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl_s
        self._min_interval = min_refresh_interval_s
        self._max_stale = max_stale_s
        self._clock = clock
        self._keys: dict[str, ec.EllipticCurvePublicKey] = {}
        self._fetched_at: float | None = None
        self._last_attempt: float | None = None
        self._lock = asyncio.Lock()
        self.fetch_count = 0

    async def keys_for(self, kid: str) -> Keys:
        now = self._clock()
        expired = self._fetched_at is None or now - self._fetched_at >= self._ttl
        unknown = kid not in self._keys
        if expired or (unknown and self._may_refetch(now)):
            await self._refresh()
        now = self._clock()
        if self._fetched_at is None or now - self._fetched_at >= self._ttl + self._max_stale:
            raise JwksUnavailable("no fresh verification keys")
        return self._keys

    def _may_refetch(self, now: float) -> bool:
        return self._last_attempt is None or now - self._last_attempt >= self._min_interval

    async def _refresh(self) -> None:
        async with self._lock:
            now = self._clock()
            # Another task refreshed while we waited for the lock.
            if self._last_attempt is not None and now - self._last_attempt < min(
                self._min_interval, self._ttl
            ):
                return
            self._last_attempt = now
            self.fetch_count += 1
            try:
                document = await self._fetch()
            except Exception as exc:  # any fetch failure: keep old keys, fail closed later
                # Deliberately broad: a refresh failure must never escape into token
                # verification (that would be a 500, not a fail-closed 401).
                logger.warning("JWKS refresh failed: %s", type(exc).__name__)
                return
            keys = public_keys_from_jwks(document)
            if not keys:
                logger.warning("JWKS refresh returned no usable ES256 keys")
                return
            self._keys = keys
            self._fetched_at = self._clock()
