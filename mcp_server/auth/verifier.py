"""HrTokenVerifier: layers L0 + L1 for the MCP server (Gate G5, revision R5-1).

FastMCP's built-in JWTVerifier accepts tokens without `exp`, multi-audience
tokens and ignores `typ`/`sub`/`jti` (see docs/security/g5-verification.md). This
verifier instead applies the SAME strict validation as the API
(core.security.TokenValidator) with keys from the AS JWKS, then loads the
principal from the database (user active, token_version, client active, DB
permissions intersected with token scopes).

It runs at the HTTP layer for EVERY request (FastMCP's bearer middleware), so a
revoked or disabled identity gets a standard 401 `invalid_token`, which makes
MCP clients re-authenticate. The verified Principal travels on HrAccessToken, so
nothing downstream re-derives identity from request data.
"""

from __future__ import annotations

import logging

from fastmcp.server.auth import AccessToken, TokenVerifier
from pydantic import ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from core.security import TokenError, TokenValidator, peek_kid
from domain.errors import InvalidToken
from domain.principal import Principal
from domain.services.principal_loader import PrincipalLoader
from mcp_server.auth.jwks import JwksCache, JwksUnavailable

logger = logging.getLogger("hr.mcp.auth")


class HrAccessToken(AccessToken):
    """FastMCP AccessToken carrying the database-verified principal."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    principal: Principal = Field(exclude=True, repr=False)


class HrTokenVerifier(TokenVerifier):
    def __init__(
        self,
        *,
        jwks: JwksCache,
        issuer: str,
        audience: str,
        leeway_s: int,
        session_factory: async_sessionmaker[AsyncSession],
        loader: PrincipalLoader,
        base_url: str,
    ) -> None:
        super().__init__(base_url=base_url)
        self._jwks = jwks
        self._issuer = issuer
        self._audience = audience
        self._leeway = leeway_s
        self._session_factory = session_factory
        self._loader = loader

    async def verify_token(self, token: str) -> AccessToken | None:
        kid = peek_kid(token)
        if kid is None:
            return self._reject("missing_kid")
        try:
            keys = await self._jwks.keys_for(kid)
        except JwksUnavailable:
            return self._reject("jwks_unavailable")

        validator = TokenValidator(lambda: keys, issuer=self._issuer, leeway_s=self._leeway)
        try:
            claims = validator.decode(token, audience=self._audience)
        except TokenError as exc:
            return self._reject(exc.reason)
        # MCP tokens are always delegated grants: client and scope are mandatory.
        if claims.client_id is None or claims.scopes is None:
            return self._reject("missing_client_or_scope")

        try:
            async with self._session_factory() as session, session.begin():
                principal = await self._loader.load(
                    session,
                    user_id=claims.subject,
                    org_id=claims.org_id,
                    token_version=claims.token_version,
                    token_scopes=claims.scopes,
                    client_id=claims.client_id,
                )
        except InvalidToken as exc:
            return self._reject(exc.reason or "principal_rejected")

        return HrAccessToken(
            token=token,
            client_id=claims.client_id,
            scopes=sorted(claims.scopes),
            expires_at=int(claims.expires_at.timestamp()),
            subject=str(claims.subject),
            resource=self._audience,
            claims=dict(claims.raw),
            principal=principal,
        )

    @staticmethod
    def _reject(reason: str) -> None:
        # Reason is logged for operators, never returned to the client.
        logger.info("MCP bearer token rejected: %s", reason)
