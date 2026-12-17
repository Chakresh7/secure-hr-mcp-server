"""Refresh-token persistence. Rows are addressed by hash, id, family or user only;
raw token values never reach this layer.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import OAuthAuthorizationCode, OAuthClient, RefreshToken


async def insert_refresh_token(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    family_id: uuid.UUID,
    token_hash: bytes,
    audience: str,
    expires_at: datetime,
    client_id: str | None = None,
    scope: str | None = None,
) -> uuid.UUID:
    return (
        await session.execute(
            insert(RefreshToken)
            .values(
                user_id=user_id,
                org_id=org_id,
                family_id=family_id,
                token_hash=token_hash,
                audience=audience,
                expires_at=expires_at,
                client_id=client_id,
                scope=scope,
            )
            .returning(RefreshToken.id)
        )
    ).scalar_one()


async def get_by_hash_for_update(session: AsyncSession, token_hash: bytes) -> RefreshToken | None:
    """Row-locks the token so concurrent rotations of the same token serialize."""
    return (
        await session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash).with_for_update()
        )
    ).scalar_one_or_none()


async def get_by_hash(session: AsyncSession, token_hash: bytes) -> RefreshToken | None:
    return (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    ).scalar_one_or_none()


async def mark_used(session: AsyncSession, token_id: uuid.UUID, now: datetime) -> None:
    await session.execute(
        update(RefreshToken).where(RefreshToken.id == token_id).values(used_at=now)
    )


async def revoke_family(session: AsyncSession, family_id: uuid.UUID, now: datetime) -> int:
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return int(result.rowcount)  # type: ignore[attr-defined]


async def revoke_all_for_user(session: AsyncSession, user_id: uuid.UUID, now: datetime) -> int:
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return int(result.rowcount)  # type: ignore[attr-defined]


# --- OAuth clients and authorization codes -----------------------------------------


async def get_client(session: AsyncSession, client_id: str) -> OAuthClient | None:
    return (
        await session.execute(select(OAuthClient).where(OAuthClient.client_id == client_id))
    ).scalar_one_or_none()


async def insert_authorization_code(
    session: AsyncSession,
    *,
    code_hash: bytes,
    client_id: str,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    redirect_uri: str,
    code_challenge: str,
    scope: str,
    resource: str,
    expires_at: datetime,
) -> None:
    await session.execute(
        insert(OAuthAuthorizationCode).values(
            code_hash=code_hash,
            client_id=client_id,
            user_id=user_id,
            org_id=org_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method="S256",
            scope=scope,
            resource=resource,
            expires_at=expires_at,
        )
    )


async def get_code_for_update(
    session: AsyncSession, code_hash: bytes
) -> OAuthAuthorizationCode | None:
    return (
        await session.execute(
            select(OAuthAuthorizationCode)
            .where(OAuthAuthorizationCode.code_hash == code_hash)
            .with_for_update()
        )
    ).scalar_one_or_none()


async def mark_code_used(session: AsyncSession, code_hash: bytes, now: datetime) -> None:
    await session.execute(
        update(OAuthAuthorizationCode)
        .where(OAuthAuthorizationCode.code_hash == code_hash)
        .values(used_at=now)
    )
