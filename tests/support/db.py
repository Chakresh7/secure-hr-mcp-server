"""PostgreSQL test infrastructure: bootstrap roles, create databases, run Alembic.

Uses the same docker/postgres/roles.sql as docker compose, so tests exercise the
real role model (owner vs runtime vs auth-definer), not a superuser shortcut.
"""

from __future__ import annotations

import re
import secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import asyncpg
from alembic import command
from alembic.config import Config
from sqlalchemy.engine import URL

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ROLES_SQL = PROJECT_ROOT / "docker" / "postgres" / "roles.sql"
ALEMBIC_INI = PROJECT_ROOT / "alembic.ini"

_SAFE_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


def _literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _ident(value: str) -> str:
    if not _SAFE_IDENT.match(value):
        raise ValueError(f"unsafe identifier: {value!r}")
    return f'"{value}"'


def render_roles_sql(*, owner_password: str, app_password: str, dbname: str) -> str:
    """Substitute psql variables (:'var' literals, :"var" identifiers)."""
    sql = ROLES_SQL.read_text(encoding="utf-8")
    sql = sql.replace(":'owner_password'", _literal(owner_password))
    sql = sql.replace(":'app_password'", _literal(app_password))
    return sql.replace(':"dbname"', _ident(dbname))


@dataclass(frozen=True)
class PgServer:
    host: str
    port: int
    superuser: str
    superuser_password: str
    owner_password: str
    app_password: str

    def url(self, *, user: str, password: str, database: str) -> URL:
        return URL.create(
            "postgresql+asyncpg",
            username=user,
            password=password,
            host=self.host,
            port=self.port,
            database=database,
        )

    def superuser_url(self, database: str) -> URL:
        return self.url(user=self.superuser, password=self.superuser_password, database=database)

    def owner_url(self, database: str) -> URL:
        return self.url(user="hr_owner", password=self.owner_password, database=database)

    def app_url(self, database: str) -> URL:
        return self.url(user="hr_app", password=self.app_password, database=database)

    async def raw_connect(self, database: str) -> asyncpg.Connection:
        return await asyncpg.connect(
            host=self.host,
            port=self.port,
            user=self.superuser,
            password=self.superuser_password,
            database=database,
        )


def new_server(host: str, port: int, superuser: str, superuser_password: str) -> PgServer:
    return PgServer(
        host=host,
        port=port,
        superuser=superuser,
        superuser_password=superuser_password,
        owner_password=secrets.token_hex(16),
        app_password=secrets.token_hex(16),
    )


async def bootstrap_roles(server: PgServer, dbname: str) -> None:
    conn = await server.raw_connect(dbname)
    try:
        await conn.execute(
            render_roles_sql(
                owner_password=server.owner_password,
                app_password=server.app_password,
                dbname=dbname,
            )
        )
    finally:
        await conn.close()


async def create_database(server: PgServer, name: str) -> None:
    """Create an extra database with the same ownership/connect rules as the main one."""
    conn = await server.raw_connect("postgres")
    try:
        await conn.execute(f"CREATE DATABASE {_ident(name)} OWNER hr_owner")
        await conn.execute(f"REVOKE ALL ON DATABASE {_ident(name)} FROM PUBLIC")
        await conn.execute(f"GRANT CONNECT ON DATABASE {_ident(name)} TO hr_app")
    finally:
        await conn.close()


def alembic_config(database_url: URL) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["database_url"] = database_url.render_as_string(hide_password=False)
    cfg.attributes["configure_logger"] = False
    return cfg


def run_alembic(database_url: URL, action: str, *args: Any, **kwargs: Any) -> None:
    """Run an Alembic command in a dedicated thread.

    migrations/env.py uses asyncio.run(), which must not share a thread with the
    pytest-asyncio event loop. Exceptions are re-raised in the caller.
    """
    cfg = alembic_config(database_url)
    func = getattr(command, action)
    errors: list[BaseException] = []

    def _target() -> None:
        try:
            func(cfg, *args, **kwargs)
        except BaseException as exc:  # re-raised below
            errors.append(exc)

    thread = threading.Thread(target=_target, name=f"alembic-{action}")
    thread.start()
    thread.join()
    if errors:
        raise errors[0]
