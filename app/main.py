"""FastAPI application factory (Authorization Server + admin API).

Run:  uv run uvicorn app.main:create_app --factory --port 8000
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.audit import ApiAuditMiddleware
from app.api.errors import install_exception_handlers
from app.api.middleware import RequestIdMiddleware
from app.api.routes import admin_audit, admin_rbac, admin_users, auth, oauth, public
from app.services import AppServices
from core.asgi import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from core.config import Settings, get_settings
from core.logging import configure_logging
from core.security import Clock, utc_now
from domain import audit
from domain.policies.catalog import verify_catalog
from domain.policies.registry import POLICY

API_PREFIX = "/api/v1"


def create_app(settings: Settings | None = None, *, clock: Clock = utc_now) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings)
    audit.install()
    # Built eagerly so a missing/invalid signing key fails at startup, not on first login.
    services = AppServices.build(settings, clock=clock)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            # Refuse to serve with an incomplete policy set or a drifted catalogue.
            POLICY.assert_complete()
            async with services.session_factory() as session:
                await verify_catalog(session)
            yield
        finally:
            await services.engine.dispose()

    app = FastAPI(
        title="Secure HR API",
        version="0.5.0",
        lifespan=lifespan,
        # Interactive docs only in dev: no schema disclosure elsewhere.
        openapi_url="/openapi.json" if settings.is_dev else None,
        docs_url="/docs" if settings.is_dev else None,
        redoc_url=None,
    )
    app.state.services = services

    install_exception_handlers(app)
    if settings.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
            allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        )
    # Added inner -> outer. Outermost first: request id, audit (sees every
    # outcome, including 413), headers (also on 413), body cap.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.api_max_body_bytes)
    app.add_middleware(SecurityHeadersMiddleware, hsts=settings.oauth_issuer.startswith("https://"))
    app.add_middleware(ApiAuditMiddleware, writer=services.audit)
    app.add_middleware(RequestIdMiddleware)

    app.include_router(public.router)
    app.include_router(oauth.router)
    app.include_router(auth.router, prefix=API_PREFIX)
    app.include_router(admin_users.router, prefix=API_PREFIX)
    app.include_router(admin_rbac.router, prefix=API_PREFIX)
    app.include_router(admin_audit.router, prefix=API_PREFIX)
    return app
