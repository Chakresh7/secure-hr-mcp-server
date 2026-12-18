"""Application settings loaded from environment variables (pydantic-settings).

Secrets are typed as ``SecretStr`` so they never appear in reprs or logs. Validation
fails fast on unsafe configurations outside ``dev``. Error messages never include
URLs or secret values.
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL, make_url


class Environment(StrEnum):
    DEV = "dev"
    TEST = "test"
    STAGING = "staging"
    PRODUCTION = "production"


#: Role names that must never be used by the runtime application outside dev.
_FORBIDDEN_RUNTIME_USERS = frozenset({"postgres"})
_REQUIRED_DRIVER = "postgresql+asyncpg"
_MIN_DEMO_PASSWORD_LENGTH = 12
#: Risk register R-01: maximum access-token lifetimes outside dev.
MAX_API_ACCESS_TTL_S = 900
MAX_MCP_ACCESS_TTL_S = 600
#: OWASP minimum argon2id parameters enforced in staging/production.
_MIN_ARGON2_MEMORY_KIB = 19_456
_MIN_ARGON2_TIME_COST = 2
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: Environment = Environment.DEV

    # --- database -------------------------------------------------------------
    # Runtime connection: least-privilege role (hr_app), subject to RLS.
    database_url: SecretStr
    # Migration/seed connection: schema owner role (hr_owner).
    migrations_database_url: SecretStr
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=5, ge=0, le=100)
    db_pool_timeout_s: float = Field(default=10.0, gt=0, le=120)
    db_echo: bool = False

    # --- tokens (ADR-02, ADR-03) ----------------------------------------------
    #: Public issuer URL: goes into `iss` and the AS metadata.
    oauth_issuer: str = "http://127.0.0.1:8000"
    #: Audience of API access tokens.
    api_audience: str = "hr-api"
    #: Canonical MCP endpoint URL: audience of MCP access tokens (RFC 8707).
    mcp_resource_uri: str = "http://127.0.0.1:8001/mcp"
    #: ES256 private key: a PEM file path or the PEM itself (exactly one).
    jwt_private_key_file: Path | None = None
    jwt_private_key_pem: SecretStr | None = None
    #: Public keys of retired signing keys still accepted for verification.
    jwt_previous_public_key_files: list[Path] = Field(default_factory=list)
    access_token_ttl_s: int = Field(default=900, ge=60, le=86_400)
    mcp_access_token_ttl_s: int = Field(default=600, ge=60, le=86_400)
    refresh_token_ttl_s: int = Field(default=7 * 86_400, ge=300, le=90 * 86_400)
    mcp_refresh_token_ttl_s: int = Field(default=8 * 3_600, ge=300, le=30 * 86_400)
    jwt_leeway_s: int = Field(default=30, ge=0, le=60)

    # --- OAuth 2.1 authorization server / MCP resource server (Phase 5) --------
    #: JWKS URL the MCP server fetches keys from. May be an internal address (e.g.
    #: http://api:8000/...). Defaults to the issuer's public JWKS URL.
    jwks_uri: str | None = None
    jwks_cache_ttl_s: int = Field(default=300, ge=10, le=86_400)
    #: Unknown `kid` triggers at most one JWKS refetch per interval (anti kid-spray).
    jwks_min_refresh_interval_s: int = Field(default=30, ge=1, le=3_600)
    #: HMAC key for signed /oauth/authorize requests (>= 32 chars). Required outside
    #: dev/test; generated per process in dev/test when unset.
    oauth_request_key: SecretStr | None = None
    #: HMAC key for login fingerprints in audit rows (>= 32 chars). Required outside
    #: dev/test; generated per process in dev/test when unset.
    audit_hmac_key: SecretStr | None = None

    @field_validator("oauth_request_key", "audit_hmac_key", mode="before")
    @classmethod
    def _empty_key_is_unset(cls, value: object) -> object:
        return None if value in ("", None) else value

    oauth_authorize_request_ttl_s: int = Field(default=300, ge=30, le=900)
    oauth_code_ttl_s: int = Field(default=60, ge=10, le=600)
    mcp_host: str = "127.0.0.1"
    mcp_port: int = Field(default=8001, ge=1, le=65_535)

    # --- passwords --------------------------------------------------------------
    password_hash_time_cost: int = Field(default=3, ge=1, le=10)
    password_hash_memory_kib: int = Field(default=65_536, ge=8, le=1_048_576)
    password_hash_parallelism: int = Field(default=4, ge=1, le=16)

    # --- rate limiting (in-process, single instance: risk register R-03) -------
    login_rate_limit_per_user: int = Field(default=5, ge=1)
    login_rate_limit_per_ip: int = Field(default=20, ge=1)
    refresh_rate_limit_per_ip: int = Field(default=60, ge=1)
    rate_limit_window_s: int = Field(default=60, ge=1, le=3_600)
    #: MCP per-principal limits per window (Phase 9).
    mcp_rate_limit_per_principal: int = Field(default=60, ge=1)
    mcp_mutation_rate_limit_per_principal: int = Field(default=10, ge=1)
    mcp_audit_query_rate_limit_per_principal: int = Field(default=5, ge=1)
    #: Pre-auth (401/403/421) audit rows written per client IP per window: caps
    #: audit-table flooding by unauthenticated callers.
    preauth_audit_per_ip: int = Field(default=30, ge=1)
    #: R-03. Only "memory" exists in v1; "redis" is FR-SCALE-1 (not implemented).
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    #: Deployment shape, declared by the operator: the R-03 guard refuses an
    #: in-process limiter when more than one process would serve traffic.
    web_concurrency: int = Field(default=1, ge=1, le=256)
    expected_replicas: int = Field(default=1, ge=1, le=1_024)

    # --- HTTP -----------------------------------------------------------------
    cors_allowed_origins: list[str] = Field(default_factory=list)
    #: Browser origins allowed to call the MCP endpoint. Requests WITHOUT an Origin
    #: header (native MCP clients) are allowed; a foreign Origin is refused (403).
    mcp_allowed_origins: list[str] = Field(default_factory=list)
    #: Extra Host names the MCP endpoint answers to, besides MCP_RESOURCE_URI's host
    #: and loopback (e.g. an internal service name). Others get 421.
    mcp_allowed_hosts: list[str] = Field(default_factory=list)
    #: Request body caps (bytes). API bodies are small JSON/forms; MCP JSON-RPC too.
    api_max_body_bytes: int = Field(default=64 * 1024, ge=1_024, le=10 * 1024 * 1024)
    mcp_max_body_bytes: int = Field(default=256 * 1024, ge=1_024, le=10 * 1024 * 1024)
    #: Emit JSON log lines (recommended in production) instead of plain text.
    log_json: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Password for the named demo users created by scripts/seed.py. Optional: without
    # it, demo users get an unusable password.
    seed_demo_password: SecretStr | None = None

    @property
    def is_dev(self) -> bool:
        return self.environment is Environment.DEV

    @property
    def is_production_like(self) -> bool:
        return self.environment in (Environment.STAGING, Environment.PRODUCTION)

    @property
    def effective_jwks_uri(self) -> str:
        return self.jwks_uri or f"{self.oauth_issuer.rstrip('/')}/.well-known/jwks.json"

    def require_authorization_server_secrets(self) -> None:
        """Fail fast in the API process (the authorization server) when its secrets
        are missing outside dev/test. Checked there, not in the model validator:
        the MCP server and the migration job must start WITHOUT these keys (least
        privilege; found by the Phase 9 staging verification)."""
        if not self.is_production_like:
            return
        for name, value in (
            ("OAUTH_REQUEST_KEY", self.oauth_request_key),
            ("AUDIT_HMAC_KEY", self.audit_hmac_key),
        ):
            if value is None:
                raise ValueError(f"{name} is required outside dev/test (authorization server)")

    def runtime_db_url(self) -> URL:
        return make_url(self.database_url.get_secret_value())

    def migrations_db_url(self) -> URL:
        return make_url(self.migrations_database_url.get_secret_value())

    @model_validator(mode="after")
    def _validate_security(self) -> Self:
        self._validate_database()
        self._validate_tokens()
        self._validate_passwords()
        self._validate_rate_limiting()
        for name, origins in (
            ("CORS_ALLOWED_ORIGINS", self.cors_allowed_origins),
            ("MCP_ALLOWED_ORIGINS", self.mcp_allowed_origins),
            ("MCP_ALLOWED_HOSTS", self.mcp_allowed_hosts),
        ):
            if any(origin.strip() == "*" for origin in origins):
                raise ValueError(f"{name} must list explicit values, not '*'")
        return self

    def _validate_rate_limiting(self) -> None:
        """Risk register R-03 guard: the in-process limiter is per process, so with
        several workers or replicas every limit silently multiplies."""
        if self.rate_limit_backend == "redis":
            raise ValueError(
                "RATE_LIMIT_BACKEND=redis is not implemented in v1 (FR-SCALE-1); use memory"
            )
        if self.is_production_like and (self.web_concurrency > 1 or self.expected_replicas > 1):
            raise ValueError(
                "RATE_LIMIT_BACKEND=memory supports a single process only (risk R-03): "
                "set WEB_CONCURRENCY=1 and EXPECTED_REPLICAS=1, or deploy a distributed "
                "rate limiter (FR-SCALE-1)"
            )

    def _validate_database(self) -> None:
        runtime = self.runtime_db_url()
        migrations = self.migrations_db_url()
        for name, url in (("DATABASE_URL", runtime), ("MIGRATIONS_DATABASE_URL", migrations)):
            if url.drivername != _REQUIRED_DRIVER:
                raise ValueError(f"{name} must use the '{_REQUIRED_DRIVER}' driver")
            if not url.username:
                raise ValueError(f"{name} must specify a database user")
        if not self.is_dev:
            if runtime.username in _FORBIDDEN_RUNTIME_USERS:
                raise ValueError("DATABASE_URL must not use a superuser outside dev")
            if runtime.username == migrations.username:
                raise ValueError(
                    "DATABASE_URL must use a different (non-owner) role than "
                    "MIGRATIONS_DATABASE_URL outside dev; RLS does not bind table owners"
                )

    def _validate_tokens(self) -> None:
        if self.jwt_private_key_file is not None and self.jwt_private_key_pem is not None:
            raise ValueError("set only one of JWT_PRIVATE_KEY_FILE and JWT_PRIVATE_KEY_PEM")
        if (
            self.oauth_request_key is not None
            and len(self.oauth_request_key.get_secret_value()) < 32
        ):
            raise ValueError("OAUTH_REQUEST_KEY must be at least 32 characters")
        if self.audit_hmac_key is not None and len(self.audit_hmac_key.get_secret_value()) < 32:
            raise ValueError("AUDIT_HMAC_KEY must be at least 32 characters")
        if self.api_audience == self.mcp_resource_uri:
            raise ValueError("API_AUDIENCE and MCP_RESOURCE_URI must differ (ADR-03)")
        for name, value in (
            ("OAUTH_ISSUER", self.oauth_issuer),
            ("MCP_RESOURCE_URI", self.mcp_resource_uri),
        ):
            parts = urlsplit(value)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                raise ValueError(f"{name} must be an absolute http(s) URL")
            if (
                self.is_production_like
                and parts.scheme != "https"
                and parts.hostname not in _LOCAL_HOSTS
            ):
                raise ValueError(f"{name} must use https outside dev/test")
        if not self.is_dev:
            # Risk register R-01, condition 1.
            if self.access_token_ttl_s > MAX_API_ACCESS_TTL_S:
                raise ValueError(
                    f"ACCESS_TOKEN_TTL_S must be <= {MAX_API_ACCESS_TTL_S} outside dev"
                )
            if self.mcp_access_token_ttl_s > MAX_MCP_ACCESS_TTL_S:
                raise ValueError(
                    f"MCP_ACCESS_TOKEN_TTL_S must be <= {MAX_MCP_ACCESS_TTL_S} outside dev"
                )

    def _validate_passwords(self) -> None:
        if self.is_production_like and (
            self.password_hash_memory_kib < _MIN_ARGON2_MEMORY_KIB
            or self.password_hash_time_cost < _MIN_ARGON2_TIME_COST
        ):
            raise ValueError("argon2 parameters below the OWASP minimum (m=19456 KiB, t=2)")
        if self.password_hash_memory_kib < 8 * self.password_hash_parallelism:
            raise ValueError("PASSWORD_HASH_MEMORY_KIB must be >= 8 * parallelism")
        if (
            self.seed_demo_password is not None
            and len(self.seed_demo_password.get_secret_value()) < _MIN_DEMO_PASSWORD_LENGTH
        ):
            raise ValueError(
                f"SEED_DEMO_PASSWORD must be at least {_MIN_DEMO_PASSWORD_LENGTH} characters"
            )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton. Tests call ``get_settings.cache_clear()``."""
    return Settings()  # values come from the environment
