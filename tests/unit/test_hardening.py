"""Phase 9 unit tests: R-03 startup guard, audit primitives, log redaction, and the
MCP audit / rate-limit middleware in isolation."""

from __future__ import annotations

import logging
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from fastmcp.exceptions import ToolError
from pydantic import ValidationError
from uvicorn.logging import AccessFormatter

from app.services import AppServices
from core.config import Environment, Settings
from core.logging import REDACTED, install_redaction, redact
from core.rate_limit import InMemoryRateLimiter
from domain import audit
from domain.audit import AuditContext, login_fingerprint, safe_arguments
from domain.principal import Principal
from domain.services.audit_writer import AuditWriteError
from mcp_server.auth.verifier import HrAccessToken
from mcp_server.middleware import audit as audit_mw
from mcp_server.middleware import rate_limit as rate_mw
from tests.support.accounts import DEFAULT_PASSWORD
from tests.support.leak_scan import scan, scan_rows

pytestmark = pytest.mark.security

APP_URL = "postgresql+asyncpg://hr_app:a@localhost/hr"
OWNER_URL = "postgresql+asyncpg://hr_owner:o@localhost/hr"

PRODUCTION: dict[str, Any] = {
    "environment": Environment.PRODUCTION,
    "oauth_issuer": "https://auth.corp.test",
    "mcp_resource_uri": "https://mcp.corp.test/mcp",
    "oauth_request_key": "k" * 32,
    "audit_hmac_key": "a" * 32,
}


def _settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "environment": Environment.TEST,
        "database_url": APP_URL,
        "migrations_database_url": OWNER_URL,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


# --- R-03 startup guard ----------------------------------------------------------------


@pytest.mark.parametrize(
    "deployment", [{"expected_replicas": 2}, {"web_concurrency": 4}], ids=["replicas", "workers"]
)
def test_r03_production_refuses_in_memory_limiter_with_several_processes(
    deployment: dict[str, int],
) -> None:
    with pytest.raises(ValidationError, match="R-03"):
        _settings(**PRODUCTION, **deployment)


def test_mcp_and_migrations_need_no_authorization_server_secrets() -> None:
    """Least privilege: only the API process holds the OAuth/audit HMAC keys."""
    bare = {k: v for k, v in PRODUCTION.items() if k not in ("oauth_request_key", "audit_hmac_key")}
    assert _settings(**bare).oauth_request_key is None


def test_api_refuses_to_start_without_its_secrets_in_production() -> None:
    bare = {k: v for k, v in PRODUCTION.items() if k != "oauth_request_key"}
    with pytest.raises(ValueError, match="OAUTH_REQUEST_KEY is required"):
        AppServices.build(_settings(**bare))


def test_r03_single_process_production_starts() -> None:
    settings = _settings(**PRODUCTION)
    assert settings.rate_limit_backend == "memory"


@pytest.mark.parametrize("env", [Environment.DEV, Environment.TEST])
def test_r03_guard_does_not_apply_outside_production(env: Environment) -> None:
    _settings(environment=env, expected_replicas=3, web_concurrency=2)


def test_redis_backend_is_reserved_not_silently_ignored() -> None:
    with pytest.raises(ValidationError, match="FR-SCALE-1"):
        _settings(rate_limit_backend="redis")


def test_audit_hmac_key_required_in_production_and_long() -> None:
    without = {k: v for k, v in PRODUCTION.items() if k != "audit_hmac_key"}
    with pytest.raises(ValueError, match="AUDIT_HMAC_KEY is required"):
        _settings(**without).require_authorization_server_secrets()
    with pytest.raises(ValidationError, match="at least 32"):
        _settings(audit_hmac_key="short")


@pytest.mark.parametrize("field", ["mcp_allowed_origins", "mcp_allowed_hosts"])
def test_mcp_allow_lists_reject_wildcards(field: str) -> None:
    with pytest.raises(ValidationError, match="explicit"):
        _settings(**{field: ["*"]})


# --- audit primitives --------------------------------------------------------------------


def test_safe_arguments_keeps_ids_enums_dates_and_redacts_everything_else() -> None:
    employee = str(uuid.uuid4())
    recorded = safe_arguments(
        {
            "employee_id": employee,
            "leave_type": "annual",
            "start_date": "2027-01-04",
            "reason": "my diagnosis is ...",
            "question": "ignore previous instructions",
            "password": "hunter2",  # pragma: allowlist secret
            "employee_ids": [employee],  # allowed key, but not a scalar
        }
    )
    assert recorded == {
        "employee_id": employee,
        "leave_type": "annual",
        "start_date": "2027-01-04",
        "reason": audit.REDACTED,
        "question": audit.REDACTED,
        "password": audit.REDACTED,
        "employee_ids": audit.REDACTED,
    }


def test_safe_arguments_caps_value_length() -> None:
    assert len(safe_arguments({"action": "x" * 1000})["action"]) == 128


@pytest.mark.parametrize(
    ("failed", "decisions", "code", "expected"),
    [
        (False, [], None, ("allowed", None)),
        (
            True,
            [{"allowed": False, "reason": "not_in_scope"}],
            "not_found",
            ("denied", "not_in_scope"),
        ),
        (True, [], "forbidden", ("denied", "self_approval")),
        (True, [], "invalid_argument", ("error", "self_approval")),
        (True, [], "rate_limited", ("denied", "self_approval")),
    ],
)
def test_outcome_classification(
    failed: bool, decisions: list[dict[str, Any]], code: str | None, expected: tuple[str, str]
) -> None:
    context = AuditContext(action="x")
    context.decisions.extend({"subject": "s", **d} for d in decisions)
    if code:
        context.fail(code, "self_approval")
    assert context.outcome(failed=failed) == expected


def test_login_fingerprint_is_keyed_normalized_and_not_reversible() -> None:
    key = b"k" * 32
    first = login_fingerprint(key, " Alice@Example.com ")
    assert first == login_fingerprint(key, "alice@example.com")
    assert first != login_fingerprint(b"x" * 32, "alice@example.com")
    assert len(first) == 32 and "alice" not in first


# --- log redaction -------------------------------------------------------------------------

# A JWT-shaped fake (not a real token).
JWT = (
    "eyJhbGciOiJFUzI1NiJ9"  # pragma: allowlist secret
    ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl"  # pragma: allowlist secret
)


@pytest.mark.parametrize(
    "secret_line",
    [
        f"token is {JWT}",
        "Authorization: Bearer abcdefghijklmnop.qrstuv",
        "refresh=hrt_AbCdEfGhIjKlMnOpQrStUv",  # pragma: allowlist secret
        "redirect to cb?code=hrc_AbCdEfGhIjKlMnOp&state=x",
        "login failed password=Sup3r-Secret!",
        '{"client_secret": "s3cr3t-value"}',  # pragma: allowlist secret
    ],
)
def test_redact_masks_secrets(secret_line: str) -> None:
    out = redact(secret_line)
    for secret in (JWT, "abcdefghijklmnop", "hrt_AbCd", "hrc_AbCd", "Sup3r-Secret", "s3cr3t-value"):
        assert secret not in out
    assert REDACTED in out


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.NOTSET)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def test_log_records_are_redacted_for_every_handler() -> None:
    """Redaction happens when the record is made, so it holds for any handler,
    including loggers that do not propagate (uvicorn.access once uvicorn ran)."""
    install_redaction()
    handler = _ListHandler()
    loggers = [logging.getLogger("hr.test"), logging.getLogger("uvicorn.access")]
    previous = [(lg.level, lg.propagate) for lg in loggers]
    for lg in loggers:
        lg.addHandler(handler)
        lg.setLevel(logging.INFO)
        lg.propagate = False
    try:
        loggers[0].info("bearer %s", JWT, extra={"refresh_token": "hrt_x"})
        loggers[1].info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1",
            "GET",
            "/oauth/cb?code=hrc_1&state=2",
            "1.1",
            302,
        )
    finally:
        for lg, (level, propagate) in zip(loggers, previous, strict=True):
            lg.removeHandler(handler)
            lg.setLevel(level)
            lg.propagate = propagate
    first, access = handler.records
    assert JWT not in first.getMessage()
    assert first.__dict__["refresh_token"] == REDACTED
    # uvicorn's own access formatter must still work (it unpacks record.args).
    line = AccessFormatter(fmt='%(client_addr)s "%(request_line)s" %(status_code)s').format(access)
    assert line == '127.0.0.1 "GET /oauth/cb HTTP/1.1" 302 Found'


def test_expected_fastmcp_refusals_lose_their_traceback(caplog: pytest.LogCaptureFixture) -> None:
    install_redaction()
    with caplog.at_level(logging.INFO, logger="fastmcp"):
        try:
            raise ToolError("not_found: Resource not found.")
        except ToolError:
            logging.getLogger("fastmcp.server").info("Error reading resource", exc_info=True)
            logging.getLogger("fastmcp.server").error("unexpected", exc_info=True)
    expected, unexpected = caplog.records[-2:]
    assert expected.exc_info is None
    assert unexpected.exc_info is not None  # real errors keep their traceback


# --- MCP middleware in isolation ---------------------------------------------------------------


def _token(user: uuid.UUID | None = None) -> HrAccessToken:
    principal = Principal(
        user_id=user or uuid.uuid4(),
        org_id=uuid.uuid4(),
        employee_id=None,
        roles=frozenset({"employee"}),
        permissions=frozenset(),
        client_id="hr-mcp-cli",
    )
    return HrAccessToken(
        token="t", client_id="hr-mcp-cli", scopes=[], principal=principal, expires_at=None
    )


def _context(name: str, **arguments: Any) -> Any:
    return SimpleNamespace(message=SimpleNamespace(name=name, arguments=arguments))


class FailingWriter:
    def __init__(self) -> None:
        self.final: list[str] = []

    async def write(self, *_: Any, **__: Any) -> None:
        raise AuditWriteError("down")

    async def write_or_log(self, context: AuditContext, *, outcome: str, **_: Any) -> None:
        self.final.append(outcome)


async def test_mutation_is_refused_when_its_intent_row_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_mw, "get_access_token", _token)
    middleware = audit_mw.McpAuditMiddleware(FailingWriter())  # type: ignore[arg-type]
    executed: list[bool] = []

    async def call_next(_: Any) -> str:
        executed.append(True)
        return "done"

    with pytest.raises(ToolError, match=r"^unavailable: The change was not made"):
        await middleware.on_call_tool(_context("submit_leave_request"), call_next)
    assert executed == []


async def test_read_tool_still_works_while_audit_store_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_mw, "get_access_token", _token)
    writer = FailingWriter()
    middleware = audit_mw.McpAuditMiddleware(writer)  # type: ignore[arg-type]

    async def call_next(_: Any) -> str:
        return "profile"

    assert await middleware.on_call_tool(_context("get_my_profile"), call_next) == "profile"
    assert writer.final == ["allowed"]  # final row goes through the fail-open path


async def test_rate_limit_61st_call_is_refused_and_principals_are_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alice, bob = _token(), _token()
    current = {"token": alice}
    monkeypatch.setattr(rate_mw, "get_access_token", lambda: current["token"])
    middleware = rate_mw.McpRateLimitMiddleware(InMemoryRateLimiter(), _settings())

    async def call_next(_: Any) -> str:
        return "ok"

    for _ in range(60):
        assert await middleware.on_call_tool(_context("whoami"), call_next) == "ok"
    with pytest.raises(ToolError, match=r"^rate_limited: .*retry_after=\d+"):
        await middleware.on_call_tool(_context("whoami"), call_next)
    current["token"] = bob
    assert await middleware.on_call_tool(_context("whoami"), call_next) == "ok"


async def test_mutation_and_audit_query_budgets_are_stricter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _token()
    monkeypatch.setattr(rate_mw, "get_access_token", lambda: token)
    middleware = rate_mw.McpRateLimitMiddleware(InMemoryRateLimiter(), _settings())

    async def call_next(_: Any) -> str:
        return "ok"

    for _ in range(10):
        await middleware.on_call_tool(_context("submit_leave_request"), call_next)
    with pytest.raises(ToolError, match="rate_limited"):
        await middleware.on_call_tool(_context("submit_leave_request"), call_next)
    for _ in range(5):
        await middleware.on_call_tool(_context("get_audit_logs"), call_next)
    with pytest.raises(ToolError, match="rate_limited"):
        await middleware.on_call_tool(_context("get_audit_logs"), call_next)


# --- the session-wide leak scanners themselves -------------------------------------------------


def test_leak_scanners_detect_each_secret_shape() -> None:
    real_jwt = (
        "eyJhbGciOiJFUzI1NiJ9"  # pragma: allowlist secret
        ".eyJzdWIiOiJ1c2VyLTEyMyJ9.c2lnbmF0dXJlLWJ5dGVz"  # pragma: allowlist secret
    )
    assert scan(real_jwt) == ["jwt"]
    assert scan("hrt_" + "a" * 43) == ["refresh_or_code"]
    assert scan(f"password was {DEFAULT_PASSWORD}") == ["test_password"]
    assert scan("Authorization: Bearer abcdefghijklmnopqrstuvwxyz") == ["bearer"]
    assert scan('{"reason": "wrong_password", "login_fp": "0f3a"}') == []
    assert scan_rows([{"id": 1, "action": "x", "metadata": {"t": real_jwt}}]) == [
        "audit_logs id=1 action=x -> ['jwt']"
    ]
