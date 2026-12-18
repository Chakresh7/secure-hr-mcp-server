"""Gate G5 (risk register R-04): FastMCP 4.2.10 behaviour, verified over real HTTP.

These tests pin the framework behaviour the architecture relies on. Tests named
``test_gap_*`` assert a *weakness* as it exists today. If a FastMCP upgrade changes
any of them, CI fails and the plan must be reviewed again.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from core.security import KeyRing, TokenService, jwk_thumbprint
from mcp_client.rpc import RawMcp
from tests.mcp.contract_server import AS_URL, LOCKED, ContractServer, start_contract_server

pytestmark = [pytest.mark.security]

ISSUER = "https://issuer.contract.example"


@pytest.fixture(scope="module")
def keys() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePrivateKey]:
    return ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def server(
    keys: tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePrivateKey],
) -> Iterator[ContractServer]:
    primary, secondary = keys
    jwks = KeyRing.from_keys(primary, [secondary.public_key()]).jwks()
    contract = start_contract_server(jwks, ISSUER)
    yield contract
    contract.stop()


@pytest.fixture
async def rpc(server: ContractServer) -> AsyncIterator[RawMcp]:
    async with httpx.AsyncClient(timeout=10) as http:
        yield RawMcp(http, server.resource_url)


def mint(
    server: ContractServer,
    key: ec.EllipticCurvePrivateKey,
    *,
    scopes: tuple[str, ...] = (),
    subject: uuid.UUID | None = None,
) -> str:
    return (
        TokenService(KeyRing.from_keys(key), issuer=ISSUER, leeway_s=30)
        .issue_access_token(
            subject=subject or uuid.uuid4(),
            org_id=uuid.uuid4(),
            token_version=0,
            audience=server.resource_url,
            ttl_s=300,
            scopes=scopes,
            client_id="hr-mcp-cli",
        )
        .token
    )


def raw(key: ec.EllipticCurvePrivateKey, claims: dict[str, Any], **header: Any) -> str:
    headers = {"kid": jwk_thumbprint(key.public_key()), "typ": "at+jwt", **header}
    return jwt.encode(claims, key, algorithm="ES256", headers=headers)


def base_claims(server: ContractServer, **overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": server.resource_url,
        "sub": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "jti": uuid.uuid4().hex,
        "scope": "",
        "client_id": "hr-mcp-cli",
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def _names(items: list[dict[str, Any]], key: str = "name") -> set[str]:
    return {str(item[key]) for item in items}


# --- G5.1 authentication happens before any MCP handler ---------------------------------


async def test_g5_1_missing_token_is_rejected_at_http_layer_with_prm_pointer(
    rpc: RawMcp, server: ContractServer
) -> None:
    response = await rpc.initialize(token=None)  # type: ignore[arg-type]
    assert response.status == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer")
    assert "resource_metadata=" in challenge

    # An unauthenticated tools/call never reaches any MCP handler or middleware.
    server.recorder.calls.clear()
    call = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=None)
    assert call.status == 401
    bad = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token="not-a-jwt")
    assert bad.status == 401
    assert 'error="invalid_token"' in bad.headers["www-authenticate"]
    assert server.recorder.calls == []


async def test_g5_1_protected_resource_metadata_names_our_authorization_server(
    server: ContractServer,
) -> None:
    async with httpx.AsyncClient() as http:
        response = await http.get(f"{server.base_url}/.well-known/oauth-protected-resource/mcp")
    assert response.status_code == 200
    metadata = response.json()
    assert metadata["resource"].rstrip("/") == server.resource_url
    assert [s.rstrip("/") for s in metadata["authorization_servers"]] == [AS_URL]


async def test_g5_1_component_denial_is_observable_by_our_middleware(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    token = mint(server, keys[0])  # no scopes
    await rpc.initialize(token)
    server.recorder.calls.clear()
    denied = await rpc.request("tools/call", {"name": "secret", "arguments": {}}, token=token)
    assert denied.error is not None or denied.result.get("isError")
    # Our middleware wraps the call and sees the denial (as NotFoundError).
    assert server.recorder.calls == [("secret", "NotFoundError")]


# --- G5.2 discovery filtering AND direct-invocation denial -----------------------------


async def test_g5_2_unauthorized_tools_are_hidden_and_uncallable(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    plain, privileged = mint(server, keys[0]), mint(server, keys[0], scopes=(LOCKED,))

    await rpc.initialize(plain)
    listed = await rpc.request("tools/list", {}, token=plain)
    assert _names(listed.result["tools"]) == {"whoami", "explode"}

    called = await rpc.request("tools/call", {"name": "secret", "arguments": {}}, token=plain)
    missing = await rpc.request(
        "tools/call", {"name": "no_such_tool", "arguments": {}}, token=plain
    )
    # Denied and nonexistent tools are indistinguishable (no existence oracle).
    denied_message = str(called.error or called.result)
    missing_message = str(missing.error or missing.result)
    assert "classified" not in denied_message
    assert denied_message.replace("secret", "X") == missing_message.replace("no_such_tool", "X")

    await rpc.initialize(privileged)
    listed = await rpc.request("tools/list", {}, token=privileged)
    assert _names(listed.result["tools"]) == {"whoami", "secret", "explode"}
    allowed = await rpc.request("tools/call", {"name": "secret", "arguments": {}}, token=privileged)
    assert "classified" in str(allowed.result)


# --- G5.3 resources, resource templates and prompts ----------------------------------


async def test_g5_3_resources_templates_and_prompts_honour_component_auth(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    plain, privileged = mint(server, keys[0]), mint(server, keys[0], scopes=(LOCKED,))
    await rpc.initialize(plain)

    resources = await rpc.request("resources/list", {}, token=plain)
    assert _names(resources.result["resources"], "uri") == {"hr://open"}
    templates = await rpc.request("resources/templates/list", {}, token=plain)
    visible = {t["uriTemplate"] for t in templates.result["resourceTemplates"]}
    assert "hr://items/{item_id}" not in visible  # the protected template is hidden
    assert visible == {"hr://explode/{mode}"}  # unprotected ones stay listed
    prompts = await rpc.request("prompts/list", {}, token=plain)
    assert _names(prompts.result["prompts"]) == {"open_prompt", "explode_prompt"}

    for method, params in [
        ("resources/read", {"uri": "hr://locked"}),
        ("resources/read", {"uri": "hr://items/42"}),
        ("prompts/get", {"name": "locked_prompt"}),
    ]:
        denied = await rpc.request(method, params, token=plain)
        assert denied.error is not None, (method, params)
        assert "SECRET" not in str(denied.body)

    # A denied resource is indistinguishable from a nonexistent one (no oracle).
    denied = await rpc.request("resources/read", {"uri": "hr://locked"}, token=plain)
    missing = await rpc.request("resources/read", {"uri": "hr://nothing"}, token=plain)
    assert denied.error is not None and missing.error is not None
    assert denied.error["code"] == missing.error["code"]
    assert denied.error["message"].replace("hr://locked", "X") == missing.error["message"].replace(
        "hr://nothing", "X"
    )

    await rpc.initialize(privileged)
    item = await rpc.request("resources/read", {"uri": "hr://items/42"}, token=privileged)
    assert "SECRET-ITEM-42" in str(item.result)
    prompt = await rpc.request("prompts/get", {"name": "locked_prompt"}, token=privileged)
    assert "SECRET-PROMPT-CONTENT" in str(prompt.result)


# --- G5.4 identity is taken from each HTTP request, not from the MCP session ----------------


async def test_g5_4_session_cannot_be_used_with_another_principals_token(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    alice, mallory = uuid.uuid4(), uuid.uuid4()
    alice_token = mint(server, keys[0], subject=alice, scopes=(LOCKED,))
    mallory_token = mint(server, keys[0], subject=mallory)

    await rpc.initialize(alice_token)
    session = rpc.session_id
    first = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=alice_token)
    assert str(alice) in str(first.result)

    # Observed in 4.2.10: the SDK binds the session to the authenticated principal.
    # Another principal presenting Alice's Mcp-Session-Id gets 404 "Session not found".
    for tool in ("whoami", "secret"):
        hijack = await rpc.request(
            "tools/call", {"name": tool, "arguments": {}}, token=mallory_token, session_id=session
        )
        assert hijack.status == 404
        assert str(alice) not in str(hijack.body)
        assert "classified" not in str(hijack.body)


async def test_g5_4_each_request_is_evaluated_with_its_own_token(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """Same user, fresh token with fewer scopes, same session: the NEW scopes apply."""
    user = uuid.uuid4()
    broad = mint(server, keys[0], subject=user, scopes=(LOCKED,))
    narrow = mint(server, keys[0], subject=user)

    await rpc.initialize(broad)
    allowed = await rpc.request("tools/call", {"name": "secret", "arguments": {}}, token=broad)
    assert "classified" in str(allowed.result)

    later = await rpc.request("tools/call", {"name": "secret", "arguments": {}}, token=narrow)
    assert later.status == 200
    assert "classified" not in str(later.body)  # nothing stale cached on the session
    who = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=narrow)
    assert "'scopes': []" in str(who.result) or '"scopes": []' in str(who.result)


async def test_g5_4_an_invalid_token_mid_session_is_rejected(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    token = mint(server, keys[0])
    await rpc.initialize(token)
    expired = raw(
        keys[0], base_claims(server, iat=int(time.time()) - 900, exp=int(time.time()) - 60)
    )
    response = await rpc.request("tools/call", {"name": "whoami", "arguments": {}}, token=expired)
    assert response.status == 401


# --- G5.5 JWT verifier ----------------------------------------------------------------------


async def test_g5_5_valid_es256_tokens_from_any_jwks_key_are_accepted(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    for key in keys:  # kid selection across the JWKS (current + previous key)
        assert (await rpc.initialize(mint(server, key))).status == 200


@pytest.mark.parametrize(
    "case",
    [
        "wrong_audience",
        "missing_audience",
        "wrong_issuer",
        "missing_issuer",
        "expired",
        "not_yet_valid",
        "unknown_kid",
        "foreign_key_with_known_kid",
        "alg_none",
        "hs256",
    ],
)
async def test_g5_5_invalid_tokens_are_rejected(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...], case: str
) -> None:
    key = keys[0]
    now = int(time.time())
    attacker = ec.generate_private_key(ec.SECP256R1())
    tokens = {
        "wrong_audience": lambda: raw(key, base_claims(server, aud="hr-api")),
        "missing_audience": lambda: raw(key, base_claims(server, aud=None)),
        "wrong_issuer": lambda: raw(key, base_claims(server, iss="https://evil.example")),
        "missing_issuer": lambda: raw(key, base_claims(server, iss=None)),
        "expired": lambda: raw(key, base_claims(server, iat=now - 900, exp=now - 60)),
        "not_yet_valid": lambda: raw(key, base_claims(server, nbf=now + 3600)),
        "unknown_kid": lambda: raw(key, base_claims(server), kid="nope"),
        "foreign_key_with_known_kid": lambda: raw(
            attacker, base_claims(server), kid=jwk_thumbprint(key.public_key())
        ),
        "alg_none": lambda: jwt.encode(base_claims(server), None, algorithm="none"),
        "hs256": lambda: jwt.encode(
            base_claims(server), "a-shared-secret-value-that-is-32-bytes-long", algorithm="HS256"
        ),
    }
    assert (await rpc.initialize(tokens[case]())).status == 401


# --- Known gaps of JWTVerifier (why the architecture must not rely on it alone) ------------


async def test_gap_token_without_exp_is_accepted(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """GAP: a never-expiring token passes FastMCP's JWTVerifier."""
    token = raw(keys[0], base_claims(server, exp=None))
    assert (await rpc.initialize(token)).status == 200


async def test_gap_multi_audience_token_is_accepted(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """GAP: a token minted for several audiences (incl. ours) is accepted."""
    token = raw(keys[0], base_claims(server, aud=[server.resource_url, "hr-api"]))
    assert (await rpc.initialize(token)).status == 200


async def test_gap_token_type_and_required_claims_are_not_checked(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """GAP: `typ` is ignored and `sub`/`jti`/`iat` are optional."""
    token = raw(keys[0], base_claims(server, sub=None, jti=None, iat=None), typ="JWT")
    assert (await rpc.initialize(token)).status == 200


# --- Phase 6 finding: tool exceptions reach middleware only as a MASKED ToolError ----------


async def test_tool_exceptions_reach_middleware_as_masked_tool_error(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """The original exception type and message never reach middleware: FastMCP wraps
    them in a masked ToolError first. Domain errors must therefore be translated at
    the tool boundary (secured_tool); middleware still sees a failure (rollback)."""
    token = mint(server, keys[0])
    await rpc.initialize(token)
    server.recorder.calls.clear()
    result = await rpc.request("tools/call", {"name": "explode", "arguments": {}}, token=token)
    assert result.result["isError"] is True
    assert "internal detail" not in str(result.body)  # masked for the client
    assert server.recorder.calls == [("explode", "ToolError")]  # not ValueError


async def test_resource_and_prompt_errors_mask_all_but_coded_errors(
    rpc: RawMcp, server: ContractServer, keys: tuple[ec.EllipticCurvePrivateKey, ...]
) -> None:
    """Phase 8 relies on this: ResourceError/PromptError messages reach the client,
    any other exception is masked (so domain errors are translated at the boundary)."""
    token = mint(server, keys[0])
    await rpc.initialize(token)
    coded = await rpc.request("resources/read", {"uri": "hr://explode/coded"}, token=token)
    raw = await rpc.request("resources/read", {"uri": "hr://explode/raw"}, token=token)
    assert coded.error is not None and "coded message" in coded.error["message"]
    assert raw.error is not None and "internal resource detail" not in str(raw.body)
    p_coded = await rpc.request(
        "prompts/get", {"name": "explode_prompt", "arguments": {"mode": "coded"}}, token=token
    )
    p_raw = await rpc.request(
        "prompts/get", {"name": "explode_prompt", "arguments": {"mode": "raw"}}, token=token
    )
    assert p_coded.error is not None and "coded message" in p_coded.error["message"]
    assert p_raw.error is not None and "internal prompt detail" not in str(p_raw.body)
