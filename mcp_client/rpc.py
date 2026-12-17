"""Raw MCP JSON-RPC over streamable HTTP, with full control of headers and sessions."""

from __future__ import annotations

import itertools
import json
from dataclasses import dataclass
from typing import Any

import httpx

PROTOCOL_VERSION = "2025-06-18"


@dataclass
class RpcResult:
    status: int
    headers: httpx.Headers
    body: dict[str, Any] | None

    @property
    def result(self) -> dict[str, Any]:
        assert self.body is not None and "result" in self.body, self.body
        return dict(self.body["result"])

    @property
    def error(self) -> dict[str, Any] | None:
        return None if self.body is None else self.body.get("error")


class RawMcp:
    def __init__(
        self, http: httpx.AsyncClient, url: str, *, client_name: str = "hr-mcp-cli"
    ) -> None:
        self.client_name = client_name
        self._http = http
        self._url = url
        self._ids = itertools.count(1)
        self.session_id: str | None = None
        self.protocol_version: str | None = None

    def _headers(self, token: str | None, session_id: str | None) -> dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if session_id is not None:
            headers["Mcp-Session-Id"] = session_id
        if self.protocol_version is not None:
            headers["MCP-Protocol-Version"] = self.protocol_version
        return headers

    async def post(
        self,
        payload: dict[str, Any],
        *,
        token: str | None,
        session_id: str | None = None,
    ) -> RpcResult:
        response = await self._http.post(
            self._url, json=payload, headers=self._headers(token, session_id)
        )
        body: dict[str, Any] | None = None
        if response.content:
            content_type = response.headers.get("content-type", "")
            if "text/event-stream" in content_type:
                for line in response.text.splitlines():
                    if line.startswith("data:"):
                        body = json.loads(line[5:])
            elif "json" in content_type:
                body = response.json()
        return RpcResult(response.status_code, response.headers, body)

    async def initialize(self, token: str) -> RpcResult:
        result = await self.post(
            {
                "jsonrpc": "2.0",
                "id": next(self._ids),
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": self.client_name, "version": "1"},
                },
            },
            token=token,
        )
        if result.status == 200:
            self.session_id = result.headers.get("mcp-session-id")
            self.protocol_version = result.result.get("protocolVersion", PROTOCOL_VERSION)
            await self.post(
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                token=token,
                session_id=self.session_id,
            )
        return result

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        token: str | None,
        session_id: str | None = None,
    ) -> RpcResult:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": next(self._ids), "method": method}
        if params is not None:
            payload["params"] = params
        return await self.post(payload, token=token, session_id=session_id or self.session_id)
