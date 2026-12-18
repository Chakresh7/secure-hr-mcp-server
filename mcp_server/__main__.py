"""Run the MCP server:  uv run python -m mcp_server"""

from __future__ import annotations

import uvicorn

from core.config import get_settings
from mcp_server.server import create_mcp_app


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        create_mcp_app(settings),
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level="info",
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
