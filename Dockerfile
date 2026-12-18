# One image, two processes (ADR-01): the FastAPI authorization server/admin API and
# the FastMCP resource server. The command decides which one runs.
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /srv
# Dependencies first (cached layer), runtime dependencies only.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY alembic.ini ./
COPY core ./core
COPY database ./database
COPY domain ./domain
COPY app ./app
COPY mcp_server ./mcp_server
COPY migrations ./migrations
COPY scripts ./scripts

# Never run as root.
RUN useradd --system --uid 10001 --no-create-home hr && chown -R hr /srv
USER hr

EXPOSE 8000 8001
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]

# Demo/tooling image (seed data needs dev-only packages such as Faker). Never used
# for the long-running services:  docker compose --profile demo run --rm seed
FROM base AS tools
USER root
RUN uv sync --frozen --no-install-project
USER hr
CMD ["python", "-m", "scripts.seed"]
