# syntax=docker/dockerfile:1

# ---- base: interpreter + uv, no project code ----
FROM python:3.12.16-slim AS base

COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH="/app/.venv/bin:${PATH}"

RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./

# ---- runtime: production deps only, non-root ----
FROM base AS runtime
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
COPY alembic.ini ./
COPY migrations ./migrations
RUN uv sync --frozen --no-dev --no-editable
USER app
EXPOSE 8000
# The launcher: shared log config, Uvicorn's access log off (own access line; TASK-018).
CMD ["python", "-m", "agentguard.serve", "gateway", "--host", "0.0.0.0", "--port", "8000"]

# ---- test: dev group included, runs integration tests against the db service ----
FROM base AS test
RUN uv sync --frozen --no-install-project
COPY src ./src
COPY alembic.ini ./
COPY migrations ./migrations
COPY tests ./tests
# The demo agent example: its unit and integration tests import `agentguard_agent`
# (pytest `pythonpath`, TASK-029). Test stage only; the runtime image is unchanged.
COPY examples ./examples
RUN uv sync --frozen
USER app
CMD ["pytest", "-p", "no:cacheprovider", "-m", "integration"]
