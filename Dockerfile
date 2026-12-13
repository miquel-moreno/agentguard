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
# pyproject.toml's `license-files` (TASK-033): building the project needs both files, or
# uv_build fails ("glob `LICENSE` did not match any files"). The same in every stage
# whose `uv sync` installs the project (tests/unit/test_release_files.py).
COPY LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --no-editable
USER app
EXPOSE 8000
# The launcher: shared log config, Uvicorn's access log off (own access line; TASK-018).
CMD ["python", "-m", "agentguard.serve", "gateway", "--host", "0.0.0.0", "--port", "8000"]

# ---- agent: the demo agent (examples/agent, ADR-003 Amendment 3, TASK-031), non-root ----
# The project's dependencies plus the uv group `agent` (the Anthropic SDK), never `dev`:
# `uv export --frozen --no-dev --group agent` = the runtime's packages + the SDK's.
FROM base AS agent
RUN uv sync --frozen --no-dev --group agent --no-install-project
COPY src ./src
# The example is not part of the installed package (outside the TCB, ADR-003 D1): it is
# importable through PYTHONPATH, as pytest's `pythonpath` does in the tests.
COPY examples/agent ./examples/agent
COPY LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --group agent --no-editable
# The journal's mount point, owned by the agent's uid: Docker copies a mount point's
# ownership and mode into a new, empty named volume (agent-journal, compose.demo.yaml) on
# its first mount, so the volume is writable by 10001 with no root and no capability at
# run time.
RUN install -d -o app -g app -m 0700 /var/lib/agent
ENV PYTHONPATH="/app/examples/agent"
USER app
CMD ["python", "-m", "agentguard_agent"]

# ---- console: the reviewer console (ADR-004 §3, TASK-039), non-root ----
# The project's dependencies plus the uv group `console` (the template engine and the
# password hashing), never `dev`. No migrations. Its templates, static files and list of
# common passwords are part of the installed package. The one-shot `console-admin` service
# (TASK-041) runs the account CLI from this image.
FROM base AS console
RUN uv sync --frozen --no-dev --group console --no-install-project
COPY src ./src
COPY LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --group console --no-editable
USER app
EXPOSE 8002
CMD ["python", "-m", "agentguard.serve", "console", "--host", "0.0.0.0", "--port", "8002"]

# ---- browser: the browser tests (ADR-004 §15, TASK-040), non-root, test-only ----
# The project (for its catalogue and cookie contract) plus the uv group `browser`, never `dev`.
# The pinned Playwright version fixes the Chromium build. No secret, and no service: it runs
# only inside the console's network namespace (compose.yaml, profile `browser`).
FROM base AS browser
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN uv sync --frozen --no-dev --group browser --no-install-project
# Playwright's bundled Node.js needs libatomic.so.1, which the slim image lacks. It must be
# there first: `--with-deps` is itself run by that Node.js.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 && rm -rf /var/lib/apt/lists/*
RUN playwright install --with-deps chromium && rm -rf /var/lib/apt/lists/*
COPY src ./src
COPY tests/__init__.py ./tests/__init__.py
COPY tests/browser ./tests/browser
COPY LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --group browser --no-editable
USER app
CMD ["pytest", "-p", "no:cacheprovider", "tests/browser"]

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
COPY LICENSE NOTICE ./
RUN uv sync --frozen
USER app
CMD ["pytest", "-p", "no:cacheprovider", "-m", "integration"]
