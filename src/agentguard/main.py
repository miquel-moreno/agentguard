"""Application factory. Run with: python -m agentguard.serve gateway --host … --port …

(`agentguard.serve` applies the shared log configuration and turns Uvicorn's access log
off; the outermost layer, `CorrelationIdMiddleware`, writes the access line.)
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from agentguard.api import actions, approvals, health, whoami
from agentguard.api.correlation import GuardedFastAPI
from agentguard.api.problems import install_problem_handlers
from agentguard.config import (
    SERVICE_SECRETS,
    Settings,
    refuse_debug_outside_dev_or_test,
    refuse_development_secrets,
    refuse_test_hooks_outside_test,
    require_executor_token,
)
from agentguard.db import build_engine
from agentguard.executor.client import ExecutorClient, HttpExecutorClient


def create_app(
    settings: Settings | None = None, *, executor_client: ExecutorClient | None = None
) -> FastAPI:
    """The gateway. `executor_client` replaces the HTTP client (tests run the executor
    in-process); without it AGENTGUARD_EXECUTOR_TOKEN is required at startup."""
    resolved = settings if settings is not None else Settings()
    refuse_test_hooks_outside_test(resolved)  # pause points only ever in AGENTGUARD_ENV=test
    refuse_debug_outside_dev_or_test(resolved)  # debug only with AGENTGUARD_ENV=dev|test
    refuse_development_secrets(resolved, SERVICE_SECRETS)  # prod: no development secret
    client: ExecutorClient = (
        executor_client
        if executor_client is not None
        else HttpExecutorClient(
            resolved.executor_url,
            require_executor_token(resolved),
            resolved.executor_timeout_seconds,
        )
    )
    engine = build_engine(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        client.close()
        engine.dispose()

    # GuardedFastAPI: CorrelationIdMiddleware is the outermost layer (catch-all, access
    # line, X-Correlation-Id).
    app = GuardedFastAPI(title="AgentGuard", debug=resolved.debug, lifespan=lifespan)
    app.state.settings = resolved
    app.state.engine = engine
    app.state.executor_client = client
    install_problem_handlers(app)
    app.include_router(health.router)
    app.include_router(whoami.router)
    app.include_router(actions.router)
    app.include_router(approvals.router)
    return app
