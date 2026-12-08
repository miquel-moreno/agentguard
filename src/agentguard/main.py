"""Application factory. Run with: uvicorn agentguard.main:create_app --factory"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from agentguard.api import actions, health, whoami
from agentguard.api.problems import install_problem_handlers
from agentguard.config import Settings
from agentguard.db import build_engine


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings if settings is not None else Settings()
    engine = build_engine(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(title="AgentGuard", debug=resolved.debug, lifespan=lifespan)
    app.state.settings = resolved
    app.state.engine = engine
    install_problem_handlers(app)
    app.include_router(health.router)
    app.include_router(whoami.router)
    app.include_router(actions.router)
    return app
