"""Application factory. Run with: uvicorn agentguard.main:create_app --factory"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from agentguard.api import health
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
    app.include_router(health.router)
    return app
