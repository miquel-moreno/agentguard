"""Database engine construction and the readiness probe dependency."""

from typing import Protocol

from fastapi import Request
from sqlalchemy import Engine, create_engine, text

from agentguard.config import Settings


def build_engine(settings: Settings) -> Engine:
    return create_engine(
        settings.database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": settings.db_connect_timeout_seconds},
    )


class DatabaseProbe(Protocol):
    def ping(self) -> None:
        """Raise sqlalchemy.exc.SQLAlchemyError if the database is unreachable."""


class EngineProbe:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def ping(self) -> None:
        with self._engine.connect() as connection:
            connection.execute(text("SELECT 1"))


def get_database_probe(request: Request) -> DatabaseProbe:
    engine: Engine = request.app.state.engine
    return EngineProbe(engine)
