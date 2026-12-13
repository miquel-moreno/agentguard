"""Database engine construction and the readiness probe dependency."""

import logging
from typing import Protocol

from fastapi import Request
from sqlalchemy import Engine, create_engine, text

from agentguard.config import Settings, require_console_database_url

ENGINE_LOGGING_NAME = "agentguard"
ENGINE_LOGGER = f"sqlalchemy.engine.Engine.{ENGINE_LOGGING_NAME}"


def build_engine(settings: Settings) -> Engine:
    """Engine for the running service's own login (AGENTGUARD_DATABASE_URL)."""
    return _engine(settings.database_url, settings)


def build_admin_engine(settings: Settings) -> Engine:
    """Engine for migrations, the seed and operator CLIs (AGENTGUARD_ADMIN_DATABASE_URL)."""
    return _engine(settings.admin_database_url, settings)


def build_console_engine(settings: Settings) -> Engine:
    """Engine for the reviewer console's own login, `console_app`
    (AGENTGUARD_CONSOLE_DATABASE_URL; TASK-041). The only engine the console may build:
    it reads neither of the other two URLs, and refuses a URL of any other login."""
    return _engine(require_console_database_url(settings).get_secret_value(), settings)


def _engine(url: str, settings: Settings) -> Engine:
    # Credential rows carry key hashes and the key CLI binds one as a parameter (T14).
    # hide_parameters keeps bound values out of SQL logs and DBAPI error messages, and
    # this engine's logger is capped at WARNING because SQLAlchemy logs result rows at
    # DEBUG whenever the effective level allows it, e.g. under a global DEBUG config.
    logging.getLogger(ENGINE_LOGGER).setLevel(logging.WARNING)
    return create_engine(
        url,
        pool_pre_ping=True,
        hide_parameters=True,
        logging_name=ENGINE_LOGGING_NAME,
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
