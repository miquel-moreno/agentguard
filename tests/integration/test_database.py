"""Integration tests: need a reachable PostgreSQL at AGENTGUARD_DATABASE_URL.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from agentguard.config import Settings
from agentguard.main import create_app

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def fresh_database_url() -> Iterator[str]:
    """Create an empty, uniquely named database and drop it afterwards."""
    server_url = make_url(Settings().database_url)
    name = f"agentguard_test_{uuid.uuid4().hex[:12]}"
    admin = create_engine(server_url, isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    try:
        yield server_url.set(database=name).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        admin.dispose()


def test_readyz_returns_200_with_real_database() -> None:
    with TestClient(create_app(Settings())) as client:
        response = client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_alembic_upgrade_head_on_fresh_database(fresh_database_url: str) -> None:
    config = Config(str(REPO_ROOT / "alembic.ini"))
    config.set_main_option("sqlalchemy.url", fresh_database_url.replace("%", "%%"))

    command.upgrade(config, "head")

    engine = create_engine(fresh_database_url)
    try:
        with engine.connect() as connection:
            version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    finally:
        engine.dispose()
    assert version == "0001_baseline"
