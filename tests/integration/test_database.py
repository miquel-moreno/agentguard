"""Integration tests: need a reachable PostgreSQL at AGENTGUARD_DATABASE_URL (the
gateway_app login in Compose) and AGENTGUARD_ADMIN_DATABASE_URL.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from agentguard.config import Settings
from agentguard.main import create_app
from tests.integration.dbutil import head_revision, migrate
from tests.support import UnusedExecutor

pytestmark = pytest.mark.integration


def test_readyz_returns_200_with_real_database() -> None:
    with TestClient(create_app(Settings(), executor_client=UnusedExecutor())) as client:
        response = client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_alembic_upgrade_head_on_fresh_database(fresh_database_url: str) -> None:
    migrate(fresh_database_url)

    engine = create_engine(fresh_database_url)
    try:
        with engine.connect() as connection:
            version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar()
    finally:
        engine.dispose()
    assert version == head_revision()
