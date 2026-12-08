from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from agentguard.config import Settings
from agentguard.db import DatabaseProbe, get_database_probe
from agentguard.main import create_app
from tests.support import UnusedExecutor


class FailingProbe:
    def ping(self) -> None:
        raise OperationalError("SELECT 1", {}, ConnectionRefusedError("database is down"))


def _failing_probe() -> DatabaseProbe:
    return FailingProbe()


def test_healthz_returns_ok_without_database() -> None:
    # The default URL points at nothing reachable in unit tests; /healthz must not care.
    with TestClient(create_app(Settings(), executor_client=UnusedExecutor())) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readyz_returns_problem_json_503_when_database_fails() -> None:
    app = create_app(Settings(), executor_client=UnusedExecutor())
    app.dependency_overrides[get_database_probe] = _failing_probe

    with TestClient(app) as client:
        response = client.get("/readyz")

    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["status"] == 503
    assert body["title"] == "Service Unavailable"


def test_debug_is_off_by_default() -> None:
    assert Settings().debug is False
    assert create_app(Settings(), executor_client=UnusedExecutor()).debug is False
