"""TASK-017 U4 (external audit finding M05, gate C4): honest 503s.

- The gateway's `DATABASE_UNAVAILABLE` detail no longer claims that nothing was
  recorded (T1 may already have committed, F15): it says the outcome could not be
  completed or confirmed and tells the client to retry with the same Idempotency-Key.
  Code and status are unchanged.
- An executor `InvariantViolationError` (e.g. a 0-row conditional consumption; the whole
  T4 rolled back) is a fixed 503 problem, not a plain 500, and echoes nothing. The
  gateway turns any non-200 executor answer into UNKNOWN (unchanged).
"""

import logging
import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.exc import OperationalError

from agentguard.api.problems import (
    DATABASE_UNAVAILABLE_DETAIL,
    database_unavailable,
    install_problem_handlers,
)
from agentguard.config import Settings
from agentguard.executor.client import EXECUTIONS_PATH
from agentguard.executor.main import (
    EXECUTION_NOT_CONFIRMED_DETAIL,
    create_app,
    get_execution_store,
)
from agentguard.executor.service import ExecutionOutcome, ExecutionStore, InvariantViolationError

EXPECTED_DETAIL = (
    "The request could not be completed or confirmed. Retry with the same "
    "Idempotency-Key to read its outcome; do not create a new request."
)
TOKEN = "unit-test-executor-token-" + "0123456789abcdef"
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000e7")
MARKER = "MARKER-m05-4411"


# --- gateway: DATABASE_UNAVAILABLE ---------------------------------------------------------


def test_u4_the_503_detail_is_the_fixed_honest_text() -> None:
    problem = database_unavailable()
    assert (problem.status, problem.title) == (503, "Service Unavailable")
    assert problem.detail == EXPECTED_DETAIL == DATABASE_UNAVAILABLE_DETAIL
    assert problem.extensions == {"code": "DATABASE_UNAVAILABLE"}


def test_u4_the_503_never_claims_that_nothing_was_recorded() -> None:
    body = database_unavailable().body().decode()
    assert "Nothing was recorded" not in body
    assert "nothing" not in body.lower()
    assert "same Idempotency-Key" in body
    assert "do not create a new request" in body


def _gateway_like_app() -> FastAPI:
    app = FastAPI()
    install_problem_handlers(app)

    @app.get("/boom")
    def boom() -> None:
        raise OperationalError(f"SELECT '{MARKER}'", {}, ConnectionRefusedError(MARKER))

    return app


def test_u4_a_database_error_is_the_honest_503_and_echoes_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR), TestClient(_gateway_like_app()) as client:
        response = client.get("/boom")
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json() == {
        "type": "about:blank",
        "title": "Service Unavailable",
        "status": 503,
        "detail": EXPECTED_DETAIL,
        "code": "DATABASE_UNAVAILABLE",
    }
    assert MARKER not in response.text
    assert MARKER not in caplog.text


# --- executor: InvariantViolationError ----------------------------------------------------


class _Violating:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, grant_id: uuid.UUID) -> ExecutionOutcome:
        self.calls += 1
        raise InvariantViolationError(f"0 rows for {grant_id} {MARKER}")


@pytest.fixture
def violating() -> _Violating:
    return _Violating()


@pytest.fixture
def executor(violating: _Violating) -> Iterator[TestClient]:
    app = create_app(Settings(executor_token=SecretStr(TOKEN)))

    def store() -> ExecutionStore:
        return violating

    app.dependency_overrides[get_execution_store] = store
    with TestClient(app, raise_server_exceptions=True) as client:
        yield client


def test_u4_an_executor_invariant_violation_is_a_fixed_503(
    executor: TestClient, violating: _Violating, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        response = executor.post(
            EXECUTIONS_PATH,
            content=f'{{"grant_id":"{GRANT}"}}'.encode(),
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
    assert violating.calls == 1
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json() == {
        "type": "about:blank",
        "title": "Service Unavailable",
        "status": 503,
        "detail": EXECUTION_NOT_CONFIRMED_DETAIL,
        "code": "EXECUTION_NOT_CONFIRMED",
    }
    # Nothing echoed: neither the grant id nor the exception text, in the body or logs.
    assert str(GRANT) not in response.text and MARKER not in response.text
    assert MARKER not in caplog.text
    assert "InvariantViolationError" in caplog.text


def test_u4_the_executor_503_body_is_identical_for_every_grant(
    executor: TestClient,
) -> None:
    bodies = {
        executor.post(
            EXECUTIONS_PATH,
            content=f'{{"grant_id":"{uuid.uuid4()}"}}'.encode(),
            headers={"Authorization": f"Bearer {TOKEN}"},
        ).content
        for _ in range(3)
    }
    assert len(bodies) == 1
