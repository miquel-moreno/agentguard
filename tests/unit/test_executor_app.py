"""DB-free tests of the executor app: service token, body, response mapping, routes.

The T4 store is replaced by a fake, so these pin the HTTP contract; T4 itself is covered
by tests/unit/test_execution_logic.py and the owner-run integration tests.
"""

import logging
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.exc import OperationalError

from agentguard.config import ConfigurationError, Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.execution import ReasonCode
from agentguard.executor.client import EXECUTIONS_PATH
from agentguard.executor.main import create_app, get_execution_store, router, token_matches
from agentguard.executor.service import ExecutionOutcome, ExecutionStore

TOKEN = "unit-test-executor-token-" + "0123456789abcdef"
EXPECTED_401 = (
    b'{"type":"about:blank","title":"Unauthorized","status":401,'
    b'"detail":"Missing or invalid service credentials."}'
)
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")


class FakeExecutions:
    def __init__(self) -> None:
        self.calls: list[uuid.UUID] = []
        self.outcome: ExecutionOutcome | Exception = ExecutionOutcome(
            GRANT, REQUEST, ActionState.SUCCEEDED, ReasonCode.EXECUTED, decided=True
        )

    def execute(self, grant_id: uuid.UUID) -> ExecutionOutcome:
        self.calls.append(grant_id)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


@pytest.fixture
def executions() -> FakeExecutions:
    return FakeExecutions()


@pytest.fixture
def app(executions: FakeExecutions) -> FastAPI:
    application = create_app(Settings(executor_token=SecretStr(TOKEN)))

    def store() -> ExecutionStore:
        return executions

    application.dependency_overrides[get_execution_store] = store
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def _post(client: TestClient, body: bytes, **headers: str) -> Any:
    return client.post(EXECUTIONS_PATH, content=body, headers=headers)


def _body(grant_id: uuid.UUID = GRANT) -> bytes:
    return f'{{"grant_id":"{grant_id}"}}'.encode()


AUTH = {"Authorization": f"Bearer {TOKEN}"}


# --- startup ------------------------------------------------------------------------------


@pytest.mark.parametrize("token", [None, "", "x" * 31])
def test_app_refuses_to_start_without_a_usable_token(token: str | None) -> None:
    settings = Settings(executor_token=None if token is None else SecretStr(token))
    with pytest.raises(ConfigurationError) as excinfo:
        create_app(settings)
    assert "AGENTGUARD_EXECUTOR_TOKEN" in str(excinfo.value)
    if token:
        assert token not in str(excinfo.value)


def test_the_router_has_only_the_execution_route() -> None:
    assert [(r.path, r.methods) for r in router.routes] == [(EXECUTIONS_PATH, {"POST"})]


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/healthz", "/readyz"])
def test_no_other_routes(client: TestClient, path: str) -> None:
    assert client.get(path, headers=AUTH).status_code == 404


# --- token --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer "},
        {"Authorization": f"Basic {TOKEN}"},
        {"Authorization": f"Bearer {TOKEN}x"},
        {"Authorization": f"Bearer {TOKEN[:-1]}"},
        {"Authorization": f"Bearer {TOKEN.upper()}"},
        {"Authorization": TOKEN},
    ],
    ids=["missing", "no-token", "empty", "basic", "longer", "shorter", "case", "no-scheme"],
)
def test_every_token_failure_is_an_identical_401_without_touching_the_store(
    client: TestClient, executions: FakeExecutions, headers: dict[str, str]
) -> None:
    response = _post(client, _body(), **headers)

    assert response.status_code == 401
    assert response.content == EXPECTED_401
    assert response.headers["www-authenticate"] == "Bearer"
    assert executions.calls == []


def test_token_is_checked_before_the_body(client: TestClient, executions: FakeExecutions) -> None:
    response = _post(client, b"not json")
    assert response.status_code == 401
    assert executions.calls == []


def test_duplicate_authorization_headers_are_rejected(
    client: TestClient, executions: FakeExecutions
) -> None:
    response = client.post(
        EXECUTIONS_PATH,
        content=_body(),
        headers=[("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")],
    )
    assert response.status_code == 401
    assert executions.calls == []


def test_scheme_is_case_insensitive(client: TestClient) -> None:
    assert _post(client, _body(), Authorization=f"bearer {TOKEN}").status_code == 200


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([f"Bearer {TOKEN}"], True),
        ([], False),
        ([f"Bearer {TOKEN}", f"Bearer {TOKEN}"], False),
        (["Bearer "], False),
    ],
)
def test_token_matches(values: list[str], expected: bool) -> None:
    assert token_matches(values, TOKEN.encode()) is expected


# --- body and outcomes --------------------------------------------------------------------


def test_success_returns_the_outcome(client: TestClient, executions: FakeExecutions) -> None:
    response = _post(client, _body(), **AUTH)

    assert response.status_code == 200
    assert response.json() == {
        "grant_id": str(GRANT),
        "request_id": str(REQUEST),
        "state": "SUCCEEDED",
        "reason_code": "EXECUTED",
    }
    assert executions.calls == [GRANT]


@pytest.mark.parametrize(
    ("state", "reason"),
    [
        (ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE),
        (ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED),
        (ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED),
        (ActionState.FAILED, ReasonCode.INTEGRITY_ERROR),
    ],
)
def test_decided_outcomes_without_effect_are_200(
    client: TestClient, executions: FakeExecutions, state: ActionState, reason: ReasonCode
) -> None:
    executions.outcome = ExecutionOutcome(GRANT, REQUEST, state, reason, decided=True)

    response = _post(client, _body(), **AUTH)

    assert response.status_code == 200
    assert (response.json()["state"], response.json()["reason_code"]) == (state, reason)


@pytest.mark.parametrize(
    "outcome",
    [
        ExecutionOutcome(GRANT, None, None, ReasonCode.GRANT_NOT_USABLE, decided=False),
        ExecutionOutcome(
            GRANT, REQUEST, ActionState.SUCCEEDED, ReasonCode.GRANT_NOT_USABLE, decided=False
        ),
        ExecutionOutcome(
            GRANT, REQUEST, ActionState.UNKNOWN, ReasonCode.REQUEST_NOT_EXECUTING, decided=False
        ),
    ],
    ids=["unknown-grant", "used-grant", "not-executing"],
)
def test_refusals_are_one_identical_409(
    client: TestClient, executions: FakeExecutions, outcome: ExecutionOutcome
) -> None:
    executions.outcome = outcome

    response = _post(client, _body(), **AUTH)

    assert response.status_code == 409
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json() == {
        "type": "about:blank",
        "title": "Conflict",
        "status": 409,
        "detail": "The grant cannot be used.",
        "code": "GRANT_NOT_USABLE",
    }


def test_database_error_is_503(client: TestClient, executions: FakeExecutions) -> None:
    executions.outcome = OperationalError("SELECT", {}, ConnectionRefusedError("down"))

    response = _post(client, _body(), **AUTH)

    assert response.status_code == 503
    assert "SELECT" not in response.text and "down" not in response.text


MARKER = "MARKER-77aa"


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        f'{{"grant_id":"{MARKER}"}}'.encode(),
        f'{{"grant_id":"{GRANT}","amount_minor":1}}'.encode(),
        f'{{"grant_id":"{GRANT}","{MARKER}":1}}'.encode(),
        f'{{"grant_id":"{GRANT}","grant_id":"{GRANT}"}}'.encode(),
        b'{"grant_id":1}',
        f'{{"grant_id":"{{{GRANT}}}"}}'.encode(),
        f'{{"grant_id":"{GRANT.hex}"}}'.encode(),
        b'{"grant_id":"' + b"a" * 2000 + b'"}',
    ],
    ids=[
        "empty",
        "not-json",
        "array",
        "missing",
        "not-uuid",
        "arguments",
        "extra",
        "duplicate",
        "int",
        "braces",
        "unhyphenated",
        "too-large",
    ],
)
def test_only_a_grant_id_is_accepted(
    client: TestClient, executions: FakeExecutions, body: bytes
) -> None:
    response = _post(client, body, **AUTH)

    assert response.status_code == 400
    assert response.json()["code"] == "INVALID_REQUEST"
    assert MARKER not in response.text
    assert executions.calls == []


# --- correlation id (logs only) -----------------------------------------------------------


def test_gateway_correlation_id_reaches_the_executor_logs_only(
    client: TestClient, executions: FakeExecutions, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="agentguard")
    correlation = str(uuid.uuid4())

    refused = _post(
        client, _body(), Authorization="Bearer wrong", **{"X-Correlation-Id": correlation}
    )
    accepted = _post(client, _body(), **AUTH, **{"X-Correlation-Id": correlation})

    assert refused.status_code == 401
    [record] = [r for r in caplog.records if r.name == "agentguard.executor.main"]
    assert record.getMessage() == f"[correlation_id={correlation}] executor authentication failed"
    # T4 is still called with the grant id alone.
    assert accepted.status_code == 200
    assert executions.calls == [GRANT]
    assert correlation not in accepted.text
