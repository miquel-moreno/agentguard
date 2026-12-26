"""The gateway's authentication of the console's routes and `GET /internal/v1/console/session`
(TASK-042; ADR-004 §2 "P2", §5), with a fake store. Against PostgreSQL:
`tests/integration/test_console_sessions.py`."""

import hashlib
import json
import secrets
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from httpx import Response
from pydantic import SecretStr

from agentguard.api import console
from agentguard.api.console_bodies import parse_decision_body
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.config import Settings
from agentguard.domain.accounts import AccountStatus, SessionKind
from agentguard.domain.sessions import ReviewerStanding, SessionSnapshot
from agentguard.main import create_app
from agentguard.persistence.console_sessions import ConsoleSessionRecord
from tests.support import capture_all_logs

PATH = "/internal/v1/console/session"
NOW = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
GOOD = SessionSnapshot(
    kind=SessionKind.FULL,
    generation=1,
    account_generation=1,
    revoked=False,
    idle_expires_at=NOW + timedelta(minutes=30),
    absolute_expires_at=NOW + timedelta(hours=8),
    account_status=AccountStatus.ACTIVE,
    must_change_password=False,
    reviewer=ReviewerStanding.ACTIVE,
    now=NOW,
)


class FakeStore:
    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(32)
        self.snapshot = GOOD
        self.principal: Principal | None = Principal(
            tenant_id=uuid.uuid4(),
            tenant_slug="acme",
            principal_type=PrincipalType.REVIEWER,
            principal_id=uuid.uuid4(),
            name="reviewer-alice",
        )
        self.asked: list[object] = []

    def find(self, token_hash: str) -> ConsoleSessionRecord | None:
        self.asked.append(token_hash)
        if token_hash != hashlib.sha256(self.token.encode()).hexdigest():
            return None
        return ConsoleSessionRecord(self.snapshot, self.principal, "Acme")

    def permitted_tools(self, principal: Principal) -> list[str]:
        self.asked.append(principal)
        return ["payments.refund"]


@pytest.fixture
def store() -> FakeStore:
    return FakeStore()


@pytest.fixture
def service() -> str:
    return secrets.token_urlsafe(32)


@pytest.fixture
def client(store: FakeStore, service: str) -> TestClient:
    settings = {
        "executor_token": SecretStr(secrets.token_urlsafe(32)),
        "console_token": SecretStr(service),
    }
    app = create_app(Settings.model_validate(settings))
    app.dependency_overrides[console.get_console_session_store] = lambda: store
    return TestClient(app)


def _refused(answer: Response, code: str) -> None:
    assert answer.status_code == 401
    assert answer.headers["content-type"] == "application/problem+json"
    assert answer.headers["www-authenticate"] == "Bearer"
    assert answer.json()["code"] == code


def test_who_is_signed_in_and_nothing_else(
    client: TestClient, store: FakeStore, service: str
) -> None:
    headers = {"Authorization": f"Bearer {service}", "X-Console-Session": store.token}
    answer = client.get(PATH, headers=headers)
    assert answer.status_code == 200
    assert answer.json() == {
        "tenant": {"slug": "acme", "name": "Acme"},
        "reviewer": {"name": "reviewer-alice"},
        "tools": ["payments.refund"],
    }
    # One read of the session (its hash, never the token) for the two dependencies and the
    # route, and the tools of the principal that it gave.
    assert store.asked == [hashlib.sha256(store.token.encode()).hexdigest(), store.principal]


def test_the_service_token_is_checked_first_and_exactly_once(
    client: TestClient, store: FakeStore, service: str
) -> None:
    session = ("X-Console-Session", store.token)
    for values in (
        [],
        [""],
        [service],
        [f"Basic {service}"],
        [f"Bearer {secrets.token_urlsafe(32)}"],
        [f"Bearer {store.token}"],  # the session is not a service credential
        [f"Bearer agk_{secrets.token_urlsafe(32)}"],  # an API key: agent's or reviewer's
        [f"Bearer {service}", f"Bearer {service}"],
        [f"Bearer {service}", "Bearer " + "x" * 5000],  # too long is not "not there"
        ["Bearer " + "x" * 5000],
    ):
        headers = [("Authorization", value) for value in values]
        _refused(client.get(PATH, headers=[*headers, session]), "UNAUTHORIZED")
        _refused(client.get(PATH, headers=headers), "UNAUTHORIZED")  # the same without one
    assert store.asked == []


def test_then_exactly_one_well_formed_session_token(
    client: TestClient, store: FakeStore, service: str
) -> None:
    for values in (
        [],
        [""],
        ["short"],
        [store.token[:-1]],
        [store.token + "x"],
        [store.token[:-1] + "."],
        [f" {store.token}x"],
        [f"{store.token}, {store.token}"],
        [store.token, store.token],
        ["x" * 5000],
    ):
        headers = [("Authorization", f"Bearer {service}")]
        headers += [("X-Console-Session", value) for value in values]
        _refused(client.get(PATH, headers=headers), "SESSION_INVALID")
    assert store.asked == []  # no database work for any of them


@pytest.mark.parametrize(
    ("changes", "logged"),
    [
        ({"generation": 2}, "GENERATION"),
        ({"revoked": True}, "REVOKED"),
        ({"idle_expires_at": NOW}, "IDLE_EXPIRED"),
        ({"absolute_expires_at": NOW}, "ABSOLUTE_EXPIRED"),
        ({"account_status": AccountStatus.DISABLED}, "ACCOUNT_NOT_ACTIVE"),
        ({"reviewer": ReviewerStanding.NOT_ACTIVE}, "REVIEWER_NOT_ACTIVE"),
        ({"must_change_password": True}, "MUST_CHANGE_PASSWORD"),
        ({"kind": SessionKind.PASSWORD_CHANGE, "must_change_password": True}, "KIND"),
    ],
)
def test_every_refused_session_is_one_answer(
    client: TestClient,
    store: FakeStore,
    service: str,
    changes: dict[str, object],
    logged: str,
) -> None:
    store.snapshot = replace(GOOD, **changes)  # type: ignore[arg-type]
    good = {"Authorization": f"Bearer {service}", "X-Console-Session": store.token}
    nobody = {**good, "X-Console-Session": secrets.token_urlsafe(32)}
    with capture_all_logs() as logs:
        answer, unknown = (client.get(PATH, headers=headers) for headers in (good, nobody))
    _refused(answer, "SESSION_INVALID")
    assert answer.json() == unknown.json()
    assert len(logs.containing(f"console session refused: {logged}")) == 1
    assert logs.containing(store.token, service) == []
    assert logged == "KIND" or logged not in answer.text
    assert not [item for item in store.asked if isinstance(item, Principal)]


def test_every_route_refuses_a_temporary_passwords_session(
    client: TestClient, store: FakeStore, service: str
) -> None:
    """Each route with its own method, and a body the decision routes accept: only the session
    is wrong, and nothing but the session is read."""
    store.snapshot = replace(GOOD, kind=SessionKind.PASSWORD_CHANGE, must_change_password=True)
    routes = [route for route in console.router.routes if isinstance(route, APIRoute)]
    assert len(routes) == len(console.router.routes)
    asked = sorted((method, route.path) for route in routes for method in route.methods)
    approval = "/internal/v1/console/approvals/{approval_id}"
    assert {("POST", f"{approval}/approve"), ("POST", f"{approval}/reject")} <= set(asked)
    headers = {"Authorization": f"Bearer {service}", "X-Console-Session": store.token}
    decision = {"request_id": str(uuid.uuid4()), "args_fingerprint": "0" * 64}
    assert parse_decision_body(json.dumps(decision).encode()).args_fingerprint == "0" * 64
    for method, template in asked:
        path = template.replace("{approval_id}", str(uuid.uuid4()))
        body = decision if method == "POST" else None
        _refused(client.request(method, path, headers=headers, json=body), "SESSION_INVALID")
    assert store.asked == [hashlib.sha256(store.token.encode()).hexdigest()] * len(asked)


def test_an_account_without_its_reviewer_is_refused(
    client: TestClient, store: FakeStore, service: str
) -> None:
    store.principal = None
    for standing in (ReviewerStanding.NOT_ACTIVE, ReviewerStanding.ACTIVE):
        store.snapshot = replace(GOOD, reviewer=standing)
        headers = {"Authorization": f"Bearer {service}", "X-Console-Session": store.token}
        _refused(client.get(PATH, headers=headers), "SESSION_INVALID")


def test_only_get(client: TestClient, store: FakeStore, service: str) -> None:
    headers = {"Authorization": f"Bearer {service}", "X-Console-Session": store.token}
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        assert client.request(method, PATH, headers=headers).status_code == 405
    assert store.asked == []
