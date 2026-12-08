"""Unit tests for the auth dependencies and /v1/whoami against an in-memory credential store.

The real store is covered by the integration tests; here the decision logic (401 vs 403,
identical bodies, no timing shortcut, no secrets in logs) is checked without a database.
"""

import logging
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Annotated

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentguard.auth import keys as keys_module
from agentguard.auth.dependencies import (
    get_credential_store,
    require_agent,
    require_reviewer,
)
from agentguard.auth.keys import ApiKey, generate_key, hash_key
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.config import Settings
from agentguard.main import create_app
from agentguard.persistence.credentials import CredentialRecord, CredentialStore
from tests.support import UnusedExecutor

EXPECTED_401_BODY = (
    b'{"type":"about:blank","title":"Unauthorized","status":401,'
    b'"detail":"Missing or invalid credentials."}'
)

AGENT = Principal(uuid.uuid4(), "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
REVIEWER = Principal(uuid.uuid4(), "acme", PrincipalType.REVIEWER, uuid.uuid4(), "reviewer-alice")


class FakeStore:
    def __init__(self) -> None:
        self.records: dict[str, CredentialRecord] = {}
        self.lookups: list[str] = []

    def add(self, principal: Principal, *, revoked: bool = False, active: bool = True) -> ApiKey:
        key = generate_key()
        self.records[key.prefix] = CredentialRecord(
            key_hash=hash_key(key), revoked=revoked, principal_active=active, principal=principal
        )
        return key

    def find_by_prefix(self, prefix: str) -> CredentialRecord | None:
        self.lookups.append(prefix)
        return self.records.get(prefix)


@pytest.fixture
def store() -> FakeStore:
    return FakeStore()


@pytest.fixture
def app(store: FakeStore) -> FastAPI:
    application = create_app(Settings(), executor_client=UnusedExecutor())

    def fake_store() -> CredentialStore:
        return store

    application.dependency_overrides[get_credential_store] = fake_store

    # Test-only routes; the application itself registers none of these.
    def agent_only(principal: Annotated[Principal, Depends(require_agent)]) -> dict[str, str]:
        return {"name": principal.name}

    def reviewer_only(
        principal: Annotated[Principal, Depends(require_reviewer)],
    ) -> dict[str, str]:
        return {"name": principal.name}

    application.add_api_route("/test/agent-only", agent_only)
    application.add_api_route("/test/reviewer-only", reviewer_only)
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def _bearer(key: ApiKey) -> dict[str, str]:
    return {"Authorization": f"Bearer {key.value}"}


def test_whoami_returns_agent_identity(client: TestClient, store: FakeStore) -> None:
    response = client.get("/v1/whoami", headers=_bearer(store.add(AGENT)))

    assert response.status_code == 200
    assert response.json() == {"tenant": "acme", "principal_type": "agent", "name": "support-bot"}


def test_whoami_returns_reviewer_identity(client: TestClient, store: FakeStore) -> None:
    response = client.get("/v1/whoami", headers=_bearer(store.add(REVIEWER)))

    assert response.status_code == 200
    assert response.json() == {
        "tenant": "acme",
        "principal_type": "reviewer",
        "name": "reviewer-alice",
    }


def test_scheme_is_case_insensitive(client: TestClient, store: FakeStore) -> None:
    key = store.add(AGENT)
    response = client.get("/v1/whoami", headers={"Authorization": f"bearer {key.value}"})
    assert response.status_code == 200


def _unauthorized_variants(store: FakeStore) -> dict[str, dict[str, str]]:
    valid = store.add(AGENT)
    revoked = store.add(AGENT, revoked=True)
    disabled = store.add(replace(AGENT, name="disabled-bot"), active=False)
    wrong_secret = ApiKey(prefix=valid.prefix, secret=generate_key().secret)
    return {
        "missing-header": {},
        "empty-header": {"Authorization": ""},
        "scheme-only": {"Authorization": "Bearer"},
        "scheme-and-space": {"Authorization": "Bearer "},
        "wrong-scheme": {"Authorization": f"Basic {valid.value}"},
        "token-without-scheme": {"Authorization": valid.value},
        "double-space": {"Authorization": f"Bearer  {valid.value}"},
        "malformed-key": {"Authorization": "Bearer not-an-agentguard-key"},
        "unknown-prefix": _bearer(generate_key()),
        "wrong-secret": _bearer(wrong_secret),
        "revoked-key": _bearer(revoked),
        "disabled-principal": _bearer(disabled),
    }


def test_every_authentication_failure_is_an_identical_401(
    client: TestClient, store: FakeStore
) -> None:
    variants = _unauthorized_variants(store)

    bodies: dict[str, bytes] = {}
    for name, headers in variants.items():
        response = client.get("/v1/whoami", headers=headers)
        assert response.status_code == 401, name
        assert response.headers["content-type"] == "application/problem+json", name
        assert response.headers["www-authenticate"] == "Bearer", name
        bodies[name] = response.content

    assert set(bodies.values()) == {EXPECTED_401_BODY}


def test_duplicate_authorization_headers_are_rejected(client: TestClient, store: FakeStore) -> None:
    key = store.add(AGENT)
    response = client.get(
        "/v1/whoami",
        headers=[("Authorization", f"Bearer {key.value}"), ("Authorization", "Bearer x")],
    )
    assert response.status_code == 401
    assert response.content == EXPECTED_401_BODY


def test_unknown_prefix_is_looked_up_and_hashed(
    client: TestClient, store: FakeStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    hashed: list[str] = []
    real_hash_key = keys_module.hash_key

    def spy(key: ApiKey) -> str:
        hashed.append(key.prefix)
        return real_hash_key(key)

    monkeypatch.setattr(keys_module, "hash_key", spy)
    unknown = generate_key()

    response = client.get("/v1/whoami", headers=_bearer(unknown))

    assert response.status_code == 401
    assert store.lookups == [unknown.prefix]
    assert hashed == [unknown.prefix]


def test_reviewer_key_on_agent_only_route_is_403(client: TestClient, store: FakeStore) -> None:
    response = client.get("/test/agent-only", headers=_bearer(store.add(REVIEWER)))

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["status"] == 403
    assert "www-authenticate" not in response.headers


def test_agent_key_on_reviewer_only_route_is_403(client: TestClient, store: FakeStore) -> None:
    response = client.get("/test/reviewer-only", headers=_bearer(store.add(AGENT)))
    assert response.status_code == 403


def test_matching_principal_type_passes_typed_routes(client: TestClient, store: FakeStore) -> None:
    agent = client.get("/test/agent-only", headers=_bearer(store.add(AGENT)))
    reviewer = client.get("/test/reviewer-only", headers=_bearer(store.add(REVIEWER)))

    assert (agent.status_code, agent.json()) == (200, {"name": "support-bot"})
    assert (reviewer.status_code, reviewer.json()) == (200, {"name": "reviewer-alice"})


def test_invalid_key_on_typed_route_is_401_not_403(client: TestClient) -> None:
    response = client.get("/test/agent-only", headers=_bearer(generate_key()))
    assert response.status_code == 401
    assert response.content == EXPECTED_401_BODY


def test_tenant_and_principal_ignore_query_and_body(client: TestClient, store: FakeStore) -> None:
    key = store.add(AGENT)
    response = client.request(
        "GET",
        "/v1/whoami?tenant=globex&principal_type=reviewer&name=evil",
        headers=_bearer(key),
        json={"tenant": "globex", "principal_type": "reviewer", "name": "evil"},
    )
    assert response.json() == {"tenant": "acme", "principal_type": "agent", "name": "support-bot"}


def test_logs_contain_neither_key_nor_hash(
    client: TestClient, store: FakeStore, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    key = store.add(AGENT)
    revoked = store.add(AGENT, revoked=True)
    wrong = ApiKey(prefix=key.prefix, secret=generate_key().secret)

    for presented in (key, revoked, wrong):
        client.get("/v1/whoami", headers=_bearer(presented))

    assert any("authentication failed" in r.getMessage() for r in caplog.records)
    logged = caplog.text + "".join(repr(r.args) for r in caplog.records)
    for secret in (key, revoked, wrong):
        assert secret.value not in logged
        assert secret.secret not in logged
        assert hash_key(secret) not in logged
