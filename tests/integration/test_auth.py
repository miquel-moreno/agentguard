"""Integration: API key issuance, authentication, revocation and audit (TASK-005).

Keys are issued at test time through the CLI functions against the module database and
the app is pointed at the same database. Principals and keys created here use unique
names, so tests in this module do not depend on each other's order.
Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import json
import logging
import uuid
from collections.abc import Iterator
from typing import Annotated

import pytest
from fastapi import Depends
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from agentguard.auth.dependencies import require_agent
from agentguard.auth.keys import ApiKey, generate_key, hash_key, parse_key
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli import keys as keys_cli
from agentguard.cli.keys import (
    ACTOR_TYPE,
    EVENT_ISSUED,
    EVENT_REVOKED,
    IssuedKey,
    KeyCommandError,
    RevokeOutcome,
    issue_key,
    revoke_key,
)
from agentguard.config import Settings
from agentguard.db import build_engine
from agentguard.main import create_app
from agentguard.seed import seed_id
from tests.support import UnusedExecutor

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
EXPECTED_401_BODY = (
    b'{"type":"about:blank","title":"Unauthorized","status":401,'
    b'"detail":"Missing or invalid credentials."}'
)


@pytest.fixture(scope="module")
def app_engine(module_database_url: str, first_seed_counts: dict[str, int]) -> Iterator[Engine]:
    """Engine built like the app and the CLI build theirs (hidden params, capped logger)."""
    engine = build_engine(Settings(database_url=module_database_url))
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def client(module_database_url: str, first_seed_counts: dict[str, int]) -> Iterator[TestClient]:
    app = create_app(Settings(database_url=module_database_url), executor_client=UnusedExecutor())

    # Test-only route: the application registers no agent-only route yet.
    def agent_only(principal: Annotated[Principal, Depends(require_agent)]) -> dict[str, str]:
        return {"name": principal.name}

    app.add_api_route("/test/agent-only", agent_only)
    with TestClient(app) as test_client:
        yield test_client


def _issue(engine: Engine, tenant: str, principal_type: PrincipalType, name: str) -> IssuedKey:
    with engine.begin() as connection:
        return issue_key(connection, tenant, principal_type, name)


def _revoke(engine: Engine, prefix: str) -> RevokeOutcome:
    with engine.begin() as connection:
        return revoke_key(connection, prefix)


def _new_agent(engine: Engine, tenant_id: uuid.UUID = ACME) -> str:
    name = f"test-agent-{uuid.uuid4().hex[:8]}"
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO agent_principals (tenant_id, name, status) "
                "VALUES (:tenant_id, :name, 'active')"
            ),
            {"tenant_id": tenant_id, "name": name},
        )
    return name


def _disable_agent(engine: Engine, name: str) -> None:
    with engine.begin() as connection:
        connection.execute(
            text("UPDATE agent_principals SET status = 'disabled' WHERE name = :name"),
            {"name": name},
        )


def _bearer(key: ApiKey) -> dict[str, str]:
    return {"Authorization": f"Bearer {key.value}"}


@pytest.mark.parametrize(
    ("tenant", "principal_type", "name"),
    [
        ("acme", PrincipalType.AGENT, "support-bot"),
        ("acme", PrincipalType.REVIEWER, "reviewer-alice"),
        ("globex", PrincipalType.AGENT, "support-bot"),
        ("globex", PrincipalType.REVIEWER, "reviewer-carol"),
    ],
)
def test_issued_key_authenticates_whoami(
    client: TestClient, app_engine: Engine, tenant: str, principal_type: PrincipalType, name: str
) -> None:
    issued = _issue(app_engine, tenant, principal_type, name)

    response = client.get("/v1/whoami", headers=_bearer(issued.key))

    assert response.status_code == 200
    assert response.json() == {
        "tenant": tenant,
        "principal_type": principal_type.value,
        "name": name,
    }


def test_only_prefix_and_hash_are_stored(app_engine: Engine) -> None:
    issued = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot")

    with app_engine.connect() as connection:
        row = connection.execute(
            text("SELECT * FROM api_credentials WHERE id = :id"), {"id": issued.credential_id}
        ).one()
    stored = row._asdict()
    assert stored["key_prefix"] == issued.key.prefix
    assert stored["key_hash"] == hash_key(issued.key)
    assert stored["agent_id"] == seed_id("acme/agent/support-bot")
    assert stored["reviewer_id"] is None
    assert stored["revoked_at"] is None
    assert issued.key.value not in repr(stored)
    assert issued.key.secret not in repr(stored)


def test_every_401_variant_has_an_identical_body(client: TestClient, app_engine: Engine) -> None:
    valid = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot").key
    revoked = _issue(app_engine, "acme", PrincipalType.REVIEWER, "reviewer-bob").key
    assert _revoke(app_engine, revoked.prefix) is RevokeOutcome.REVOKED
    disabled_name = _new_agent(app_engine)
    disabled = _issue(app_engine, "acme", PrincipalType.AGENT, disabled_name).key
    _disable_agent(app_engine, disabled_name)
    wrong_secret = ApiKey(prefix=valid.prefix, secret=generate_key().secret)

    variants: dict[str, dict[str, str]] = {
        "missing-header": {},
        "wrong-scheme": {"Authorization": f"Basic {valid.value}"},
        "malformed-key": {"Authorization": "Bearer not-an-agentguard-key"},
        "unknown-prefix": _bearer(generate_key()),
        "wrong-secret": _bearer(wrong_secret),
        "revoked-key": _bearer(revoked),
        "disabled-principal": _bearer(disabled),
    }

    bodies: dict[str, bytes] = {}
    for variant, headers in variants.items():
        response = client.get("/v1/whoami", headers=headers)
        assert response.status_code == 401, variant
        assert response.headers["content-type"] == "application/problem+json", variant
        assert response.headers["www-authenticate"] == "Bearer", variant
        bodies[variant] = response.content

    assert set(bodies.values()) == {EXPECTED_401_BODY}
    # Sanity: the valid key itself still works.
    assert client.get("/v1/whoami", headers=_bearer(valid)).status_code == 200


def test_reviewer_key_on_agent_only_dependency_is_403(
    client: TestClient, app_engine: Engine
) -> None:
    reviewer = _issue(app_engine, "acme", PrincipalType.REVIEWER, "reviewer-alice").key
    agent = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot").key

    forbidden = client.get("/test/agent-only", headers=_bearer(reviewer))
    allowed = client.get("/test/agent-only", headers=_bearer(agent))

    assert forbidden.status_code == 403
    assert forbidden.headers["content-type"] == "application/problem+json"
    assert forbidden.json()["status"] == 403
    assert allowed.status_code == 200


def test_revoked_key_is_401(client: TestClient, app_engine: Engine) -> None:
    key = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot").key
    assert client.get("/v1/whoami", headers=_bearer(key)).status_code == 200

    assert _revoke(app_engine, key.prefix) is RevokeOutcome.REVOKED

    response = client.get("/v1/whoami", headers=_bearer(key))
    assert response.status_code == 401
    assert response.content == EXPECTED_401_BODY


def test_revoke_is_idempotent_and_reports_unknown_prefixes(app_engine: Engine) -> None:
    key = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot").key

    assert _revoke(app_engine, key.prefix) is RevokeOutcome.REVOKED
    assert _revoke(app_engine, key.prefix) is RevokeOutcome.ALREADY_REVOKED
    assert _revoke(app_engine, generate_key().prefix) is RevokeOutcome.NOT_FOUND


def test_disabled_principal_is_401(client: TestClient, app_engine: Engine) -> None:
    name = _new_agent(app_engine)
    key = _issue(app_engine, "acme", PrincipalType.AGENT, name).key
    assert client.get("/v1/whoami", headers=_bearer(key)).status_code == 200

    _disable_agent(app_engine, name)

    response = client.get("/v1/whoami", headers=_bearer(key))
    assert response.status_code == 401
    assert response.content == EXPECTED_401_BODY


def test_issue_refuses_unknown_or_disabled_principals(app_engine: Engine) -> None:
    name = _new_agent(app_engine)
    _disable_agent(app_engine, name)

    with pytest.raises(KeyCommandError):
        _issue(app_engine, "acme", PrincipalType.AGENT, name)
    with pytest.raises(KeyCommandError):
        _issue(app_engine, "acme", PrincipalType.AGENT, "no-such-agent")
    # A principal name from another tenant does not resolve in this tenant.
    with pytest.raises(KeyCommandError):
        _issue(app_engine, "acme", PrincipalType.REVIEWER, "reviewer-carol")
    # An agent name is not a reviewer name.
    with pytest.raises(KeyCommandError):
        _issue(app_engine, "acme", PrincipalType.REVIEWER, "support-bot")


def test_logs_contain_neither_key_nor_hash_after_a_full_cycle(
    client: TestClient, app_engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    issued = _issue(app_engine, "acme", PrincipalType.AGENT, "support-bot")
    key = issued.key
    wrong = ApiKey(prefix=key.prefix, secret=generate_key().secret)
    responses = [
        client.get("/v1/whoami", headers=_bearer(key)),
        client.get("/v1/whoami", headers=_bearer(wrong)),
        client.get("/v1/whoami", headers={"Authorization": f"Basic {key.value}"}),
    ]
    _revoke(app_engine, key.prefix)
    responses.append(client.get("/v1/whoami", headers=_bearer(key)))

    assert [r.status_code for r in responses] == [200, 401, 401, 401]
    assert caplog.records, "expected some log output during the cycle"
    logged = caplog.text + "".join(
        f"{r.getMessage()}{r.args!r}{r.exc_text or ''}" for r in caplog.records
    )
    for secret in (key.value, key.secret, hash_key(key), wrong.value, wrong.secret):
        assert secret not in logged
    assert hash_key(wrong) not in logged


def test_audit_events_for_issue_and_revoke_hold_no_secrets(app_engine: Engine) -> None:
    issued = _issue(app_engine, "acme", PrincipalType.REVIEWER, "reviewer-alice")
    _revoke(app_engine, issued.key.prefix)

    with app_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT tenant_id, actor_type, actor_id, event_type, payload::text "
                "FROM audit_events WHERE payload->>'credential_id' = :credential_id ORDER BY id"
            ),
            {"credential_id": str(issued.credential_id)},
        ).all()

    assert [r.event_type for r in rows] == [EVENT_ISSUED, EVENT_REVOKED]
    for row in rows:
        assert row.tenant_id == ACME
        assert row.actor_type == ACTOR_TYPE
        payload_text: str = row.payload
        for secret in (issued.key.value, issued.key.secret, hash_key(issued.key)):
            assert secret not in payload_text
        payload = json.loads(payload_text)
        assert payload["key_prefix"] == issued.key.prefix
        assert payload["principal_type"] == "reviewer"
        assert payload["principal_id"] == str(seed_id("acme/reviewer/reviewer-alice"))
        assert not {"key", "key_hash", "secret", "hash"} & payload.keys()


def test_cli_main_issues_once_and_revokes(
    client: TestClient,
    module_database_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AGENTGUARD_DATABASE_URL", module_database_url)
    # The keys CLI connects with the admin URL (TASK-008); point it at this module's database.
    monkeypatch.setenv("AGENTGUARD_ADMIN_DATABASE_URL", module_database_url)

    assert keys_cli.main(["issue", "--tenant", "globex", "--reviewer", "reviewer-dave"]) == 0
    issued = capsys.readouterr()
    printed_key = issued.out.strip()
    key = parse_key(printed_key)
    assert issued.out == f"{printed_key}\n"
    assert printed_key not in issued.err  # the key goes to stdout only, once
    assert client.get("/v1/whoami", headers=_bearer(key)).json() == {
        "tenant": "globex",
        "principal_type": "reviewer",
        "name": "reviewer-dave",
    }

    assert keys_cli.main(["revoke", "--prefix", key.prefix]) == 0
    assert client.get("/v1/whoami", headers=_bearer(key)).status_code == 401
    assert keys_cli.main(["revoke", "--prefix", generate_key().prefix]) == 1
    assert keys_cli.main(["issue", "--tenant", "globex", "--agent", "nobody"]) == 1
    assert printed_key not in capsys.readouterr().out
