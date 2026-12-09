"""Integration: action requests, decision persistence, idempotency, immutability (TASK-007a).

Two kinds of tests share the seeded module database:

- through the app, connected as `gateway_app` with the executor run in-process as
  `executor_app` (TASK-008: a new `allow` request is executed before the response). API
  keys are issued at test time (nothing secret in the repo), every request uses a fresh
  Idempotency-Key, so tests do not depend on each other's order; rows committed here
  stay in the module database until it is dropped;
- on the `db` fixture (superuser, rolled back): repository calls, privileges via
  SET LOCAL ROLE, and the state machine / immutability trigger.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, create_engine, text

from agentguard.auth.keys import ApiKey
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.db import build_engine
from agentguard.domain.actions import ActionState, args_fingerprint, request_hash
from agentguard.domain.canonical import canonical_text, sha256_hex
from agentguard.domain.strict_json import parse_strict_json
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.main import create_app
from agentguard.persistence.actions import (
    EVENT_REQUESTED,
    EngineActionStore,
    SubmitResult,
    get_action,
    submit_action,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT, seed_id
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    EXECUTOR,
    GATEWAY,
    INSUFFICIENT_PRIVILEGE,
    POLICY_ADMIN,
    UNIQUE_VIOLATION,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.services import InProcessExecutor

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
ACME_AGENT_ID = seed_id("acme/agent/support-bot")
ACME_POLICY = seed_id("acme/policy/1")
ACME_AGENT = Principal(ACME, "acme", PrincipalType.AGENT, ACME_AGENT_ID, "support-bot")
ORDER_1 = seed_id("acme/order-1")  # customer ada (in scope), total 3000
ORDER_2 = seed_id("acme/order-2")  # customer ben (in scope), total 12000
ORDER_3 = seed_id("acme/order-3")  # customer ada (in scope), total 25000, only refunded once
# Customer ben (in scope), total 50000; no committed request in this module. TASK-017: the
# rolled-back repository tests below expect an allow-band AUTHORIZED; on ORDER_1 the
# requests committed earlier in this module now count towards the cumulative amount.
ORDER_4 = seed_id("acme/order-4")
DEMO_SHA = sha256_hex(DEMO_POLICY_DOCUMENT)


# --- fixtures and helpers -----------------------------------------------------------------


@pytest.fixture(scope="module")
def app_engine(module_database_url: str, first_seed_counts: dict[str, int]) -> Iterator[Engine]:
    engine = build_engine(Settings(database_url=module_database_url))
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def client(gateway_engine: Engine, executor_engine: Engine) -> Iterator[TestClient]:
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    app = create_app(settings, executor_client=InProcessExecutor(executor_engine))
    with TestClient(app) as test_client:
        yield test_client


def _issue(engine: Engine, tenant: str, name: str) -> ApiKey:
    with engine.begin() as connection:
        return issue_key(connection, tenant, PrincipalType.AGENT, name).key


@pytest.fixture(scope="module")
def acme_key(app_engine: Engine) -> ApiKey:
    return _issue(app_engine, "acme", "support-bot")


@pytest.fixture(scope="module")
def globex_key(app_engine: Engine) -> ApiKey:
    return _issue(app_engine, "globex", "support-bot")


@pytest.fixture(scope="module")
def other_acme_key(app_engine: Engine) -> ApiKey:
    name = f"test-agent-{uuid.uuid4().hex[:8]}"
    with app_engine.begin() as connection:
        connection.execute(
            text("INSERT INTO agent_principals (tenant_id, name) VALUES (:tenant_id, :name)"),
            {"tenant_id": ACME, "name": name},
        )
    return _issue(app_engine, "acme", name)


def _new_key() -> str:
    return f"it-{uuid.uuid4().hex}"


def _refund_body(order_id: uuid.UUID, amount: int) -> dict[str, Any]:
    return {
        "tool": "refund.create",
        "version": 1,
        "arguments": {"order_id": str(order_id), "amount_minor": amount, "currency": "EUR"},
    }


def _refund_call(order_id: uuid.UUID, amount: int) -> ToolCall:
    return validate_tool_call("refund.create", 1, _refund_body(order_id, amount)["arguments"])


def _post(
    client: TestClient,
    key: ApiKey,
    idempotency_key: str,
    body: object,
    correlation_id: uuid.UUID | None = None,
) -> Any:
    headers = {"Authorization": f"Bearer {key.value}", "Idempotency-Key": idempotency_key}
    if correlation_id is not None:
        headers["X-Correlation-Id"] = str(correlation_id)
    if isinstance(body, bytes):
        return client.post("/v1/actions", content=body, headers=headers)
    return client.post("/v1/actions", json=body, headers=headers)


def _rows(engine: Engine, agent_id: uuid.UUID, idempotency_key: str) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT * FROM action_requests "
                    "WHERE agent_id = :agent_id AND idempotency_key = :key"
                ),
                {"agent_id": agent_id, "key": idempotency_key},
            ).all()
        )


def _audit(engine: Engine, request_id: str) -> list[Any]:
    with engine.connect() as connection:
        return list(
            connection.execute(
                text(
                    "SELECT * FROM audit_events "
                    "WHERE event_type = :event AND payload->>'request_id' = :request_id"
                ),
                {"event": EVENT_REQUESTED, "request_id": request_id},
            ).all()
        )


def _audit_by_correlation(engine: Engine, correlation_id: uuid.UUID) -> int:
    with engine.connect() as connection:
        count: int = connection.execute(
            text("SELECT count(*) FROM audit_events WHERE correlation_id = :c"),
            {"c": correlation_id},
        ).scalar_one()
    return count


# --- decision persistence through the app -------------------------------------------------


@pytest.mark.parametrize(
    ("order_id", "amount", "state", "effect", "reason_code", "rule_id"),
    [
        # Executed before the response (TASK-008); ORDER_3 is refunded by no other test.
        (ORDER_3, 1_000, "SUCCEEDED", "allow", "REFUND_WITHIN_AUTO_LIMIT", "refund-allow-small"),
        (
            ORDER_2,
            6_000,
            "PENDING_APPROVAL",
            "require_approval",
            "REFUND_NEEDS_APPROVAL",
            "refund-require-approval",
        ),
        (
            ORDER_1,
            30_000,
            "DENIED",
            "deny",
            "REFUND_ABOVE_APPROVAL_LIMIT",
            "refund-deny-above-approval-limit",
        ),
    ],
    ids=["allow", "require_approval", "deny"],
)
def test_decision_is_persisted_with_the_request(
    client: TestClient,
    app_engine: Engine,
    acme_key: ApiKey,
    order_id: uuid.UUID,
    amount: int,
    state: str,
    effect: str,
    reason_code: str,
    rule_id: str,
) -> None:
    key = _new_key()
    correlation = uuid.uuid4()

    response = _post(client, acme_key, key, _refund_body(order_id, amount), correlation)

    assert response.status_code == 201, response.content
    body = response.json()
    assert body["state"] == state
    assert body["decision"] == {
        "effect": effect,
        "reason_code": reason_code,
        "rule_id": rule_id,
        "policy_version_id": str(ACME_POLICY),
    }
    assert body["correlation_id"] == str(correlation)

    [row] = _rows(app_engine, ACME_AGENT_ID, key)
    assert str(row.id) == body["id"]
    assert (row.tenant_id, row.agent_id) == (ACME, ACME_AGENT_ID)
    assert (row.tool_id, row.tool_version, row.resource_id) == ("refund.create", 1, order_id)
    assert row.args_canonical == (
        f'{{"amount_minor":{amount},"currency":"EUR","order_id":"{order_id}"}}'
    )
    assert (row.state, row.effect, row.reason_code, row.rule_id) == (
        state,
        effect,
        reason_code,
        rule_id,
    )
    assert (row.policy_version_id, row.policy_sha256) == (ACME_POLICY, DEMO_SHA)
    assert row.correlation_id == correlation
    assert row.decided_at is not None and row.created_at <= row.updated_at

    [event] = _audit(app_engine, body["id"])
    assert (event.tenant_id, event.actor_type, event.actor_id) == (
        ACME,
        "agent",
        str(ACME_AGENT_ID),
    )
    assert event.correlation_id == correlation
    assert event.payload == {
        "request_id": body["id"],
        "tool_id": "refund.create",
        "tool_version": 1,
        "effect": effect,
        "reason_code": reason_code,
    }

    fetched = client.get(
        f"/v1/actions/{body['id']}", headers={"Authorization": f"Bearer {acme_key.value}"}
    )
    assert fetched.status_code == 200
    assert fetched.json() == body


def test_stored_fingerprint_recomputes_from_stored_columns(
    client: TestClient, app_engine: Engine, acme_key: ApiKey
) -> None:
    key = _new_key()
    assert _post(client, acme_key, key, _refund_body(ORDER_1, 1_234)).status_code == 201
    [row] = _rows(app_engine, ACME_AGENT_ID, key)

    args = parse_strict_json(row.args_canonical.encode("utf-8"), 16 * 1024)

    assert canonical_text(args) == row.args_canonical  # stored text is exactly JCS
    assert row.args_fingerprint == args_fingerprint(
        tenant_id=row.tenant_id,
        principal_id=row.agent_id,
        tool_id=row.tool_id,
        tool_version=row.tool_version,
        resource_id=row.resource_id,
        args=args,
        request_id=row.id,
        policy_version_id=row.policy_version_id,
    )
    assert row.request_hash == request_hash(row.tool_id, row.tool_version, args)


# --- idempotency --------------------------------------------------------------------------


def test_replay_returns_the_same_request_without_new_rows(
    client: TestClient, app_engine: Engine, acme_key: ApiKey
) -> None:
    key = _new_key()
    body = _refund_body(ORDER_1, 1_000)

    first = _post(client, acme_key, key, body)
    replay = _post(client, acme_key, key, body, uuid.uuid4())

    assert (first.status_code, replay.status_code) == (201, 200)
    assert replay.json() == first.json()  # including the original correlation id
    assert len(_rows(app_engine, ACME_AGENT_ID, key)) == 1
    assert len(_audit(app_engine, first.json()["id"])) == 1


def test_same_key_with_a_different_body_is_409_and_changes_nothing(
    client: TestClient, app_engine: Engine, acme_key: ApiKey
) -> None:
    key = _new_key()
    first = _post(client, acme_key, key, _refund_body(ORDER_1, 1_000))
    [before] = _rows(app_engine, ACME_AGENT_ID, key)

    conflict = _post(client, acme_key, key, _refund_body(ORDER_1, 1_001))

    assert first.status_code == 201
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"
    assert _rows(app_engine, ACME_AGENT_ID, key) == [before]
    assert len(_audit(app_engine, first.json()["id"])) == 1


def test_twenty_concurrent_submissions_with_one_key_create_one_request(
    module_database_url: str, first_seed_counts: dict[str, int], app_engine: Engine
) -> None:
    workers = 20
    engine = create_engine(module_database_url, pool_size=workers, max_overflow=0)
    key = _new_key()
    call = _refund_call(ORDER_1, 1_000)
    barrier = threading.Barrier(workers)

    def submit(_: int) -> SubmitResult:
        # Each worker holds its own connection and transaction before the barrier, so
        # all 20 inserts race for real.
        with engine.begin() as connection:
            barrier.wait(timeout=30)
            return submit_action(connection, ACME_AGENT, call, key, uuid.uuid4())

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(submit, range(workers)))
    finally:
        engine.dispose()

    assert len({result.action.id for result in results}) == 1
    assert sum(result.created for result in results) == 1
    [row] = _rows(app_engine, ACME_AGENT_ID, key)
    assert row.id == results[0].action.id
    assert len(_audit(app_engine, str(row.id))) == 1


def test_engine_store_replays_and_reads_back(app_engine: Engine) -> None:
    store = EngineActionStore(app_engine)
    key = _new_key()
    call = _refund_call(ORDER_1, 999)

    first = store.submit(ACME_AGENT, call, key, uuid.uuid4())
    second = store.submit(ACME_AGENT, call, key, uuid.uuid4())

    assert first.created and not second.created
    assert second.action == first.action
    assert store.get(ACME_AGENT, first.action.id) == first.action


# --- rejected submissions leave no trace --------------------------------------------------

_ORDER = str(ORDER_1)


@pytest.mark.parametrize(
    ("raw", "status", "code"),
    [
        (b'{"tool": "refund.create", "version": 1, "arguments": {', 400, "INVALID_JSON"),
        (
            (
                '{"tool":"refund.create","version":1,"arguments":'
                f'{{"order_id":"{_ORDER}","amount_minor":10.00,"currency":"EUR"}}}}'
            ).encode(),
            400,
            "FLOAT_NOT_ALLOWED",
        ),
        (
            (
                '{"tool":"refund.create","version":1,"arguments":'
                f'{{"order_id":"{_ORDER}","amount_minor":1,"amount_minor":9,"currency":"EUR"}}}}'
            ).encode(),
            400,
            "DUPLICATE_KEY",
        ),
        (
            (
                '{"tool":"refund.create","version":1,"arguments":'
                f'{{"order_id":"{_ORDER}","amount_minor":1,"currency":"EUR","note":"x"}}}}'
            ).encode(),
            422,
            "INVALID_ARGS",
        ),
        (
            (
                '{"tool":"refund.create","version":1,"priority":1,"arguments":'
                f'{{"order_id":"{_ORDER}","amount_minor":1,"currency":"EUR"}}}}'
            ).encode(),
            422,
            "INVALID_REQUEST",
        ),
        (
            f'{{"tool":"refund.delete","version":1,"arguments":{{"order_id":"{_ORDER}"}}}}'.encode(),
            422,
            "UNKNOWN_TOOL",
        ),
    ],
    ids=["malformed", "float-amount", "duplicate-key", "unknown-field", "unknown-top", "tool"],
)
def test_rejected_submission_creates_no_row_and_no_audit_event(
    client: TestClient, app_engine: Engine, acme_key: ApiKey, raw: bytes, status: int, code: str
) -> None:
    key = _new_key()
    correlation = uuid.uuid4()

    response = _post(client, acme_key, key, raw, correlation)

    assert response.status_code == status, response.content
    assert response.json()["code"] == code
    assert _rows(app_engine, ACME_AGENT_ID, key) == []
    assert _audit_by_correlation(app_engine, correlation) == 0


# --- reading ------------------------------------------------------------------------------


def test_get_is_an_identical_404_outside_the_agent(
    client: TestClient, acme_key: ApiKey, other_acme_key: ApiKey, globex_key: ApiKey
) -> None:
    created = _post(client, acme_key, _new_key(), _refund_body(ORDER_1, 1_000)).json()

    def get(key: ApiKey, action_id: str) -> Any:
        return client.get(
            f"/v1/actions/{action_id}", headers={"Authorization": f"Bearer {key.value}"}
        )

    misses = [
        get(other_acme_key, created["id"]),  # same tenant, other agent
        get(globex_key, created["id"]),  # other tenant
        get(acme_key, str(uuid.uuid4())),  # nonexistent
        get(acme_key, "not-a-uuid"),  # malformed
    ]

    assert get(acme_key, created["id"]).status_code == 200
    assert {r.status_code for r in misses} == {404}
    assert len({r.content for r in misses}) == 1


# --- repository on the rolled-back superuser connection -----------------------------------


def test_gateway_role_can_run_t1_and_read_back(db: Connection) -> None:
    set_local_role(db, GATEWAY)

    result = submit_action(db, ACME_AGENT, _refund_call(ORDER_4, 500), _new_key(), uuid.uuid4())

    assert result.created
    assert result.action.state is ActionState.AUTHORIZED
    assert get_action(db, ACME_AGENT, result.action.id) == result.action


def test_replay_never_re_evaluates_the_policy(db: Connection) -> None:
    key = _new_key()
    call = _refund_call(ORDER_4, 1_000)
    first = submit_action(db, ACME_AGENT, call, key, uuid.uuid4())
    assert first.action.state is ActionState.AUTHORIZED

    db.execute(
        text(
            "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
            "WHERE tenant_id = :tenant_id AND status = 'published'"
        ),
        {"tenant_id": ACME},
    )
    replay = submit_action(db, ACME_AGENT, call, key, uuid.uuid4())
    fresh = submit_action(db, ACME_AGENT, call, _new_key(), uuid.uuid4())

    # The replay returns the stored decision; a new request sees the revocation.
    assert replay == SubmitResult(first.action, created=False)
    assert (fresh.action.state, fresh.action.reason_code) == (ActionState.DENIED, "NO_POLICY")
    assert fresh.action.policy_version_id is None


# --- trigger and privileges ---------------------------------------------------------------


def _authorized_request(db: Connection) -> uuid.UUID:
    result = submit_action(db, ACME_AGENT, _refund_call(ORDER_4, 700), _new_key(), uuid.uuid4())
    assert result.action.state is ActionState.AUTHORIZED
    return result.action.id


_SET_STATE = "UPDATE action_requests SET state = :state WHERE id = :id"


def test_gateway_cannot_change_arguments(db: Connection) -> None:
    request_id = _authorized_request(db)
    set_local_role(db, GATEWAY)
    expect_sqlstate(
        db,
        "UPDATE action_requests SET args_canonical = '{}' WHERE id = :id",
        {"id": request_id},
        INSUFFICIENT_PRIVILEGE,
    )


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE action_requests SET args_canonical = '{}' WHERE id = :id",
        "UPDATE action_requests SET args_fingerprint = repeat('0', 64) WHERE id = :id",
        "UPDATE action_requests SET effect = 'deny', state = 'DENIED' WHERE id = :id",
        "UPDATE action_requests SET policy_version_id = NULL, policy_sha256 = NULL WHERE id = :id",
        "UPDATE action_requests SET idempotency_key = 'changed' WHERE id = :id",
        "UPDATE action_requests SET created_at = clock_timestamp() WHERE id = :id",
        # Even together with a legal transition.
        "UPDATE action_requests SET state = 'EXECUTING', reason_code = 'X' WHERE id = :id",
    ],
)
def test_trigger_rejects_content_changes_even_for_the_owner(db: Connection, sql: str) -> None:
    request_id = _authorized_request(db)
    expect_sqlstate(
        db,
        sql,
        {"id": request_id},
        CHECK_VIOLATION,
        "action_requests_immutable",
    )


@pytest.mark.parametrize("target", ["AUTHORIZED", "PENDING_APPROVAL", "RECEIVED"])
def test_trigger_rejects_transitions_outside_the_state_machine(db: Connection, target: str) -> None:
    request_id = _authorized_request(db)
    expect_sqlstate(
        db,
        _SET_STATE,
        {"id": request_id, "state": target},
        CHECK_VIOLATION,
        "action_requests_state_transition",
    )


def test_trigger_rejects_succeeded_without_execution_for_an_effectful_tool(
    db: Connection,
) -> None:
    # AUTHORIZED -> SUCCEEDED exists only for read-only tools without a grant (0010,
    # TASK-013); a refund must go through a grant and T4, even for the owner.
    request_id = _authorized_request(db)
    expect_sqlstate(
        db,
        _SET_STATE,
        {"id": request_id, "state": "SUCCEEDED"},
        CHECK_VIOLATION,
        "action_requests_read_only_success",
    )


def test_executor_moves_authorized_to_executing_and_updated_at_advances(db: Connection) -> None:
    request_id = _authorized_request(db)
    before = db.execute(
        text("SELECT updated_at FROM action_requests WHERE id = :id"), {"id": request_id}
    ).scalar_one()
    set_local_role(db, EXECUTOR)

    result = db.execute(text(_SET_STATE), {"id": request_id, "state": "EXECUTING"})

    assert result.rowcount == 1
    state, updated_at = db.execute(
        text("SELECT state, updated_at FROM action_requests WHERE id = :id"), {"id": request_id}
    ).one()
    assert state == "EXECUTING"
    assert updated_at > before


def test_final_state_is_never_overwritten(db: Connection) -> None:
    request_id = _authorized_request(db)
    db.execute(text(_SET_STATE), {"id": request_id, "state": "EXECUTING"})
    db.execute(text(_SET_STATE), {"id": request_id, "state": "SUCCEEDED"})
    # ADR-002: a late timeout must not turn SUCCEEDED into UNKNOWN.
    expect_sqlstate(
        db,
        _SET_STATE,
        {"id": request_id, "state": "UNKNOWN"},
        CHECK_VIOLATION,
        "action_requests_state_transition",
    )


def test_policy_admin_can_revoke_a_pending_request(db: Connection) -> None:
    result = submit_action(db, ACME_AGENT, _refund_call(ORDER_2, 6_000), _new_key(), uuid.uuid4())
    assert result.action.state is ActionState.PENDING_APPROVAL
    set_local_role(db, POLICY_ADMIN)

    updated = db.execute(text(_SET_STATE), {"id": result.action.id, "state": "REVOKED"})

    assert updated.rowcount == 1


_COPY_ROW = (
    "INSERT INTO action_requests (id, tenant_id, agent_id, tool_id, tool_version, "
    "resource_id, args_canonical, args_fingerprint, request_hash, idempotency_key, "
    "correlation_id, state, effect, reason_code, rule_id, policy_version_id, policy_sha256) "
    "SELECT gen_random_uuid(), tenant_id, agent_id, tool_id, tool_version, resource_id, "
    "args_canonical, args_fingerprint, request_hash, :key, correlation_id, :state, :effect, "
    "reason_code, rule_id, policy_version_id, :policy_sha256 "
    "FROM action_requests WHERE id = :id"
)


@pytest.mark.parametrize(
    ("overrides", "sqlstate", "constraint"),
    [
        ({"state": "EXECUTING"}, CHECK_VIOLATION, "action_requests_initial_state"),
        ({"effect": "deny"}, CHECK_VIOLATION, "action_requests_initial_state"),
        (
            {"effect": "require_approval", "state": "DENIED"},
            CHECK_VIOLATION,
            "action_requests_initial_state",
        ),
        ({"key": "has space"}, CHECK_VIOLATION, "ck_action_requests_idempotency_key_format"),
        ({"key": "k" * 129}, CHECK_VIOLATION, "ck_action_requests_idempotency_key_format"),
        ({"policy_sha256": "F" * 64}, CHECK_VIOLATION, "ck_action_requests_policy_sha256_hex"),
        ({"state": "BOGUS", "effect": "bogus"}, CHECK_VIOLATION, None),
        ({"key": None}, UNIQUE_VIOLATION, "uq_action_requests_idempotency"),
    ],
)
def test_insert_constraints(
    db: Connection, overrides: dict[str, Any], sqlstate: str, constraint: str | None
) -> None:
    source_id = _authorized_request(db)
    source_key = db.execute(
        text("SELECT idempotency_key FROM action_requests WHERE id = :id"), {"id": source_id}
    ).scalar_one()
    params: dict[str, Any] = {
        "id": source_id,
        "key": _new_key(),
        "state": "AUTHORIZED",
        "effect": "allow",
        "policy_sha256": DEMO_SHA,
    } | overrides
    if params["key"] is None:
        params["key"] = source_key
    expect_sqlstate(db, _COPY_ROW, params, sqlstate, constraint)


def test_copy_row_statement_is_valid_when_consistent(db: Connection) -> None:
    source_id = _authorized_request(db)
    params = {
        "id": source_id,
        "key": _new_key(),
        "state": "AUTHORIZED",
        "effect": "allow",
        "policy_sha256": DEMO_SHA,
    }
    assert db.execute(text(_COPY_ROW), params).rowcount == 1


# --- migration round trip -----------------------------------------------------------------


def test_downgrade_to_0004_drops_table_and_trigger_function(fresh_database_url: str) -> None:
    engine = create_engine(fresh_database_url)
    exists = text(
        "SELECT to_regclass('public.action_requests') IS NOT NULL, "
        "to_regprocedure('public.action_requests_guard()') IS NOT NULL"
    )
    try:
        migrate(fresh_database_url)
        downgrade(fresh_database_url, "0004_api_credentials")
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (False, False)

        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert tuple(connection.execute(exists).one()) == (True, True)
    finally:
        engine.dispose()
