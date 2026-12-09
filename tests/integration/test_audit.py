"""Integration: correlated, append-only audit trail and the trace CLI (TASK-010).

Every scenario runs through the real code paths as the real logins (gateway app, T1-T3
as `gateway_app`, T4 as `executor_app` through the in-process executor), then checks
the stored events of the request with `verify_chain` (no violations) and runs the trace
CLI on them (exit 0). The superuser (`module_engine`) only sets up isolated tenants and
reviewers, issues keys, moves deadlines, revokes policies and tampers on purpose.

The last test sweeps every audit payload in this module's database for forbidden keys,
so it must stay last in the file.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import json
import threading
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, create_engine, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli import audit as audit_cli
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ReviewReason, Verdict
from agentguard.domain.audit import ViolationKind, forbidden_keys
from agentguard.executor.client import UnavailableCode
from agentguard.executor.service import EngineExecutionStore
from agentguard.main import create_app
from agentguard.persistence.actions import submit_action
from agentguard.persistence.approvals import EngineApprovalStore
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from agentguard.persistence.locks import lock_policy_exclusive
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    INSUFFICIENT_PRIVILEGE,
    POLICY_ADMIN,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.invariants import payload_violations
from tests.integration.services import (
    InProcessExecutor,
    Tenant,
    make_reviewer,
    make_tenant,
    refund_call,
)

pytestmark = pytest.mark.integration

ALLOW_AMOUNT = 1_000  # demo policy: <= 5000 allow
APPROVAL_AMOUNT = 6_000  # 5001-20000 require_approval
DENY_AMOUNT = 30_000  # above 20000 deny
APPEND_ONLY = "audit_events_append_only"

_DISABLE_APPROVAL_GUARD = "ALTER TABLE approvals DISABLE TRIGGER trg_approvals_guard"
_ENABLE_APPROVAL_GUARD = "ALTER TABLE approvals ENABLE TRIGGER trg_approvals_guard"
_EXPIRE_APPROVAL = (
    "UPDATE approvals SET created_at = clock_timestamp() - interval '10 minutes', "
    "expires_at = clock_timestamp() - interval '1 second' WHERE id = :approval_id"
)


# --- fixtures and helpers -----------------------------------------------------------------


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-1")


@pytest.fixture
def api(gateway_engine: Engine, executor_engine: Engine) -> Iterator[tuple[TestClient, Any]]:
    executor = InProcessExecutor(executor_engine)
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    with TestClient(create_app(settings, executor_client=executor)) as client:
        yield client, executor


def _key(admin: Engine, slug: str, principal_type: PrincipalType, name: str) -> str:
    with admin.begin() as connection:
        return issue_key(connection, slug, principal_type, name).key.value


def _auth(key: str, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}", **extra}


def _post_action(
    client: TestClient, agent_key: str, tenant: Tenant, amount: int, idempotency_key: str = ""
) -> Any:
    return client.post(
        "/v1/actions",
        json={
            "tool": "refund.create",
            "version": 1,
            "arguments": {
                "order_id": str(tenant.order_id),
                "amount_minor": amount,
                "currency": "EUR",
            },
        },
        headers=_auth(
            agent_key,
            **{"Idempotency-Key": idempotency_key or f"it-{uuid.uuid4().hex}"},
            **{"X-Correlation-Id": str(uuid.uuid4())},
        ),
    )


def _submit(client: TestClient, admin: Engine, tenant: Tenant, amount: int) -> dict[str, Any]:
    response = _post_action(
        client, _key(admin, tenant.slug, PrincipalType.AGENT, "agent"), tenant, amount
    )
    assert response.status_code == 201, response.content
    body: dict[str, Any] = response.json()
    # The response header names the request's audit chain.
    assert response.headers["X-Correlation-Id"] == body["correlation_id"]
    return body


def _approval_id(admin: Engine, request_id: uuid.UUID) -> uuid.UUID:
    with admin.connect() as connection:
        value: uuid.UUID = connection.execute(
            text("SELECT id FROM approvals WHERE action_request_id = :r"), {"r": request_id}
        ).scalar_one()
    return value


def _decide(
    client: TestClient, admin: Engine, reviewer: Principal, approval_id: uuid.UUID, verb: str
) -> Any:
    key = _key(admin, reviewer.tenant_slug, PrincipalType.REVIEWER, reviewer.name)
    return client.post(f"/v1/approvals/{approval_id}/{verb}", headers=_auth(key))


def _as_admin(admin: Engine, *statements: str, **params: Any) -> None:
    with admin.begin() as connection:
        for statement in statements:
            connection.execute(text(statement), params)


def _expire_approval(admin: Engine, approval_id: uuid.UUID) -> None:
    _as_admin(
        admin,
        _DISABLE_APPROVAL_GUARD,
        _EXPIRE_APPROVAL,
        _ENABLE_APPROVAL_GUARD,
        approval_id=approval_id,
    )


def _revoke_policy(admin: Engine, tenant: Tenant) -> None:
    with admin.begin() as connection:
        lock_policy_exclusive(connection, tenant.policy_id)
        connection.execute(
            text(
                "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
                "WHERE id = :id"
            ),
            {"id": tenant.policy_id},
        )


def _event_count(admin: Engine, request_id: uuid.UUID) -> int:
    with admin.connect() as connection:
        count: int = connection.execute(
            text("SELECT count(*) FROM audit_events WHERE payload->>'request_id' = :r"),
            {"r": str(request_id)},
        ).scalar_one()
    return count


def _trace(
    admin: Engine, slug: str, request_id: uuid.UUID, capsys: pytest.CaptureFixture[str]
) -> tuple[int, list[dict[str, Any]], str]:
    capsys.readouterr()  # drop anything printed before
    code = audit_cli.main(["trace", "--tenant", slug, "--request", str(request_id)], engine=admin)
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines()]
    return code, lines, captured.err


def _assert_valid_chain(
    admin: Engine,
    tenant: Tenant,
    request_id: uuid.UUID,
    expected_state: ActionState,
    expected_events: list[str],
    capsys: pytest.CaptureFixture[str],
) -> list[dict[str, Any]]:
    """verify_chain finds nothing and the CLI exits 0; returns the printed events."""
    with admin.connect() as connection:
        trace = audit_cli.trace_request(connection, tenant.slug, request_id)
    assert trace is not None and trace.verdict is not None
    assert trace.verdict.current_state is expected_state
    assert trace.verdict.violations == ()
    assert [e.record.event_type for e in trace.events] == expected_events

    code, lines, err = _trace(admin, tenant.slug, request_id, capsys)
    assert (code, err) == (0, "")
    *events, verdict = lines
    assert verdict == {
        "request_id": str(request_id),
        "current_state": expected_state.value,
        "violations": [],
    }
    assert [e["event_type"] for e in events] == expected_events
    assert len({e["correlation_id"] for e in events}) == 1
    return events


# --- scenarios: every chain is valid ------------------------------------------------------


def test_allow_succeeded(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    body = _submit(client, module_engine, tenant, ALLOW_AMOUNT)
    assert body["state"] == "SUCCEEDED"
    # The executor got the request's correlation id with the grant.
    assert executor.correlation_ids == [uuid.UUID(body["correlation_id"])]
    events = _assert_valid_chain(
        module_engine,
        tenant,
        uuid.UUID(body["id"]),
        ActionState.SUCCEEDED,
        ["action.requested", "action.grant_issued", "action.executed"],
        capsys,
    )
    assert {e["correlation_id"] for e in events} == {body["correlation_id"]}


def test_approve_succeeded(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    body = _submit(client, module_engine, tenant, APPROVAL_AMOUNT)
    request_id = uuid.UUID(body["id"])
    response = _decide(
        client, module_engine, reviewer, _approval_id(module_engine, request_id), "approve"
    )
    assert response.json()["state"] == "SUCCEEDED"
    assert response.headers["X-Correlation-Id"] == body["correlation_id"]
    assert executor.correlation_ids == [uuid.UUID(body["correlation_id"])]
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.SUCCEEDED,
        [
            "action.requested",
            "action.approval_requested",
            "action.approved",
            "action.grant_issued",
            "action.executed",
        ],
        capsys,
    )


def test_reject(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    body = _submit(client, module_engine, tenant, APPROVAL_AMOUNT)
    request_id = uuid.UUID(body["id"])
    response = _decide(
        client, module_engine, reviewer, _approval_id(module_engine, request_id), "reject"
    )
    assert response.json()["state"] == "REJECTED"
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.REJECTED,
        ["action.requested", "action.approval_requested", "action.rejected"],
        capsys,
    )


def test_approve_after_the_deadline(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    body = _submit(client, module_engine, tenant, APPROVAL_AMOUNT)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_id(module_engine, request_id)
    _expire_approval(module_engine, approval_id)
    response = _decide(client, module_engine, reviewer, approval_id, "approve")
    assert (response.status_code, response.json()["code"]) == (409, "APPROVAL_EXPIRED")
    assert response.headers["X-Correlation-Id"] == body["correlation_id"]
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.EXPIRED,
        ["action.requested", "action.approval_requested", "action.approval_expired"],
        capsys,
    )


def test_deadline_between_t3_and_t4(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with gateway_engine.begin() as connection:
        submitted = submit_action(
            connection,
            tenant.agent,
            refund_call(tenant.order_id, APPROVAL_AMOUNT),
            f"it-{uuid.uuid4().hex}",
            uuid.uuid4(),
        )
    request_id = submitted.action.id
    approval_id = _approval_id(module_engine, request_id)
    outcome = EngineApprovalStore(gateway_engine).review(
        reviewer, approval_id, Verdict.APPROVE, uuid.uuid4()
    )
    assert outcome is not None and outcome.reason is ReviewReason.APPROVED
    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, request_id)
    assert isinstance(issued, GrantIssued)
    _expire_approval(module_engine, approval_id)

    result = EngineExecutionStore(executor_engine).execute(issued.grant_id)

    assert result.state is ActionState.EXPIRED
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.EXPIRED,
        [
            "action.requested",
            "action.approval_requested",
            "action.approved",
            "action.grant_issued",
            "action.expired",
        ],
        capsys,
    )


def test_policy_revoked_before_approve(
    module_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    body = _submit(client, module_engine, tenant, APPROVAL_AMOUNT)
    request_id = uuid.UUID(body["id"])
    _revoke_policy(module_engine, tenant)
    response = _decide(
        client, module_engine, reviewer, _approval_id(module_engine, request_id), "approve"
    )
    assert response.json()["code"] == "POLICY_REVOKED"
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.REVOKED,
        ["action.requested", "action.approval_requested", "action.revoked"],
        capsys,
    )


def test_insufficient_balance(
    module_engine: Engine,
    first_seed_counts: dict[str, int],
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    small = make_tenant(module_engine, total_minor=3_000)
    body = _submit(client, module_engine, small, 4_000)  # allow, beyond the order total
    assert body["state"] == "FAILED"
    _assert_valid_chain(
        module_engine,
        small,
        uuid.UUID(body["id"]),
        ActionState.FAILED,
        ["action.requested", "action.grant_issued", "action.failed"],
        capsys,
    )


def test_executor_timeout_is_unknown(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    executor.fail_before = UnavailableCode.TIMEOUT
    body = _submit(client, module_engine, tenant, ALLOW_AMOUNT)
    assert body["state"] == "UNKNOWN"
    _assert_valid_chain(
        module_engine,
        tenant,
        uuid.UUID(body["id"]),
        ActionState.UNKNOWN,
        ["action.requested", "action.grant_issued", "action.outcome_unknown"],
        capsys,
    )


def test_deny(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    body = _submit(client, module_engine, tenant, DENY_AMOUNT)
    assert body["state"] == "DENIED"
    assert executor.calls == []
    _assert_valid_chain(
        module_engine,
        tenant,
        uuid.UUID(body["id"]),
        ActionState.DENIED,
        ["action.requested"],
        capsys,
    )


def test_replay_adds_no_event(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    agent_key = _key(module_engine, tenant.slug, PrincipalType.AGENT, "agent")
    idempotency_key = f"it-{uuid.uuid4().hex}"
    first = _post_action(client, agent_key, tenant, ALLOW_AMOUNT, idempotency_key)
    request_id = uuid.UUID(first.json()["id"])
    before = _event_count(module_engine, request_id)

    replay = _post_action(client, agent_key, tenant, ALLOW_AMOUNT, idempotency_key)

    assert (first.status_code, replay.status_code) == (201, 200)
    assert replay.headers["X-Correlation-Id"] == first.json()["correlation_id"]
    assert _event_count(module_engine, request_id) == before == 3
    assert len(executor.calls) == 1
    _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.SUCCEEDED,
        ["action.requested", "action.grant_issued", "action.executed"],
        capsys,
    )


def test_ten_concurrent_approvals_leave_one_approved_event_and_a_valid_chain(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, executor = api
    reviewers = [make_reviewer(module_engine, tenant, f"reviewer-{n}") for n in range(2)]
    keys = [_key(module_engine, tenant.slug, PrincipalType.REVIEWER, r.name) for r in reviewers]
    body = _submit(client, module_engine, tenant, APPROVAL_AMOUNT)
    request_id = uuid.UUID(body["id"])
    approval_id = _approval_id(module_engine, request_id)
    barrier = threading.Barrier(10)

    def approve(n: int) -> Any:
        barrier.wait(timeout=30)
        return client.post(f"/v1/approvals/{approval_id}/approve", headers=_auth(keys[n % 2]))

    with ThreadPoolExecutor(max_workers=10) as pool:
        responses = list(pool.map(approve, range(10)))

    assert sorted(r.status_code for r in responses) == [200] + [409] * 9
    assert {r.headers["X-Correlation-Id"] for r in responses} == {body["correlation_id"]}
    assert len(executor.calls) == 1
    events = _assert_valid_chain(
        module_engine,
        tenant,
        request_id,
        ActionState.SUCCEEDED,
        [
            "action.requested",
            "action.approval_requested",
            "action.approved",
            "action.grant_issued",
            "action.executed",
        ],
        capsys,
    )
    assert [e["event_type"] for e in events].count("action.approved") == 1


# --- the trace CLI ------------------------------------------------------------------------


def test_trace_with_another_tenants_slug_prints_nothing_about_the_request(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    request_id = uuid.UUID(_submit(client, module_engine, tenant, DENY_AMOUNT)["id"])
    other = make_tenant(module_engine)

    for slug in (other.slug, f"no-such-{uuid.uuid4().hex[:8]}"):
        code, lines, err = _trace(module_engine, slug, request_id, capsys)
        assert (code, lines) == (2, [])
        assert err == audit_cli.NOT_FOUND_MESSAGE + "\n"
        assert str(request_id) not in err and slug not in err

    unknown = uuid.uuid4()
    code, lines, err = _trace(module_engine, tenant.slug, unknown, capsys)
    assert (code, lines, err) == (2, [], audit_cli.NOT_FOUND_MESSAGE + "\n")


def test_trace_by_correlation_lists_the_tenants_events_only(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    body = _submit(client, module_engine, tenant, ALLOW_AMOUNT)
    correlation = body["correlation_id"]
    other = make_tenant(module_engine)

    capsys.readouterr()
    code = audit_cli.main(
        ["trace", "--tenant", tenant.slug, "--correlation", correlation], engine=module_engine
    )
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert code == 0
    assert [e["event_type"] for e in lines] == [
        "action.requested",
        "action.grant_issued",
        "action.executed",
    ]
    assert {e["payload"]["request_id"] for e in lines} == {body["id"]}

    code = audit_cli.main(
        ["trace", "--tenant", other.slug, "--correlation", correlation], engine=module_engine
    )
    captured = capsys.readouterr()
    assert (code, captured.out) == (2, "")


def test_a_stray_executed_event_on_a_denied_request_is_reported(
    module_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    capsys: pytest.CaptureFixture[str],
) -> None:
    client, _executor = api
    body = _submit(client, module_engine, tenant, DENY_AMOUNT)
    # Shaped exactly like a real executor event: only the state path is wrong.
    _as_admin(
        module_engine,
        "INSERT INTO audit_events "
        "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
        "VALUES (:t, 'service', 'executor', 'action.executed', :c, CAST(:p AS jsonb))",
        t=tenant.tenant_id,
        c=uuid.UUID(body["correlation_id"]),
        p=json.dumps(
            {
                "request_id": body["id"],
                "grant_id": str(uuid.uuid4()),
                "reason_code": "EXECUTED",
                "refund_id": str(uuid.uuid4()),
            }
        ),
    )

    code, lines, _err = _trace(module_engine, tenant.slug, uuid.UUID(body["id"]), capsys)

    assert code == 3
    verdict = lines[-1]
    assert verdict["current_state"] == "DENIED"
    kinds = {v["kind"] for v in verdict["violations"]}
    # TASK-019 (approved extension of this exact set): the stray event also has no
    # earlier grant_issued, follows the terminal action.requested(deny) and is a second
    # event into a final state (verify_chain); its grant_id and refund_id name no stored
    # row (verify_request_evidence).
    assert kinds == {
        ViolationKind.ILLEGAL_TRANSITION,
        ViolationKind.FINAL_STATE_MISMATCH,
        ViolationKind.MISSING_GRANT_ISSUED,
        ViolationKind.EVENT_AFTER_TERMINAL,
        ViolationKind.DUPLICATE_TERMINAL_EVENT,
        ViolationKind.GRANT_ROW_MISMATCH,
        ViolationKind.REFUND_ROW_MISMATCH,
    }
    [illegal] = [v for v in verdict["violations"] if v["kind"] == "ILLEGAL_TRANSITION"]
    assert illegal["event_id"] == lines[-2]["id"]
    assert illegal["detail"] == "action.executed: DENIED -> SUCCEEDED"


# --- append-only --------------------------------------------------------------------------


def _any_event_id(connection: Connection) -> int:
    event_id: int = connection.execute(text("SELECT max(id) FROM audit_events")).scalar_one()
    assert event_id is not None
    return event_id


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_events SET event_type = 'tampered' WHERE id = :id",
        "UPDATE audit_events SET payload = '{}'::jsonb WHERE id = :id",
        "DELETE FROM audit_events WHERE id = :id",
        "TRUNCATE audit_events",
        "TRUNCATE audit_events, tenants CASCADE",
    ],
    ids=["update-type", "update-payload", "delete", "truncate", "truncate-cascade"],
)
def test_the_owner_cannot_change_or_remove_audit_events(db: Connection, sql: str) -> None:
    _submit_direct(db)
    expect_sqlstate(db, sql, {"id": _any_event_id(db)}, CHECK_VIOLATION, APPEND_ONLY)


def _submit_direct(connection: Connection) -> None:
    """Make sure at least one audit row exists (rolled back with the test)."""
    connection.execute(
        text(
            "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
            "VALUES (NULL, 'operator-cli', 'test', 'api_credential.revoked', '{}'::jsonb)"
        )
    )


_APP_LOGIN_STATEMENTS = [
    "UPDATE audit_events SET event_type = 'tampered' WHERE id = :id",
    "DELETE FROM audit_events WHERE id = :id",
    "TRUNCATE audit_events",
]


@pytest.mark.parametrize("sql", _APP_LOGIN_STATEMENTS, ids=["update", "delete", "truncate"])
@pytest.mark.parametrize("login", ["gateway", "executor"])
def test_app_logins_lack_the_privilege(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    api: tuple[TestClient, InProcessExecutor],
    login: str,
    sql: str,
) -> None:
    client, _executor = api
    _submit(client, module_engine, tenant, DENY_AMOUNT)
    with module_engine.connect() as connection:
        event_id = _any_event_id(connection)
    engine = gateway_engine if login == "gateway" else executor_engine
    with engine.connect() as connection:  # closing rolls the failed transaction back
        expect_sqlstate(connection, sql, {"id": event_id}, INSUFFICIENT_PRIVILEGE)


@pytest.mark.parametrize("sql", _APP_LOGIN_STATEMENTS, ids=["update", "delete", "truncate"])
def test_policy_admin_role_lacks_the_privilege(db: Connection, sql: str) -> None:
    _submit_direct(db)
    event_id = _any_event_id(db)
    set_local_role(db, POLICY_ADMIN)
    expect_sqlstate(db, sql, {"id": event_id}, INSUFFICIENT_PRIVILEGE)


def test_inserting_is_still_allowed_for_the_owner(db: Connection) -> None:
    before = db.execute(text("SELECT count(*) FROM audit_events")).scalar_one()
    _submit_direct(db)
    assert db.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == before + 1


# --- migration round trip -----------------------------------------------------------------

_OBJECTS = text(
    "SELECT "
    "(SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid = 'public.audit_events'::regclass "
    " AND tgname IN ('trg_audit_events_append_only', 'trg_audit_events_no_truncate')), "
    "to_regprocedure('public.audit_events_append_only()') IS NOT NULL, "
    "to_regclass('public.ix_audit_events_tenant_request') IS NOT NULL, "
    "to_regclass('public.ix_audit_events_tenant_correlation') IS NOT NULL"
)


def test_migration_0008_round_trip(fresh_database_url: str) -> None:
    engine = create_engine(fresh_database_url)
    insert = text(
        "INSERT INTO audit_events (actor_type, actor_id, event_type, payload) "
        "VALUES ('operator-cli', 'test', 'api_credential.revoked', '{}'::jsonb) RETURNING id"
    )
    update = "UPDATE audit_events SET actor_id = 'changed' WHERE id = :id"
    try:
        migrate(fresh_database_url)
        with engine.begin() as connection:
            assert tuple(connection.execute(_OBJECTS).one()) == (2, True, True, True)
            event_id = connection.execute(insert).scalar_one()

        downgrade(fresh_database_url, "0007_approvals")
        with engine.connect() as connection:
            assert tuple(connection.execute(_OBJECTS).one()) == (0, False, False, False)
            assert connection.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == 1
            # Without the triggers the owner could change a row (rolled back here).
            assert connection.execute(text(update), {"id": event_id}).rowcount == 1
            connection.rollback()

        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert tuple(connection.execute(_OBJECTS).one()) == (2, True, True, True)
            assert connection.execute(text("SELECT count(*) FROM audit_events")).scalar_one() == 1
            expect_sqlstate(connection, update, {"id": event_id}, CHECK_VIOLATION, APPEND_ONLY)
    finally:
        engine.dispose()


# --- final sweep (keep last) --------------------------------------------------------------


def test_no_audit_payload_in_the_database_holds_a_forbidden_key(module_engine: Engine) -> None:
    with module_engine.connect() as connection:
        rows = connection.execute(text("SELECT id, event_type, payload FROM audit_events")).all()
    # The scenarios above wrote request chains and credential events in this database.
    assert {row.event_type for row in rows} >= {
        "action.requested",
        "action.approval_requested",
        "action.approved",
        "action.rejected",
        "action.approval_expired",
        "action.grant_issued",
        "action.executed",
        "action.expired",
        "action.revoked",
        "action.failed",
        "action.outcome_unknown",
        "api_credential.issued",
    }
    offending = {row.id: sorted(forbidden_keys(row.payload)) for row in rows}
    assert {k: v for k, v in offending.items() if v} == {}


def test_every_audit_payload_value_in_the_database_has_its_shape(module_engine: Engine) -> None:
    # TASK-018 (M02): key names are not enough; every stored value of every event of this
    # module's scenarios (all tenants, credential and policy events included) must have
    # its catalogued shape.
    assert payload_violations(module_engine, None) == {}
