"""The independent SQL oracle and the complete trace against planted inconsistencies
(TASK-019, external audit M03/M04; owner-run: needs PostgreSQL).

Expectations fixed by the Tech Lead before implementation:

- I1: inside ONE admin transaction that is rolled back at the end (the module database
  stays clean), plant each inconsistency; the raw-SQL oracle
  (`tests.integration.invariants.oracle_violations`) reports it, and so does the trace
  (`agentguard.cli.audit.trace_request` + `render`): exit 3 with the expected code.
  One plant runs as the executor role: its privileges allow a refund for a DENIED
  request (the M04 limit: the guarantees are properties of the service's transactions,
  not of every statement the roles may run).
- I2: the gateway role changes a request's state without an event (as
  tests/integration/test_reads.py does for the 0010 trigger); the trace reports it.
  Rolled back.
- I3: the CLI exits 0 on a correct SUCCEEDED refund, a correct approval refund and a
  correct read; `--correlation` prints the "lists, does not verify" notice.

Guard triggers disabled, each only inside the rolled-back transaction and only because
it would block the plant: `trg_audit_events_append_only` (0008), to DELETE one
`action.requested` and to UPDATE one `action.executed` payload. Nothing else needs one:
`refunds` has no guard trigger, and the owner holds DELETE/UPDATE on it.
"""

import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine, text

from agentguard.auth.principal import Principal
from agentguard.cli import audit as audit_cli
from agentguard.domain.actions import ActionState
from agentguard.domain.audit import ViolationKind
from agentguard.domain.tools import validate_tool_call
from agentguard.persistence.actions import StoredAction, submit_action
from tests.integration.dbutil import EXECUTOR, GATEWAY, set_local_role
from tests.integration.faults import api_key, bearer, gateway, read_body, refund_body
from tests.integration.invariants import assert_global_invariants, oracle_violations
from tests.integration.revocation_support import (
    APPROVAL_AMOUNT,
    DENY_AMOUNT,
    submit,
    succeeded,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

K = ViolationKind

_DISABLE_APPEND_ONLY = "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_append_only"
_ENABLE_APPEND_ONLY = "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_append_only"


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=20_000)


def _hits(findings: dict[str, list[Any]], invariant: str) -> set[Any]:
    """Offending rows of every oracle query whose message starts with `invariant`."""
    return {
        row for message, rows in findings.items() if message.startswith(invariant) for row in rows
    }


def _trace(connection: Connection, tenant: Tenant, request_id: uuid.UUID) -> tuple[int, set[str]]:
    """The trace's exit code and violation kinds, inside the caller's transaction."""
    trace = audit_cli.trace_request(connection, tenant.slug, request_id)
    assert trace is not None and trace.verdict is not None
    _lines, code = audit_cli.render(trace)
    return code, {v.kind.value for v in trace.verdict.violations}


def _refund_id(connection: Connection, request_id: uuid.UUID) -> uuid.UUID:
    value: uuid.UUID = connection.execute(
        text("SELECT id FROM refunds WHERE action_request_id = :r"), {"r": request_id}
    ).scalar_one()
    return value


# --- I1: planted inconsistencies, one rolled-back admin transaction ----------------------


def test_i1_the_oracle_and_the_trace_detect_each_planted_inconsistency(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    # Through the real code paths (T1 as gateway_app, T3, T4 as executor_app).
    no_refund = succeeded(gateway_engine, executor_engine, tenant)
    denied = submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    assert denied.state is ActionState.DENIED
    wrong_amount = succeeded(gateway_engine, executor_engine, tenant)
    no_requested = submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    wrong_refund_id = succeeded(gateway_engine, executor_engine, tenant)
    # Positive control: everything holds before the plants.
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)

    with module_engine.connect() as connection:
        transaction = connection.begin()
        try:
            wrong_amount_refund = _refund_id(connection, wrong_amount.id)
            # (a) SUCCEEDED + CONSUMED without a refund (the owner may delete refunds).
            connection.execute(
                text("DELETE FROM refunds WHERE action_request_id = :r"), {"r": no_refund.id}
            )
            # (b) A refund for a DENIED request, inserted AS THE EXECUTOR ROLE: its
            # privileges (INSERT on refunds) allow it; the FKs only check the tenant.
            set_local_role(connection, EXECUTOR)
            connection.execute(
                text(
                    "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, "
                    "action_request_id) VALUES (:t, :o, 500, 'EUR', :r)"
                ),
                {"t": tenant.tenant_id, "o": tenant.order_id, "r": denied.id},
            )
            connection.execute(text("RESET ROLE"))
            # (c) A refund whose amount differs from the request's arguments.
            connection.execute(
                text("UPDATE refunds SET amount_minor = amount_minor - 1 WHERE id = :f"),
                {"f": wrong_amount_refund},
            )
            # (d), (e): audit_events is append-only (0008, owner included); its trigger
            # is disabled for these two statements, inside this transaction only.
            connection.execute(text(_DISABLE_APPEND_ONLY))
            connection.execute(
                text(
                    "DELETE FROM audit_events WHERE event_type = 'action.requested' "
                    "AND payload ->> 'request_id' = :r"
                ),
                {"r": str(no_requested.id)},
            )
            connection.execute(
                text(
                    "UPDATE audit_events SET payload = jsonb_set(payload, '{refund_id}', "
                    "to_jsonb(CAST(:other AS text))) WHERE event_type = 'action.executed' "
                    "AND payload ->> 'request_id' = :r"
                ),
                {"other": str(uuid.uuid4()), "r": str(wrong_refund_id.id)},
            )
            connection.execute(text(_ENABLE_APPEND_ONLY))

            findings = oracle_violations(connection, tenant.tenant_id)

            assert no_refund.id in _hits(findings, "O1 refund.create")
            assert no_refund.id in _hits(findings, "O6")
            assert tenant.order_id in _hits(findings, "O7")
            assert denied.id in _hits(findings, "O1 refund.create")
            assert wrong_amount_refund in _hits(findings, "O2")
            assert no_requested.id in _hits(findings, "O5")
            assert wrong_refund_id.id in _hits(findings, "O6")

            expected = {
                no_refund.id: K.REFUND_ROW_MISSING,
                denied.id: K.REFUND_ROW_UNEXPECTED,
                wrong_amount.id: K.REFUND_ARGUMENTS_MISMATCH,
                no_requested.id: K.FIRST_EVENT_NOT_REQUESTED,
                wrong_refund_id.id: K.REFUND_ROW_MISMATCH,
            }
            for request_id, kind in expected.items():
                code, kinds = _trace(connection, tenant, request_id)
                assert code == audit_cli.EXIT_VIOLATIONS == 3, request_id
                assert kind.value in kinds, (request_id, kinds)
        finally:
            transaction.rollback()

    # Rolled back: the module database is clean again.
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I4 (TASK-022): O8, a stricter re-evaluation never has an effect --------------------


def test_i4_the_oracle_reports_a_stricter_failure_on_a_request_with_an_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    done = succeeded(gateway_engine, executor_engine, tenant)
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)  # positive control

    with module_engine.connect() as connection:
        transaction = connection.begin()
        try:
            # An `action.failed POLICY_STRICTER_AT_EXECUTION` on a SUCCEEDED request with
            # its refund and CONSUMED grant (an INSERT: append-only allows it).
            grant_id = connection.execute(
                text("SELECT id FROM execution_grants WHERE action_request_id = :r"),
                {"r": done.id},
            ).scalar_one()
            connection.execute(
                text(
                    "INSERT INTO audit_events "
                    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
                    "VALUES (:t, 'service', 'executor', 'action.failed', :c, "
                    "CAST(:payload AS jsonb))"
                ),
                {
                    "t": tenant.tenant_id,
                    "c": done.correlation_id,
                    "payload": json.dumps(
                        {
                            "request_id": str(done.id),
                            "grant_id": str(grant_id),
                            "reason_code": "POLICY_STRICTER_AT_EXECUTION",
                        }
                    ),
                },
            )
            findings = oracle_violations(connection, tenant.tenant_id)
            assert _hits(findings, "O8") == {done.id}
        finally:
            transaction.rollback()

    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I2: the M04 limit, gateway ---------------------------------------------------------


def _unserved_read(gateway_engine: Engine, tenant: Tenant) -> StoredAction:
    """T1 for an in-scope orders.read, without R (as test_reads does)."""
    call = validate_tool_call("orders.read", 1, {"order_id": str(tenant.order_id)})
    with gateway_engine.begin() as connection:
        result = submit_action(
            connection, tenant.agent, call, f"r-{uuid.uuid4().hex}", uuid.uuid4()
        )
    assert result.action.state is ActionState.AUTHORIZED
    return result.action


def test_i2_a_state_change_without_its_event_by_the_gateway_role_is_reported(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    action = _unserved_read(gateway_engine, tenant)
    with module_engine.connect() as connection:
        transaction = connection.begin()
        try:
            # The gateway's privileges (UPDATE (state)) and the 0010 trigger allow
            # AUTHORIZED -> SUCCEEDED for a read-only request without a grant; nothing
            # forces the event: the M04 limit.
            set_local_role(connection, GATEWAY)
            updated = connection.execute(
                text("UPDATE action_requests SET state = 'SUCCEEDED' WHERE id = :id"),
                {"id": action.id},
            ).rowcount
            connection.execute(text("RESET ROLE"))
            assert updated == 1

            code, kinds = _trace(connection, tenant, action.id)

            assert code == audit_cli.EXIT_VIOLATIONS
            assert kinds == {K.FINAL_STATE_MISMATCH.value}  # replayed AUTHORIZED
        finally:
            transaction.rollback()
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)


# --- I3: the CLI on correct chains --------------------------------------------------------


@pytest.fixture
def client(gateway_engine: Engine, executor_engine: Engine) -> Iterator[TestClient]:
    with gateway(gateway_engine, InProcessExecutor(executor_engine)) as test_client:
        yield test_client


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-oracle")


def _post(client: TestClient, key: str, body: dict[str, Any]) -> dict[str, Any]:
    response = client.post(
        "/v1/actions", json=body, headers=bearer(key, **{"Idempotency-Key": uuid.uuid4().hex})
    )
    assert response.status_code == 201, response.content
    result: dict[str, Any] = response.json()
    return result


def _cli(
    admin: Engine, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, list[dict[str, Any]], str]:
    capsys.readouterr()
    code = audit_cli.main(argv, engine=admin)
    captured = capsys.readouterr()
    return code, [json.loads(line) for line in captured.out.splitlines()], captured.err


def test_i3_the_cli_exits_0_on_correct_refunds_and_reads_and_correlation_only_lists(
    module_engine: Engine,
    client: TestClient,
    tenant: Tenant,
    reviewer: Principal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key = api_key(module_engine, tenant.agent)
    allow = _post(client, key, refund_body(tenant.order_id, 1_000))
    assert allow["state"] == "SUCCEEDED"
    pending = _post(client, key, refund_body(tenant.order_id, APPROVAL_AMOUNT))
    assert pending["state"] == "PENDING_APPROVAL"
    with module_engine.connect() as connection:
        approval_id = connection.execute(
            text("SELECT id FROM approvals WHERE action_request_id = :r"),
            {"r": uuid.UUID(pending["id"])},
        ).scalar_one()
    decided = client.post(
        f"/v1/approvals/{approval_id}/approve", headers=bearer(api_key(module_engine, reviewer))
    )
    assert decided.json()["state"] == "SUCCEEDED"
    read = _post(client, key, read_body(tenant.order_id))
    assert read["state"] == "SUCCEEDED"

    for body in (allow, pending, read):
        argv = ["trace", "--tenant", tenant.slug, "--request", body["id"]]
        code, lines, err = _cli(module_engine, argv, capsys)
        assert (code, err) == (0, ""), body["id"]
        assert lines[-1]["violations"] == []

    argv = ["trace", "--tenant", tenant.slug, "--correlation", allow["correlation_id"]]
    code, lines, err = _cli(module_engine, argv, capsys)
    assert code == 0
    assert err == audit_cli.CORRELATION_NOTICE + "\n"
    assert "does not verify" in err
    assert all("violations" not in line for line in lines)  # no verdict line
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
