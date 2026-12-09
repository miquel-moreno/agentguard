"""Integration: revocation (T-012) and the deterministic ADR-002 race tests.

Races are driven with pause points (`agentguard.testing.hooks.Gate`) and test-held row
locks, never with sleeps; the one sleep (test 5) is where elapsed time itself is the
subject (a grant expiring while T4 waits). "Waiting" is asserted from
`pg_stat_activity` (`wait_event_type = 'Lock'`), polled until true with a short bound.

Numbering follows TASK-012 section 6: 1-2 revocation vs T4, 3 vs T2, 4 vs T1, 5 T4
blocked past its expiry, 6 vs the reconciler, 7 `revoke action`, 8 `revoke policy`,
10 already covered elsewhere (see the module notes at the end), 11 least privilege.
The stress test (9) is in test_revocation_stress.py.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import datetime
import json
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text

from agentguard.auth.principal import Principal
from agentguard.cli import audit as audit_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ReviewReason
from agentguard.domain.execution import ReasonCode
from agentguard.domain.revocation import PolicyResult, RequestResult
from agentguard.executor.service import ExecutionOutcome
from agentguard.main import create_app
from agentguard.persistence.grants import EngineGrantStore, GrantRefused
from agentguard.persistence.reconcile import ReconcileOutcome, run_reconciliation
from agentguard.persistence.revocation import policy_admin_transaction
from agentguard.testing import hooks
from agentguard.testing.hooks import Gate
from tests.integration.dbutil import (
    INSUFFICIENT_PRIVILEGE,
    POLICY_ADMIN,
    downgrade,
    expect_sqlstate,
    migrate,
)
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    APPROVAL_AMOUNT,
    DENY_AMOUNT,
    OPERATOR,
    approval_of,
    approve,
    assert_valid_chain,
    audit_count,
    authorized,
    enable_pause_points,
    events,
    executing,
    grant_count,
    grant_status,
    issue,
    move_approval_deadline_into_the_past,
    move_grant_expiry,
    open_requests_on_policy,
    pending_approval,
    policy_events,
    policy_status,
    refund_count,
    revoke_policy_now,
    scalar,
    state,
    submit,
    succeeded,
    t4,
    t4_or_error,
    unknown,
    wait_for_advisory_waiters,
    wait_for_row_lock_waiters,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

RESULT_TIMEOUT = 30  # seconds; every wait in these tests is bounded


# --- fixtures -----------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def reviewer(module_engine: Engine, tenant: Tenant) -> Principal:
    return make_reviewer(module_engine, tenant, "reviewer-1")


@pytest.fixture
def api(gateway_engine: Engine, executor_engine: Engine) -> Iterator[TestClient]:
    executor = InProcessExecutor(executor_engine)
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    with TestClient(create_app(settings, executor_client=executor)) as client:
        yield client


def _key(admin: Engine, principal: Principal) -> str:
    with admin.begin() as connection:
        return issue_key(
            connection, principal.tenant_slug, principal.principal_type, principal.name
        ).key.value


def _approve_over_http(client: TestClient, key: str, approval_id: uuid.UUID) -> Any:
    return client.post(
        f"/v1/approvals/{approval_id}/approve", headers={"Authorization": f"Bearer {key}"}
    )


def _by_request(revocation: Any) -> dict[uuid.UUID, Any]:
    return {o.request_id: o for o in revocation.outcomes}


def _operator_revocations(admin: Engine, request_id: uuid.UUID) -> list[Any]:
    return [e for e in events(admin, request_id) if e.actor_type == "operator-cli"]


# --- 1. revocation vs T4: T4 first --------------------------------------------------------


def test_t4_first_commits_its_effect_and_the_revocation_then_revokes_the_rest(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = executing(gateway_engine, tenant)
    other = pending_approval(gateway_engine, tenant)
    gate = Gate()

    with hooks.installed({hooks.T4_BEFORE_COMMIT: gate}), ThreadPoolExecutor(2) as pool:
        executing_t4 = pool.submit(t4, executor_engine, grant_id)
        gate.wait_reached()  # T4 has written its effect and holds the shared lock
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        wait_for_advisory_waiters(module_engine)  # the exclusive lock waits for T4
        assert not revoking.done()
        gate.release()
        outcome: ExecutionOutcome = executing_t4.result(timeout=RESULT_TIMEOUT)
        revocation = revoking.result(timeout=RESULT_TIMEOUT)

    assert (outcome.state, outcome.reason_code) == (ActionState.SUCCEEDED, ReasonCode.EXECUTED)
    assert revocation.policy is PolicyResult.REVOKED
    assert action.id not in _by_request(revocation)  # already SUCCEEDED when swept
    assert _by_request(revocation)[other.id].result is RequestResult.REVOKED
    assert policy_status(module_engine, tenant) == "revoked"
    assert state(module_engine, action.id) is ActionState.SUCCEEDED
    assert grant_status(module_engine, grant_id) == "CONSUMED"
    assert refund_count(module_engine, tenant.tenant_id) == 1  # exactly one outcome
    assert state(module_engine, other.id) is ActionState.REVOKED
    assert _operator_revocations(module_engine, action.id) == []
    [event] = policy_events(module_engine, tenant)
    assert event.payload["requests_revoked"] == 1
    assert_valid_chain(module_engine, tenant, action.id, ActionState.SUCCEEDED)
    assert_valid_chain(module_engine, tenant, other.id, ActionState.REVOKED)


# --- 2. revocation vs T4: revocation first ------------------------------------------------


def test_revocation_first_expires_the_grant_and_t4_is_refused_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = executing(gateway_engine, tenant)
    gate = Gate()

    with hooks.installed({hooks.REVOKE_AFTER_SWEEP: gate}), ThreadPoolExecutor(2) as pool:
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        gate.wait_reached()  # swept, exclusive lock held, not committed
        executing_t4 = pool.submit(t4, executor_engine, grant_id)
        wait_for_advisory_waiters(module_engine)  # T4's shared lock waits
        assert not executing_t4.done()
        gate.release()
        revocation = revoking.result(timeout=RESULT_TIMEOUT)
        outcome: ExecutionOutcome = executing_t4.result(timeout=RESULT_TIMEOUT)

    assert [(o.request_id, o.from_state, o.to_state) for o in revocation.outcomes] == [
        (action.id, ActionState.EXECUTING, ActionState.REVOKED)
    ]
    # T4 then sees the grant EXPIRED: refused before anything else, nothing changes.
    assert (outcome.decided, outcome.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
    assert state(module_engine, action.id) is ActionState.REVOKED
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert refund_count(module_engine, tenant.tenant_id) == 0  # never both outcomes
    assert [e.event_type for e in events(module_engine, action.id)] == [
        "action.requested",
        "action.grant_issued",
        "action.revoked",
        "action.execution_refused",
    ]
    [revoked] = _operator_revocations(module_engine, action.id)
    assert (revoked.actor_id, revoked.payload) == (
        OPERATOR,
        {"request_id": str(action.id), "reason_code": "SECURITY_INCIDENT", "revocation": "policy"},
    )
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


# --- 3. revocation vs T2 ------------------------------------------------------------------


def test_an_approve_in_flight_commits_then_the_revocation_revokes_it_before_t3(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: TestClient,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)
    key = _key(module_engine, reviewer)
    gate = Gate()

    with hooks.installed({hooks.T2_AFTER_LOCKS: gate}), ThreadPoolExecutor(2) as pool:
        approving = pool.submit(_approve_over_http, api, key, approval_id)
        gate.wait_reached()  # T2 holds the shared lock, request and approval rows
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        wait_for_advisory_waiters(module_engine)
        gate.release()
        response = approving.result(timeout=RESULT_TIMEOUT)
        revocation = revoking.result(timeout=RESULT_TIMEOUT)

    # T2 committed APPROVED/AUTHORIZED; its T3 queued behind the exclusive lock, so the
    # revocation revoked the AUTHORIZED request and its APPROVED approval before T3 ran.
    assert response.status_code == 200, response.content
    body = response.json()
    assert (body["approval_status"], body["state"]) == ("APPROVED", "REVOKED")
    assert [(o.request_id, o.from_state, o.result) for o in revocation.outcomes] == [
        (action.id, ActionState.AUTHORIZED, RequestResult.REVOKED)
    ]
    assert approval_of(module_engine, action.id) == (approval_id, "REVOKED")
    assert state(module_engine, action.id) is ActionState.REVOKED
    assert grant_count(module_engine, action.id) == 0  # no grant either way
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert [e.event_type for e in events(module_engine, action.id)] == [
        "action.requested",
        "action.approval_requested",
        "action.approved",
        "action.revoked",
    ]
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


def test_an_approve_after_the_revocation_sees_the_revoked_approval_409(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: TestClient,
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)
    key = _key(module_engine, reviewer)
    gate = Gate()

    with hooks.installed({hooks.REVOKE_AFTER_SWEEP: gate}), ThreadPoolExecutor(2) as pool:
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        gate.wait_reached()
        approving = pool.submit(_approve_over_http, api, key, approval_id)
        wait_for_advisory_waiters(module_engine)  # T2's shared lock waits
        gate.release()
        revoking.result(timeout=RESULT_TIMEOUT)
        response = approving.result(timeout=RESULT_TIMEOUT)

    # The sweep already revoked the PENDING approval, so T2 finds it not pending. (A
    # policy revoked without the sweep, i.e. by direct UPDATE, still gives 409
    # POLICY_REVOKED from T2 itself: tests/integration/test_approvals.py.)
    assert response.status_code == 409
    body = response.json()
    assert (body["code"], body["approval_status"], body["state"]) == (
        ReviewReason.APPROVAL_NOT_PENDING.value,
        "REVOKED",
        "REVOKED",
    )
    assert grant_count(module_engine, action.id) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


# --- 4. revocation vs T1 ------------------------------------------------------------------


@pytest.mark.parametrize("amount", [ALLOW_AMOUNT, APPROVAL_AMOUNT], ids=["allow", "approval"])
def test_a_t1_in_flight_commits_on_the_old_version_and_is_revoked_by_the_sweep(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, amount: int
) -> None:
    gate = Gate()
    with hooks.installed({hooks.T1_AFTER_POLICY_LOCK: gate}), ThreadPoolExecutor(2) as pool:
        submitting = pool.submit(submit, gateway_engine, tenant.agent, tenant.order_id, amount)
        gate.wait_reached()  # T1 holds the shared lock on the published version
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        wait_for_advisory_waiters(module_engine)
        gate.release()
        action = submitting.result(timeout=RESULT_TIMEOUT)
        revocation = revoking.result(timeout=RESULT_TIMEOUT)

    assert action.policy_version_id == tenant.policy_id
    assert action.state in {ActionState.AUTHORIZED, ActionState.PENDING_APPROVAL}
    assert _by_request(revocation)[action.id].to_state is ActionState.REVOKED
    assert state(module_engine, action.id) is ActionState.REVOKED
    assert open_requests_on_policy(module_engine, tenant) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)
    if amount == APPROVAL_AMOUNT:
        assert approval_of(module_engine, action.id)[1] == "REVOKED"


def test_a_t1_after_the_revocation_reselects_and_fails_closed(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant
) -> None:
    gate = Gate()
    with hooks.installed({hooks.REVOKE_AFTER_SWEEP: gate}), ThreadPoolExecutor(2) as pool:
        revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        gate.wait_reached()  # the version still reads `published` to others
        submitting = pool.submit(
            submit, gateway_engine, tenant.agent, tenant.order_id, ALLOW_AMOUNT
        )
        wait_for_advisory_waiters(module_engine)  # T1 selected it and waits for its lock
        gate.release()
        revoking.result(timeout=RESULT_TIMEOUT)
        action = submitting.result(timeout=RESULT_TIMEOUT)

    # Under the lock the status reads `revoked`; T1 selects again, finds no published
    # version and takes the existing fail-closed decision.
    assert (action.state, action.effect, action.reason_code) == (
        ActionState.DENIED,
        "deny",
        "NO_POLICY",
    )
    assert action.policy_version_id is None
    assert open_requests_on_policy(module_engine, tenant) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.DENIED)


# --- 5. T4 blocked past expires_at ---------------------------------------------------------


def test_t4_blocked_by_a_held_request_lock_past_its_expiry_expires_without_effect(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine, tenant: Tenant
) -> None:
    action, grant_id = executing(gateway_engine, tenant)
    move_grant_expiry(module_engine, grant_id, 1.0)

    with module_engine.connect() as holder, ThreadPoolExecutor(1) as pool:
        transaction = holder.begin()
        holder.execute(
            text("SELECT id FROM action_requests WHERE id = :id FOR UPDATE"), {"id": action.id}
        )
        executing_t4 = pool.submit(t4_or_error, executor_engine, grant_id)
        wait_for_row_lock_waiters(module_engine)  # T4 waits on the request row
        time.sleep(1.5)  # the subject: the grant expires while T4 waits (< 5 s timeout)
        transaction.rollback()
        outcome = executing_t4.result(timeout=RESULT_TIMEOUT)

    assert isinstance(outcome, ExecutionOutcome), outcome
    assert (outcome.state, outcome.reason_code) == (ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.EXPIRED)


def test_an_approval_deadline_passing_while_t4_holds_its_locks_expires_without_effect(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
) -> None:
    # The pause-point variant of ADR-002's "approval expires before T4" (no sleep).
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)
    reviewed = approve(gateway_engine, reviewer, approval_id)
    assert reviewed is not None and reviewed.reason is ReviewReason.APPROVED
    grant_id = issue(gateway_engine, tenant, action)
    gate = Gate()

    with hooks.installed({hooks.T4_AFTER_LOCKS: gate}), ThreadPoolExecutor(1) as pool:
        executing_t4 = pool.submit(t4, executor_engine, grant_id)
        gate.wait_reached()  # T4 holds its locks; it has not read the approval yet
        move_approval_deadline_into_the_past(module_engine, action.id)
        gate.release()
        outcome: ExecutionOutcome = executing_t4.result(timeout=RESULT_TIMEOUT)

    assert (outcome.state, outcome.reason_code) == (
        ActionState.EXPIRED,
        ReasonCode.APPROVAL_EXPIRED,
    )
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert approval_of(module_engine, action.id)[1] == "APPROVED"  # executor never writes it
    assert_valid_chain(module_engine, tenant, action.id, ActionState.EXPIRED)


# --- 6. reconciler vs revocation ----------------------------------------------------------


def _reconcile(admin: Engine, slug: str) -> tuple[Any, list[ReconcileOutcome]]:
    outcomes: list[ReconcileOutcome] = []
    summary = run_reconciliation(
        admin,
        tenant_slug=slug,
        limit=100,
        grace=datetime.timedelta(0),
        dry_run=False,
        emit=outcomes.append,
    )
    return summary, outcomes


@pytest.mark.parametrize("first", ["reconciler", "revocation"])
def test_the_reconciler_and_a_revocation_change_the_request_exactly_once(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, first: str
) -> None:
    action, grant_id = executing(gateway_engine, tenant)
    move_grant_expiry(module_engine, grant_id, -5.0)  # expired: R3 applies with grace 0
    gate = Gate()
    point = hooks.RECONCILE_AFTER_LOCKS if first == "reconciler" else hooks.REVOKE_AFTER_SWEEP

    with hooks.installed({point: gate}), ThreadPoolExecutor(2) as pool:
        if first == "reconciler":
            reconciling = pool.submit(_reconcile, module_engine, tenant.slug)
            gate.wait_reached()  # the reconciler holds the shared lock and the rows
            revoking = pool.submit(revoke_policy_now, module_engine, tenant)
        else:
            revoking = pool.submit(revoke_policy_now, module_engine, tenant)
            gate.wait_reached()  # the revocation holds the exclusive lock, swept
            reconciling = pool.submit(_reconcile, module_engine, tenant.slug)
        wait_for_advisory_waiters(module_engine)
        gate.release()
        summary, outcomes = reconciling.result(timeout=RESULT_TIMEOUT)
        revocation = revoking.result(timeout=RESULT_TIMEOUT)

    final = state(module_engine, action.id)
    terminal = [
        e.event_type
        for e in events(module_engine, action.id)
        if e.event_type in {"action.expired", "action.revoked"}
    ]
    if first == "reconciler":
        assert (summary.resolved, final, terminal) == (1, ActionState.EXPIRED, ["action.expired"])
        assert action.id not in _by_request(revocation)
    else:
        assert (summary.resolved, final, terminal) == (0, ActionState.REVOKED, ["action.revoked"])
        assert [(o.result.value, o.reason_code) for o in outcomes] == [("skipped", "RACED")]
    assert grant_status(module_engine, grant_id) == "EXPIRED"
    assert refund_count(module_engine, tenant.tenant_id) == 0
    assert policy_status(module_engine, tenant) == "revoked"
    assert_valid_chain(module_engine, tenant, action.id, final)


# --- CLI helpers --------------------------------------------------------------------------


def _cli(
    admin: Engine, capsys: pytest.CaptureFixture[str], *argv: str
) -> tuple[int, list[dict[str, Any]], str]:
    capsys.readouterr()
    code = revoke_cli.main(list(argv), engine=admin)
    captured = capsys.readouterr()
    return code, [json.loads(line) for line in captured.out.splitlines()], captured.err


def _revoke_action_cli(
    admin: Engine,
    capsys: pytest.CaptureFixture[str],
    tenant: Tenant,
    request_id: uuid.UUID,
    *extra: str,
) -> tuple[int, list[dict[str, Any]], str]:
    return _cli(
        admin,
        capsys,
        "action",
        "--tenant",
        tenant.slug,
        "--request",
        str(request_id),
        "--reason-code",
        "CUSTOMER_REQUEST",
        "--operator",
        OPERATOR,
        *extra,
    )


def _revoke_policy_cli(
    admin: Engine,
    capsys: pytest.CaptureFixture[str],
    tenant: Tenant,
    *extra: str,
    version: uuid.UUID | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    return _cli(
        admin,
        capsys,
        "policy",
        "--tenant",
        tenant.slug,
        "--version",
        str(tenant.policy_id if version is None else version),
        "--reason-code",
        "POLICY_ERROR",
        "--operator",
        OPERATOR,
        *extra,
    )


def _line(request_id: uuid.UUID, from_state: str, to_state: str | None, result: str) -> Any:
    return {
        "request_id": str(request_id),
        "from_state": from_state,
        "to_state": to_state,
        "result": result,
    }


def _summary(revoked: int, not_revoked: int = 0, anomalies: int = 0, dry: bool = False) -> Any:
    return {
        "requests_revoked": revoked,
        "not_revoked": not_revoked,
        "anomalies": anomalies,
        "dry_run": dry,
    }


def _action_revoked_event(admin: Engine, request_id: uuid.UUID, scope: str) -> None:
    [event] = _operator_revocations(admin, request_id)
    assert (event.event_type, event.actor_type, event.actor_id) == (
        "action.revoked",
        "operator-cli",
        OPERATOR,
    )
    assert event.payload == {
        "request_id": str(request_id),
        "reason_code": "CUSTOMER_REQUEST" if scope == "action" else "POLICY_ERROR",
        "revocation": scope,
    }
    first = events(admin, request_id)[0]
    assert event.correlation_id == first.correlation_id  # one id per chain


# --- 7. revoke action -----------------------------------------------------------------------


def test_revoke_action_on_a_pending_approval_then_approve_is_409(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: TestClient,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)

    code, lines, err = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert (code, err) == (0, "")
    assert lines == [_line(action.id, "PENDING_APPROVAL", "REVOKED", "revoked"), _summary(1)]
    assert approval_of(module_engine, action.id) == (approval_id, "REVOKED")
    assert state(module_engine, action.id) is ActionState.REVOKED
    assert policy_status(module_engine, tenant) == "published"  # never touched
    _action_revoked_event(module_engine, action.id, "action")

    response = _approve_over_http(api, _key(module_engine, reviewer), approval_id)
    assert response.status_code == 409
    assert response.json()["code"] == "APPROVAL_NOT_PENDING"
    assert grant_count(module_engine, action.id) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


def test_revoke_action_on_authorized_then_t3_issues_no_grant(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = authorized(gateway_engine, tenant)

    code, lines, _ = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert code == 0
    assert lines[0] == _line(action.id, "AUTHORIZED", "REVOKED", "revoked")
    late = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(late, GrantRefused) and late.state is ActionState.REVOKED
    assert grant_count(module_engine, action.id) == 0
    _action_revoked_event(module_engine, action.id, "action")
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


def test_revoke_action_on_an_approved_request_revokes_its_approval(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval_id, _ = approval_of(module_engine, action.id)
    reviewed = approve(gateway_engine, reviewer, approval_id)
    assert reviewed is not None and reviewed.action.state is ActionState.AUTHORIZED

    code, lines, _ = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert code == 0
    assert lines[0] == _line(action.id, "AUTHORIZED", "REVOKED", "revoked")
    assert approval_of(module_engine, action.id) == (approval_id, "REVOKED")
    late = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(late, GrantRefused)
    assert grant_count(module_engine, action.id) == 0
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


def test_revoke_action_on_executing_expires_the_grant_and_t4_is_refused(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = executing(gateway_engine, tenant)

    code, lines, _ = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert code == 0
    assert lines[0] == _line(action.id, "EXECUTING", "REVOKED", "revoked")
    assert grant_status(module_engine, grant_id) == "EXPIRED"  # never ISSUED on REVOKED
    late = t4(executor_engine, grant_id)
    assert (late.decided, late.reason_code) == (False, ReasonCode.GRANT_NOT_USABLE)
    assert refund_count(module_engine, tenant.tenant_id) == 0
    _action_revoked_event(module_engine, action.id, "action")
    assert_valid_chain(module_engine, tenant, action.id, ActionState.REVOKED)


def test_revoke_action_leaves_unknown_to_the_reconciler_exit_4(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = unknown(gateway_engine, executor_engine, tenant)
    before = audit_count(module_engine)

    code, lines, err = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert (code, err) == (revoke_cli.EXIT_NOTHING_TO_REVOKE, "")
    assert lines == [
        _line(action.id, "UNKNOWN", None, "unknown_not_revocable"),
        _summary(0, not_revoked=1),
    ]
    assert state(module_engine, action.id) is ActionState.UNKNOWN
    assert grant_status(module_engine, grant_id) == "ISSUED"
    assert audit_count(module_engine) == before
    assert_valid_chain(module_engine, tenant, action.id, ActionState.UNKNOWN)


@pytest.mark.parametrize("final", ["succeeded", "denied"])
def test_revoke_action_on_a_final_request_changes_nothing_exit_4(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    final: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if final == "succeeded":
        action = succeeded(gateway_engine, executor_engine, tenant)
    else:
        action = submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    expected = ActionState.SUCCEEDED if final == "succeeded" else ActionState.DENIED
    before = audit_count(module_engine)

    code, lines, _ = _revoke_action_cli(module_engine, capsys, tenant, action.id)

    assert code == 4
    assert lines[0] == _line(action.id, expected.value, None, "already_final")
    assert state(module_engine, action.id) is expected
    assert audit_count(module_engine) == before


def test_revoke_action_dry_run_decides_but_writes_nothing(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action, grant_id = executing(gateway_engine, tenant)
    before = audit_count(module_engine)

    code, lines, _ = _revoke_action_cli(module_engine, capsys, tenant, action.id, "--dry-run")

    assert code == 0
    assert lines == [
        _line(action.id, "EXECUTING", "REVOKED", "revoked"),
        _summary(1, dry=True),
    ]
    assert state(module_engine, action.id) is ActionState.EXECUTING
    assert grant_status(module_engine, grant_id) == "ISSUED"
    assert audit_count(module_engine) == before


def test_revoke_action_never_crosses_tenants_and_never_echoes(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = authorized(gateway_engine, tenant)
    other = make_tenant(module_engine)

    for target_tenant, request_id in (
        (other, action.id),  # the request exists, but in another tenant
        (tenant, uuid.uuid4()),  # no such request
    ):
        code, lines, err = _revoke_action_cli(module_engine, capsys, target_tenant, request_id)
        assert (code, lines) == (2, [])
        assert err.strip() == revoke_cli.UNKNOWN_TARGET_MESSAGE
        assert str(request_id) not in err and target_tenant.slug not in err
    assert state(module_engine, action.id) is ActionState.AUTHORIZED


# --- 8. revoke policy -----------------------------------------------------------------------


def test_revoke_policy_revokes_every_open_request_once_and_then_fails_closed(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    tenant: Tenant,
    reviewer: Principal,
    api: TestClient,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # TASK-017: the allow-band requests first (cumulative 1 000 to 4 000 on the order),
    # then the approval-band ones (10 000 and 16 000); created after the two 6 000
    # requests, the allow-band ones would need approval.
    allowed = authorized(gateway_engine, tenant)
    running, running_grant = executing(gateway_engine, tenant)
    done = succeeded(gateway_engine, executor_engine, tenant)
    lost, lost_grant = unknown(gateway_engine, executor_engine, tenant)
    pending = pending_approval(gateway_engine, tenant)
    approved = pending_approval(gateway_engine, tenant)
    approved_approval, _ = approval_of(module_engine, approved.id)
    reviewed = approve(gateway_engine, reviewer, approved_approval)
    assert reviewed is not None and reviewed.action.state is ActionState.AUTHORIZED
    denied = submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    revocable = {pending.id, approved.id, allowed.id, running.id}

    # Dry run: the same decisions, nothing written.
    before = audit_count(module_engine)
    code, dry_lines, _ = _revoke_policy_cli(module_engine, capsys, tenant, "--dry-run")
    assert code == 0
    assert dry_lines[-1] == {"policy": "revoked", **_summary(4, not_revoked=1, dry=True)}
    assert policy_status(module_engine, tenant) == "published"
    assert audit_count(module_engine) == before

    code, lines, err = _revoke_policy_cli(module_engine, capsys, tenant)

    assert (code, err) == (0, "")
    *request_lines, summary = lines
    assert summary == {"policy": "revoked", **_summary(4, not_revoked=1)}
    assert sorted(request_lines, key=lambda line: line["request_id"]) == request_lines  # id order
    assert {line["request_id"]: line["result"] for line in request_lines} == {
        **{str(r): "revoked" for r in revocable},
        str(lost.id): "unknown_not_revocable",
    }
    assert [line["result"] for line in dry_lines[:-1]] == [line["result"] for line in request_lines]
    assert policy_status(module_engine, tenant) == "revoked"
    for request_id in revocable:
        assert state(module_engine, request_id) is ActionState.REVOKED
        _action_revoked_event(module_engine, request_id, "policy")
        assert_valid_chain(module_engine, tenant, request_id, ActionState.REVOKED)
    assert approval_of(module_engine, pending.id)[1] == "REVOKED"
    assert approval_of(module_engine, approved.id)[1] == "REVOKED"
    assert grant_status(module_engine, running_grant) == "EXPIRED"
    assert state(module_engine, done.id) is ActionState.SUCCEEDED
    assert state(module_engine, denied.id) is ActionState.DENIED
    assert state(module_engine, lost.id) is ActionState.UNKNOWN
    assert grant_status(module_engine, lost_grant) == "ISSUED"  # the reconciler's job
    for untouched in (done.id, denied.id, lost.id):
        assert _operator_revocations(module_engine, untouched) == []
    [event] = policy_events(module_engine, tenant)
    assert (event.actor_type, event.actor_id, event.correlation_id) == (
        "operator-cli",
        OPERATOR,
        None,
    )
    assert event.payload == {
        "policy_version_id": str(tenant.policy_id),
        "reason_code": "POLICY_ERROR",
        "requests_revoked": 4,
    }
    assert refund_count(module_engine, tenant.tenant_id) == 1  # `done` only
    assert open_requests_on_policy(module_engine, tenant) == 0

    # A second run: nothing to revoke, nothing written.
    before = audit_count(module_engine)
    code, lines, _ = _revoke_policy_cli(module_engine, capsys, tenant)
    assert (code, lines) == (4, [{"policy": "already_revoked", **_summary(0)}])
    assert audit_count(module_engine) == before

    # Later requests: the documented fail-closed decision (NO_POLICY deny).
    agent_key = _key(module_engine, tenant.agent)
    response = api.post(
        "/v1/actions",
        json={
            "tool": "refund.create",
            "version": 1,
            "arguments": {
                "order_id": str(tenant.order_id),
                "amount_minor": ALLOW_AMOUNT,
                "currency": "EUR",
            },
        },
        headers={"Authorization": f"Bearer {agent_key}", "Idempotency-Key": "after-revoke"},
    )
    assert response.status_code == 201, response.content
    body = response.json()
    assert body["state"] == "DENIED"
    assert body["decision"] == {
        "effect": "deny",
        "reason_code": "NO_POLICY",
        "rule_id": None,
        "policy_version_id": None,
    }
    assert refund_count(module_engine, tenant.tenant_id) == 1


def test_revoke_policy_rejects_unknown_or_foreign_versions_without_echo(
    module_engine: Engine, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    other = make_tenant(module_engine)
    for version in (uuid.uuid4(), other.policy_id):  # unknown; another tenant's
        code, lines, err = _revoke_policy_cli(module_engine, capsys, tenant, version=version)
        assert (code, lines) == (2, [])
        assert err.strip() == revoke_cli.UNKNOWN_TARGET_MESSAGE
        assert str(version) not in err
    assert policy_status(module_engine, other) == "published"
    assert policy_status(module_engine, tenant) == "published"


def test_a_draft_policy_is_not_revocable_exit_4(
    module_engine: Engine, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    draft = uuid.uuid4()
    with module_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO policy_versions (id, tenant_id, version, status, document, sha256) "
                "SELECT :id, tenant_id, 2, 'draft', document, sha256 FROM policy_versions "
                "WHERE id = :p"
            ),
            {"id": draft, "p": tenant.policy_id},
        )
    before = audit_count(module_engine)
    code, lines, _ = _revoke_policy_cli(module_engine, capsys, tenant, version=draft)
    assert (code, lines) == (4, [{"policy": "not_published", **_summary(0)}])
    assert audit_count(module_engine) == before
    assert scalar(module_engine, "SELECT status FROM policy_versions WHERE id = :id", id=draft) == (
        "draft"
    )


def test_a_revocation_waiting_past_its_lock_timeout_changes_nothing_exit_1(
    module_engine: Engine,
    gateway_engine: Engine,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    action = authorized(gateway_engine, tenant)
    gate = Gate(timeout=15)
    with hooks.installed({hooks.T3_AFTER_LOCKS: gate}), ThreadPoolExecutor(1) as pool:
        issuing = pool.submit(EngineGrantStore(gateway_engine).issue, tenant.tenant_id, action.id)
        gate.wait_reached()  # T3 holds the shared lock past the revocation's 5 s timeout
        code, lines, err = _revoke_policy_cli(module_engine, capsys, tenant)
        gate.release()
        issuing.result(timeout=RESULT_TIMEOUT)

    assert (code, lines) == (1, [])
    assert err.strip() == revoke_cli.LOCKED_MESSAGE
    assert policy_status(module_engine, tenant) == "published"
    assert state(module_engine, action.id) is ActionState.EXECUTING  # T3 went on
    assert policy_events(module_engine, tenant) == []


# --- 10. already covered elsewhere --------------------------------------------------------
# - SUCCEEDED -> UNKNOWN is rejected by the trigger (23514 action_requests_state_transition)
#   for every role and the owner: test_actions.py::test_final_state_is_never_overwritten.
# - executor_app cannot UPDATE policy_versions (42501), as the real login:
#   test_execution.py::test_executor_login_cannot_decide_or_read_credentials, and as the
#   role: test_roles.py (`executor-update-policy`).


# --- 11. least privilege ------------------------------------------------------------------


def test_a_revocation_transaction_runs_as_policy_admin(module_engine: Engine) -> None:
    with policy_admin_transaction(module_engine) as connection:
        assert connection.execute(text("SELECT current_user")).scalar_one() == POLICY_ADMIN
        assert connection.execute(text("SHOW lock_timeout")).scalar_one() == "5s"
    with module_engine.connect() as connection:  # SET LOCAL ended with the transaction
        assert connection.execute(text("SELECT current_user")).scalar_one() != POLICY_ADMIN


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
        "VALUES (:tenant_id, :order_id, 1, 'EUR', :request_id)",
        "UPDATE orders SET refunded_minor = refunded_minor + 1 WHERE id = :order_id",
        "SELECT count(*) FROM api_credentials",
        "UPDATE api_credentials SET revoked_at = clock_timestamp()",
        "DELETE FROM action_requests WHERE id = :request_id",
        "DELETE FROM execution_grants",
        "DELETE FROM audit_events",
        "UPDATE policy_versions SET document = CAST('{}' AS jsonb) WHERE id = :policy_id",
    ],
    ids=[
        "insert-refunds",
        "update-orders",
        "select-api_credentials",
        "update-api_credentials",
        "delete-requests",
        "delete-grants",
        "delete-audit",
        "update-policy-document",
    ],
)
def test_a_revocation_transaction_cannot_cause_effects(
    module_engine: Engine, gateway_engine: Engine, tenant: Tenant, sql: str
) -> None:
    action = authorized(gateway_engine, tenant)
    values = {
        "tenant_id": tenant.tenant_id,
        "order_id": tenant.order_id,
        "request_id": action.id,
        "policy_id": tenant.policy_id,
    }
    params = {name: value for name, value in values.items() if f":{name}" in sql}
    with policy_admin_transaction(module_engine) as connection:
        expect_sqlstate(connection, sql, params, INSUFFICIENT_PRIVILEGE)


def test_downgrade_to_0008_revokes_exactly_the_revocation_grants(fresh_database_url: str) -> None:
    grants_sql = text(
        "SELECT c.relname, a.privilege_type FROM pg_catalog.pg_class c "
        "CROSS JOIN LATERAL aclexplode(c.relacl) a "
        "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
        "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = :role "
        "UNION ALL "
        "SELECT c.relname || '.' || att.attname, a.privilege_type "
        "FROM pg_catalog.pg_attribute att JOIN pg_catalog.pg_class c ON c.oid = att.attrelid "
        "CROSS JOIN LATERAL aclexplode(att.attacl) a "
        "JOIN pg_catalog.pg_roles r ON r.oid = a.grantee "
        "WHERE c.relnamespace = 'public'::regnamespace AND r.rolname = :role"
    )
    added = {
        ("tenants", "SELECT"),
        ("execution_grants", "SELECT"),
        ("execution_grants.status", "UPDATE"),
    }
    engine = create_engine(fresh_database_url)
    try:

        def policy_admin_grants() -> set[tuple[str, str]]:
            with engine.connect() as connection:
                rows = connection.execute(grants_sql, {"role": POLICY_ADMIN}).all()
            return {(row[0], row[1]) for row in rows}

        migrate(fresh_database_url)
        at_head = policy_admin_grants()
        assert added <= at_head
        downgrade(fresh_database_url, "0008_audit_append_only")
        assert policy_admin_grants() == at_head - added
        migrate(fresh_database_url)
        assert policy_admin_grants() == at_head
    finally:
        engine.dispose()


# --- final sweep (keep last) ----------------------------------------------------------------


def test_every_request_an_operator_revoked_has_a_valid_chain(module_engine: Engine) -> None:
    with module_engine.connect() as connection:
        rows = connection.execute(
            text(
                "SELECT t.slug, e.payload->>'request_id' AS request_id, count(*) AS n "
                "FROM audit_events e JOIN tenants t ON t.id = e.tenant_id "
                "WHERE e.actor_type = 'operator-cli' AND e.event_type = 'action.revoked' "
                "GROUP BY t.slug, e.payload->>'request_id'"
            )
        ).all()
        assert len(rows) >= 10  # the scenarios above revoked at least this many
        for row in rows:
            assert row.n == 1  # one revocation, one event, never again
            trace = audit_cli.trace_request(connection, row.slug, uuid.UUID(row.request_id))
            assert trace is not None and trace.verdict is not None
            assert trace.verdict.violations == (), row.request_id
            assert trace.verdict.current_state is ActionState.REVOKED
