"""DB-free tests of the gateway dispatcher (T3 -> executor call -> UNKNOWN fallback).

The grant store fake models the database's conditional UPDATE: EXECUTING -> UNKNOWN only
while the request is still EXECUTING, so a final state committed by T4 survives a late
timeout handler.
"""

import uuid

import pytest
from sqlalchemy.exc import OperationalError

from agentguard.api.dispatch import DISPATCH_FAILED, Dispatched, Dispatcher
from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.executor.client import (
    ExecutionResult,
    ExecutorUnavailableError,
    UnavailableCode,
)
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.grants import GrantIssued, GrantRefused

TENANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
ACTION = StoredAction(
    id=uuid.UUID("00000000-0000-4000-8000-0000000000c1"),
    state=ActionState.AUTHORIZED,
    effect="allow",
    reason_code="REFUND_WITHIN_AUTO_LIMIT",
    rule_id="refund-allow-small",
    policy_version_id=uuid.UUID("00000000-0000-4000-8000-0000000000d1"),
    correlation_id=uuid.uuid4(),
    request_hash="0" * 64,
)
DB_DOWN = OperationalError("UPDATE", {}, ConnectionRefusedError("down"))


class FakeGrants:
    def __init__(self) -> None:
        self.state = ActionState.AUTHORIZED
        self.issue_result: GrantIssued | GrantRefused | None = None
        self.fail_issue = False
        self.fail_unknown = False
        self.unknown_causes: list[str] = []

    def issue(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> GrantIssued | GrantRefused:
        assert (tenant_id, request_id) == (TENANT, ACTION.id)
        if self.fail_issue:
            raise DB_DOWN
        if self.issue_result is not None:
            return self.issue_result
        self.state = ActionState.EXECUTING
        return GrantIssued(GRANT)

    def mark_unknown(self, tenant_id: uuid.UUID, request_id: uuid.UUID, cause: str) -> ActionState:
        assert (tenant_id, request_id) == (TENANT, ACTION.id)
        self.unknown_causes.append(cause)
        if self.fail_unknown:
            raise DB_DOWN
        if self.state is ActionState.EXECUTING:  # UPDATE … WHERE state = 'EXECUTING'
            self.state = ActionState.UNKNOWN
        return self.state


class FakeExecutor:
    def __init__(self, grants: FakeGrants) -> None:
        self.grants = grants
        self.calls: list[uuid.UUID] = []
        self.correlation_ids: list[uuid.UUID] = []
        self.commit_state: ActionState | None = ActionState.SUCCEEDED
        self.error: UnavailableCode | None = None
        self.request_id = ACTION.id

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        self.calls.append(grant_id)
        self.correlation_ids.append(correlation_id)
        if self.commit_state is not None:  # T4 committed before any response was lost
            self.grants.state = self.commit_state
        if self.error is not None:
            raise ExecutorUnavailableError(self.error)
        state = self.commit_state or ActionState.SUCCEEDED
        return ExecutionResult(grant_id, self.request_id, state, "EXECUTED")

    def close(self) -> None:
        return None


@pytest.fixture
def grants() -> FakeGrants:
    return FakeGrants()


@pytest.fixture
def executor(grants: FakeGrants) -> FakeExecutor:
    return FakeExecutor(grants)


def _dispatch(grants: FakeGrants, executor: FakeExecutor) -> StoredAction:
    return Dispatcher(grants, executor).dispatch(TENANT, ACTION)


def test_issued_grant_is_sent_and_the_result_reported(
    grants: FakeGrants, executor: FakeExecutor
) -> None:
    result = _dispatch(grants, executor)

    assert result.state is ActionState.SUCCEEDED
    assert executor.calls == [GRANT]
    assert executor.correlation_ids == [ACTION.correlation_id]  # the request's, not a new one
    assert grants.unknown_causes == []
    assert result.id == ACTION.id and result.effect == ACTION.effect


@pytest.mark.parametrize("state", [ActionState.REVOKED, ActionState.EXECUTING])
def test_no_grant_means_no_executor_call(
    grants: FakeGrants, executor: FakeExecutor, state: ActionState
) -> None:
    grants.issue_result = GrantRefused(state, "X")

    assert _dispatch(grants, executor).state is state
    assert executor.calls == []


def test_database_error_in_t3_dispatches_nothing(
    grants: FakeGrants, executor: FakeExecutor
) -> None:
    grants.fail_issue = True

    assert _dispatch(grants, executor).state is ActionState.AUTHORIZED
    assert executor.calls == []


@pytest.mark.parametrize("code", list(UnavailableCode))
def test_unavailable_executor_before_t4_becomes_unknown(
    grants: FakeGrants, executor: FakeExecutor, code: UnavailableCode
) -> None:
    executor.commit_state = None
    executor.error = code

    result = _dispatch(grants, executor)

    assert result.state is ActionState.UNKNOWN
    assert grants.unknown_causes == [code.value]
    assert executor.calls == [GRANT]  # exactly once: never retried


@pytest.mark.parametrize(
    "final",
    [ActionState.SUCCEEDED, ActionState.FAILED, ActionState.EXPIRED, ActionState.REVOKED],
)
def test_lost_response_never_overwrites_a_committed_final_state(
    grants: FakeGrants, executor: FakeExecutor, final: ActionState
) -> None:
    executor.commit_state = final  # T4 committed ...
    executor.error = UnavailableCode.TIMEOUT  # ... but the response was lost

    result = _dispatch(grants, executor)

    assert final in FINAL_STATES
    assert result.state is final
    assert grants.state is final
    assert grants.unknown_causes == ["TIMEOUT"]


def test_failure_to_record_unknown_reports_executing(
    grants: FakeGrants, executor: FakeExecutor
) -> None:
    executor.commit_state = None
    executor.error = UnavailableCode.CONNECTION_ERROR
    grants.fail_unknown = True

    assert _dispatch(grants, executor).state is ActionState.EXECUTING


def test_result_for_another_request_is_treated_as_unknown(
    grants: FakeGrants, executor: FakeExecutor
) -> None:
    executor.commit_state = None
    executor.request_id = uuid.uuid4()

    result = _dispatch(grants, executor)

    assert result.state is ActionState.UNKNOWN
    assert grants.unknown_causes == ["INVALID_RESPONSE"]


# --- run(): state and reason code (used by POST /v1/approvals/{id}/approve) ---------------


def _run(grants: FakeGrants, executor: FakeExecutor) -> Dispatched:
    return Dispatcher(grants, executor).run(TENANT, ACTION)


def test_run_reports_the_executor_reason(grants: FakeGrants, executor: FakeExecutor) -> None:
    result = _run(grants, executor)
    assert (result.action.state, result.reason_code) == (ActionState.SUCCEEDED, "EXECUTED")


def test_run_reports_the_t3_refusal_reason(grants: FakeGrants, executor: FakeExecutor) -> None:
    grants.issue_result = GrantRefused(ActionState.EXPIRED, "APPROVAL_NOT_VALID")
    result = _run(grants, executor)
    assert (result.action.state, result.reason_code) == (ActionState.EXPIRED, "APPROVAL_NOT_VALID")
    assert executor.calls == []


def test_run_reports_dispatch_failed_on_a_t3_database_error(
    grants: FakeGrants, executor: FakeExecutor
) -> None:
    grants.fail_issue = True
    result = _run(grants, executor)
    assert (result.action.state, result.reason_code) == (ActionState.AUTHORIZED, DISPATCH_FAILED)


def test_run_reports_the_unavailability_cause(grants: FakeGrants, executor: FakeExecutor) -> None:
    executor.commit_state = None
    executor.error = UnavailableCode.TIMEOUT
    result = _run(grants, executor)
    assert (result.action.state, result.reason_code) == (ActionState.UNKNOWN, "TIMEOUT")


def test_dispatch_is_run_without_the_reason(grants: FakeGrants, executor: FakeExecutor) -> None:
    assert _dispatch(grants, executor) == _run(FakeGrants(), FakeExecutor(FakeGrants())).action
