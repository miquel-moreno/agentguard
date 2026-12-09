"""verify_request_evidence: the audit chain against the stored rows (TASK-019, M03, U5).

Expectations fixed by the Tech Lead before implementation. The rows are small typed
snapshots of `action_requests`, `approvals`, `execution_grants` and `refunds`; the
events are a correct chain for the same request, so each case changes one fact only.
"""

import dataclasses
import uuid
from typing import Any

import pytest

from agentguard.domain.actions import ActionState, normalized_args
from agentguard.domain.audit import (
    ApprovalSnapshot,
    AuditRecord,
    ChainViolation,
    GrantSnapshot,
    RefundSnapshot,
    RequestSnapshot,
    ViolationKind,
    verify_request_evidence,
)
from agentguard.domain.canonical import canonical_text
from agentguard.domain.tools import validate_tool_call

S = ActionState
K = ViolationKind

REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
APPROVAL = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
REFUND = uuid.UUID("00000000-0000-4000-8000-000000000071")
ORDER = uuid.UUID("00000000-0000-4000-8000-000000000051")
REVIEWER = "00000000-0000-4000-8000-0000000000b1"
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
OTHER = uuid.UUID("00000000-0000-4000-8000-0000000000ff")
AMOUNT = 1_000
MARKER = "MARKER-7a2e"


def _args(tool_id: str = "refund.create", **arguments: Any) -> str:
    base: dict[str, Any] = {"order_id": str(ORDER)}
    if tool_id == "refund.create":
        base |= {"amount_minor": AMOUNT, "currency": "EUR"}
    return canonical_text(normalized_args(validate_tool_call(tool_id, 1, base | arguments)))


def _request(
    effect: str = "allow", state: ActionState = S.SUCCEEDED, tool_id: str = "refund.create"
) -> RequestSnapshot:
    return RequestSnapshot(
        id=REQUEST,
        agent_id=AGENT,
        tool_id=tool_id,
        tool_version=1,
        effect=effect,
        state=state,
        args_canonical=_args(tool_id),
        correlation_id=CORRELATION,  # TASK-020: the row's id, which every event carries
    )


def _event(n: int, event_type: str, actor: tuple[str, str], **payload: Any) -> AuditRecord:
    body = {"request_id": str(REQUEST), **payload}
    return AuditRecord(n, event_type, actor[0], actor[1], CORRELATION, body)


GATEWAY = ("service", "gateway")
EXECUTOR = ("service", "executor")


def _requested(effect: str, tool_id: str = "refund.create") -> AuditRecord:
    return _event(
        1,
        "action.requested",
        ("agent", str(AGENT)),
        tool_id=tool_id,
        tool_version=1,
        effect=effect,
        reason_code="RULE_REASON",
    )


def _allow_chain(grant_id: uuid.UUID = GRANT, refund_id: uuid.UUID = REFUND) -> list[AuditRecord]:
    return [
        _requested("allow"),
        _event(2, "action.grant_issued", GATEWAY, grant_id=str(grant_id)),
        _event(
            3,
            "action.executed",
            EXECUTOR,
            grant_id=str(grant_id),
            reason_code="EXECUTED",
            refund_id=str(refund_id),
        ),
    ]


def _approval_chain(approval_id: uuid.UUID = APPROVAL) -> list[AuditRecord]:
    return [
        _requested("require_approval"),
        _event(
            2,
            "action.approval_requested",
            GATEWAY,
            approval_id=str(approval_id),
            expires_at="2026-12-09T10:00:00+00:00",
        ),
        _event(
            3,
            "action.approved",
            ("reviewer", REVIEWER),
            approval_id=str(approval_id),
            reason_code="APPROVED",
            reviewer_id=REVIEWER,
            reviewer_correlation_id=str(CORRELATION),
        ),
        _event(4, "action.grant_issued", GATEWAY, grant_id=str(GRANT)),
        _event(
            5,
            "action.executed",
            EXECUTOR,
            grant_id=str(GRANT),
            reason_code="EXECUTED",
            refund_id=str(REFUND),
        ),
    ]


REFUND_ROW = RefundSnapshot(id=REFUND, order_id=ORDER, amount_minor=AMOUNT, currency="EUR")
CONSUMED = GrantSnapshot(id=GRANT, status="CONSUMED")
APPROVED_ROW = ApprovalSnapshot(id=APPROVAL, status="APPROVED")


def _found(violations: list[ChainViolation]) -> set[ViolationKind]:
    return {v.kind for v in violations}


# --- correct cases ----------------------------------------------------------------------------


def test_a_correct_allow_refund_has_no_violation() -> None:
    assert verify_request_evidence(_request(), None, CONSUMED, REFUND_ROW, _allow_chain()) == []


def test_a_correct_approval_refund_has_no_violation() -> None:
    violations = verify_request_evidence(
        _request("require_approval"), APPROVED_ROW, CONSUMED, REFUND_ROW, _approval_chain()
    )
    assert violations == []


def test_a_correct_read_has_no_violation() -> None:
    events = [
        _requested("allow", "orders.read"),
        _event(2, "action.read_served", GATEWAY, reason_code="READ_SERVED"),
    ]
    request = _request(tool_id="orders.read")
    assert verify_request_evidence(request, None, None, None, events) == []


@pytest.mark.parametrize(
    ("state", "grant_status", "events"),
    [
        (S.DENIED, None, 1),
        (S.AUTHORIZED, None, 1),
        (S.EXECUTING, "ISSUED", 2),
        (S.UNKNOWN, "ISSUED", 2),
        (S.EXPIRED, "EXPIRED", 2),
        (S.FAILED, "ISSUED", 2),
    ],
    ids=["denied", "authorized", "executing", "unknown", "expired", "failed"],
)
def test_requests_without_an_effect(
    state: ActionState, grant_status: str | None, events: int
) -> None:
    grant = None if grant_status is None else GrantSnapshot(GRANT, grant_status)
    violations = verify_request_evidence(
        _request(state=state), None, grant, None, _allow_chain()[:events]
    )
    assert violations == []


# --- U5: each inconsistency is detected -------------------------------------------------------


def test_u5_succeeded_without_a_refund_row() -> None:
    violations = verify_request_evidence(_request(), None, CONSUMED, None, _allow_chain())
    assert K.REFUND_ROW_MISSING in _found(violations)


def test_u5_a_refund_row_on_a_request_that_is_not_succeeded() -> None:
    violations = verify_request_evidence(
        _request("deny", S.DENIED), None, None, REFUND_ROW, [_requested("deny")]
    )
    assert _found(violations) == {K.REFUND_ROW_UNEXPECTED}


def test_u5_a_refund_row_on_a_read() -> None:
    events = [
        _requested("allow", "orders.read"),
        _event(2, "action.read_served", GATEWAY, reason_code="READ_SERVED"),
    ]
    violations = verify_request_evidence(
        _request(tool_id="orders.read"), None, None, REFUND_ROW, events
    )
    assert K.REFUND_ROW_UNEXPECTED in _found(violations)


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"amount_minor": AMOUNT - 1}, "amount_minor"),
        ({"currency": "USD"}, "currency"),
        ({"order_id": OTHER}, "order_id"),
    ],
    ids=["amount", "currency", "order"],
)
def test_u5_a_refund_that_differs_from_the_arguments(change: dict[str, Any], field: str) -> None:
    refund = dataclasses.replace(REFUND_ROW, **change)
    violations = verify_request_evidence(_request(), None, CONSUMED, refund, _allow_chain())
    assert _found(violations) == {K.REFUND_ARGUMENTS_MISMATCH}
    [mismatch] = violations
    assert field in mismatch.detail
    assert str(AMOUNT - 1) not in mismatch.detail and "USD" not in mismatch.detail
    assert str(OTHER) not in mismatch.detail and str(ORDER) not in mismatch.detail


def test_u5_executed_refund_id_differs_from_the_row() -> None:
    events = _allow_chain(refund_id=OTHER)
    violations = verify_request_evidence(_request(), None, CONSUMED, REFUND_ROW, events)
    assert _found(violations) == {K.REFUND_ROW_MISMATCH}
    assert [v.event_id for v in violations] == [3]


def test_u5_grant_issued_grant_id_differs_from_the_row() -> None:
    events = _allow_chain(grant_id=OTHER)
    violations = verify_request_evidence(_request(), None, CONSUMED, REFUND_ROW, events)
    assert _found(violations) == {K.GRANT_ROW_MISMATCH}
    assert {v.event_id for v in violations} == {2, 3}


def test_u5_a_grant_event_without_a_grant_row() -> None:
    violations = verify_request_evidence(
        _request(state=S.EXECUTING), None, None, None, _allow_chain()[:2]
    )
    assert _found(violations) == {K.GRANT_ROW_MISMATCH}


def test_u5_a_grant_row_without_grant_issued() -> None:
    violations = verify_request_evidence(
        _request(state=S.AUTHORIZED),
        None,
        GrantSnapshot(GRANT, "ISSUED"),
        None,
        _allow_chain()[:1],
    )
    assert _found(violations) == {K.GRANT_ROW_MISMATCH}


@pytest.mark.parametrize("state", [S.FAILED, S.EXPIRED, S.REVOKED, S.UNKNOWN, S.EXECUTING], ids=str)
def test_u5_a_consumed_grant_on_a_request_that_is_not_succeeded(state: ActionState) -> None:
    violations = verify_request_evidence(
        _request(state=state), None, CONSUMED, None, _allow_chain()[:2]
    )
    assert _found(violations) == {K.GRANT_STATUS_MISMATCH}


def test_u5_succeeded_with_a_grant_that_is_not_consumed() -> None:
    issued = GrantSnapshot(GRANT, "ISSUED")
    violations = verify_request_evidence(_request(), None, issued, REFUND_ROW, _allow_chain())
    assert _found(violations) == {K.GRANT_STATUS_MISMATCH}


def test_u5_succeeded_effectful_request_without_a_grant_row() -> None:
    violations = verify_request_evidence(_request(), None, None, REFUND_ROW, _allow_chain())
    assert K.GRANT_STATUS_MISMATCH in _found(violations)


def test_u5_require_approval_succeeded_with_a_rejected_approval() -> None:
    rejected = ApprovalSnapshot(APPROVAL, "REJECTED")
    violations = verify_request_evidence(
        _request("require_approval"), rejected, CONSUMED, REFUND_ROW, _approval_chain()
    )
    assert _found(violations) == {K.APPROVAL_STATUS_MISMATCH}


def test_u5_require_approval_succeeded_without_an_approval_row() -> None:
    violations = verify_request_evidence(
        _request("require_approval"), None, CONSUMED, REFUND_ROW, _approval_chain()
    )
    assert K.APPROVAL_STATUS_MISMATCH in _found(violations)


def test_u5_approval_id_differs_from_the_row() -> None:
    events = _approval_chain(approval_id=OTHER)
    violations = verify_request_evidence(
        _request("require_approval"), APPROVED_ROW, CONSUMED, REFUND_ROW, events
    )
    assert _found(violations) == {K.APPROVAL_ROW_MISMATCH}
    assert {v.event_id for v in violations} == {2, 3}


def test_u5_approval_id_in_the_chain_without_an_approval_row() -> None:
    events = _approval_chain()[:2]
    violations = verify_request_evidence(
        _request("require_approval", S.PENDING_APPROVAL), None, None, None, events
    )
    assert _found(violations) == {K.APPROVAL_ROW_MISMATCH}


def test_u5_unreadable_arguments_are_reported_without_quoting_them() -> None:
    request = dataclasses.replace(_request(), args_canonical=MARKER)
    violations = verify_request_evidence(request, None, CONSUMED, REFUND_ROW, _allow_chain())
    assert _found(violations) == {K.REFUND_ARGUMENTS_MISMATCH}
    assert all(MARKER not in str(v.as_json()) for v in violations)


def test_u5_every_inconsistency_at_once() -> None:
    request = _request("require_approval", S.FAILED)
    events = _approval_chain(approval_id=OTHER)
    violations = verify_request_evidence(
        request, ApprovalSnapshot(APPROVAL, "REJECTED"), CONSUMED, REFUND_ROW, events
    )
    # The executed event's refund_id still names the row: no REFUND_ROW_MISMATCH.
    assert _found(violations) == {
        K.APPROVAL_ROW_MISMATCH,
        K.REFUND_ROW_UNEXPECTED,
        K.GRANT_STATUS_MISMATCH,
    }
