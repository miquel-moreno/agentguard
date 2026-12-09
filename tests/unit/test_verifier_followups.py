"""U7 (TASK-020, Tech Lead follow-ups to TASK-019): a stricter verifier.

1. A `require_approval` chain holds exactly one `action.approval_requested` in every
   state, PENDING_APPROVAL included: T1 writes `action.requested` and
   `action.approval_requested` in one transaction, so a chain with only the first is
   incomplete (`MISSING_APPROVAL_REQUESTED`). v0.1 is clean-install only (B05).
   `verify_request_evidence` reports an approval row without an
   `action.approval_requested` event (`APPROVAL_ROW_MISMATCH`).
2. `verify_request_evidence` compares the chain's correlation id with the request
   row's `correlation_id` (`CORRELATION_ID_MISMATCH`).

Expectations fixed by the Tech Lead before implementation. The positive controls still
give no violation.
"""

import uuid
from typing import Any

import pytest

from agentguard.domain.actions import ActionState, normalized_args
from agentguard.domain.audit import (
    ApprovalSnapshot,
    AuditRecord,
    ChainContext,
    GrantSnapshot,
    RefundSnapshot,
    RequestSnapshot,
    ViolationKind,
    verify_chain,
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
OTHER_CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f2")
AMOUNT = 1_000

GATEWAY = ("service", "gateway")
EXECUTOR = ("service", "executor")


def _args() -> str:
    arguments: dict[str, Any] = {"order_id": str(ORDER), "amount_minor": AMOUNT, "currency": "EUR"}
    return canonical_text(normalized_args(validate_tool_call("refund.create", 1, arguments)))


def _request(
    effect: str, state: ActionState, correlation: uuid.UUID = CORRELATION
) -> RequestSnapshot:
    return RequestSnapshot(
        id=REQUEST,
        agent_id=AGENT,
        tool_id="refund.create",
        tool_version=1,
        effect=effect,
        state=state,
        args_canonical=_args(),
        correlation_id=correlation,
    )


def _ctx(effect: str) -> ChainContext:
    return ChainContext(REQUEST, AGENT, "refund.create", 1, effect)


def _event(
    n: int,
    event_type: str,
    actor: tuple[str, str],
    correlation: uuid.UUID = CORRELATION,
    **payload: Any,
) -> AuditRecord:
    body = {"request_id": str(REQUEST), **payload}
    return AuditRecord(n, event_type, actor[0], actor[1], correlation, body)


def _requested(effect: str) -> AuditRecord:
    return _event(
        1,
        "action.requested",
        ("agent", str(AGENT)),
        tool_id="refund.create",
        tool_version=1,
        effect=effect,
        reason_code="RULE_REASON",
    )


APPROVAL_REQUESTED = _event(
    2,
    "action.approval_requested",
    GATEWAY,
    approval_id=str(APPROVAL),
    expires_at="2026-12-09T10:00:00+00:00",
)


def _approval_chain() -> list[AuditRecord]:
    return [
        _requested("require_approval"),
        APPROVAL_REQUESTED,
        _event(
            3,
            "action.approved",
            ("reviewer", REVIEWER),
            approval_id=str(APPROVAL),
            reason_code="APPROVED",
            reviewer_id=REVIEWER,
            reviewer_correlation_id=str(OTHER_CORRELATION),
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


def _allow_chain() -> list[AuditRecord]:
    return [
        _requested("allow"),
        _event(2, "action.grant_issued", GATEWAY, grant_id=str(GRANT)),
        _event(
            3,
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
PENDING_ROW = ApprovalSnapshot(id=APPROVAL, status="PENDING")


def _kinds(violations: list[Any]) -> set[ViolationKind]:
    return {v.kind for v in violations}


# --- 1. approval_requested in every state -----------------------------------------------------


def test_a_pending_approval_chain_without_approval_requested_is_incomplete() -> None:
    violations = verify_chain(
        [_requested("require_approval")], S.PENDING_APPROVAL, _ctx("require_approval")
    )
    assert _kinds(violations) == {K.MISSING_APPROVAL_REQUESTED}
    [missing] = violations
    assert missing.event_id is None  # about the chain: no event is there to point at


def test_a_pending_approval_chain_with_approval_requested_verifies() -> None:
    chain = [_requested("require_approval"), APPROVAL_REQUESTED]
    assert verify_chain(chain, S.PENDING_APPROVAL, _ctx("require_approval")) == []


def test_missing_approval_requested_is_reported_once_when_the_chain_moved_on() -> None:
    chain = [_requested("require_approval"), _approval_chain()[2]]
    violations = verify_chain(chain, S.AUTHORIZED, _ctx("require_approval"))
    assert [v.kind for v in violations] == [K.MISSING_APPROVAL_REQUESTED]
    assert violations[0].event_id == 3  # the reviewer event that left PENDING_APPROVAL


def test_a_full_approval_chain_still_verifies() -> None:
    assert verify_chain(_approval_chain(), S.SUCCEEDED, _ctx("require_approval")) == []


def test_an_approval_row_without_approval_requested() -> None:
    violations = verify_request_evidence(
        _request("require_approval", S.PENDING_APPROVAL),
        PENDING_ROW,
        None,
        None,
        [_requested("require_approval")],
    )
    assert _kinds(violations) == {K.APPROVAL_ROW_MISMATCH}
    [mismatch] = violations
    assert mismatch.event_id is None
    assert str(APPROVAL) not in mismatch.detail


def test_a_pending_approval_row_with_its_event_verifies() -> None:
    chain = [_requested("require_approval"), APPROVAL_REQUESTED]
    request = _request("require_approval", S.PENDING_APPROVAL)
    assert verify_request_evidence(request, PENDING_ROW, None, None, chain) == []


# --- 2. correlation id ------------------------------------------------------------------------


def test_events_under_another_correlation_id_than_the_request_row() -> None:
    request = _request("allow", S.SUCCEEDED, correlation=OTHER_CORRELATION)
    violations = verify_request_evidence(request, None, CONSUMED, REFUND_ROW, _allow_chain())
    assert _kinds(violations) == {K.CORRELATION_ID_MISMATCH}
    assert sorted(v.event_id or 0 for v in violations) == [1, 2, 3]
    for violation in violations:
        assert str(CORRELATION) not in violation.detail
        assert str(OTHER_CORRELATION) not in violation.detail


def test_one_event_under_another_correlation_id() -> None:
    chain = _allow_chain()
    chain[1] = _event(2, "action.grant_issued", GATEWAY, OTHER_CORRELATION, grant_id=str(GRANT))
    violations = verify_request_evidence(
        _request("allow", S.SUCCEEDED), None, CONSUMED, REFUND_ROW, chain
    )
    assert [(v.kind, v.event_id) for v in violations] == [(K.CORRELATION_ID_MISMATCH, 2)]


def test_an_event_without_a_correlation_id_is_verify_chains_not_a_mismatch() -> None:
    chain = _allow_chain()
    chain[2] = AuditRecord(3, chain[2].event_type, "service", "executor", None, chain[2].payload)
    violations = verify_request_evidence(
        _request("allow", S.SUCCEEDED), None, CONSUMED, REFUND_ROW, chain
    )
    assert violations == []  # MISSING_CORRELATION_ID is verify_chain's


@pytest.mark.parametrize("effect", ["allow", "require_approval"])
def test_the_positive_controls_still_give_no_violation(effect: str) -> None:
    if effect == "allow":
        chain, approval = _allow_chain(), None
    else:
        chain, approval = _approval_chain(), APPROVED_ROW
    request = _request(effect, S.SUCCEEDED)
    assert verify_chain(chain, S.SUCCEEDED, request.chain_context()) == []
    assert verify_request_evidence(request, approval, CONSUMED, REFUND_ROW, chain) == []
