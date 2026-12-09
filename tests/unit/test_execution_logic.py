"""DB-free tests of the T4 decision logic (agentguard.domain.execution).

Snapshots stand in for the rows the executor locks; every check of ADR-002 T4 is
exercised in isolation and in its precedence order, including the approval checks for
`require_approval` requests (TASK-009).
"""

import dataclasses
import datetime
import json
import uuid
from typing import Any

import pytest

from agentguard.domain.actions import ActionState, args_fingerprint
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import canonical_text, sha256_hex
from agentguard.domain.execution import (
    ApplyRefund,
    Conclude,
    GrantStatus,
    LockedApproval,
    LockedGrant,
    LockedOrder,
    LockedPolicy,
    LockedRequest,
    ReasonCode,
    Refuse,
    decide_execution,
    verified_call,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT

TENANT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
AGENT = uuid.UUID("00000000-0000-4000-8000-00000000000b")
REQUEST = uuid.UUID("00000000-0000-4000-8000-00000000000c")
POLICY = uuid.UUID("00000000-0000-4000-8000-00000000000d")
GRANT = uuid.UUID("00000000-0000-4000-8000-00000000000e")
APPROVAL = uuid.UUID("00000000-0000-4000-8000-00000000000f")
ORDER = uuid.UUID("3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b")
ARGS_TEXT = f'{{"amount_minor":1000,"currency":"EUR","order_id":"{ORDER}"}}'


def _fingerprint(args_text: str = ARGS_TEXT, **overrides: Any) -> str:
    fields: dict[str, Any] = {
        "tenant_id": TENANT,
        "principal_id": AGENT,
        "tool_id": "refund.create",
        "tool_version": 1,
        "resource_id": ORDER,
        "args": json.loads(args_text),
        "request_id": REQUEST,
        "policy_version_id": POLICY,
    }
    fields.update(overrides)
    return args_fingerprint(**fields)


FINGERPRINT = _fingerprint()
# TASK-022: the policy version the request was decided under, as T4 reads it under its
# lock: the demo policy (1000 is in its allow band, so the re-evaluation never fails the
# fixtures below; it is exercised in tests/unit/test_policy_reevaluation.py).
POLICY_SHA256 = sha256_hex(DEMO_POLICY_DOCUMENT)
POLICY_ROW = LockedPolicy(
    id=POLICY, document_text=canonical_text(DEMO_POLICY_DOCUMENT), sha256=POLICY_SHA256
)
# T4's single clock reading after the locks (TASK-016); "expired" below means a deadline
# equal to it (strict comparison), the setup that replaced `unexpired=False`.
AUTHORIZED_AT = datetime.datetime(2026, 12, 8, 12, 0, tzinfo=datetime.UTC)

REQUEST_ROW = LockedRequest(
    id=REQUEST,
    tenant_id=TENANT,
    agent_id=AGENT,
    tool_id="refund.create",
    tool_version=1,
    resource_id=ORDER,
    args_canonical=ARGS_TEXT,
    args_fingerprint=FINGERPRINT,
    state=ActionState.EXECUTING,
    effect="allow",
    policy_version_id=POLICY,
    # TASK-017: the first refund on its order (nothing refunded or in flight before it);
    # with `cumulative_before_minor=0` below, the cumulative re-check passes.
    cumulative_minor=1000,
    policy_sha256=POLICY_SHA256,
)
GRANT_ROW = LockedGrant(
    id=GRANT,
    tenant_id=TENANT,
    action_request_id=REQUEST,
    fingerprint=FINGERPRINT,
    status=GrantStatus.ISSUED,
    expires_at=AUTHORIZED_AT + datetime.timedelta(seconds=30),
)
ORDER_ROW = LockedOrder(id=ORDER, currency="EUR", total_minor=3000, refunded_minor=0)


def _decide(
    grant: LockedGrant = GRANT_ROW,
    request: LockedRequest = REQUEST_ROW,
    policy_status: str | None = "published",
    order: LockedOrder | None = ORDER_ROW,
    approval: LockedApproval | None = None,
) -> object:
    # In scope: the T4 scope re-check (TASK-015) is exercised in tests/unit/test_scope_guard.py.
    return decide_execution(
        grant,
        request,
        policy_status,
        order,
        approval,
        subject_in_scope=True,
        authorized_at=AUTHORIZED_AT,
        # TASK-017: the cumulative re-check is exercised in tests/unit/test_cumulative_limit.py.
        cumulative_before_minor=0,
        policy=POLICY_ROW,  # TASK-022: tests/unit/test_policy_reevaluation.py
    )


def test_all_checks_pass_applies_the_stored_refund() -> None:
    assert _decide() == ApplyRefund(ORDER, 1000, "EUR")


@pytest.mark.parametrize("status", [GrantStatus.CONSUMED, GrantStatus.EXPIRED])
def test_used_or_expired_grant_is_refused_without_change(status: GrantStatus) -> None:
    grant = dataclasses.replace(GRANT_ROW, status=status)
    assert _decide(grant=grant) == Refuse(ReasonCode.GRANT_NOT_USABLE)


def test_expired_grant_concludes_expired() -> None:
    grant = dataclasses.replace(GRANT_ROW, expires_at=AUTHORIZED_AT)
    assert _decide(grant=grant) == Conclude(ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)


def test_expiry_wins_over_every_later_check() -> None:
    grant = dataclasses.replace(GRANT_ROW, expires_at=AUTHORIZED_AT, fingerprint="0" * 64)
    assert _decide(grant=grant, policy_status="revoked", order=None) == Conclude(
        ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED
    )


@pytest.mark.parametrize(
    "state",
    [
        ActionState.UNKNOWN,
        ActionState.SUCCEEDED,
        ActionState.FAILED,
        ActionState.REVOKED,
        ActionState.AUTHORIZED,
    ],
)
def test_request_not_executing_is_refused(state: ActionState) -> None:
    request = dataclasses.replace(REQUEST_ROW, state=state)
    assert _decide(request=request) == Refuse(ReasonCode.REQUEST_NOT_EXECUTING)


@pytest.mark.parametrize("effect", ["deny", "bogus"])
def test_anything_but_allow_or_an_approval_fails_closed(effect: str) -> None:
    request = dataclasses.replace(REQUEST_ROW, effect=effect)
    approval = APPROVAL_ROW  # an approval never authorizes another effect
    assert _decide(request=request, approval=approval) == Conclude(
        ActionState.FAILED, ReasonCode.APPROVAL_REQUIRED
    )


# --- require_approval (TASK-009) ----------------------------------------------------------

APPROVAL_ROW = LockedApproval(
    id=APPROVAL,
    status=ApprovalStatus.APPROVED,
    expires_at=AUTHORIZED_AT + datetime.timedelta(minutes=15),
)
NEEDS_APPROVAL = dataclasses.replace(REQUEST_ROW, effect="require_approval")
APPROVAL_INTEGRITY = Conclude(ActionState.FAILED, ReasonCode.APPROVAL_INTEGRITY_ERROR)


def test_approved_unexpired_approval_applies_the_refund() -> None:
    assert _decide(request=NEEDS_APPROVAL, approval=APPROVAL_ROW) == ApplyRefund(ORDER, 1000, "EUR")


def test_allow_does_not_need_an_approval() -> None:
    assert _decide(approval=None) == ApplyRefund(ORDER, 1000, "EUR")


def test_missing_approval_is_an_integrity_failure() -> None:
    assert _decide(request=NEEDS_APPROVAL, approval=None) == APPROVAL_INTEGRITY


@pytest.mark.parametrize(
    "status",
    [
        ApprovalStatus.PENDING,
        ApprovalStatus.REJECTED,
        ApprovalStatus.EXPIRED,
        ApprovalStatus.REVOKED,
    ],
)
def test_approval_not_approved_is_an_integrity_failure(status: ApprovalStatus) -> None:
    approval = dataclasses.replace(APPROVAL_ROW, status=status)
    assert _decide(request=NEEDS_APPROVAL, approval=approval) == APPROVAL_INTEGRITY


def test_approval_past_its_deadline_expires_the_request() -> None:
    approval = dataclasses.replace(APPROVAL_ROW, expires_at=AUTHORIZED_AT)
    assert _decide(request=NEEDS_APPROVAL, approval=approval) == Conclude(
        ActionState.EXPIRED, ReasonCode.APPROVAL_EXPIRED
    )


def test_approval_is_checked_before_integrity_policy_and_balance() -> None:
    approval = dataclasses.replace(APPROVAL_ROW, expires_at=AUTHORIZED_AT)
    request = dataclasses.replace(NEEDS_APPROVAL, args_fingerprint="0" * 64)
    order = dataclasses.replace(ORDER_ROW, refunded_minor=3000)
    assert _decide(
        request=request, approval=approval, policy_status="revoked", order=order
    ) == Conclude(ActionState.EXPIRED, ReasonCode.APPROVAL_EXPIRED)


def test_grant_checks_come_before_the_approval() -> None:
    grant = dataclasses.replace(GRANT_ROW, expires_at=AUTHORIZED_AT)
    assert _decide(grant=grant, request=NEEDS_APPROVAL, approval=None) == Conclude(
        ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED
    )
    used = dataclasses.replace(GRANT_ROW, status=GrantStatus.CONSUMED)
    assert _decide(grant=used, request=NEEDS_APPROVAL, approval=None) == Refuse(
        ReasonCode.GRANT_NOT_USABLE
    )


def test_approved_request_still_needs_the_balance() -> None:
    order = dataclasses.replace(ORDER_ROW, refunded_minor=2500)
    assert _decide(request=NEEDS_APPROVAL, approval=APPROVAL_ROW, order=order) == Conclude(
        ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE
    )


INTEGRITY = Conclude(ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)


@pytest.mark.parametrize(
    "request_overrides",
    [
        # Arguments changed after the fact (the stored fingerprint no longer matches).
        {"args_canonical": ARGS_TEXT.replace("1000", "2999")},
        # Arguments re-fingerprinted consistently, but the grant still holds the original.
        {
            "args_canonical": ARGS_TEXT.replace("1000", "2999"),
            "args_fingerprint": _fingerprint(ARGS_TEXT.replace("1000", "2999")),
        },
        {"args_fingerprint": "0" * 64},
        {"args_canonical": ARGS_TEXT.replace("1000", "1000.0")},  # float
        {"args_canonical": ARGS_TEXT.replace('"currency"', ' "currency"')},  # not JCS
        {"args_canonical": ARGS_TEXT[:-1] + ',"amount_minor":1}'},  # duplicate key
        {"args_canonical": ARGS_TEXT.replace('"EUR"', '"EUR","note":"x"')},  # extra field
        {"args_canonical": ARGS_TEXT.replace(str(ORDER), str(ORDER).upper())},  # not normal
        {"args_canonical": "not json"},
        {"resource_id": uuid.uuid4()},
        {"tool_id": "refund.delete"},
        {"tool_version": 2},
        {"agent_id": uuid.uuid4()},
        {"policy_version_id": uuid.uuid4()},
    ],
)
def test_any_tampering_is_an_integrity_failure(request_overrides: dict[str, Any]) -> None:
    request = dataclasses.replace(REQUEST_ROW, **request_overrides)
    assert _decide(request=request) == INTEGRITY


def test_grant_fingerprint_must_match_too() -> None:
    grant = dataclasses.replace(GRANT_ROW, fingerprint=_fingerprint(request_id=uuid.uuid4()))
    assert _decide(grant=grant) == INTEGRITY


def test_verified_call_returns_the_stored_call() -> None:
    call = verified_call(REQUEST_ROW, FINGERPRINT)
    assert call is not None
    assert call.args.model_dump() == {"order_id": ORDER, "amount_minor": 1000, "currency": "EUR"}


@pytest.mark.parametrize("status", ["revoked", "draft", None])
def test_policy_no_longer_published_is_revoked(status: str | None) -> None:
    assert _decide(policy_status=status) == Conclude(
        ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED
    )


def test_integrity_is_checked_before_the_policy() -> None:
    request = dataclasses.replace(REQUEST_ROW, args_fingerprint="0" * 64)
    assert _decide(request=request, policy_status="revoked") == INTEGRITY


def test_a_grant_for_a_read_only_tool_is_an_integrity_error() -> None:
    # TASK-013: read-only tools are served by the gateway and never get a grant, so a
    # grant for one was made outside the code paths. Even a perfectly consistent row
    # (valid fingerprints, published policy, allow) fails closed, without any effect.
    args = f'{{"order_id":"{ORDER}"}}'
    fingerprint = _fingerprint(args, tool_id="orders.read")
    request = dataclasses.replace(
        REQUEST_ROW, tool_id="orders.read", args_canonical=args, args_fingerprint=fingerprint
    )
    grant = dataclasses.replace(GRANT_ROW, fingerprint=fingerprint)
    assert _decide(grant=grant, request=request) == INTEGRITY


def test_a_read_only_grant_is_still_refused_when_not_usable() -> None:
    # Refusals (nothing changes) keep their precedence over the read-only check.
    request = dataclasses.replace(REQUEST_ROW, tool_id="orders.read")
    used = dataclasses.replace(GRANT_ROW, status=GrantStatus.CONSUMED)
    assert _decide(grant=used, request=request) == Refuse(ReasonCode.GRANT_NOT_USABLE)
    unknown = dataclasses.replace(request, state=ActionState.UNKNOWN)
    assert _decide(request=unknown) == Refuse(ReasonCode.REQUEST_NOT_EXECUTING)


def test_missing_order_fails() -> None:
    assert _decide(order=None) == Conclude(ActionState.FAILED, ReasonCode.ORDER_NOT_FOUND)


def test_currency_must_equal_the_order_currency() -> None:
    order = dataclasses.replace(ORDER_ROW, currency="USD")
    assert _decide(order=order) == Conclude(ActionState.FAILED, ReasonCode.CURRENCY_MISMATCH)


@pytest.mark.parametrize(
    ("refunded", "expected"),
    [
        (2000, ApplyRefund(ORDER, 1000, "EUR")),  # exactly the total
        (2001, Conclude(ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE)),
        (3000, Conclude(ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE)),
    ],
)
def test_refundable_balance_boundary(refunded: int, expected: object) -> None:
    order = dataclasses.replace(ORDER_ROW, refunded_minor=refunded)
    assert _decide(order=order) == expected
