"""verify_chain: valid chains for every path the code takes, and every violation kind.

Payloads here are built with exactly the keys the emitters write (see
agentguard.domain.audit), so a valid chain below is what the owner-run integration
tests expect to find in the database for the same scenario.

TASK-019: `verify_chain` takes the request row (`ChainContext`) and checks payload
values, so the fixtures carry catalogued reason codes instead of "R", and every call
passes the context of the request the chain claims (`_verify`). The completeness checks
themselves are in test_audit_chain_complete.py.
"""

import dataclasses
import uuid
from collections.abc import Sequence
from typing import Any

import pytest

from agentguard.domain.actions import ActionState
from agentguard.domain.audit import (
    AuditRecord,
    ChainContext,
    ChainViolation,
    ViolationKind,
    verify_chain,
)

REQUEST = "00000000-0000-4000-8000-0000000000c1"
APPROVAL = "00000000-0000-4000-8000-0000000000a1"
GRANT = "00000000-0000-4000-8000-0000000000e1"
REVIEWER = "00000000-0000-4000-8000-0000000000b1"
AGENT = "00000000-0000-4000-8000-0000000000d1"
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
MARKER = "MARKER-5c1f"

S = ActionState


# A catalogued reason code per event (TASK-019: verify_chain checks payload values).
REASON = {
    "action.approved": "APPROVED",
    "action.rejected": "REJECTED",
    "action.approval_expired": "APPROVAL_EXPIRED",
    "action.expired": "GRANT_EXPIRED",
    "action.revoked": "POLICY_NOT_PUBLISHED",
    "action.outcome_unknown": "TIMEOUT",
    "action.executed": "EXECUTED",
    "action.failed": "INSUFFICIENT_REFUNDABLE_BALANCE",
    "action.integrity_error": "INTEGRITY_ERROR",
    "action.execution_refused": "GRANT_NOT_USABLE",
}


def _context(events: Sequence[AuditRecord]) -> ChainContext:
    """The request row of a test chain: the effect its first action.requested records
    ("allow" when it has none), REQUEST, AGENT and refund.create v1."""
    effect = next(
        (e.payload.get("effect") for e in events if e.event_type == "action.requested"), "allow"
    )
    return ChainContext(uuid.UUID(REQUEST), uuid.UUID(AGENT), "refund.create", 1, str(effect))


def _verify(events: Sequence[AuditRecord], state: ActionState) -> list[ChainViolation]:
    return verify_chain(events, state, _context(events))


def _requested(effect: str) -> tuple[str, str, str, dict[str, Any]]:
    payload = {
        "request_id": REQUEST,
        "tool_id": "refund.create",
        "tool_version": 1,
        "effect": effect,
        "reason_code": "RULE_REASON",
    }
    return ("action.requested", "agent", AGENT, payload)


APPROVAL_REQUESTED = (
    "action.approval_requested",
    "service",
    "gateway",
    {"request_id": REQUEST, "approval_id": APPROVAL, "expires_at": "2026-12-08T10:00:00+00:00"},
)


def _t2(event: str, actor: str = "service") -> tuple[str, str, str, dict[str, Any]]:
    payload = {
        "request_id": REQUEST,
        "approval_id": APPROVAL,
        "reason_code": REASON[event],
        "reviewer_id": REVIEWER,
        "reviewer_correlation_id": str(uuid.uuid4()),
    }
    return (event, actor, REVIEWER if actor == "reviewer" else "gateway", payload)


APPROVED = _t2("action.approved", "reviewer")
GRANT_ISSUED = (
    "action.grant_issued",
    "service",
    "gateway",
    {"request_id": REQUEST, "grant_id": GRANT},
)


def _gateway_end(event: str) -> tuple[str, str, str, dict[str, Any]]:
    return (event, "service", "gateway", {"request_id": REQUEST, "reason_code": REASON[event]})


def _t4(event: str, approval: bool = False, **extra: str) -> tuple[str, str, str, dict[str, Any]]:
    payload = {"request_id": REQUEST, "grant_id": GRANT, "reason_code": REASON[event], **extra}
    if approval:
        payload["approval_id"] = APPROVAL
    return (event, "service", "executor", payload)


EXECUTED = _t4("action.executed", refund_id=str(uuid.uuid4()))


def _chain(*specs: tuple[str, str, str, dict[str, Any]]) -> list[AuditRecord]:
    return [
        AuditRecord(n, event, actor_type, actor_id, CORRELATION, payload)
        for n, (event, actor_type, actor_id, payload) in enumerate(specs, start=1)
    ]


def _kinds(violations: list[ChainViolation]) -> set[ViolationKind]:
    return {v.kind for v in violations}


# --- valid chains -------------------------------------------------------------------------

VALID = {
    "deny": (_chain(_requested("deny")), S.DENIED),
    "allow-succeeded": (_chain(_requested("allow"), GRANT_ISSUED, EXECUTED), S.SUCCEEDED),
    "approval-succeeded": (
        _chain(
            _requested("require_approval"), APPROVAL_REQUESTED, APPROVED, GRANT_ISSUED, EXECUTED
        ),
        S.SUCCEEDED,
    ),
    "pending": (_chain(_requested("require_approval"), APPROVAL_REQUESTED), S.PENDING_APPROVAL),
    "reject": (
        _chain(
            _requested("require_approval"),
            APPROVAL_REQUESTED,
            _t2("action.rejected", "reviewer"),
        ),
        S.REJECTED,
    ),
    "approval-expired-t2": (
        _chain(_requested("require_approval"), APPROVAL_REQUESTED, _t2("action.approval_expired")),
        S.EXPIRED,
    ),
    "approval-expired-t3": (
        _chain(
            _requested("require_approval"),
            APPROVAL_REQUESTED,
            APPROVED,
            _gateway_end("action.expired"),
        ),
        S.EXPIRED,
    ),
    "approval-expired-t4": (
        _chain(
            _requested("require_approval"),
            APPROVAL_REQUESTED,
            APPROVED,
            GRANT_ISSUED,
            _t4("action.expired", approval=True),
        ),
        S.EXPIRED,
    ),
    "grant-expired-t4": (
        _chain(_requested("allow"), GRANT_ISSUED, _t4("action.expired")),
        S.EXPIRED,
    ),
    "revoked-t2": (
        _chain(_requested("require_approval"), APPROVAL_REQUESTED, _t2("action.revoked")),
        S.REVOKED,
    ),
    "revoked-t3": (_chain(_requested("allow"), _gateway_end("action.revoked")), S.REVOKED),
    "revoked-t3-after-approval": (
        _chain(
            _requested("require_approval"),
            APPROVAL_REQUESTED,
            APPROVED,
            _gateway_end("action.revoked"),
        ),
        S.REVOKED,
    ),
    "revoked-t4": (
        _chain(_requested("allow"), GRANT_ISSUED, _t4("action.revoked")),
        S.REVOKED,
    ),
    "failed-balance": (
        _chain(
            _requested("require_approval"),
            APPROVAL_REQUESTED,
            APPROVED,
            GRANT_ISSUED,
            _t4("action.failed", approval=True),
        ),
        S.FAILED,
    ),
    "integrity-error": (
        _chain(_requested("allow"), GRANT_ISSUED, _t4("action.integrity_error")),
        S.FAILED,
    ),
    "unknown": (
        _chain(_requested("allow"), GRANT_ISSUED, _gateway_end("action.outcome_unknown")),
        S.UNKNOWN,
    ),
    "unknown-then-grant-expired": (
        _chain(
            _requested("allow"),
            GRANT_ISSUED,
            _gateway_end("action.outcome_unknown"),
            _t4("action.expired"),
        ),
        S.EXPIRED,
    ),
    "refused-after-success": (
        _chain(_requested("allow"), GRANT_ISSUED, EXECUTED, _t4("action.execution_refused")),
        S.SUCCEEDED,
    ),
    "refused-while-unknown": (
        _chain(
            _requested("allow"),
            GRANT_ISSUED,
            _gateway_end("action.outcome_unknown"),
            _t4("action.execution_refused"),
        ),
        S.UNKNOWN,
    ),
}


@pytest.mark.parametrize("name", sorted(VALID))
def test_valid_chains_have_no_violations(name: str) -> None:
    events, state = VALID[name]
    assert _verify(events, state) == []


# --- violations ---------------------------------------------------------------------------


def test_empty_chain() -> None:
    violations = _verify([], S.DENIED)
    assert _kinds(violations) == {
        ViolationKind.FIRST_EVENT_NOT_REQUESTED,
        ViolationKind.FINAL_STATE_MISMATCH,
    }
    assert all(v.event_id is None for v in violations)


def test_first_event_must_be_requested() -> None:
    violations = _verify(_chain(GRANT_ISSUED, EXECUTED), S.SUCCEEDED)
    first = [v for v in violations if v.kind is ViolationKind.FIRST_EVENT_NOT_REQUESTED]
    assert [v.event_id for v in first] == [1]
    # RECEIVED -> EXECUTING is not a legal transition either.
    assert ViolationKind.ILLEGAL_TRANSITION in _kinds(violations)


def test_stray_executed_on_a_denied_request() -> None:
    violations = _verify(_chain(_requested("deny"), EXECUTED), S.DENIED)
    # TASK-019 (approved extension of this exact set): the stray event also has no
    # earlier grant_issued, comes after the terminal action.requested(deny) and is a
    # second event into a final state.
    assert _kinds(violations) == {
        ViolationKind.ILLEGAL_TRANSITION,
        ViolationKind.FINAL_STATE_MISMATCH,
        ViolationKind.MISSING_GRANT_ISSUED,
        ViolationKind.EVENT_AFTER_TERMINAL,
        ViolationKind.DUPLICATE_TERMINAL_EVENT,
    }
    [illegal] = [v for v in violations if v.kind is ViolationKind.ILLEGAL_TRANSITION]
    assert illegal.event_id == 2
    assert illegal.detail == "action.executed: DENIED -> SUCCEEDED"


def test_a_second_requested_is_an_illegal_transition() -> None:
    violations = _verify(_chain(_requested("allow"), _requested("allow")), S.AUTHORIZED)
    # TASK-019 (approved extension): and a duplicate action.requested.
    assert _kinds(violations) == {
        ViolationKind.ILLEGAL_TRANSITION,
        ViolationKind.DUPLICATE_REQUESTED,
    }


def test_skipping_the_grant_is_an_illegal_transition() -> None:
    violations = _verify(_chain(_requested("allow"), EXECUTED), S.SUCCEEDED)
    # TASK-019 (approved extension): and a T4 event without an earlier grant_issued.
    assert _kinds(violations) == {
        ViolationKind.ILLEGAL_TRANSITION,
        ViolationKind.MISSING_GRANT_ISSUED,
    }


def test_missing_last_event_is_a_final_state_mismatch() -> None:
    violations = _verify(_chain(_requested("allow"), GRANT_ISSUED), S.SUCCEEDED)
    assert [(v.kind, v.event_id, v.detail) for v in violations] == [
        (ViolationKind.FINAL_STATE_MISMATCH, None, "replayed EXECUTING, stored SUCCEEDED")
    ]


def test_more_than_one_correlation_id() -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED)
    events[2] = dataclasses.replace(events[2], correlation_id=uuid.uuid4())
    assert _kinds(_verify(events, S.SUCCEEDED)) == {ViolationKind.MULTIPLE_CORRELATION_IDS}


def test_missing_correlation_id() -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED)
    events[1] = dataclasses.replace(events[1], correlation_id=None)
    violations = _verify(events, S.SUCCEEDED)
    assert [(v.kind, v.event_id) for v in violations] == [(ViolationKind.MISSING_CORRELATION_ID, 2)]


def test_more_than_one_request_id() -> None:
    other = (*GRANT_ISSUED[:3], {**GRANT_ISSUED[3], "request_id": str(uuid.uuid4())})
    violations = _verify(_chain(_requested("allow"), other, EXECUTED), S.SUCCEEDED)
    assert _kinds(violations) == {ViolationKind.MULTIPLE_REQUEST_IDS}


@pytest.mark.parametrize(
    "event",
    [
        ("action.approved", "service", "gateway", APPROVED[3]),
        ("action.requested", "reviewer", REVIEWER, _requested("require_approval")[3]),
        ("action.approval_requested", "agent", AGENT, APPROVAL_REQUESTED[3]),
    ],
    ids=["approved-by-service", "requested-by-reviewer", "approval-requested-by-agent"],
)
def test_actor_not_allowed(event: tuple[str, str, str, dict[str, Any]]) -> None:
    chain = {
        "action.approved": (_requested("require_approval"), APPROVAL_REQUESTED, event),
        "action.requested": (event, APPROVAL_REQUESTED),
        "action.approval_requested": (_requested("require_approval"), event),
    }[event[0]]
    state = S.AUTHORIZED if event[0] == "action.approved" else S.PENDING_APPROVAL
    violations = _verify(_chain(*chain), state)
    assert _kinds(violations) == {ViolationKind.ACTOR_NOT_ALLOWED}


@pytest.mark.parametrize(
    "payload",
    [
        {"request_id": REQUEST},  # a key missing
        {"request_id": REQUEST, "grant_id": GRANT, "note": "x"},  # an extra key
        {"request_id": REQUEST, "grant_id": GRANT, "reason_code": "EXECUTED"},  # another shape
    ],
    ids=["missing", "extra", "other-shape"],
)
def test_payload_keys_must_match_a_catalogued_shape(payload: dict[str, Any]) -> None:
    changed = ("action.grant_issued", "service", "gateway", payload)
    violations = _verify(_chain(_requested("allow"), changed), S.EXECUTING)
    assert _kinds(violations) == {ViolationKind.PAYLOAD_KEYS_MISMATCH}


@pytest.mark.parametrize("key", ["amount_minor", "arguments", "token", "key_hash"])
def test_forbidden_payload_key(key: str) -> None:
    event, actor, actor_id, payload = _requested("allow")
    violations = _verify(_chain((event, actor, actor_id, {**payload, key: MARKER})), S.AUTHORIZED)
    assert _kinds(violations) == {
        ViolationKind.FORBIDDEN_PAYLOAD_KEY,
        ViolationKind.PAYLOAD_KEYS_MISMATCH,
    }
    [forbidden] = [v for v in violations if v.kind is ViolationKind.FORBIDDEN_PAYLOAD_KEY]
    assert forbidden.detail == key


def test_nested_forbidden_payload_key() -> None:
    event, actor, actor_id, payload = _requested("allow")
    nested = {**payload, "reason_code": {"args": {"currency": MARKER}}}
    violations = _verify(_chain((event, actor, actor_id, nested)), S.AUTHORIZED)
    [forbidden] = [v for v in violations if v.kind is ViolationKind.FORBIDDEN_PAYLOAD_KEY]
    assert forbidden.detail == "args, currency"


@pytest.mark.parametrize(
    "event_type", ["action.teleported", "api_credential.issued", MARKER], ids=str
)
def test_unknown_or_non_request_event_type(event_type: str) -> None:
    stray = (event_type, "service", "gateway", {"request_id": REQUEST})
    violations = _verify(_chain(_requested("deny"), stray), S.DENIED)
    assert [(v.kind, v.event_id) for v in violations] == [(ViolationKind.UNKNOWN_EVENT_TYPE, 2)]


@pytest.mark.parametrize("effect", ["maybe", MARKER])
def test_requested_with_an_invalid_effect(effect: str) -> None:
    violations = _verify(_chain(_requested(effect)), S.DENIED)
    # TASK-019 (approved extension): the effect value also fails its catalogued shape.
    assert _kinds(violations) == {
        ViolationKind.INVALID_EFFECT,
        ViolationKind.FINAL_STATE_MISMATCH,
        ViolationKind.PAYLOAD_VALUE_INVALID,
    }


def test_all_violations_are_reported_together_and_never_quote_payload_values() -> None:
    events = [
        AuditRecord(1, "action.grant_issued", "agent", MARKER, None, {"order_id": MARKER}),
        AuditRecord(2, MARKER, MARKER, MARKER, uuid.uuid4(), {"request_id": MARKER}),
        AuditRecord(3, "action.executed", "service", "executor", uuid.uuid4(), {"x": MARKER}),
    ]
    violations = _verify(events, S.DENIED)
    assert _kinds(violations) == {
        ViolationKind.FIRST_EVENT_NOT_REQUESTED,
        ViolationKind.MULTIPLE_CORRELATION_IDS,
        ViolationKind.MULTIPLE_REQUEST_IDS,
        ViolationKind.MISSING_CORRELATION_ID,
        ViolationKind.ACTOR_NOT_ALLOWED,
        ViolationKind.FORBIDDEN_PAYLOAD_KEY,
        ViolationKind.PAYLOAD_KEYS_MISMATCH,
        ViolationKind.UNKNOWN_EVENT_TYPE,
        ViolationKind.ILLEGAL_TRANSITION,
        ViolationKind.FINAL_STATE_MISMATCH,
    }
    assert all(MARKER not in str(v.as_json()) for v in violations)


def test_violation_json() -> None:
    violation = ChainViolation(ViolationKind.ILLEGAL_TRANSITION, 7, "a -> b")
    assert violation.as_json() == {"kind": "ILLEGAL_TRANSITION", "event_id": 7, "detail": "a -> b"}
