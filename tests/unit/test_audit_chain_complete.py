"""verify_chain is complete (TASK-019, external audit M03, gate C6).

Expectations fixed by the Tech Lead before implementation (U1-U4). Every chain here is
built from the payload key sets and actor ids the emitters write, with realistic values
(UUIDs, catalogued reason codes), so a positive control is what the owner-run
integration tests find in the database for the same path. The context is the request
row the chain belongs to (`ChainContext`).
"""

import uuid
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

S = ActionState
K = ViolationKind

REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
APPROVAL = "00000000-0000-4000-8000-0000000000a1"
GRANT = "00000000-0000-4000-8000-0000000000e1"
REFUND = "00000000-0000-4000-8000-000000000071"
REVIEWER = "00000000-0000-4000-8000-0000000000b1"
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
OTHER = "00000000-0000-4000-8000-0000000000ff"
MARKER = "MARKER-19c6"

Spec = tuple[str, str, str, dict[str, Any]]


def _ctx(effect: str, tool_id: str = "refund.create") -> ChainContext:
    return ChainContext(
        request_id=REQUEST, agent_id=AGENT, tool_id=tool_id, tool_version=1, effect=effect
    )


def _requested(effect: str, tool_id: str = "refund.create", reason: str = "RULE_REASON") -> Spec:
    payload = {
        "request_id": str(REQUEST),
        "tool_id": tool_id,
        "tool_version": 1,
        "effect": effect,
        "reason_code": reason,
    }
    return ("action.requested", "agent", str(AGENT), payload)


APPROVAL_REQUESTED: Spec = (
    "action.approval_requested",
    "service",
    "gateway",
    {
        "request_id": str(REQUEST),
        "approval_id": APPROVAL,
        "expires_at": "2026-12-09T10:00:00+00:00",
    },
)


def _t2(event: str, reason: str, *, reviewer: bool, approval_id: str = APPROVAL) -> Spec:
    payload = {
        "request_id": str(REQUEST),
        "approval_id": approval_id,
        "reason_code": reason,
        "reviewer_id": REVIEWER,
        "reviewer_correlation_id": "00000000-0000-4000-8000-0000000000f2",
    }
    actor = ("reviewer", REVIEWER) if reviewer else ("service", "gateway")
    return (event, *actor, payload)


APPROVED = _t2("action.approved", "APPROVED", reviewer=True)
GRANT_ISSUED: Spec = (
    "action.grant_issued",
    "service",
    "gateway",
    {"request_id": str(REQUEST), "grant_id": GRANT},
)


def _t4(event: str, reason: str, grant_id: str = GRANT, **extra: str) -> Spec:
    payload = {"request_id": str(REQUEST), "grant_id": grant_id, "reason_code": reason, **extra}
    return (event, "service", "executor", payload)


EXECUTED = _t4("action.executed", "EXECUTED", refund_id=REFUND)
REFUSED = _t4("action.execution_refused", "GRANT_NOT_USABLE")
UNKNOWN_EVENT: Spec = (
    "action.outcome_unknown",
    "service",
    "gateway",
    {"request_id": str(REQUEST), "reason_code": "TIMEOUT"},
)
READ_SERVED: Spec = (
    "action.read_served",
    "service",
    "gateway",
    {"request_id": str(REQUEST), "reason_code": "READ_SERVED"},
)


def _chain(*specs: Spec) -> list[AuditRecord]:
    return [
        AuditRecord(n, event, actor_type, actor_id, CORRELATION, payload)
        for n, (event, actor_type, actor_id, payload) in enumerate(specs, start=1)
    ]


def _with(spec: Spec, *, actor_id: str | None = None, **payload: Any) -> Spec:
    event, actor_type, old_actor_id, old_payload = spec
    return (event, actor_type, old_actor_id if actor_id is None else actor_id,
            {**old_payload, **payload})  # fmt: skip


def _found(violations: list[ChainViolation]) -> set[tuple[ViolationKind, int | None]]:
    return {(v.kind, v.event_id) for v in violations}


def _kinds(violations: list[ChainViolation]) -> set[ViolationKind]:
    return {v.kind for v in violations}


# --- U1: the chain of audit section 9.3 -----------------------------------------------------


def test_u1_the_audit_93_chain_is_rejected() -> None:
    """requested(require_approval) -> approved -> grant_issued(A) -> executed(B), no
    approval_requested, every actor id arbitrary. The pre-TASK-019 verifier returned []."""
    request, correlation, grant, approval, refund = (uuid.uuid4() for _ in range(5))
    base = {"request_id": str(request)}

    def event(i: int, name: str, actor: str, payload: dict[str, Any]) -> AuditRecord:
        return AuditRecord(i, name, actor, "unverified-actor", correlation, base | payload)

    chain = [
        event(
            1,
            "action.requested",
            "agent",
            {
                "tool_id": "refund.create",
                "tool_version": 1,
                "effect": "require_approval",
                "reason_code": "REFUND_NEEDS_APPROVAL",
            },
        ),
        event(
            2,
            "action.approved",
            "reviewer",
            {
                "approval_id": str(approval),
                "reason_code": "APPROVED",
                "reviewer_id": str(uuid.uuid4()),
                "reviewer_correlation_id": str(uuid.uuid4()),
            },
        ),
        event(3, "action.grant_issued", "service", {"grant_id": str(grant)}),
        event(
            4,
            "action.executed",
            "service",
            {"grant_id": str(uuid.uuid4()), "refund_id": str(refund), "reason_code": "EXECUTED"},
        ),
    ]
    context = ChainContext(request, uuid.uuid4(), "refund.create", 1, "require_approval")

    found = _found(verify_chain(chain, S.SUCCEEDED, context))

    assert (K.MISSING_APPROVAL_REQUESTED, 2) in found
    assert (K.GRANT_ID_MISMATCH, 4) in found
    # Invalid actor ids: the agent, the reviewer and both services.
    assert {
        (K.AGENT_ID_MISMATCH, 1),
        (K.REVIEWER_ID_MISMATCH, 2),
        (K.SERVICE_ACTOR_NOT_ALLOWED, 3),
        (K.SERVICE_ACTOR_NOT_ALLOWED, 4),
    } <= found


# --- U2: positive controls ------------------------------------------------------------------

POSITIVE = {
    "allow": (
        _chain(_requested("allow", reason="REFUND_WITHIN_AUTO_LIMIT"), GRANT_ISSUED, EXECUTED),
        S.SUCCEEDED,
        _ctx("allow"),
    ),
    "require_approval": (
        _chain(
            _requested("require_approval", reason="REFUND_NEEDS_APPROVAL"),
            APPROVAL_REQUESTED,
            APPROVED,
            GRANT_ISSUED,
            EXECUTED,
        ),
        S.SUCCEEDED,
        _ctx("require_approval"),
    ),
    "read": (
        _chain(_requested("allow", "orders.read", "ORDER_READ_IN_SCOPE"), READ_SERVED),
        S.SUCCEEDED,
        _ctx("allow", "orders.read"),
    ),
}


@pytest.mark.parametrize("name", sorted(POSITIVE))
def test_u2_correct_chains_verify(name: str) -> None:
    events, state, context = POSITIVE[name]
    assert verify_chain(events, state, context) == []


# --- U3: each defect has its own code -------------------------------------------------------


def test_u3_missing_approval_requested() -> None:
    events = _chain(_requested("require_approval"), APPROVED)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("require_approval"))
    assert _found(violations) == {(K.MISSING_APPROVAL_REQUESTED, 2)}


def test_u3_approval_requested_after_the_reviewer_event_is_missing_before_it() -> None:
    events = _chain(_requested("require_approval"), APPROVED, APPROVAL_REQUESTED)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("require_approval"))
    assert (K.MISSING_APPROVAL_REQUESTED, 2) in _found(violations)


def test_u3_duplicate_approval_requested() -> None:
    events = _chain(_requested("require_approval"), APPROVAL_REQUESTED, APPROVAL_REQUESTED)
    violations = verify_chain(events, S.PENDING_APPROVAL, _ctx("require_approval"))
    assert _found(violations) == {(K.DUPLICATE_APPROVAL_REQUESTED, 3)}


def test_u3_approval_requested_on_an_allow_request() -> None:
    events = _chain(_requested("allow"), APPROVAL_REQUESTED)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("allow"))
    assert _found(violations) == {(K.UNEXPECTED_APPROVAL_REQUESTED, 2)}


def test_u3_duplicate_requested() -> None:
    events = _chain(_requested("allow"), _requested("allow"))
    violations = verify_chain(events, S.AUTHORIZED, _ctx("allow"))
    assert (K.DUPLICATE_REQUESTED, 2) in _found(violations)


def test_u3_requested_not_first() -> None:
    events = _chain(APPROVAL_REQUESTED, _requested("require_approval"))
    violations = verify_chain(events, S.PENDING_APPROVAL, _ctx("require_approval"))
    assert (K.FIRST_EVENT_NOT_REQUESTED, 1) in _found(violations)


def test_u3_two_terminal_events() -> None:
    failed = _t4("action.failed", "INSUFFICIENT_REFUNDABLE_BALANCE")
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED, failed)
    violations = verify_chain(events, S.FAILED, _ctx("allow"))
    assert (K.DUPLICATE_TERMINAL_EVENT, 4) in _found(violations)


def test_u3_an_event_after_the_terminal_one() -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED, UNKNOWN_EVENT)
    violations = verify_chain(events, S.SUCCEEDED, _ctx("allow"))
    assert (K.EVENT_AFTER_TERMINAL, 4) in _found(violations)


def test_u3_execution_refused_after_the_terminal_one_is_allowed() -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED, REFUSED, REFUSED)
    assert verify_chain(events, S.SUCCEEDED, _ctx("allow")) == []


def test_u3_a_t4_event_without_grant_issued() -> None:
    events = _chain(_requested("allow"), REFUSED)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("allow"))
    assert _found(violations) == {(K.MISSING_GRANT_ISSUED, 2)}


def test_u3_duplicate_grant_issued() -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, GRANT_ISSUED)
    violations = verify_chain(events, S.EXECUTING, _ctx("allow"))
    assert (K.DUPLICATE_GRANT_ISSUED, 3) in _found(violations)


@pytest.mark.parametrize(
    "t4",
    [
        _t4("action.executed", "EXECUTED", OTHER, refund_id=REFUND),
        _t4("action.failed", "INSUFFICIENT_REFUNDABLE_BALANCE", OTHER),
        _t4("action.integrity_error", "INTEGRITY_ERROR", OTHER),
        _t4("action.expired", "GRANT_EXPIRED", OTHER),
        _t4("action.revoked", "POLICY_NOT_PUBLISHED", OTHER),
    ],
    ids=lambda spec: spec[0],
)
def test_u3_a_t4_event_with_another_grant_id(t4: Spec) -> None:
    events = _chain(_requested("allow"), GRANT_ISSUED, t4)
    state = {
        "action.executed": S.SUCCEEDED,
        "action.failed": S.FAILED,
        "action.integrity_error": S.FAILED,
        "action.expired": S.EXPIRED,
        "action.revoked": S.REVOKED,
    }[t4[0]]
    violations = verify_chain(events, state, _ctx("allow"))
    assert _found(violations) == {(K.GRANT_ID_MISMATCH, 3)}


def test_u3_execution_refused_with_another_grant_id() -> None:
    refused = _t4("action.execution_refused", "GRANT_NOT_USABLE", OTHER)
    events = _chain(_requested("allow"), GRANT_ISSUED, EXECUTED, refused)
    violations = verify_chain(events, S.SUCCEEDED, _ctx("allow"))
    assert _found(violations) == {(K.GRANT_ID_MISMATCH, 4)}


def test_u3_approval_id_mismatch() -> None:
    approved = _t2("action.approved", "APPROVED", reviewer=True, approval_id=OTHER)
    events = _chain(_requested("require_approval"), APPROVAL_REQUESTED, approved)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("require_approval"))
    assert _found(violations) == {(K.APPROVAL_ID_MISMATCH, 3)}


def test_u3_approval_id_mismatch_in_a_t4_conclusion() -> None:
    expired = _t4("action.expired", "APPROVAL_EXPIRED", approval_id=OTHER)
    events = _chain(
        _requested("require_approval"), APPROVAL_REQUESTED, APPROVED, GRANT_ISSUED, expired
    )
    violations = verify_chain(events, S.EXPIRED, _ctx("require_approval"))
    assert _found(violations) == {(K.APPROVAL_ID_MISMATCH, 5)}


def test_u3_request_id_mismatch() -> None:
    """Every event names the same request, but not this chain's one."""
    events = _chain(
        _with(_requested("allow"), request_id=OTHER), _with(GRANT_ISSUED, request_id=OTHER)
    )
    violations = verify_chain(events, S.EXECUTING, _ctx("allow"))
    assert _kinds(violations) == {K.MULTIPLE_REQUEST_IDS}


def test_u3_agent_actor_id_is_not_the_requests_agent() -> None:
    events = _chain(_with(_requested("deny"), actor_id=OTHER))
    violations = verify_chain(events, S.DENIED, _ctx("deny"))
    assert _found(violations) == {(K.AGENT_ID_MISMATCH, 1)}


def test_u3_reviewer_actor_id_is_not_the_reviewer_id() -> None:
    approved = _with(APPROVED, actor_id=OTHER)
    events = _chain(_requested("require_approval"), APPROVAL_REQUESTED, approved)
    violations = verify_chain(events, S.AUTHORIZED, _ctx("require_approval"))
    assert _found(violations) == {(K.REVIEWER_ID_MISMATCH, 3)}


@pytest.mark.parametrize(
    ("position", "spec", "actor_id"),
    [
        (2, GRANT_ISSUED, "executor"),
        (2, GRANT_ISSUED, "reconciler"),
        (3, EXECUTED, "gateway"),
        (3, EXECUTED, "reconciler"),
        (3, EXECUTED, MARKER),
    ],
)
def test_u3_service_actor_id_not_allowed_for_the_event(
    position: int, spec: Spec, actor_id: str
) -> None:
    specs = [_requested("allow"), GRANT_ISSUED, EXECUTED]
    specs[position - 1] = _with(spec, actor_id=actor_id)
    violations = verify_chain(_chain(*specs), S.SUCCEEDED, _ctx("allow"))
    assert _found(violations) == {(K.SERVICE_ACTOR_NOT_ALLOWED, position)}
    assert all(MARKER not in str(v.as_json()) for v in violations)


@pytest.mark.parametrize("operator", ["Alice Smith", "", "a" * 65, MARKER])
def test_u3_operator_actor_id_outside_the_revoke_cli_pattern(operator: str) -> None:
    revoked: Spec = (
        "action.revoked",
        "operator-cli",
        operator,
        {"request_id": str(REQUEST), "reason_code": "SECURITY_INCIDENT", "revocation": "action"},
    )
    violations = verify_chain(_chain(_requested("allow"), revoked), S.REVOKED, _ctx("allow"))
    assert _found(violations) == {(K.OPERATOR_ID_INVALID, 2)}
    assert all(MARKER not in str(v.as_json()) for v in violations)


@pytest.mark.parametrize(
    ("positions", "key", "value"),
    [
        # grant_id: changed in grant_issued and executed alike, so only the shape is wrong.
        ((2, 3), "grant_id", "g"),
        ((2, 3), "grant_id", 7),
        ((3,), "refund_id", MARKER),
        ((3,), "reason_code", MARKER),
        ((1,), "reason_code", "lower-case"),
    ],
)
def test_u3_a_payload_value_with_the_wrong_shape(
    positions: tuple[int, ...], key: str, value: Any
) -> None:
    specs = [_requested("allow"), GRANT_ISSUED, EXECUTED]
    for position in positions:
        specs[position - 1] = _with(specs[position - 1], **{key: value})
    violations = verify_chain(_chain(*specs), S.SUCCEEDED, _ctx("allow"))
    assert _found(violations) == {(K.PAYLOAD_VALUE_INVALID, p) for p in positions}
    for invalid in violations:
        assert f"{key}: " in invalid.detail
        assert MARKER not in str(invalid.as_json()) and "lower-case" not in invalid.detail


@pytest.mark.parametrize(
    ("key", "value"),
    [("effect", "require_approval"), ("tool_id", "orders.read"), ("effect", "deny")],
)
def test_u3_requested_differs_from_the_request_row(key: str, value: str) -> None:
    events = _chain(_with(_requested("allow"), **{key: value}))
    state = {"require_approval": S.PENDING_APPROVAL, "deny": S.DENIED}.get(value, S.AUTHORIZED)
    violations = verify_chain(events, state, _ctx("allow"))
    assert (K.REQUEST_FACTS_MISMATCH, 1) in _found(violations)


# --- U4: legitimate incomplete chains -------------------------------------------------------

INCOMPLETE = {
    "pending-approval": (
        _chain(_requested("require_approval"), APPROVAL_REQUESTED),
        S.PENDING_APPROVAL,
        "require_approval",
    ),
    "authorized-allow": (_chain(_requested("allow")), S.AUTHORIZED, "allow"),
    "authorized-after-approval": (
        _chain(_requested("require_approval"), APPROVAL_REQUESTED, APPROVED),
        S.AUTHORIZED,
        "require_approval",
    ),
    "executing": (_chain(_requested("allow"), GRANT_ISSUED), S.EXECUTING, "allow"),
    "executing-after-approval": (
        _chain(_requested("require_approval"), APPROVAL_REQUESTED, APPROVED, GRANT_ISSUED),
        S.EXECUTING,
        "require_approval",
    ),
    "unknown": (
        _chain(_requested("allow"), GRANT_ISSUED, UNKNOWN_EVENT),
        S.UNKNOWN,
        "allow",
    ),
    "unknown-refused": (
        _chain(_requested("allow"), GRANT_ISSUED, UNKNOWN_EVENT, REFUSED),
        S.UNKNOWN,
        "allow",
    ),
}


@pytest.mark.parametrize("name", sorted(INCOMPLETE))
def test_u4_legitimate_incomplete_chains_verify(name: str) -> None:
    events, state, effect = INCOMPLETE[name]
    assert verify_chain(events, state, _ctx(effect)) == []


# --- details --------------------------------------------------------------------------------


def test_details_never_quote_actor_ids_or_payload_values() -> None:
    events = [
        AuditRecord(1, "action.requested", "agent", MARKER, CORRELATION, {
            "request_id": MARKER, "tool_id": MARKER, "tool_version": MARKER,
            "effect": "allow", "reason_code": MARKER,
        }),
        AuditRecord(2, "action.approval_requested", "service", MARKER, CORRELATION, {
            "request_id": MARKER, "approval_id": MARKER, "expires_at": MARKER,
        }),
        AuditRecord(3, "action.grant_issued", "service", MARKER, CORRELATION, {
            "request_id": MARKER, "grant_id": MARKER,
        }),
        AuditRecord(4, "action.executed", "service", "executor", CORRELATION, {
            "request_id": MARKER, "grant_id": MARKER + "2", "refund_id": MARKER,
            "reason_code": MARKER,
        }),
    ]  # fmt: skip
    violations = verify_chain(events, S.SUCCEEDED, _ctx("allow"))
    assert {
        K.AGENT_ID_MISMATCH,
        K.SERVICE_ACTOR_NOT_ALLOWED,
        K.UNEXPECTED_APPROVAL_REQUESTED,
        K.GRANT_ID_MISMATCH,
        K.PAYLOAD_VALUE_INVALID,
        K.MULTIPLE_REQUEST_IDS,
        K.REQUEST_FACTS_MISMATCH,
    } <= _kinds(violations)
    assert all(MARKER not in str(v.as_json()) for v in violations)
