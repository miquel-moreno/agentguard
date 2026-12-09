"""TASK-022 (second external review R01, decision C4 refined): T4 re-evaluates the
immutable policy version the request was decided under and never relaxes it. Pure.

`reevaluate_for_execution(policy, meta, call, cumulative_minor, obtained_effect,
approved)` evaluates the locked version (verified against the hash T1 recorded) at the
contractual cumulative recomputed under the T4 locks. Restrictiveness: allow <
require_approval < deny. A stricter outcome than the one obtained (deny after allow or
an approved require_approval; require_approval after allow) is
`POLICY_STRICTER_AT_EXECUTION`; the same or a less strict one continues under the
obtained effect. Any error (hash mismatch, unparsable or invalid document, evaluation
error, a read-only tool) fails closed with the existing integrity reason.

Expectations fixed by the Tech Lead before implementation (task §3.2).
"""

import dataclasses
import inspect
import uuid

import pytest

from agentguard.domain import audit
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.audit import (
    ApprovalSnapshot,
    AuditRecord,
    ChainContext,
    GrantSnapshot,
    RequestSnapshot,
    validate_payload_values,
    verify_chain,
    verify_request_evidence,
)
from agentguard.domain.canonical import JsonValue, canonical_text, sha256_hex
from agentguard.domain.evaluator import PolicyMeta
from agentguard.domain.execution import (
    MAX_POLICY_DOCUMENT_BYTES,
    ApplyRefund,
    Conclude,
    LockedApproval,
    LockedOrder,
    LockedPolicy,
    ReasonCode,
    decide_execution,
    reevaluate_for_execution,
    verified_call,
)
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.persistence import policies as policy_persistence
from agentguard.seed import DEMO_POLICY_DOCUMENT
from tests.unit.test_execution_logic import (
    APPROVAL,
    AUTHORIZED_AT,
    GRANT_ROW,
    ORDER,
    ORDER_ROW,
    POLICY,
    REQUEST_ROW,
)

STRICTER = ReasonCode.POLICY_STRICTER_AT_EXECUTION
INTEGRITY = ReasonCode.INTEGRITY_ERROR


def _rule(rule_id: str, effect: str, reason: str, *conditions: JsonValue) -> JsonValue:
    return {
        "id": rule_id,
        "effect": effect,
        "reason_code": reason,
        "conditions": [{"type": "tool_is", "value": "refund.create"}, *conditions],
    }


# The auditor's non-monotone, valid policy (review §3 R01).
AUDITOR_POLICY: dict[str, JsonValue] = {
    "schema_version": 1,
    "rules": [
        _rule("low", "deny", "LOW_DENY", {"type": "amount_lte", "value": 1000}),
        _rule(
            "mid",
            "require_approval",
            "MID_APPROVAL",
            {"type": "amount_gt", "value": 1000},
            {"type": "amount_lte", "value": 2000},
        ),
        _rule("high", "allow", "HIGH_ALLOW", {"type": "amount_gt", "value": 2000}),
    ],
}
# Cumulative amounts for which the auditor's policy gives each effect.
FOR_EFFECT = {"deny": 1000, "require_approval": 1500, "allow": 2500}


def _locked(document: JsonValue, policy_id: uuid.UUID = POLICY) -> LockedPolicy:
    return LockedPolicy(
        id=policy_id, document_text=canonical_text(document), sha256=sha256_hex(document)
    )


def _meta(document: JsonValue) -> PolicyMeta:
    return PolicyMeta(POLICY, sha256_hex(document))


def _call(amount: int = 500) -> ToolCall:
    return validate_tool_call(
        "refund.create", 1, {"order_id": str(ORDER), "amount_minor": amount, "currency": "EUR"}
    )


def _reevaluate(
    cumulative: int | None,
    obtained: str,
    approved: bool,
    *,
    document: JsonValue = AUDITOR_POLICY,
    policy: LockedPolicy | None = None,
    meta: PolicyMeta | None = None,
    call: ToolCall | None = None,
) -> ReasonCode | None:
    return reevaluate_for_execution(
        _locked(document) if policy is None else policy,
        _meta(document) if meta is None else meta,
        _call() if call is None else call,
        cumulative,
        obtained,
        approved,
    )


# --- the auditor's policy: each effect at its cumulative ---------------------------------------


def test_the_auditors_policy_is_valid_and_non_monotone() -> None:
    from agentguard.domain.evaluator import Facts, evaluate
    from agentguard.domain.policy import parse_policy

    document = parse_policy(AUDITOR_POLICY)
    effects = {
        effect: evaluate(document, _meta(AUDITOR_POLICY), _call(), Facts(True, True, amount)).effect
        for effect, amount in FOR_EFFECT.items()
    }
    assert effects == {"deny": "deny", "require_approval": "require_approval", "allow": "allow"}


def test_the_auditors_scenario_a_cumulative_that_dropped_to_deny_is_stricter() -> None:
    # B was allowed at 2500 (A's 1500 reserved); A left flight; B's cumulative is 1000.
    assert _reevaluate(1000, "allow", approved=False) is STRICTER


# --- the full 3 x 3 table (obtained effect x re-evaluated effect) ---------------------------


@pytest.mark.parametrize(
    ("obtained", "approved", "new", "expected"),
    [
        # obtained allow
        ("allow", False, "allow", None),
        ("allow", False, "require_approval", STRICTER),
        ("allow", False, "deny", STRICTER),
        # obtained require_approval, approved
        ("require_approval", True, "allow", None),
        ("require_approval", True, "require_approval", None),
        ("require_approval", True, "deny", STRICTER),
        # obtained require_approval, never approved: not authorized at all (fail closed)
        ("require_approval", False, "allow", ReasonCode.APPROVAL_INTEGRITY_ERROR),
        ("require_approval", False, "require_approval", ReasonCode.APPROVAL_INTEGRITY_ERROR),
        ("require_approval", False, "deny", ReasonCode.APPROVAL_INTEGRITY_ERROR),
        # obtained deny: never executable (fail closed), whatever the re-evaluation says
        ("deny", False, "allow", ReasonCode.APPROVAL_REQUIRED),
        ("deny", False, "require_approval", ReasonCode.APPROVAL_REQUIRED),
        ("deny", False, "deny", ReasonCode.APPROVAL_REQUIRED),
        ("deny", True, "allow", ReasonCode.APPROVAL_REQUIRED),
    ],
)
def test_the_obtained_and_re_evaluated_effect_table(
    obtained: str, approved: bool, new: str, expected: ReasonCode | None
) -> None:
    assert _reevaluate(FOR_EFFECT[new], obtained, approved) == expected


def test_an_unknown_obtained_effect_fails_closed() -> None:
    assert _reevaluate(FOR_EFFECT["allow"], "permit", approved=True) is ReasonCode.APPROVAL_REQUIRED


# --- the demo policy is monotone: a lower cumulative never makes it stricter ---------------

DEMO_BOUNDARIES = (500, 4_999, 5_000, 5_001, 6_000, 19_999, 20_000, 20_001, 25_000)


@pytest.mark.parametrize("recorded", DEMO_BOUNDARIES)
def test_the_demo_policy_never_fails_when_the_cumulative_drops(recorded: int) -> None:
    from agentguard.domain.evaluator import Facts, evaluate
    from agentguard.domain.policy import parse_policy

    document = parse_policy(DEMO_POLICY_DOCUMENT)
    obtained = evaluate(
        document, _meta(DEMO_POLICY_DOCUMENT), _call(), Facts(True, True, recorded)
    ).effect
    if obtained == "deny":
        return  # never reaches T4
    for current in (c for c in DEMO_BOUNDARIES if c <= recorded):
        result = _reevaluate(current, obtained, approved=True, document=DEMO_POLICY_DOCUMENT)
        assert result is None, (recorded, current)


# --- fail closed -------------------------------------------------------------------------------


@pytest.mark.parametrize("cumulative", [None, 499, -1, 0])
def test_an_evaluation_error_fails_closed(cumulative: int | None) -> None:
    # Below the call's own amount (500) or missing: the evaluator denies EVALUATION_ERROR.
    assert _reevaluate(cumulative, "allow", approved=False) is INTEGRITY


def test_a_hash_that_differs_from_the_one_t1_recorded_fails_closed() -> None:
    meta = PolicyMeta(POLICY, "0" * 64)
    assert _reevaluate(2500, "allow", approved=False, meta=meta) is INTEGRITY


def test_a_stored_hash_that_differs_from_the_document_fails_closed() -> None:
    tampered = dataclasses.replace(_locked(AUDITOR_POLICY), sha256="f" * 64)
    assert _reevaluate(2500, "allow", approved=False, policy=tampered) is INTEGRITY


def test_a_document_that_differs_from_its_hash_fails_closed() -> None:
    other: dict[str, JsonValue] = {
        "schema_version": 1,
        "rules": [_rule("high", "allow", "HIGH_ALLOW", {"type": "amount_gt", "value": 0})],
    }
    tampered = dataclasses.replace(_locked(AUDITOR_POLICY), document_text=canonical_text(other))
    assert _reevaluate(2500, "allow", approved=False, policy=tampered) is INTEGRITY


def test_another_policy_version_fails_closed() -> None:
    other = _locked(AUDITOR_POLICY, uuid.UUID("00000000-0000-4000-8000-0000000000dd"))
    assert _reevaluate(2500, "allow", approved=False, policy=other) is INTEGRITY


def test_no_policy_row_fails_closed() -> None:
    assert (
        reevaluate_for_execution(None, _meta(AUDITOR_POLICY), _call(), 2500, "allow", False)
        is INTEGRITY
    )


@pytest.mark.parametrize("text", ["", "{", '{"schema_version": 1.0}', "[1, 2", "\ud800"])
def test_an_unparsable_document_fails_closed(text: str) -> None:
    policy = LockedPolicy(id=POLICY, document_text=text, sha256=sha256_hex(AUDITOR_POLICY))
    assert _reevaluate(2500, "allow", approved=False, policy=policy) is INTEGRITY


def test_a_document_too_large_fails_closed() -> None:
    text = " " * (MAX_POLICY_DOCUMENT_BYTES + 1) + canonical_text(AUDITOR_POLICY)
    policy = LockedPolicy(id=POLICY, document_text=text, sha256=sha256_hex(AUDITOR_POLICY))
    assert _reevaluate(2500, "allow", approved=False, policy=policy) is INTEGRITY


def test_a_hashed_but_invalid_document_fails_closed() -> None:
    invalid: dict[str, JsonValue] = {"schema_version": 1, "rules": []}
    assert _reevaluate(2500, "allow", approved=False, document=invalid) is INTEGRITY


def test_the_read_only_tool_path_is_refused() -> None:
    # T4 never sees a read-only tool (the gateway serves it in R); here it is refused.
    read = validate_tool_call("orders.read", 1, {"order_id": str(ORDER)})
    assert _reevaluate(2500, "allow", approved=False, call=read) is INTEGRITY


def test_the_document_bound_equals_t1s() -> None:
    assert MAX_POLICY_DOCUMENT_BYTES == policy_persistence.MAX_POLICY_DOCUMENT_BYTES


# --- wired into decide_execution, after every existing check ---------------------------------

LOCKED_AUDITOR = _locked(AUDITOR_POLICY)


def _decide(
    *,
    effect: str = "allow",
    recorded: int = 2500,
    before: int = 0,
    approval: LockedApproval | None = None,
    order: LockedOrder | None = ORDER_ROW,
    policy: LockedPolicy | None = LOCKED_AUDITOR,
    policy_sha256: str | None = None,
) -> object:
    request = dataclasses.replace(
        REQUEST_ROW,
        effect=effect,
        cumulative_minor=recorded,
        policy_sha256=sha256_hex(AUDITOR_POLICY) if policy_sha256 is None else policy_sha256,
    )
    return decide_execution(
        GRANT_ROW,
        request,
        "published",
        order,
        approval,
        subject_in_scope=True,
        authorized_at=AUTHORIZED_AT,
        cumulative_before_minor=before,
        policy=policy,
    )


APPROVED = LockedApproval(
    id=APPROVAL,
    status=ApprovalStatus.APPROVED,
    expires_at=GRANT_ROW.expires_at,
)


def test_t4_fails_the_auditors_b_without_effect() -> None:
    # Recorded 2500 (allow), now 0 + 1000 = 1000: deny under the same version.
    assert _decide() == Conclude(ActionState.FAILED, STRICTER)


def test_t4_an_approved_request_that_would_now_be_denied_fails() -> None:
    assert _decide(effect="require_approval", recorded=1500, approval=APPROVED) == Conclude(
        ActionState.FAILED, STRICTER
    )


def test_t4_the_same_effect_executes() -> None:
    assert _decide(recorded=2500, before=1500) == ApplyRefund(ORDER, 1000, "EUR")


def test_t4_a_less_strict_outcome_continues_under_the_obtained_effect() -> None:
    # Approved at 2000 (require_approval); now 1500 + 1000 = 2500 would be allow.
    decided = _decide(effect="require_approval", recorded=3000, before=1500, approval=APPROVED)
    assert decided == ApplyRefund(ORDER, 1000, "EUR")


def test_t4_the_bound_check_runs_before_the_re_evaluation() -> None:
    assert _decide(recorded=2500, before=2000) == Conclude(
        ActionState.FAILED, ReasonCode.CUMULATIVE_LIMIT_EXCEEDED
    )


def test_t4_the_balance_check_runs_before_the_re_evaluation() -> None:
    poor = dataclasses.replace(ORDER_ROW, total_minor=999)
    assert _decide(order=poor) == Conclude(
        ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE
    )


def test_t4_without_a_policy_row_or_recorded_hash_fails_closed() -> None:
    assert _decide(recorded=2500, before=1500, policy=None) == Conclude(
        ActionState.FAILED, INTEGRITY
    )
    assert _decide(recorded=2500, before=1500, policy_sha256="0" * 64) == Conclude(
        ActionState.FAILED, INTEGRITY
    )
    no_hash = dataclasses.replace(REQUEST_ROW, policy_sha256=None)
    assert decide_execution(
        GRANT_ROW,
        no_hash,
        "published",
        ORDER_ROW,
        None,
        subject_in_scope=True,
        authorized_at=AUTHORIZED_AT,
        cumulative_before_minor=0,
        policy=LOCKED_AUDITOR,
    ) == Conclude(ActionState.FAILED, INTEGRITY)


def test_t4_the_policy_must_be_given_explicitly() -> None:
    parameter = inspect.signature(decide_execution).parameters["policy"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


def test_the_stored_call_of_the_unit_fixture_still_verifies() -> None:
    assert verified_call(REQUEST_ROW, GRANT_ROW.fingerprint) is not None


# --- the reason code in the closed sets: payload shapes and both verifiers -------------------

REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
GRANT_ID = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
APPROVAL_ID = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
REVIEWER = "00000000-0000-4000-8000-0000000000b1"
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")


def _event(n: int, event_type: str, actor: tuple[str, str], **payload: object) -> AuditRecord:
    return AuditRecord(
        n, event_type, actor[0], actor[1], CORRELATION, {"request_id": str(REQUEST), **payload}
    )


def _requested(effect: str) -> AuditRecord:
    return _event(
        1,
        "action.requested",
        ("agent", str(AGENT)),
        tool_id="refund.create",
        tool_version=1,
        effect=effect,
        reason_code="HIGH_ALLOW",
    )


def _failed(n: int, **extra: object) -> AuditRecord:
    return _event(
        n,
        "action.failed",
        ("service", "executor"),
        grant_id=str(GRANT_ID),
        reason_code=STRICTER.value,
        **extra,
    )


def _grant_issued(n: int) -> AuditRecord:
    return _event(n, "action.grant_issued", ("service", "gateway"), grant_id=str(GRANT_ID))


def _allow_chain() -> list[AuditRecord]:
    return [_requested("allow"), _grant_issued(2), _failed(3)]


def _approval_chain() -> list[AuditRecord]:
    return [
        _requested("require_approval"),
        _event(
            2,
            "action.approval_requested",
            ("service", "gateway"),
            approval_id=str(APPROVAL_ID),
            expires_at="2026-12-09T10:00:00+00:00",
        ),
        _event(
            3,
            "action.approved",
            ("reviewer", REVIEWER),
            approval_id=str(APPROVAL_ID),
            reason_code="APPROVED",
            reviewer_id=REVIEWER,
            reviewer_correlation_id="00000000-0000-4000-8000-0000000000f2",
        ),
        _grant_issued(4),
        _failed(5, approval_id=str(APPROVAL_ID)),
    ]


def _request(effect: str) -> RequestSnapshot:
    return RequestSnapshot(
        id=REQUEST,
        agent_id=AGENT,
        tool_id="refund.create",
        tool_version=1,
        effect=effect,
        state=ActionState.FAILED,
        args_canonical=REQUEST_ROW.args_canonical,
        correlation_id=CORRELATION,
    )


def test_the_reason_code_is_known_to_the_payload_shapes() -> None:
    assert STRICTER.value == "POLICY_STRICTER_AT_EXECUTION"
    assert STRICTER.value in audit.KNOWN_REASON_CODES
    assert validate_payload_values("action.failed", _failed(1).payload) == ()


def test_a_failed_stricter_after_authorized_verifies() -> None:
    context = ChainContext(REQUEST, AGENT, "refund.create", 1, "allow")
    assert verify_chain(_allow_chain(), ActionState.FAILED, context) == []
    grant = GrantSnapshot(GRANT_ID, "EXPIRED")
    assert verify_request_evidence(_request("allow"), None, grant, None, _allow_chain()) == []


def test_a_failed_stricter_after_approved_verifies() -> None:
    context = ChainContext(REQUEST, AGENT, "refund.create", 1, "require_approval")
    assert verify_chain(_approval_chain(), ActionState.FAILED, context) == []
    approval = ApprovalSnapshot(APPROVAL_ID, "APPROVED")
    grant = GrantSnapshot(GRANT_ID, "EXPIRED")
    assert (
        verify_request_evidence(
            _request("require_approval"), approval, grant, None, _approval_chain()
        )
        == []
    )


def test_a_failed_stricter_with_a_consumed_grant_is_a_violation() -> None:
    grant = GrantSnapshot(GRANT_ID, "CONSUMED")
    kinds = {
        v.kind
        for v in verify_request_evidence(_request("allow"), None, grant, None, _allow_chain())
    }
    assert audit.ViolationKind.GRANT_STATUS_MISMATCH in kinds
