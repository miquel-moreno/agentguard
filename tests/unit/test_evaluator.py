import logging
import uuid
from typing import Any, cast

import pytest

from agentguard.domain import evaluator
from agentguard.domain.evaluator import (
    Decision,
    Facts,
    PolicyMeta,
    evaluate,
    evaluate_document,
)
from agentguard.domain.policy import PolicyDocument, Rule, parse_policy
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.seed import DEMO_POLICY_DOCUMENT

META = PolicyMeta(uuid.UUID("00000000-0000-4000-8000-000000000001"), "a" * 64)
ORDER = "6f1c2a7e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"
IN_SCOPE = Facts(subject_in_scope=True, resource_tenant_matches=True)
OUT_OF_SCOPE = Facts(subject_in_scope=False, resource_tenant_matches=True)
OTHER_TENANT = Facts(subject_in_scope=False, resource_tenant_matches=False)
DEMO = parse_policy(DEMO_POLICY_DOCUMENT)


def first(amount: int) -> Facts:
    """In scope, and the first refund on its order (TASK-017): nothing refunded or in
    flight before it, so the cumulative amount the thresholds see is the call's own.
    Cumulative behaviour itself: tests/unit/test_cumulative_limit.py."""
    return Facts(subject_in_scope=True, resource_tenant_matches=True, cumulative_minor=amount)


def refund(amount: int, currency: str = "EUR") -> ToolCall:
    return validate_tool_call(
        "refund.create", 1, {"order_id": ORDER, "amount_minor": amount, "currency": currency}
    )


def read_order() -> ToolCall:
    return validate_tool_call("orders.read", 1, {"order_id": ORDER})


def rule(
    rule_id: str, effect: str, *conditions: dict[str, Any], tool: str = "refund.create"
) -> dict[str, Any]:
    return {
        "id": rule_id,
        "effect": effect,
        "reason_code": f"{effect.upper()}_{rule_id.upper().replace('-', '_')}",
        "conditions": [{"type": "tool_is", "value": tool}, *conditions],
    }


def policy(*rules: dict[str, Any]) -> PolicyDocument:
    return parse_policy({"schema_version": 1, "rules": list(rules)})


def outcome(decision: Decision) -> tuple[str, str, str | None]:
    return decision.effect, decision.reason_code, decision.rule_id


# --- demo policy ------------------------------------------------------------------------


def test_demo_bands() -> None:
    assert outcome(evaluate(DEMO, META, refund(5000), first(5000))) == (
        "allow",
        "REFUND_WITHIN_AUTO_LIMIT",
        "refund-allow-small",
    )
    assert outcome(evaluate(DEMO, META, refund(5001), first(5001))) == (
        "require_approval",
        "REFUND_NEEDS_APPROVAL",
        "refund-require-approval",
    )
    assert outcome(evaluate(DEMO, META, refund(20001), first(20001))) == (
        "deny",
        "REFUND_ABOVE_APPROVAL_LIMIT",
        "refund-deny-above-approval-limit",
    )


def test_decision_carries_policy_meta_and_is_frozen() -> None:
    decision = evaluate(DEMO, META, read_order(), IN_SCOPE)
    assert decision == Decision("allow", "ORDER_READ_IN_SCOPE", "orders-read-in-scope", *_meta())
    with pytest.raises(AttributeError):
        decision.effect = "deny"


def _meta() -> tuple[uuid.UUID, str]:
    return META.policy_version_id, META.policy_sha256


def test_out_of_scope_call_is_denied_by_the_guard_with_meta() -> None:
    # Renamed in TASK-016 (was test_no_matching_rule_is_deny_with_meta); assertion unchanged.
    decision = evaluate(DEMO, META, refund(4999), OUT_OF_SCOPE)
    # TASK-015 (H03): an out-of-scope call is now denied by the non-configurable guard
    # before any rule; only the reason code changed (was NO_MATCHING_RULE).
    assert decision == Decision("deny", "RESOURCE_OUT_OF_SCOPE", None, *_meta())


def test_no_matching_rule_is_deny_with_meta() -> None:
    # In scope, but no demo rule matches a USD refund: the default deny (TASK-016).
    decision = evaluate(DEMO, META, refund(4999, "USD"), first(4999))
    assert decision == Decision("deny", "NO_MATCHING_RULE", None, *_meta())


# --- precedence and first-match reporting ------------------------------------------------


def test_deny_beats_require_approval_and_allow_regardless_of_order() -> None:
    document = policy(
        rule("a", "allow"),
        rule("r", "require_approval"),
        rule("d", "deny"),
    )
    assert outcome(evaluate(document, META, refund(1), first(1))) == ("deny", "DENY_D", "d")


def test_require_approval_beats_allow_regardless_of_order() -> None:
    document = policy(rule("a", "allow"), rule("r", "require_approval"))
    assert outcome(evaluate(document, META, refund(1), first(1)))[0] == "require_approval"


def test_non_matching_deny_does_not_block_allow() -> None:
    document = policy(rule("d", "deny", {"type": "amount_gt", "value": 100}), rule("a", "allow"))
    assert outcome(evaluate(document, META, refund(100), first(100))) == ("allow", "ALLOW_A", "a")


@pytest.mark.parametrize("effect", ["allow", "require_approval", "deny"])
def test_first_matching_rule_of_the_winning_effect_is_reported(effect: str) -> None:
    document = policy(
        rule("x-no-match", effect, {"type": "currency_eq", "value": "USD"}),
        rule("x-first", effect),
        rule("x-second", effect),
    )
    assert evaluate(document, META, refund(1), first(1)).rule_id == "x-first"


def test_later_deny_is_reported_over_earlier_allows_and_approvals() -> None:
    document = policy(
        rule("a1", "allow"),
        rule("r1", "require_approval"),
        rule("d1", "deny", {"type": "amount_gt", "value": 10}),
        rule("d2", "deny"),
    )
    assert outcome(evaluate(document, META, refund(11), first(11))) == ("deny", "DENY_D1", "d1")
    assert outcome(evaluate(document, META, refund(10), first(10))) == ("deny", "DENY_D2", "d2")


# --- conditions --------------------------------------------------------------------------


def test_amount_and_currency_conditions_are_false_without_those_args() -> None:
    for condition in (
        {"type": "amount_gt", "value": 0},
        {"type": "amount_lte", "value": 10_000_000},
        {"type": "currency_eq", "value": "EUR"},
    ):
        document = policy(rule("only", "allow", condition, tool="orders.read"))
        decision = evaluate(document, META, read_order(), IN_SCOPE)
        assert outcome(decision) == ("deny", "NO_MATCHING_RULE", None), condition


def test_amount_boundaries_are_exact() -> None:
    gt = policy(rule("gt", "allow", {"type": "amount_gt", "value": 5000}))
    lte = policy(rule("lte", "allow", {"type": "amount_lte", "value": 5000}))
    assert evaluate(gt, META, refund(5000), first(5000)).effect == "deny"
    assert evaluate(gt, META, refund(5001), first(5001)).effect == "allow"
    assert evaluate(lte, META, refund(5000), first(5000)).effect == "allow"
    assert evaluate(lte, META, refund(5001), first(5001)).effect == "deny"


def test_tool_is_does_not_match_other_tools() -> None:
    document = policy(rule("refunds", "allow"))
    assert evaluate(document, META, read_order(), IN_SCOPE).reason_code == "NO_MATCHING_RULE"


@pytest.mark.parametrize(
    ("facts", "effect"),
    [
        (first(1), "allow"),  # TASK-017: in scope, with the refund's cumulative amount
        (Facts(subject_in_scope=False, resource_tenant_matches=True), "deny"),
        (Facts(subject_in_scope=True, resource_tenant_matches=False), "deny"),
        (Facts(subject_in_scope=False, resource_tenant_matches=False), "deny"),
    ],
)
def test_fact_conditions(facts: Facts, effect: str) -> None:
    document = policy(
        rule(
            "facts",
            "allow",
            {"type": "subject_in_scope"},
            {"type": "resource_tenant_matches"},
        )
    )
    assert evaluate(document, META, refund(1), facts).effect == effect


def test_truthy_non_bool_facts_do_not_satisfy_conditions() -> None:
    document = policy(rule("facts", "allow", {"type": "subject_in_scope"}))
    facts = Facts(subject_in_scope=cast(bool, 1), resource_tenant_matches=cast(bool, 1))
    # TASK-015 (H03): non-bool facts are out of scope for the guard too; only the reason
    # code changed (was NO_MATCHING_RULE).
    assert evaluate(document, META, refund(1), facts).reason_code == "RESOURCE_OUT_OF_SCOPE"


# --- fail closed --------------------------------------------------------------------------


def test_failing_condition_yields_evaluation_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(*_args: object) -> bool:
        raise RuntimeError("secret detail 12345")

    monkeypatch.setattr(evaluator, "_holds", boom)
    with caplog.at_level(logging.ERROR, logger="agentguard.domain.evaluator"):
        decision = evaluate(DEMO, META, refund(1), first(1))

    assert decision == Decision("deny", "EVALUATION_ERROR", None, *_meta())
    assert "RuntimeError" in caplog.text
    assert "secret detail" not in caplog.text
    assert all(record.exc_info is None for record in caplog.records)


def test_unknown_condition_object_yields_evaluation_error() -> None:
    # A condition that bypassed validation (model_construct) hits assert_never.
    class Injected:
        type = "injected"

    bad_rule = Rule.model_construct(
        id="bad", effect="allow", reason_code="BAD_RULE", conditions=[Injected()]
    )
    document = PolicyDocument.model_construct(schema_version=1, rules=[bad_rule])
    assert evaluate(document, META, refund(1), first(1)).reason_code == "EVALUATION_ERROR"


def test_failure_after_an_allow_match_still_denies(monkeypatch: pytest.MonkeyPatch) -> None:
    # Rule "a" (only tool_is) matches on the first condition check; the check for the
    # later deny rule fails. A partial result must never leak out: the decision is a deny.
    document = policy(
        rule("a", "allow"), rule("d", "deny", {"type": "currency_eq", "value": "USD"})
    )
    real_holds = evaluator._holds
    calls = {"n": 0}

    def fail_on_second_check(*args: Any) -> bool:
        calls["n"] += 1
        if calls["n"] > 1:
            raise KeyError("x")
        return real_holds(*args)

    monkeypatch.setattr(evaluator, "_holds", fail_on_second_check)
    assert evaluate(document, META, refund(1), first(1)).reason_code == "EVALUATION_ERROR"
    assert calls["n"] == 2


def test_evaluate_document_rejects_invalid_policy() -> None:
    decision = evaluate_document({"schema_version": 1, "rules": []}, META, refund(1), IN_SCOPE)
    assert decision == Decision("deny", "POLICY_INVALID", None, *_meta())


def test_evaluate_document_evaluates_a_valid_policy() -> None:
    decision = evaluate_document(DEMO_POLICY_DOCUMENT, META, refund(1), first(1))
    assert outcome(decision) == ("allow", "REFUND_WITHIN_AUTO_LIMIT", "refund-allow-small")


def test_evaluation_is_deterministic() -> None:
    amounts = (1, 5000, 5001, 20000, 20001)
    calls = [(refund(a), first(a)) for a in amounts] + [(read_order(), IN_SCOPE)]
    initial = [evaluate(DEMO, META, call, facts) for call, facts in calls]
    for _ in range(3):
        assert [evaluate(DEMO, META, call, facts) for call, facts in calls] == initial
