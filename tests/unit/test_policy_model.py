import copy
from typing import Any

import pytest

from agentguard.domain.policy import (
    SYSTEM_REASON_CODES,
    PolicyDocument,
    PolicyInvalidError,
    ToolIs,
    parse_policy,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT


def _rule(**overrides: Any) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": "r1",
        "effect": "allow",
        "reason_code": "OK_CODE",
        "conditions": [{"type": "tool_is", "value": "refund.create"}],
    }
    rule.update(overrides)
    return rule


def _doc(*rules: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {"schema_version": 1, "rules": list(rules) or [_rule()]}
    document.update(overrides)
    return document


def _error_codes(document: Any) -> set[tuple[str, str]]:
    with pytest.raises(PolicyInvalidError) as excinfo:
        parse_policy(document)
    return set(excinfo.value.errors)


def test_demo_policy_is_valid() -> None:
    document = parse_policy(DEMO_POLICY_DOCUMENT)

    assert isinstance(document, PolicyDocument)
    assert [rule.id for rule in document.rules] == [
        "refund-deny-above-approval-limit",
        "refund-require-approval",
        "refund-allow-small",
        "orders-read-in-scope",
    ]


def test_every_condition_type_parses() -> None:
    conditions = [
        {"type": "tool_is", "value": "refund.create"},
        {"type": "amount_gt", "value": 0},
        {"type": "amount_lte", "value": 10_000_000},
        {"type": "currency_eq", "value": "EUR"},
        {"type": "subject_in_scope"},
        {"type": "resource_tenant_matches"},
    ]
    document = parse_policy(_doc(_rule(conditions=conditions)))
    assert [c.type for c in document.rules[0].conditions] == [c["type"] for c in conditions]


@pytest.mark.parametrize(
    ("document", "expected_code"),
    [
        (_doc(rules=[]), "too_short"),
        (_doc(*[_rule(id=f"r{n}") for n in range(101)]), "too_long"),
        (_doc(schema_version=2), "literal_error"),
        (_doc(schema_version=True), "int_type"),
        (_doc(schema_version="1"), "int_type"),
        (_doc(extra=1), "extra_forbidden"),
        ({"rules": [_rule()]}, "missing"),
        (_doc(_rule(effect="permit")), "literal_error"),
        (_doc(_rule(reason_code="lower_case")), "string_pattern_mismatch"),
        (_doc(_rule(reason_code="AB")), "string_pattern_mismatch"),
        (_doc(_rule(id="Has Space")), "string_pattern_mismatch"),
        (_doc(_rule(priority=1)), "extra_forbidden"),
        (_doc(_rule(conditions=[])), "too_short"),
        (
            _doc(_rule(conditions=[{"type": "tool_is", "value": "refund.create"}] * 21)),
            "too_long",
        ),
        (
            _doc(_rule(conditions=[{"type": "tool_is", "value": "Refund"}])),
            "string_pattern_mismatch",
        ),
        ("not an object", "model_type"),
        ([], "model_type"),
    ],
)
def test_structural_errors(document: Any, expected_code: str) -> None:
    assert expected_code in {code for _, code in _error_codes(document)}


def test_rule_without_tool_is_is_rejected() -> None:
    rule = _rule(conditions=[{"type": "subject_in_scope"}])
    assert _error_codes(_doc(rule)) == {("rules.0", "value_error")}


def test_rule_with_two_tool_is_is_rejected() -> None:
    rule = _rule(
        conditions=[
            {"type": "tool_is", "value": "refund.create"},
            {"type": "tool_is", "value": "orders.read"},
        ]
    )
    assert _error_codes(_doc(rule)) == {("rules.0", "value_error")}


def test_u3_require_approval_for_a_read_only_tool_is_rejected() -> None:
    """B03 (external audit 2026-12-08, TASK-014): no coherent way to execute it."""
    rule = _rule(
        effect="require_approval", conditions=[{"type": "tool_is", "value": "orders.read"}]
    )
    assert _error_codes(_doc(rule)) == {("rules.0", "approval_for_read_only_tool")}


@pytest.mark.parametrize(
    ("effect", "tool"),
    [
        ("allow", "orders.read"),
        ("deny", "orders.read"),
        ("require_approval", "refund.create"),
    ],
)
def test_u3_other_effects_for_read_only_tools_stay_valid(effect: str, tool: str) -> None:
    rule = _rule(effect=effect, conditions=[{"type": "tool_is", "value": tool}])
    document = parse_policy(_doc(rule))
    assert document.rules[0].effect == effect
    assert document.rules[0].conditions == [ToolIs(type="tool_is", value=tool)]


def test_duplicate_rule_ids_are_rejected() -> None:
    assert _error_codes(_doc(_rule(id="same"), _rule(id="same", effect="deny"))) == {
        ("", "value_error")
    }


@pytest.mark.parametrize("code", sorted(SYSTEM_REASON_CODES))
def test_system_reason_codes_are_reserved(code: str) -> None:
    assert _error_codes(_doc(_rule(reason_code=code))) == {("rules.0", "value_error")}


@pytest.mark.parametrize(
    "condition",
    [
        {"type": "amount_between", "value": 1},
        {"type": "expression", "value": "amount > 5000"},
        {"type": "TOOL_IS", "value": "refund.create"},
        {"value": 1},
    ],
)
def test_unknown_or_missing_condition_type_is_rejected(condition: dict[str, Any]) -> None:
    rule = _rule(conditions=[{"type": "tool_is", "value": "refund.create"}, condition])
    codes = {code for _, code in _error_codes(_doc(rule))}
    assert codes & {"union_tag_invalid", "union_tag_not_found"}


@pytest.mark.parametrize(
    "condition",
    [
        {"type": "amount_gt", "value": "5000"},
        {"type": "amount_gt", "value": True},
        {"type": "amount_gt", "value": -1},
        {"type": "amount_gt", "value": 5000.0},
        {"type": "amount_lte"},
        {"type": "currency_eq", "value": "eur"},
        {"type": "currency_eq", "value": "EUR\n"},
        {"type": "subject_in_scope", "value": True},
        {"type": "resource_tenant_matches", "negate": True},
        {"type": "tool_is", "value": "refund.create", "version": 1},
    ],
)
def test_condition_values_are_strict(condition: dict[str, Any]) -> None:
    rule = _rule(conditions=[{"type": "tool_is", "value": "orders.read"}, condition])
    if condition["type"] == "tool_is":
        rule["conditions"] = [condition]
    _error_codes(_doc(rule))


def test_errors_never_contain_document_values() -> None:
    marker = "MARKER_VALUE_123"
    rule = _rule(conditions=[{"type": "tool_is", "value": marker}], reason_code=marker.lower())
    with pytest.raises(PolicyInvalidError) as excinfo:
        parse_policy(_doc(rule))
    assert marker not in str(excinfo.value)
    assert marker.lower() not in str(excinfo.value)
    assert excinfo.value.__cause__ is None


def test_parsing_does_not_mutate_the_input() -> None:
    document = copy.deepcopy(DEMO_POLICY_DOCUMENT)
    parse_policy(document)
    assert document == DEMO_POLICY_DOCUMENT


def test_parsed_document_is_frozen() -> None:
    document = parse_policy(DEMO_POLICY_DOCUMENT)
    condition = document.rules[0].conditions[0]
    assert isinstance(condition, ToolIs)
    with pytest.raises(ValueError, match="frozen"):
        condition.value = "orders.read"
