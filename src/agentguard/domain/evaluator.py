"""Deterministic policy evaluator (ADR-001). Pure: no I/O, no clock, no randomness.

A rule matches when every one of its conditions holds. Precedence:

1. any matching `deny`             -> deny
2. else any matching `require_approval` -> require_approval
3. else any matching `allow`       -> allow
4. else                            -> deny, NO_MATCHING_RULE

Within one effect the first matching rule in document order is reported. Any exception
while evaluating yields deny, EVALUATION_ERROR (fail closed; only the exception type is
logged, never its message, which could echo arguments).
"""

import uuid
from dataclasses import dataclass
from typing import Literal, assert_never

from agentguard.correlation import get_logger
from agentguard.domain.canonical import JsonValue
from agentguard.domain.policy import (
    AmountGt,
    AmountLte,
    Condition,
    CurrencyEq,
    Effect,
    PolicyDocument,
    PolicyInvalidError,
    ResourceTenantMatches,
    Rule,
    SubjectInScope,
    ToolIs,
    parse_policy,
)
from agentguard.domain.tools import ToolCall

logger = get_logger(__name__)

NO_MATCHING_RULE = "NO_MATCHING_RULE"
EVALUATION_ERROR = "EVALUATION_ERROR"
POLICY_INVALID = "POLICY_INVALID"


@dataclass(frozen=True, slots=True)
class PolicyMeta:
    policy_version_id: uuid.UUID
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class Facts:
    """Facts about the call's resource, computed by the caller (never by the evaluator)."""

    subject_in_scope: bool
    resource_tenant_matches: bool


@dataclass(frozen=True, slots=True)
class Decision:
    effect: Effect
    reason_code: str
    rule_id: str | None
    # None only when no policy version could be identified (NO_POLICY) or its stored
    # hash could not be trusted (sha256 is then None; see persistence.policies).
    policy_version_id: uuid.UUID | None
    policy_sha256: str | None


def deny(
    reason_code: str, policy_version_id: uuid.UUID | None, policy_sha256: str | None
) -> Decision:
    return Decision("deny", reason_code, None, policy_version_id, policy_sha256)


def _amount(call: ToolCall) -> int | None:
    value = getattr(call.args, "amount_minor", None)
    return value if type(value) is int else None


def _currency(call: ToolCall) -> str | None:
    value = getattr(call.args, "currency", None)
    return value if type(value) is str else None


def _holds(condition: Condition, call: ToolCall, facts: Facts) -> bool:
    match condition:
        case ToolIs(value=tool_id):
            return call.tool_id == tool_id
        case AmountGt(value=limit):
            amount = _amount(call)
            return amount is not None and amount > limit
        case AmountLte(value=limit):
            amount = _amount(call)
            return amount is not None and amount <= limit
        case CurrencyEq(value=currency):
            return _currency(call) == currency
        case SubjectInScope():
            return facts.subject_in_scope is True
        case ResourceTenantMatches():
            return facts.resource_tenant_matches is True
        case _:
            assert_never(condition)


def _matches(rule: Rule, call: ToolCall, facts: Facts) -> bool:
    return all(_holds(condition, call, facts) for condition in rule.conditions)


_PRECEDENCE: tuple[Literal["deny", "require_approval", "allow"], ...] = (
    "deny",
    "require_approval",
    "allow",
)


def _evaluate(document: PolicyDocument, meta: PolicyMeta, call: ToolCall, facts: Facts) -> Decision:
    first_match: dict[str, Rule] = {}
    for rule in document.rules:
        if rule.effect in first_match:
            continue  # an earlier rule of the same effect already matched
        if _matches(rule, call, facts):
            first_match[rule.effect] = rule
            if rule.effect == "deny":
                break  # nothing can outrank a deny, and later denies are not reported
    for effect in _PRECEDENCE:
        reported = first_match.get(effect)
        if reported is not None:
            return Decision(
                effect,
                reported.reason_code,
                reported.id,
                meta.policy_version_id,
                meta.policy_sha256,
            )
    return deny(NO_MATCHING_RULE, meta.policy_version_id, meta.policy_sha256)


def evaluate(document: PolicyDocument, meta: PolicyMeta, call: ToolCall, facts: Facts) -> Decision:
    """Decide `call` under `document`. Never raises; fails closed with EVALUATION_ERROR."""
    try:
        return _evaluate(document, meta, call, facts)
    except Exception as exc:
        logger.error("policy evaluation failed: %s", type(exc).__name__)
        return deny(EVALUATION_ERROR, meta.policy_version_id, meta.policy_sha256)


def evaluate_document(
    document: JsonValue, meta: PolicyMeta, call: ToolCall, facts: Facts
) -> Decision:
    """Validate a raw policy document, then evaluate; an invalid one is POLICY_INVALID."""
    try:
        parsed = parse_policy(document)
    except PolicyInvalidError:
        return deny(POLICY_INVALID, meta.policy_version_id, meta.policy_sha256)
    return evaluate(parsed, meta, call, facts)
