"""Deterministic policy evaluator (ADR-001). Pure: no I/O, no clock, no randomness.

Before any rule, a non-configurable guard (TASK-015, external audit finding H03): unless
the resource belongs to the caller's tenant **and** its subject is inside the agent's
scope (both facts exactly `True`), the decision is deny, `RESOURCE_OUT_OF_SCOPE`, no
rule id. One reason code for both causes and for a nonexistent resource, so the
decision never reveals which check failed or whether the resource exists. No policy can
widen this; the code is reserved (`agentguard.domain.policy.SYSTEM_REASON_CODES`). It
applies to every tool and effect, and `evaluate` is the only entry point (T1 reaches it
through `persistence.policies.decide`).

Cumulative amounts (TASK-017, audit finding M01, PO decision C4 = B; ADR-001, "v1
amount semantics"): for `refund.create` the `amount_gt` / `amount_lte` conditions
compare `Facts.cumulative_minor` (the order's refunded amount + the amounts of the other
`refund.create` requests on the order in PENDING_APPROVAL, AUTHORIZED, EXECUTING or
UNKNOWN + this call's amount, computed by T1 under the order lock), never the call's
own amount. If that fact is missing or unusable (not an int, or below the call's
amount), the decision is deny `EVALUATION_ERROR`, after the guard and before any rule:
there is no fallback to the call's amount. Other tools compare their own amount.

Then a rule matches when every one of its conditions holds. Precedence:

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
from agentguard.domain.tools import CUMULATIVE_AMOUNT_TOOL, ToolCall

logger = get_logger(__name__)

NO_MATCHING_RULE = "NO_MATCHING_RULE"
EVALUATION_ERROR = "EVALUATION_ERROR"
POLICY_INVALID = "POLICY_INVALID"
RESOURCE_OUT_OF_SCOPE = "RESOURCE_OUT_OF_SCOPE"


@dataclass(frozen=True, slots=True)
class PolicyMeta:
    policy_version_id: uuid.UUID
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class Facts:
    """Facts about the call's resource, computed by the caller (never by the evaluator).

    `cumulative_minor`: for `refund.create`, the amount its thresholds compare (see the
    module docstring); None means "not computed", which fails closed for that tool.
    """

    subject_in_scope: bool
    resource_tenant_matches: bool
    cumulative_minor: int | None = None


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


def _threshold_amount(call: ToolCall, facts: Facts) -> int | None:
    """The amount the amount conditions compare: the cumulative one for `refund.create`
    (validated by `_cumulative_usable` before any rule), the call's own otherwise."""
    if call.tool_id == CUMULATIVE_AMOUNT_TOOL:
        value = facts.cumulative_minor
        return value if type(value) is int else None
    return _amount(call)


def _cumulative_usable(call: ToolCall, facts: Facts) -> bool:
    """For `refund.create`: the cumulative fact exists, is an int and includes at least
    the call's own (positive) amount. Always True for other tools."""
    if call.tool_id != CUMULATIVE_AMOUNT_TOOL:
        return True
    amount = _amount(call)
    value = facts.cumulative_minor
    return amount is not None and type(value) is int and value >= amount


def _currency(call: ToolCall) -> str | None:
    value = getattr(call.args, "currency", None)
    return value if type(value) is str else None


def _holds(condition: Condition, call: ToolCall, facts: Facts) -> bool:
    match condition:
        case ToolIs(value=tool_id):
            return call.tool_id == tool_id
        case AmountGt(value=limit):
            amount = _threshold_amount(call, facts)
            return amount is not None and amount > limit
        case AmountLte(value=limit):
            amount = _threshold_amount(call, facts)
            return amount is not None and amount <= limit
        case CurrencyEq(value=currency):
            return _currency(call) == currency
        # Redundant since TASK-015 (the guard in `evaluate` already required both).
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


def _within_tenant_and_scope(facts: Facts) -> bool:
    # `is True`: a truthy non-bool fact never passes (fail closed).
    return facts.resource_tenant_matches is True and facts.subject_in_scope is True


def evaluate(document: PolicyDocument, meta: PolicyMeta, call: ToolCall, facts: Facts) -> Decision:
    """Decide `call` under `document`: the tenant/scope guard, the cumulative fact
    (`refund.create` only), then the rules.

    Never raises; fails closed with EVALUATION_ERROR."""
    try:
        if not _within_tenant_and_scope(facts):
            return deny(RESOURCE_OUT_OF_SCOPE, meta.policy_version_id, meta.policy_sha256)
        if not _cumulative_usable(call, facts):
            logger.error("policy evaluation failed: cumulative amount missing or unusable")
            return deny(EVALUATION_ERROR, meta.policy_version_id, meta.policy_sha256)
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
