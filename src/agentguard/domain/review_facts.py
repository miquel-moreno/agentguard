"""The facts a reviewer is shown, and what is said when one is missing (TASK-043; ADR-004 §5,
§8, Amendment 1 DR-08, Amendment 5). Pure: no I/O.

Nothing here decides anything. T1 decided the request and T4 will check it again; these are
helpers for showing what they stored.

- `FactGap`: why a fact is absent. The gateway returns such a fact as `null` with one of these
  codes, never as zero.
- `approval_scale`: the two limits of a policy with the demo policy's shape, and nothing for
  any other policy. A drawing with "automatic up to 50, a person up to 200" is true only then.
- `order_label`, `clip_name`: short texts.
- `DecisionRefusal` (TASK-044): the code of a console decision refused before T2.
"""

import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agentguard.domain.policy import (
    AmountGt,
    AmountLte,
    CurrencyEq,
    PolicyDocument,
    ResourceTenantMatches,
    Rule,
    SubjectInScope,
    ToolIs,
)
from agentguard.domain.tools import CUMULATIVE_AMOUNT_TOOL

MAX_NAME_CHARACTERS: Final = 200
_ORDER_LABEL_LENGTH: Final = 8


class FactGap(StrEnum):
    """Why a fact is `null`."""

    ARGUMENTS_UNUSABLE = "ARGUMENTS_UNUSABLE"  # not the stored arguments of a refund
    ORDER_NOT_FOUND = "ORDER_NOT_FOUND"  # no such order (or customer) in the tenant any more
    POLICY_NOT_FOUND = "POLICY_NOT_FOUND"  # the request has no policy version
    NOT_RECORDED = "NOT_RECORDED"  # the row or the event was written without it
    NOT_COMPUTED = "NOT_COMPUTED"  # the stored data gave no usable number
    REQUEST_FINISHED = "REQUEST_FINISHED"  # nothing is reserved any more: there is no "now"
    OTHER_VERSION = "OTHER_VERSION"  # the published policy is not the one that decided
    OTHER_SHAPE = "OTHER_SHAPE"  # the policy is not "automatic, then a person, then denied"
    TRUNCATED = "TRUNCATED"  # only the latest events are listed


class DecisionRefusal(StrEnum):
    """Why the gateway refused a console decision before T2 (TASK-044, ADR-004 §5 "Review
    binding"). Nothing was written: it is never in the audit trail, only in the answer."""

    REVIEW_MISMATCH = "REVIEW_MISMATCH"  # the body is not the stored request or its arguments


@dataclass(frozen=True, slots=True)
class ApprovalScale:
    """Up to `automatic_limit_minor` the policy allows, up to `approval_limit_minor` a person
    decides, above it the policy denies: all on the order's cumulative amount."""

    approval_rule_id: str
    currency: str
    automatic_limit_minor: int
    approval_limit_minor: int


@dataclass(frozen=True, slots=True)
class _Band:
    rule_id: str
    above: int | None
    up_to: int | None
    currency: str | None


def _band(rule: Rule) -> _Band | None:
    """The rule as one band of amounts; None if it says anything else, or anything twice."""
    above = [c.value for c in rule.conditions if isinstance(c, AmountGt)]
    up_to = [c.value for c in rule.conditions if isinstance(c, AmountLte)]
    currencies = [c.value for c in rule.conditions if isinstance(c, CurrencyEq)]
    known = (ToolIs, AmountGt, AmountLte, CurrencyEq, SubjectInScope, ResourceTenantMatches)
    if not all(isinstance(c, known) for c in rule.conditions):
        return None
    if max(len(above), len(up_to), len(currencies)) > 1:
        return None
    return _Band(
        rule.id,
        above[0] if above else None,
        up_to[0] if up_to else None,
        currencies[0] if currencies else None,
    )


def approval_scale(document: PolicyDocument) -> ApprovalScale | None:
    """The limits of `document` if its refund rules are exactly three bands that meet:

        allow (amount <= A) < require_approval (A < amount <= B) < deny (amount > B)

    in one currency. The deny rule may leave the currency out, as the demo's does. The amount
    conditions of `refund.create` compare the cumulative amount (`domain.evaluator`)."""
    rules = [
        rule
        for rule in document.rules
        if any(isinstance(c, ToolIs) and c.value == CUMULATIVE_AMOUNT_TOOL for c in rule.conditions)
    ]
    bands = {rule.effect: _band(rule) for rule in rules}
    if len(rules) != 3 or len(bands) != 3:
        return None
    allow, approval, deny = bands["allow"], bands["require_approval"], bands["deny"]
    if allow is None or approval is None or deny is None:
        return None
    lower, upper, currency = approval.above, approval.up_to, approval.currency
    if lower is None or upper is None or currency is None or not 0 < lower < upper:
        return None
    if (allow.above, allow.up_to, allow.currency) != (None, lower, currency):
        return None
    if (deny.above, deny.up_to) != (upper, None) or deny.currency not in (None, currency):
        return None
    return ApprovalScale(approval.rule_id, currency, lower, upper)


def order_label(order_id: uuid.UUID) -> str:
    """The short form of an order's id. An order has no other number in this schema; the full
    id is on the decision screen."""
    return str(order_id)[:_ORDER_LABEL_LENGTH]


def clip_name(name: str) -> str:
    """At most 200 characters, with an ellipsis if something was cut."""
    if len(name) <= MAX_NAME_CHARACTERS:
        return name
    return name[: MAX_NAME_CHARACTERS - 1] + "…"
