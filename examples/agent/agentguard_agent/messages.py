"""Every sentence the model can be shown as a tool result or the turn's answer (ADR-003 D4,
Amendment 1). Fixed text only; the only values ever formatted in are codes and states
that match `agentguard.client.intent.REASON_CODE` (else `-`) and the five order fields
the read helper validated. Never a key, an id other than the order's, a body or raw
response text.
"""

from typing import Final

from agentguard.client.intent import valid_code
from agentguard.client.read import OrderView

TURN_LIMIT: Final = "turn limit reached"
COULD_NOT_COMPLETE: Final = "the assistant could not complete this request"
MODEL_UNAVAILABLE: Final = "the assistant is unavailable right now"
PENDING_CONFIRMATION: Final = "pending confirmation; do not retry"
AWAITING_REVIEW: Final = "refund request awaiting human review; do not retry"
CONFLICT: Final = "refund request could not be submitted; an operator will review it"
DUPLICATE_PENDING: Final = (
    "a request for this order and amount is pending confirmation; do not retry"
)
NONE: Final = "-"


def _code(value: str | None) -> str:
    code = valid_code(value)
    return NONE if code is None else code


def tool_rejected(code: str) -> str:
    return f"tool call rejected ({_code(code)})"


def recorded(state: str | None, reason_code: str | None) -> str:
    return f"refund request {_code(state)} ({_code(reason_code)})"


def rejected(code: str | None) -> str:
    return f"refund request rejected ({_code(code)})"


def read_unavailable(state: str | None, reason_code: str | None) -> str:
    return f"read not available: {_code(state)} {_code(reason_code)}"


def order(view: OrderView) -> str:
    return (
        f"order {view.id}: status={view.status} currency={view.currency} "
        f"total_minor={view.total_minor} refunded_minor={view.refunded_minor}"
    )
