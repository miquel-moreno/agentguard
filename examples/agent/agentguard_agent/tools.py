"""The two tools the model has, and their authoritative local validation (ADR-003 D3).

`read_order(order_id)` and `request_refund(order_id, amount_minor, currency, reason)`.
Their JSON schemas forbid additional properties, but the orchestrator validates every
call here whatever the schema or the model says:

- `order_id`: a `str`, the canonical (lowercase, hyphenated) text of a UUID;
- `amount_minor`: an `int` and **not** a `bool`, from 1 to `MAX_AMOUNT_MINOR`;
- `currency`: a `str` matching `^[A-Z]{3}$`;
- `reason`: a `str` of 1 to `MAX_REASON_CHARS` characters that encodes as UTF-8;
- exactly these fields: none missing, none unknown.

A violation gives `InvalidCall` with a code from the closed set `RejectCode`; the
orchestrator then writes nothing and sends nothing.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agentguard.client.read import canonical_uuid
from agentguard.domain.tools import MAX_REFUND_MINOR
from agentguard_agent.model import ToolCall, ToolSpec

READ_ORDER: Final = "read_order"
REQUEST_REFUND: Final = "request_refund"
MAX_AMOUNT_MINOR: Final = MAX_REFUND_MINOR
MAX_REASON_CHARS: Final = 500
CURRENCY: Final = re.compile(r"[A-Z]{3}")


class RejectCode(StrEnum):
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    TOO_MANY_CALLS = "TOO_MANY_CALLS"


_ORDER_ID_SCHEMA = {"type": "string", "format": "uuid", "description": "The order's id."}

TOOL_SPECS: Final = (
    ToolSpec(
        name=READ_ORDER,
        description="Read one order: its status, currency, total and refunded amounts.",
        schema_json=json.dumps(
            {
                "type": "object",
                "properties": {"order_id": _ORDER_ID_SCHEMA},
                "required": ["order_id"],
                "additionalProperties": False,
            }
        ),
    ),
    ToolSpec(
        name=REQUEST_REFUND,
        description=(
            "Ask for a refund on one order. The request is checked by policy and may "
            "need a human reviewer. Never retry a request that is pending."
        ),
        schema_json=json.dumps(
            {
                "type": "object",
                "properties": {
                    "order_id": _ORDER_ID_SCHEMA,
                    "amount_minor": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_AMOUNT_MINOR,
                        "description": "The amount in minor units (cents).",
                    },
                    "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_REASON_CHARS,
                        "description": "Why the refund is appropriate (kept locally).",
                    },
                },
                "required": ["order_id", "amount_minor", "currency", "reason"],
                "additionalProperties": False,
            }
        ),
    ),
)

_FIELDS: Final = {
    READ_ORDER: frozenset({"order_id"}),
    REQUEST_REFUND: frozenset({"order_id", "amount_minor", "currency", "reason"}),
}


@dataclass(frozen=True, slots=True)
class ReadOrderCall:
    order_id: str


@dataclass(frozen=True, slots=True)
class RefundCall:
    order_id: str
    amount_minor: int
    currency: str
    reason: str


@dataclass(frozen=True, slots=True)
class InvalidCall:
    code: RejectCode


ValidatedCall = ReadOrderCall | RefundCall | InvalidCall
INVALID_ARGUMENTS: Final = InvalidCall(RejectCode.INVALID_ARGUMENTS)


def _amount(value: object) -> int | None:
    if type(value) is int and 1 <= value <= MAX_AMOUNT_MINOR:  # bool is not int here
        return value
    return None


def _currency(value: object) -> str | None:
    return value if isinstance(value, str) and CURRENCY.fullmatch(value) else None


def _reason(value: object) -> str | None:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_REASON_CHARS:
        return None
    try:
        value.encode("utf-8")  # a lone surrogate could not be stored
    except UnicodeEncodeError:
        return None
    return value


def validate_call(call: object) -> ValidatedCall:
    """The validated call, or `InvalidCall` (types are checked before use)."""
    name = call.name if isinstance(call, ToolCall) else None
    if not isinstance(name, str) or name not in _FIELDS:
        return InvalidCall(RejectCode.UNKNOWN_TOOL)
    arguments = call.arguments if isinstance(call, ToolCall) else None
    if not isinstance(arguments, Mapping) or not all(isinstance(k, str) for k in arguments):
        return INVALID_ARGUMENTS
    if frozenset(arguments) != _FIELDS[name]:
        return INVALID_ARGUMENTS
    order_id = canonical_uuid(arguments["order_id"])
    if order_id is None:
        return INVALID_ARGUMENTS
    if name == READ_ORDER:
        return ReadOrderCall(order_id)
    amount = _amount(arguments["amount_minor"])
    currency = _currency(arguments["currency"])
    reason = _reason(arguments["reason"])
    if amount is None or currency is None or reason is None:
        return INVALID_ARGUMENTS
    return RefundCall(order_id, amount, currency, reason)
