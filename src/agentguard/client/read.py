"""Strict read helper: one order through the gateway with the agent's key (TASK-029).

`OrderReader.read_order(order_id)` submits `orders.read` (ARCHITECTURE, "Path R") with a
**new** idempotency key on every call (`agentguard.client.intent.new_intent_key`): a read
has no effect, and a replay would return the stored state with `result: null` anyway.
It uses the intent client's transport rules and code (`http_client`: `trust_env=False`,
no redirects; `request_headers`: the key in the Authorization header only;
`parse_answer`: `parse_strict_json` within `MAX_RESPONSE_BYTES`; `answer_envelope`).

The answer is one of:
- `OrderView`: only for a 200/201 whose envelope is valid, whose `state` is `SUCCEEDED`
  and whose `result` is an object with exactly these strictly typed members (others are
  ignored, never copied): `id` the canonical text of the UUID that was asked for,
  `status` one of the API's order statuses, `currency` `^[A-Z]{3}$`, `total_minor` and
  `refunded_minor` `int` (never `bool`) and `>= 0`;
- `ReadUnavailable(state, reason_code)` for anything else: a transport error, a non-2xx,
  an invalid envelope, another state, a missing or malformed result. `state` is the
  envelope's validated state (else None) and `reason_code` the decision's reason code
  validated like the intent client's (else None).

No retries: a failed read is simply unavailable. Only httpx errors are caught; unknown
exceptions propagate. Nothing is logged.
"""

import re
import uuid
from dataclasses import dataclass
from typing import Final

import httpx
from pydantic import SecretStr

from agentguard.client import intent
from agentguard.client.intent import (
    ACTIONS_PATH,
    DEFAULT_TIMEOUT_SECONDS,
    answer_envelope,
    decision_reason_code,
    http_client,
    parse_answer,
    request_headers,
    serialize_body,
)
from agentguard.domain.canonical import JsonValue
from agentguard.domain.reads import OrderStatus

READ_TOOL: Final = "orders.read"
READ_TOOL_VERSION: Final = 1
SERVED_STATE: Final = "SUCCEEDED"
CURRENCY: Final = re.compile(r"[A-Z]{3}")
ORDER_STATUSES: Final = frozenset(status.value for status in OrderStatus)


@dataclass(frozen=True, slots=True)
class OrderView:
    """The five fields of a served `orders.read`, strictly typed."""

    id: str
    status: str
    currency: str
    total_minor: int
    refunded_minor: int


@dataclass(frozen=True, slots=True)
class ReadUnavailable:
    """The read was not served, or its answer could not be trusted."""

    state: str | None
    reason_code: str | None


ReadResult = OrderView | ReadUnavailable


def canonical_uuid(value: object) -> str | None:
    """`value` if it is the canonical (lowercase, hyphenated) text of a UUID, else None."""
    if not isinstance(value, str):
        return None
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return None
    return value if str(parsed) == value else None


def _amount(value: JsonValue) -> int | None:
    return value if type(value) is int and value >= 0 else None


def order_view(order_id: str, result: JsonValue) -> OrderView | None:
    """The strict view of a `result` member, or None if any of its five fields is wrong."""
    if not isinstance(result, dict):
        return None
    status = result.get("status")
    currency = result.get("currency")
    total = _amount(result.get("total_minor"))
    refunded = _amount(result.get("refunded_minor"))
    if (
        result.get("id") != order_id
        or canonical_uuid(result.get("id")) is None
        or not isinstance(status, str)
        or status not in ORDER_STATUSES
        or not isinstance(currency, str)
        or CURRENCY.fullmatch(currency) is None
        or total is None
        or refunded is None
    ):
        return None
    return OrderView(order_id, status, currency, total, refunded)


class OrderReader:
    def __init__(
        self,
        base_url: str,
        api_key: SecretStr,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._api_key = api_key
        self._client = http_client(base_url, transport, timeout_seconds)

    def close(self) -> None:
        self._client.close()

    def read_order(self, order_id: str) -> ReadResult:
        """Read one order (see the module docstring). `order_id` must be the canonical
        text of a UUID, else ValueError before any call."""
        if canonical_uuid(order_id) is None:
            raise ValueError("order_id must be a canonical UUID string")
        body: dict[str, JsonValue] = {
            "tool": READ_TOOL,
            "version": READ_TOOL_VERSION,
            "arguments": {"order_id": order_id},
        }
        headers = request_headers(self._api_key, intent.new_intent_key())
        try:
            response = self._client.post(
                ACTIONS_PATH, content=serialize_body(body), headers=headers
            )
        except httpx.HTTPError:
            return ReadUnavailable(state=None, reason_code=None)
        if response.status_code not in (200, 201):
            return ReadUnavailable(state=None, reason_code=None)
        document = parse_answer(response)
        envelope = answer_envelope(document)
        if envelope is None:
            return ReadUnavailable(state=None, reason_code=None)
        _request_id, state = envelope
        reason_code = decision_reason_code(document)
        result = document.get("result") if isinstance(document, dict) else None
        view = order_view(order_id, result) if state == SERVED_STATE else None
        return ReadUnavailable(state=state, reason_code=reason_code) if view is None else view
