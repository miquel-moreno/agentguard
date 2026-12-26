"""The JSON of the console's read routes, and what their queries may contain (TASK-043;
ADR-004 §5, Amendment 5). Pure: the routes are in `agentguard.api.console`.

Times are UTC, ISO 8601. A fact that is missing is `null` and its reason is in `missing`,
under the field's name: a number is never made up.
"""

import datetime
import re
import uuid
from dataclasses import dataclass
from typing import Final

from agentguard.api.problems import ProblemError
from agentguard.domain.canonical import JsonValue
from agentguard.domain.review_facts import ApprovalScale, order_label
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.persistence.console_reads import (
    ApprovalDetail,
    CumulativeNow,
    Overview,
    QueueItem,
    QueuePage,
    RefundAction,
)

PENDING: Final = "pending"  # the only status that has a queue
DEFAULT_LIMIT: Final = 20
MAX_LIMIT: Final = 50
_LIMIT_TEXT: Final = re.compile(r"[1-9][0-9]?")
_QUERY_PARAMS: Final = frozenset({"status", "limit", "after"})
_HEX: Final = "[0-9a-fA-F]"
_UUID_TEXT: Final = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")


# --- requests -----------------------------------------------------------------------------


def _bad_request(detail: str, code: str) -> ProblemError:
    return ProblemError(400, "Bad Request", detail, extensions={"code": code})


def invalid_query() -> ProblemError:
    return _bad_request(
        f"Query parameters: status ({PENDING}), limit (1-{MAX_LIMIT}), after (a cursor); "
        "each at most once.",
        "INVALID_QUERY",
    )


def invalid_cursor() -> ProblemError:
    return _bad_request("The cursor is not valid. Start from the first page.", "INVALID_CURSOR")


def refuse_query(pairs: list[tuple[str, str]]) -> None:
    """For the routes that take no parameter."""
    if pairs:
        raise _bad_request("This resource takes no query parameters.", "INVALID_QUERY")


@dataclass(frozen=True, slots=True)
class QueueQuery:
    limit: int
    cursor: str | None


def parse_queue_query(pairs: list[tuple[str, str]]) -> QueueQuery:
    seen: dict[str, str] = {}
    for name, value in pairs:
        if name not in _QUERY_PARAMS or name in seen:
            raise invalid_query()
        seen[name] = value
    if seen.get("status", PENDING) != PENDING:
        raise invalid_query()
    limit = DEFAULT_LIMIT
    if "limit" in seen:
        if _LIMIT_TEXT.fullmatch(seen["limit"]) is None or int(seen["limit"]) > MAX_LIMIT:
            raise invalid_query()
        limit = int(seen["limit"])
    return QueueQuery(limit, seen.get("after"))


def parse_id(value: str) -> uuid.UUID | None:
    return uuid.UUID(value) if _UUID_TEXT.fullmatch(value) else None


# --- a decision's body (TASK-044) ----------------------------------------------------------

MAX_DECISION_BODY_BYTES: Final = 1024
DECISION_FIELDS: Final = frozenset({"request_id", "args_fingerprint"})
_FINGERPRINT: Final = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class DecisionBody:
    """What the reviewer confirmed: the request and its arguments' fingerprint. Nothing about
    who decides: the gateway takes that from the session (ADR-004 §5, "Review binding")."""

    request_id: uuid.UUID
    args_fingerprint: str


def invalid_decision_body() -> ProblemError:
    return _bad_request(
        'The body must be exactly {"request_id": "<uuid>", "args_fingerprint": "<64 hex>"}.',
        "INVALID_REQUEST",
    )


def parse_decision_body(raw: bytes) -> DecisionBody:
    """Strict JSON (no repeated key, no other value than these), exactly the two fields, each a
    string of its form; else the 400 `INVALID_REQUEST`. Nothing of the input is echoed."""
    try:
        document = parse_strict_json(raw, MAX_DECISION_BODY_BYTES)
    except StrictJsonError:
        raise invalid_decision_body() from None
    if not isinstance(document, dict) or document.keys() != DECISION_FIELDS:
        raise invalid_decision_body()
    request_id, fingerprint = document["request_id"], document["args_fingerprint"]
    if not isinstance(request_id, str) or not isinstance(fingerprint, str):
        raise invalid_decision_body()
    parsed = parse_id(request_id)
    if parsed is None or _FINGERPRINT.fullmatch(fingerprint) is None:
        raise invalid_decision_body()
    return DecisionBody(parsed, fingerprint)


# --- answers ------------------------------------------------------------------------------


def _time(value: datetime.datetime) -> str:
    return value.astimezone(datetime.UTC).isoformat()


def overview_body(overview: Overview) -> dict[str, JsonValue]:
    return {
        "pending": overview.pending,
        "decided_last_24h": dict(overview.decided_last_24h),
        "needs_operator": overview.needs_operator,
        "observed_at": _time(overview.observed_at),
    }


def _action(action: RefundAction | None) -> JsonValue:
    if action is None:
        return None
    return {
        "order_id": str(action.order_id),
        "order_label": order_label(action.order_id),
        "amount_minor": action.amount_minor,
        "currency": action.currency,
    }


def _item(item: QueueItem) -> JsonValue:
    return {
        "approval_id": str(item.approval_id),
        "request_id": str(item.request_id),
        "action": _action(item.action),
        "customer": None if item.customer_name is None else {"name": item.customer_name},
        "expires_at": _time(item.expires_at),
    }


def queue_body(page: QueuePage, next_cursor: str | None) -> dict[str, JsonValue]:
    return {
        "items": [_item(item) for item in page.items],
        "next_cursor": next_cursor,
        "observed_at": _time(page.observed_at),
    }


def _now(now: CumulativeNow | None, observed_at: datetime.datetime) -> JsonValue:
    if now is None:
        return None
    return {
        "refunded_before_minor": now.refunded_before_minor,
        "in_flight_before_minor": now.in_flight_before_minor,
        "own_minor": now.own_minor,
        "total_minor": now.total_minor,
        "observed_at": _time(observed_at),
    }


def _scale(scale: ApprovalScale | None) -> JsonValue:
    if scale is None:
        return None
    return {
        "currency": scale.currency,
        "automatic_limit_minor": scale.automatic_limit_minor,
        "approval_limit_minor": scale.approval_limit_minor,
    }


def detail_body(detail: ApprovalDetail, approval_window_seconds: int) -> dict[str, JsonValue]:
    """The decision screen. `approval_window_seconds` is this gateway's configuration."""
    customer, order = detail.customer, detail.order
    policy, decided = detail.policy, detail.decided
    at_request = detail.cumulative_at_request_minor
    return {
        "approval_id": str(detail.approval_id),
        "request_id": str(detail.request_id),
        "args_fingerprint": detail.args_fingerprint,
        "agent": {"name": detail.agent_name},
        "tool": {"id": detail.tool_id, "version": detail.tool_version},
        "action": _action(detail.action),
        "customer": (
            None
            if customer is None
            else {"name": customer.name, "in_agent_scope": customer.in_agent_scope}
        ),
        "order": (
            None
            if order is None
            else {
                "total_minor": order.total_minor,
                "refunded_minor": order.refunded_minor,
                "currency": order.currency,
            }
        ),
        "policy": (
            None
            if policy is None
            else {
                "version": policy.version,
                "rule_id": policy.rule_id,
                "status": policy.status,
                "sha256": policy.sha256,
            }
        ),
        "scale": _scale(detail.scale),
        "reason_code": detail.reason_code,
        "approval_status": detail.approval_status.value,
        "request_state": detail.request_state.value,
        "requested_at": _time(detail.requested_at),
        "expires_at": _time(detail.expires_at),
        "observed_at": _time(detail.observed_at),
        "approval_window_seconds": approval_window_seconds,
        "cumulative": {
            "at_request": (
                None
                if at_request is None
                else {"amount_minor": at_request, "observed_at": _time(detail.requested_at)}
            ),
            "now": _now(detail.cumulative_now, detail.observed_at),
        },
        "decided": (
            None
            if decided is None
            else {
                "reviewer_name": decided.reviewer_name,
                "is_me": decided.is_me,
                "channel": decided.channel,
                "decided_at": _time(decided.decided_at),
            }
        ),
        "outcome_reason_code": detail.outcome_reason_code,
        "events": [
            {"event": event.event, "at": _time(event.at), "reason_code": event.reason_code}
            for event in detail.events
        ],
        "missing": dict(detail.missing),
    }
