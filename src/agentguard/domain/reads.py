"""Read-only tools: the decision of transaction R and the result view (TASK-013). Pure.

A read-only tool (`agentguard.domain.tools.ToolSpec.read_only`) can have no effect, so
an `allow` request for one needs neither an execution grant nor the executor. The
gateway serves it in its own transaction R after T1 committed
(`agentguard.persistence.reads`):

1. shared policy advisory lock -> request `FOR UPDATE`; then, with the rows locked,
   `decide_read` on what was read:
   - request no longer AUTHORIZED (the reconciler or a revocation got there first), a
     tool that is not read-only, an effect other than `allow`, or a grant that exists:
     `Refuse`, nothing changes (the last three are unreachable through the API and fail
     closed);
   - policy version no longer `published`: `EndRead(REVOKED, POLICY_NOT_PUBLISHED)`,
     as T3 does;
   - otherwise `ReadAllowed`: run the read;
2. the read itself, scoped by the tenant **and** the agent's subject scope (the same
   `get_order` the policy facts use, never a broader query); `after_read` then gives
   `ServeRead(SUCCEEDED, READ_SERVED)`, or `EndRead(REVOKED, ORDER_NOT_VISIBLE)` if the
   order is no longer visible to the agent (its scope changed since T1);
3. one audit event per state change (`action.read_served` or `action.revoked`, payload
   `{request_id, reason_code}`), then commit.

The result is returned to the agent in the HTTP response only: it is never persisted,
never put into an audit payload and never logged.
"""

import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue


class ReadReason(StrEnum):
    READ_SERVED = "READ_SERVED"
    # Refusals: nothing changes.
    NOT_AUTHORIZED = "NOT_AUTHORIZED"
    NOT_READ_ONLY = "NOT_READ_ONLY"
    # Ends without serving the read.
    POLICY_NOT_PUBLISHED = "POLICY_NOT_PUBLISHED"
    ORDER_NOT_VISIBLE = "ORDER_NOT_VISIBLE"


@dataclass(frozen=True, slots=True)
class ReadSnapshot:
    """The request as locked in R, plus what was read after the locks."""

    request_state: ActionState
    effect: str
    read_only: bool  # the registry's flag for the request's tool version
    grant_exists: bool
    policy_status: str | None  # None: no version, or not found in the tenant


@dataclass(frozen=True, slots=True)
class Refuse:
    """Change nothing and serve nothing."""

    reason: ReadReason


@dataclass(frozen=True, slots=True)
class EndRead:
    """Move the request to `state` (one audit event) and serve nothing."""

    state: ActionState
    reason: ReadReason


@dataclass(frozen=True, slots=True)
class ReadAllowed:
    """Run the scoped read, then ask `after_read`."""


@dataclass(frozen=True, slots=True)
class ServeRead:
    """Return the result; the request becomes SUCCEEDED (one audit event)."""

    state: ActionState
    reason: ReadReason


READ_ALLOWED: Final = ReadAllowed()
SERVED: Final = ServeRead(ActionState.SUCCEEDED, ReadReason.READ_SERVED)
NOT_VISIBLE: Final = EndRead(ActionState.REVOKED, ReadReason.ORDER_NOT_VISIBLE)


def decide_read(snapshot: ReadSnapshot) -> Refuse | EndRead | ReadAllowed:
    """What R does with the locked request, before the read (first match wins)."""
    if snapshot.request_state is not ActionState.AUTHORIZED:
        return Refuse(ReadReason.NOT_AUTHORIZED)
    if not snapshot.read_only or snapshot.effect != "allow" or snapshot.grant_exists:
        return Refuse(ReadReason.NOT_READ_ONLY)
    if snapshot.policy_status != "published":
        return EndRead(ActionState.REVOKED, ReadReason.POLICY_NOT_PUBLISHED)
    return READ_ALLOWED


def after_read(order_visible: bool) -> ServeRead | EndRead:
    """The outcome once the scoped read ran."""
    return SERVED if order_visible else NOT_VISIBLE


# --- the result ---------------------------------------------------------------------------


class OrderStatus(StrEnum):
    """Derived from the balance (the demo schema has no order status column)."""

    NOT_REFUNDED = "NOT_REFUNDED"
    PARTIALLY_REFUNDED = "PARTIALLY_REFUNDED"
    FULLY_REFUNDED = "FULLY_REFUNDED"


# The fields `orders.read` v1 returns, in this order.
ORDER_READ_FIELDS: Final = ("id", "status", "currency", "total_minor", "refunded_minor")


@dataclass(frozen=True, slots=True)
class OrderView:
    id: uuid.UUID
    currency: str
    total_minor: int
    refunded_minor: int

    @property
    def status(self) -> OrderStatus:
        if self.refunded_minor <= 0:
            return OrderStatus.NOT_REFUNDED
        if self.refunded_minor >= self.total_minor:
            return OrderStatus.FULLY_REFUNDED
        return OrderStatus.PARTIALLY_REFUNDED


def order_result(view: OrderView) -> dict[str, JsonValue]:
    """The `result` member of the response: the tool's fields only (no customer id)."""
    return {
        "id": str(view.id),
        "status": view.status.value,
        "currency": view.currency,
        "total_minor": view.total_minor,
        "refunded_minor": view.refunded_minor,
    }
