"""The cumulative amount per order of `refund.create` (TASK-017, audit finding M01, PO
decision C4 = B; ADR-001 "v1 amount semantics", ADR-002 "Cumulative limit").

    cumulative_minor = orders.refunded_minor(O)
                     + sum(amount_minor of the OTHER refund.create requests on O whose
                           state is PENDING_APPROVAL, AUTHORIZED, EXECUTING or UNKNOWN)
                     + this request's amount_minor

UNKNOWN counts (it may have had an effect). Terminal states do not: a SUCCEEDED amount
is already in `refunded_minor`; DENIED, REJECTED, EXPIRED, REVOKED and FAILED never had
an effect. The queries here return the part before "+ this request's amount"; the caller
adds the amount of the validated call (T1) or of the verified stored call (T4).

T1 (`cumulative_before_t1`, gateway): runs after the order's exclusive advisory lock
(`persistence.locks.lock_order_exclusive`), as **one** statement, so under READ
COMMITTED it sees every earlier T1 on the order (committed before the lock was granted)
and a consistent pair of `refunded_minor` and request states (a T4 moves an amount from
"in flight" to "refunded" in one transaction). The order's tenant comes from the
principal; an order outside the tenant contributes 0 (the guard denies it anyway).

T4 (`cumulative_before_t4`, executor): the same formula for the request being executed,
read after every T4 lock is held (the `orders` row lock serializes every T4 on the
order). It counts only what T1 serialized **before** this request: in-flight requests
reserved before it, and the refunded amount without the refunds of requests reserved
after it. A request decided after this one already counted this one in its own T1, so
counting it here would fail legitimate concurrent fragments (I3).

The contractual cumulative (TASK-022, decision C4 refined, second external review R01
and R06; exact formula ADR-002 "T4 re-check", wording made exact in TASK-027, closing
review F02), for a request, on the same tenant and order:

    refunds already executed by reservations EARLIER in reservation_seq order
        (orders.refunded_minor minus the refunds of LATER reservations; a refunded
        amount on the order that belongs to no request also counts)
  + the amounts of EARLIER reservations still in flight
        (PENDING_APPROVAL, AUTHORIZED, EXECUTING, UNKNOWN)
  + its own amount

This is `T4_CUMULATIVE_BEFORE` plus the request's own amount. Later reservations are not
counted, neither their in-flight amounts nor their executed refunds: the prefix of
reservations, a deliberate decision, not the global exposure. Example: if a later
reservation is paid first, its refund does not count in the earlier reservation's
prefix. It is not an instantaneous global cap; the absolute refundable balance is still
enforced in T4 (`refunded_minor + amount <= total_minor`). T4 re-evaluates the policy at
this value. T1, by contrast, counts every existing reservation and refund on the order
(`T1_CUMULATIVE_BEFORE` + its own amount); under the order lock the two coincide at T1.

"Before" is reservation order, `action_requests.reservation_seq` (0014): a database
sequence (no cache, no cycle) assigns it at the T1 insert, which runs while T1 holds the
order's exclusive lock, so on one order sequence order is exactly T1 order. Clock ties
and clock steps backwards no longer matter; it replaced `(created_at, id)`, which broke
ties by UUID. T1's query has no sequence filter: it runs before its own insert, under
the order lock, so every reservation that exists on the order is earlier than the one
the insert will draw (every T1 on the order committed before this one got the lock).

Amounts come from the stored canonical arguments (`args_canonical`, RFC 8785 text,
immutable, written by the gateway; the executor already parses it in T4). Only
`tool_id = 'refund.create'` rows count (orders.read rows share the resource id).
"""

import uuid
from dataclasses import dataclass
from typing import Final

from sqlalchemy import Connection, text

from agentguard.domain.actions import ActionState
from agentguard.domain.tools import CUMULATIVE_AMOUNT_TOOL

# The states whose amount is reserved (in flight). Bound as an array parameter.
IN_FLIGHT_STATES: Final[tuple[str, ...]] = (
    ActionState.PENDING_APPROVAL.value,
    ActionState.AUTHORIZED.value,
    ActionState.EXECUTING.value,
    ActionState.UNKNOWN.value,
)

# T1: refunded + in flight, before this (not yet inserted) request.
T1_CUMULATIVE_BEFORE = text(
    "SELECT CAST("
    "COALESCE((SELECT o.refunded_minor FROM orders o "
    "WHERE o.tenant_id = :tenant_id AND o.id = :order_id), 0) "
    "+ COALESCE((SELECT sum(CAST(CAST(r.args_canonical AS jsonb) ->> 'amount_minor' AS bigint)) "
    "FROM action_requests r "
    "WHERE r.tenant_id = :tenant_id AND r.resource_id = :order_id "
    "AND r.tool_id = :tool_id AND r.state = ANY(CAST(:states AS text[]))), 0) "
    "AS bigint) AS cumulative_before"
)

# T4: the same, restricted to what T1 serialized before request :request_id, in
# reservation order (0014). The in-flight sum is served by ix_action_requests_reservation
# (tenant_id, resource_id, tool_id, reservation_seq): three equalities and the range.
T4_CUMULATIVE_BEFORE = text(
    "WITH x AS (SELECT reservation_seq FROM action_requests "
    "WHERE tenant_id = :tenant_id AND id = :request_id) "
    "SELECT CAST("
    "o.refunded_minor "
    "- COALESCE((SELECT sum(f.amount_minor) FROM refunds f "
    "JOIN action_requests later "
    "ON later.tenant_id = f.tenant_id AND later.id = f.action_request_id "
    "WHERE f.tenant_id = :tenant_id AND f.order_id = :order_id "
    "AND later.reservation_seq > x.reservation_seq), 0) "
    "+ COALESCE((SELECT sum(CAST(CAST(r.args_canonical AS jsonb) ->> 'amount_minor' AS bigint)) "
    "FROM action_requests r "
    "WHERE r.tenant_id = :tenant_id AND r.resource_id = :order_id "
    "AND r.tool_id = :tool_id "
    "AND r.reservation_seq < x.reservation_seq "
    "AND r.state = ANY(CAST(:states AS text[]))), 0) "
    "AS bigint) AS cumulative_before "
    "FROM orders o CROSS JOIN x "
    "WHERE o.tenant_id = :tenant_id AND o.id = :order_id"
)

# For the reviewer console (TASK-043, ADR-004 §5): the two parts of `T4_CUMULATIVE_BEFORE`,
# not added up. The same expressions, written out again so that T4's own statement does not
# change; a unit test compares them piece by piece, and an integration test compares the
# numbers. It takes no lock: its answer is advisory, and T4 computes its own.
T4_CUMULATIVE_PARTS = text(
    "WITH x AS (SELECT reservation_seq FROM action_requests "
    "WHERE tenant_id = :tenant_id AND id = :request_id) "
    "SELECT CAST("
    "o.refunded_minor "
    "- COALESCE((SELECT sum(f.amount_minor) FROM refunds f "
    "JOIN action_requests later "
    "ON later.tenant_id = f.tenant_id AND later.id = f.action_request_id "
    "WHERE f.tenant_id = :tenant_id AND f.order_id = :order_id "
    "AND later.reservation_seq > x.reservation_seq), 0) "
    "AS bigint) AS refunded_before, "
    "CAST("
    "COALESCE((SELECT sum(CAST(CAST(r.args_canonical AS jsonb) ->> 'amount_minor' AS bigint)) "
    "FROM action_requests r "
    "WHERE r.tenant_id = :tenant_id AND r.resource_id = :order_id "
    "AND r.tool_id = :tool_id "
    "AND r.reservation_seq < x.reservation_seq "
    "AND r.state = ANY(CAST(:states AS text[]))), 0) "
    "AS bigint) AS in_flight_before "
    "FROM orders o CROSS JOIN x "
    "WHERE o.tenant_id = :tenant_id AND o.id = :order_id"
)


@dataclass(frozen=True, slots=True)
class CumulativeParts:
    """What T4 counts before a request: executed refunds and reservations still in flight, of
    earlier reservations only."""

    refunded_before_minor: int
    in_flight_before_minor: int


def cumulative_parts(
    connection: Connection, tenant_id: uuid.UUID, order_id: uuid.UUID, request_id: uuid.UUID
) -> CumulativeParts | None:
    """The parts of `cumulative_before_t4`, read without locks (None if the order or the
    request is not found in the tenant). Read only and advisory."""
    row = connection.execute(
        T4_CUMULATIVE_PARTS,
        {
            "tenant_id": tenant_id,
            "order_id": order_id,
            "request_id": request_id,
            "tool_id": CUMULATIVE_AMOUNT_TOOL,
            "states": list(IN_FLIGHT_STATES),
        },
    ).one_or_none()
    if row is None:
        return None
    return CumulativeParts(int(row.refunded_before), int(row.in_flight_before))


def cumulative_before_t1(connection: Connection, tenant_id: uuid.UUID, order_id: uuid.UUID) -> int:
    """T1: the order's refunded amount plus every in-flight refund.create amount on it.

    Must run after `lock_order_exclusive(order_id)` in the same transaction."""
    value: int = connection.execute(
        T1_CUMULATIVE_BEFORE,
        {
            "tenant_id": tenant_id,
            "order_id": order_id,
            "tool_id": CUMULATIVE_AMOUNT_TOOL,
            "states": list(IN_FLIGHT_STATES),
        },
    ).scalar_one()
    return int(value)


def cumulative_before_t4(
    connection: Connection, tenant_id: uuid.UUID, order_id: uuid.UUID, request_id: uuid.UUID
) -> int | None:
    """T4: the cumulative amount before `request_id`, as T1 serialized it (None if the
    order or the request is not found in the tenant: the caller fails closed).

    Must run after the T4 locks (the `orders` row above all) in the same transaction."""
    value: int | None = connection.execute(
        T4_CUMULATIVE_BEFORE,
        {
            "tenant_id": tenant_id,
            "order_id": order_id,
            "request_id": request_id,
            "tool_id": CUMULATIVE_AMOUNT_TOOL,
            "states": list(IN_FLIGHT_STATES),
        },
    ).scalar_one_or_none()
    return None if value is None else int(value)
