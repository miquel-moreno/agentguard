"""Policy-version advisory locks (ADR-002 items 3 and 4).

Row-locking `policy_versions` would need UPDATE on that table, which the gateway and the
executor must not have. Instead every transaction whose outcome depends on a policy
version still being `published` takes a transaction-level advisory lock keyed by that
version:

- shared: reviewer decisions (T2), grant issuance (T3), execution (T4);
- exclusive: revocation (T-012), the only code path that changes a policy's status.

Shared holders never block each other; revocation waits for every in-flight T3/T4 on
that version and blocks new ones until it commits. Locks are released at commit or
rollback (`pg_advisory_xact_lock*`), never explicitly.

Order advisory lock (TASK-017, audit finding M01, PO decision C4 = B): T1 of a
`refund.create` request takes an **exclusive** transaction-level advisory lock keyed by
the order id, in its own namespace, after the shared policy lock and before it computes
the order's cumulative amount and decides. Two T1s on one order therefore never see the
same prior total: the second one waits until the first has committed (or rolled back)
and then sees its request. Only T1 takes it; T4 serializes on the `orders` row lock.

Advisory locks are cooperative: they protect only code that takes them. Lock order
everywhere: policy lock -> order advisory lock (T1 only) -> `action_requests` row ->
`approvals` row -> `execution_grants` row -> `orders` row. (The executor only reads the
approval, under the request lock.) T1 holds no row lock while it waits for the order
lock, and no transaction that holds a row lock ever takes the order lock, so the order
lock can never close a wait cycle.

Keys are the two-int form (namespace, key). Each namespace is a fixed constant so these
locks cannot collide with each other or any other advisory lock use; the key is the
first 32 bits of the policy version or order UUID. Two ids sharing a key only
over-serialise, never under-protect.
"""

import uuid
from typing import Final

from sqlalchemy import Connection, text

# "AGPV" in ASCII; fits a signed int4.
POLICY_LOCK_NAMESPACE: Final = 0x41475056
# "AGOR" in ASCII; fits a signed int4; distinct from the policy namespace.
ORDER_LOCK_NAMESPACE: Final = 0x41474F52

_LOCK_SHARED = text(
    "SELECT pg_advisory_xact_lock_shared(CAST(:namespace AS integer), CAST(:key AS integer))"
)
_LOCK_EXCLUSIVE = text(
    "SELECT pg_advisory_xact_lock(CAST(:namespace AS integer), CAST(:key AS integer))"
)


def policy_lock_key(policy_version_id: uuid.UUID) -> int:
    """The int4 lock key of a policy version (first four bytes, big-endian, signed)."""
    return int.from_bytes(policy_version_id.bytes[:4], "big", signed=True)


def lock_policy_shared(connection: Connection, policy_version_id: uuid.UUID) -> None:
    """Take the version's shared lock until the current transaction ends."""
    connection.execute(
        _LOCK_SHARED,
        {"namespace": POLICY_LOCK_NAMESPACE, "key": policy_lock_key(policy_version_id)},
    )


def lock_policy_exclusive(connection: Connection, policy_version_id: uuid.UUID) -> None:
    """Take the version's exclusive lock until the current transaction ends."""
    connection.execute(
        _LOCK_EXCLUSIVE,
        {"namespace": POLICY_LOCK_NAMESPACE, "key": policy_lock_key(policy_version_id)},
    )


def order_lock_key(order_id: uuid.UUID) -> int:
    """The int4 lock key of an order (first four bytes, big-endian, signed)."""
    return int.from_bytes(order_id.bytes[:4], "big", signed=True)


def lock_order_exclusive(connection: Connection, order_id: uuid.UUID) -> None:
    """Take the order's exclusive advisory lock until the current transaction ends (T1
    of a `refund.create` request, after the shared policy lock)."""
    connection.execute(
        _LOCK_EXCLUSIVE,
        {"namespace": ORDER_LOCK_NAMESPACE, "key": order_lock_key(order_id)},
    )
