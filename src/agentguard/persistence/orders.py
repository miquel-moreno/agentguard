"""Tenant-scoped order reads.

Every statement filters by the principal's tenant_id in SQL. Agents additionally see
only orders whose customer is in their agent_subject_scopes. A miss returns None in
every case (wrong tenant, out of scope, nonexistent), so callers map it to a single 404
and never reveal whether an order exists elsewhere.
"""

import uuid
from dataclasses import dataclass

from sqlalchemy import Connection, text

from agentguard.auth.principal import Principal, PrincipalType


@dataclass(frozen=True, slots=True)
class Order:
    id: uuid.UUID
    tenant_id: uuid.UUID
    customer_id: uuid.UUID
    total_minor: int
    refunded_minor: int
    currency: str


_SELECT_ORDER_FOR_TENANT = text(
    "SELECT o.id, o.tenant_id, o.customer_id, o.total_minor, o.refunded_minor, o.currency "
    "FROM orders o "
    "WHERE o.tenant_id = :tenant_id AND o.id = :order_id"
)

_SELECT_ORDER_FOR_AGENT = text(
    "SELECT o.id, o.tenant_id, o.customer_id, o.total_minor, o.refunded_minor, o.currency "
    "FROM orders o "
    "WHERE o.tenant_id = :tenant_id AND o.id = :order_id "
    "AND EXISTS ("
    "  SELECT 1 FROM agent_subject_scopes s "
    "  WHERE s.tenant_id = :tenant_id AND s.agent_id = :agent_id "
    "  AND s.customer_id = o.customer_id"
    ")"
)


def get_order(connection: Connection, principal: Principal, order_id: uuid.UUID) -> Order | None:
    """Return the order if `principal` may see it, else None (map None to 404)."""
    if principal.principal_type is PrincipalType.AGENT:
        result = connection.execute(
            _SELECT_ORDER_FOR_AGENT,
            {
                "tenant_id": principal.tenant_id,
                "order_id": order_id,
                "agent_id": principal.principal_id,
            },
        )
    else:
        result = connection.execute(
            _SELECT_ORDER_FOR_TENANT,
            {"tenant_id": principal.tenant_id, "order_id": order_id},
        )
    row = result.one_or_none()
    if row is None:
        return None
    return Order(
        id=row.id,
        tenant_id=row.tenant_id,
        customer_id=row.customer_id,
        total_minor=int(row.total_minor),
        refunded_minor=int(row.refunded_minor),
        currency=str(row.currency),
    )
