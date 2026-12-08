"""Integration: tenant- and scope-filtered order reads (persistence.orders.get_order).

Runs on the seeded module database inside a rolled-back transaction. Owner-run only.
"""

import uuid

import pytest
from sqlalchemy import Connection, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.persistence.orders import get_order
from agentguard.seed import seed_id
from tests.integration.dbutil import GATEWAY, set_local_role

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
GLOBEX = seed_id("globex/tenant")

ACME_AGENT = Principal(
    ACME, "acme", PrincipalType.AGENT, seed_id("acme/agent/support-bot"), "support-bot"
)
ACME_REVIEWER = Principal(
    ACME, "acme", PrincipalType.REVIEWER, seed_id("acme/reviewer/reviewer-alice"), "reviewer-alice"
)
GLOBEX_AGENT = Principal(
    GLOBEX, "globex", PrincipalType.AGENT, seed_id("globex/agent/support-bot"), "support-bot"
)

ACME_ORDER = seed_id("acme/order-1")  # customer ada, 3000 EUR
GLOBEX_ORDER = seed_id("globex/order-1")


def _insert_unscoped_order(db: Connection) -> uuid.UUID:
    """An acme order whose customer is in no agent's scope."""
    customer_id = uuid.uuid4()
    order_id = uuid.uuid4()
    db.execute(
        text("INSERT INTO customers (id, tenant_id, name) VALUES (:id, :tenant_id, 'Zoe Example')"),
        {"id": customer_id, "tenant_id": ACME},
    )
    db.execute(
        text(
            "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
            "VALUES (:id, :tenant_id, :customer_id, 1000, 'EUR')"
        ),
        {"id": order_id, "tenant_id": ACME, "customer_id": customer_id},
    )
    return order_id


def _insert_agent_without_scopes(db: Connection) -> Principal:
    agent_id = uuid.uuid4()
    db.execute(
        text(
            "INSERT INTO agent_principals (id, tenant_id, name, status) "
            "VALUES (:id, :tenant_id, 'unscoped-bot', 'active')"
        ),
        {"id": agent_id, "tenant_id": ACME},
    )
    return Principal(ACME, "acme", PrincipalType.AGENT, agent_id, "unscoped-bot")


def test_agent_gets_in_scope_order_of_its_tenant(db: Connection) -> None:
    order = get_order(db, ACME_AGENT, ACME_ORDER)

    assert order is not None
    assert order.id == ACME_ORDER
    assert order.tenant_id == ACME
    assert order.customer_id == seed_id("acme/customer/ada")
    assert (order.total_minor, order.refunded_minor, order.currency) == (3_000, 0, "EUR")


def test_reviewer_gets_order_of_its_tenant(db: Connection) -> None:
    order = get_order(db, ACME_REVIEWER, ACME_ORDER)
    assert order is not None
    assert order.id == ACME_ORDER


@pytest.mark.parametrize("principal", [ACME_AGENT, ACME_REVIEWER], ids=["agent", "reviewer"])
def test_order_of_another_tenant_is_invisible(db: Connection, principal: Principal) -> None:
    assert get_order(db, principal, GLOBEX_ORDER) is None


def test_other_tenant_agent_sees_its_own_order_only(db: Connection) -> None:
    assert get_order(db, GLOBEX_AGENT, GLOBEX_ORDER) is not None
    assert get_order(db, GLOBEX_AGENT, ACME_ORDER) is None


def test_out_of_scope_customer_is_invisible_to_agent_but_not_reviewer(db: Connection) -> None:
    order_id = _insert_unscoped_order(db)

    assert get_order(db, ACME_AGENT, order_id) is None
    reviewer_view = get_order(db, ACME_REVIEWER, order_id)
    assert reviewer_view is not None
    assert reviewer_view.id == order_id


def test_agent_without_scopes_sees_nothing(db: Connection) -> None:
    unscoped = _insert_agent_without_scopes(db)
    assert get_order(db, unscoped, ACME_ORDER) is None


def test_nonexistent_order_is_none(db: Connection) -> None:
    assert get_order(db, ACME_REVIEWER, uuid.uuid4()) is None


def test_forged_tenant_on_principal_does_not_cross_tenants(db: Connection) -> None:
    # Defence in depth: even a Principal mixing globex's tenant with acme's agent id sees
    # nothing, because the scope check is tied to the tenant in SQL.
    mixed = Principal(GLOBEX, "globex", PrincipalType.AGENT, ACME_AGENT.principal_id, "x")
    assert get_order(db, mixed, ACME_ORDER) is None
    assert get_order(db, mixed, GLOBEX_ORDER) is None


def test_gateway_role_can_run_the_scoped_queries(db: Connection) -> None:
    set_local_role(db, GATEWAY)

    assert get_order(db, ACME_AGENT, ACME_ORDER) is not None
    assert get_order(db, ACME_REVIEWER, ACME_ORDER) is not None
    assert get_order(db, ACME_AGENT, GLOBEX_ORDER) is None
