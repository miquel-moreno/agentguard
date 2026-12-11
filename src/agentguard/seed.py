"""Idempotent synthetic demo seed. Run with: python -m agentguard.seed

Connects with AGENTGUARD_ADMIN_DATABASE_URL (the migration owner).

Every insert is `INSERT … ON CONFLICT (<key>) DO NOTHING`, so a second run inserts
nothing and changes nothing. The conflict key is the natural key where the schema has
one (tenant slug, principal name per tenant, tool id + version, policy version per
tenant, the composite keys of the link tables) and the id otherwise (customers, orders),
which is why every seeded id is a deterministic UUIDv5 derived from a readable label.

All data is synthetic: fictional tenants and customers, no real money or people.
"""

import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass

from sqlalchemy import Connection, TextClause, text

from agentguard.cli.startup import refuse_unsafe_startup
from agentguard.config import Settings
from agentguard.db import build_admin_engine
from agentguard.domain.canonical import JsonValue, sha256_hex

# Fixed namespace so seeded ids are stable across runs and machines.
SEED_NAMESPACE = uuid.UUID("6f1c2a7e-3b4d-4e8f-9a1b-2c3d4e5f6a7b")


def seed_id(label: str) -> uuid.UUID:
    return uuid.uuid5(SEED_NAMESPACE, label)


@dataclass(frozen=True)
class CustomerSeed:
    key: str
    name: str
    # False: no agent_subject_scopes row, so the tenant's agent is out of scope for this
    # customer (deny RESOURCE_OUT_OF_SCOPE before any rule; TASK-030, ADR-003 scenario S5).
    in_agent_scope: bool = True


@dataclass(frozen=True)
class OrderSeed:
    key: str
    customer_key: str
    total_minor: int
    currency: str


@dataclass(frozen=True)
class TenantSeed:
    slug: str
    name: str
    customers: tuple[CustomerSeed, ...]
    agent_name: str
    reviewer_names: tuple[str, ...]
    orders: tuple[OrderSeed, ...]


@dataclass(frozen=True)
class ToolSeed:
    tool_id: str
    version: int
    args_schema: dict[str, JsonValue]
    read_only: bool  # mirrors agentguard.domain.tools.TOOL_SPECS (unit-tested)


ORDERS_READ_SCHEMA: dict[str, JsonValue] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {"order_id": {"type": "string", "format": "uuid"}},
    "required": ["order_id"],
    "additionalProperties": False,
}

REFUND_CREATE_SCHEMA: dict[str, JsonValue] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "order_id": {"type": "string", "format": "uuid"},
        "amount_minor": {"type": "integer", "minimum": 1, "maximum": 10_000_000},
        "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
    },
    "required": ["order_id", "amount_minor", "currency"],
    "additionalProperties": False,
}

TOOLS: tuple[ToolSeed, ...] = (
    ToolSeed("orders.read", 1, ORDERS_READ_SCHEMA, read_only=True),
    ToolSeed("refund.create", 1, REFUND_CREATE_SCHEMA, read_only=False),
)

REVIEWER_TOOLS: tuple[str, ...] = ("refund.create",)

ALLOW_LIMIT_MINOR = 5_000  # 50.00 EUR
APPROVAL_LIMIT_MINOR = 20_000  # 200.00 EUR

# Policy document per ADR-001 (closed condition set, integer minor units), validated by
# agentguard.domain.policy.PolicyDocument.
# Semantics: deny > require_approval > allow; no matching rule -> deny(NO_MATCHING_RULE).
# Out of tenant or scope -> deny(RESOURCE_OUT_OF_SCOPE) before any rule (TASK-015), so
# the subject_in_scope / resource_tenant_matches conditions below are now redundant;
# they stay so that the v1 document and its hash do not change.
# Changing it changes the v1 hash: existing dev databases need a volume reset
# (`sudo docker compose down -v`), since the seed never overwrites a published version.
DEMO_POLICY_DOCUMENT: dict[str, JsonValue] = {
    "schema_version": 1,
    "rules": [
        {
            "id": "refund-deny-above-approval-limit",
            "effect": "deny",
            "reason_code": "REFUND_ABOVE_APPROVAL_LIMIT",
            "conditions": [
                {"type": "tool_is", "value": "refund.create"},
                {"type": "amount_gt", "value": APPROVAL_LIMIT_MINOR},
            ],
        },
        {
            "id": "refund-require-approval",
            "effect": "require_approval",
            "reason_code": "REFUND_NEEDS_APPROVAL",
            "conditions": [
                {"type": "tool_is", "value": "refund.create"},
                {"type": "currency_eq", "value": "EUR"},
                {"type": "amount_gt", "value": ALLOW_LIMIT_MINOR},
                {"type": "amount_lte", "value": APPROVAL_LIMIT_MINOR},
                {"type": "subject_in_scope"},
                {"type": "resource_tenant_matches"},
            ],
        },
        {
            "id": "refund-allow-small",
            "effect": "allow",
            "reason_code": "REFUND_WITHIN_AUTO_LIMIT",
            "conditions": [
                {"type": "tool_is", "value": "refund.create"},
                {"type": "currency_eq", "value": "EUR"},
                {"type": "amount_lte", "value": ALLOW_LIMIT_MINOR},
                {"type": "subject_in_scope"},
                {"type": "resource_tenant_matches"},
            ],
        },
        {
            "id": "orders-read-in-scope",
            "effect": "allow",
            "reason_code": "ORDER_READ_IN_SCOPE",
            "conditions": [
                {"type": "tool_is", "value": "orders.read"},
                {"type": "subject_in_scope"},
                {"type": "resource_tenant_matches"},
            ],
        },
    ],
}
DEMO_POLICY_VERSION = 1


def _orders(prefix: str, first: str, second: str) -> tuple[OrderSeed, ...]:
    # Totals span the allow / approval / deny bands; between 3000 and 50000 minor units.
    totals = (3_000, 12_000, 25_000, 50_000)
    customers = (first, second, first, second)
    return tuple(
        OrderSeed(f"{prefix}-{n}", customer, total, "EUR")
        for n, (customer, total) in enumerate(zip(customers, totals, strict=True), start=1)
    )


TENANTS: tuple[TenantSeed, ...] = (
    TenantSeed(
        slug="acme",
        name="Acme Demo Ltd (synthetic)",
        customers=(
            CustomerSeed("ada", "Ada Example"),
            CustomerSeed("ben", "Ben Example"),
            # TASK-030: same tenant, outside support-bot's scope (the demo agent's S5).
            CustomerSeed("eli", "Eli Example", in_agent_scope=False),
        ),
        agent_name="support-bot",
        reviewer_names=("reviewer-alice", "reviewer-bob"),
        orders=(*_orders("order", "ada", "ben"), OrderSeed("order-5", "eli", 12_000, "EUR")),
    ),
    TenantSeed(
        slug="globex",
        name="Globex Demo Corp (synthetic)",
        customers=(CustomerSeed("cora", "Cora Example"), CustomerSeed("dan", "Dan Example")),
        agent_name="support-bot",
        reviewer_names=("reviewer-carol", "reviewer-dave"),
        orders=_orders("order", "cora", "dan"),
    ),
)

# Statement constants: identifiers are fixed, every value is a bound parameter.
_INSERT_TENANT = text(
    "INSERT INTO tenants (id, slug, name) VALUES (:id, :slug, :name) ON CONFLICT (slug) DO NOTHING"
)
_INSERT_CUSTOMER = text(
    "INSERT INTO customers (id, tenant_id, name) VALUES (:id, :tenant_id, :name) "
    "ON CONFLICT (id) DO NOTHING"
)
_INSERT_AGENT = text(
    "INSERT INTO agent_principals (id, tenant_id, name, status) "
    "VALUES (:id, :tenant_id, :name, 'active') "
    "ON CONFLICT (tenant_id, name) DO NOTHING"
)
_INSERT_REVIEWER = text(
    "INSERT INTO reviewer_principals (id, tenant_id, name, status) "
    "VALUES (:id, :tenant_id, :name, 'active') "
    "ON CONFLICT (tenant_id, name) DO NOTHING"
)
_INSERT_SCOPE = text(
    "INSERT INTO agent_subject_scopes (tenant_id, agent_id, customer_id) "
    "VALUES (:tenant_id, :agent_id, :customer_id) "
    "ON CONFLICT (tenant_id, agent_id, customer_id) DO NOTHING"
)
_INSERT_TOOL = text(
    "INSERT INTO tool_definitions (tool_id, version, args_schema, read_only) "
    "VALUES (:tool_id, :version, CAST(:args_schema AS jsonb), :read_only) "
    "ON CONFLICT (tool_id, version) DO NOTHING"
)
_INSERT_REVIEWER_PERMISSION = text(
    "INSERT INTO reviewer_tool_permissions (tenant_id, reviewer_id, tool_id) "
    "VALUES (:tenant_id, :reviewer_id, :tool_id) "
    "ON CONFLICT (tenant_id, reviewer_id, tool_id) DO NOTHING"
)
_INSERT_POLICY = text(
    "INSERT INTO policy_versions "
    "(id, tenant_id, version, status, document, sha256, published_at) "
    "VALUES (:id, :tenant_id, :version, 'published', CAST(:document AS jsonb), :sha256, "
    "clock_timestamp()) "
    "ON CONFLICT (tenant_id, version) DO NOTHING"
)
_INSERT_ORDER = text(
    "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
    "VALUES (:id, :tenant_id, :customer_id, :total_minor, :currency) "
    "ON CONFLICT (id) DO NOTHING"
)

SEEDED_TABLES: tuple[str, ...] = (
    "tenants",
    "customers",
    "agent_principals",
    "reviewer_principals",
    "agent_subject_scopes",
    "tool_definitions",
    "reviewer_tool_permissions",
    "policy_versions",
    "orders",
)


def apply_seed(connection: Connection) -> dict[str, int]:
    """Insert the demo data on `connection` (caller owns the transaction).

    Returns the number of newly inserted rows per table; all zeros on a re-run.
    """
    inserted = dict.fromkeys(SEEDED_TABLES, 0)

    def insert(table: str, statement: TextClause, params: Mapping[str, object]) -> None:
        result = connection.execute(statement, dict(params))
        inserted[table] += result.rowcount

    for tool in TOOLS:
        insert(
            "tool_definitions",
            _INSERT_TOOL,
            {
                "tool_id": tool.tool_id,
                "version": tool.version,
                "args_schema": json.dumps(tool.args_schema),
                "read_only": tool.read_only,
            },
        )

    policy_json = json.dumps(DEMO_POLICY_DOCUMENT)
    policy_sha256 = sha256_hex(DEMO_POLICY_DOCUMENT)

    for tenant in TENANTS:
        tenant_id = seed_id(f"{tenant.slug}/tenant")
        insert(
            "tenants", _INSERT_TENANT, {"id": tenant_id, "slug": tenant.slug, "name": tenant.name}
        )

        agent_id = seed_id(f"{tenant.slug}/agent/{tenant.agent_name}")
        insert(
            "agent_principals",
            _INSERT_AGENT,
            {"id": agent_id, "tenant_id": tenant_id, "name": tenant.agent_name},
        )

        for customer in tenant.customers:
            customer_id = seed_id(f"{tenant.slug}/customer/{customer.key}")
            insert(
                "customers",
                _INSERT_CUSTOMER,
                {"id": customer_id, "tenant_id": tenant_id, "name": customer.name},
            )
            if not customer.in_agent_scope:
                continue
            insert(
                "agent_subject_scopes",
                _INSERT_SCOPE,
                {"tenant_id": tenant_id, "agent_id": agent_id, "customer_id": customer_id},
            )

        for reviewer_name in tenant.reviewer_names:
            reviewer_id = seed_id(f"{tenant.slug}/reviewer/{reviewer_name}")
            insert(
                "reviewer_principals",
                _INSERT_REVIEWER,
                {"id": reviewer_id, "tenant_id": tenant_id, "name": reviewer_name},
            )
            for tool_id in REVIEWER_TOOLS:
                insert(
                    "reviewer_tool_permissions",
                    _INSERT_REVIEWER_PERMISSION,
                    {"tenant_id": tenant_id, "reviewer_id": reviewer_id, "tool_id": tool_id},
                )

        insert(
            "policy_versions",
            _INSERT_POLICY,
            {
                "id": seed_id(f"{tenant.slug}/policy/{DEMO_POLICY_VERSION}"),
                "tenant_id": tenant_id,
                "version": DEMO_POLICY_VERSION,
                "document": policy_json,
                "sha256": policy_sha256,
            },
        )

        for order in tenant.orders:
            insert(
                "orders",
                _INSERT_ORDER,
                {
                    "id": seed_id(f"{tenant.slug}/{order.key}"),
                    "tenant_id": tenant_id,
                    "customer_id": seed_id(f"{tenant.slug}/customer/{order.customer_key}"),
                    "total_minor": order.total_minor,
                    "currency": order.currency,
                },
            )

    return inserted


def main() -> int:
    settings = Settings()
    refuse_unsafe_startup(settings)
    engine = build_admin_engine(settings)
    try:
        with engine.begin() as connection:
            inserted = apply_seed(connection)
    finally:
        engine.dispose()
    for table, count in inserted.items():
        print(f"{table}: {count} new rows")
    print(f"seed complete: {sum(inserted.values())} new rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
