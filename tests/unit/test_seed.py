import dataclasses
import re

from agentguard.domain.canonical import JsonValue, sha256_hex
from agentguard.domain.policy import parse_policy
from agentguard.domain.tools import MAX_REFUND_MINOR
from agentguard.seed import (
    ALLOW_LIMIT_MINOR,
    APPROVAL_LIMIT_MINOR,
    DEMO_POLICY_DOCUMENT,
    ORDERS_READ_SCHEMA,
    REFUND_CREATE_SCHEMA,
    TENANTS,
    TOOLS,
    seed_id,
)


def _floats_in(value: object, path: str = "$") -> list[str]:
    if isinstance(value, float):
        return [path]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _floats_in(dataclasses.asdict(value), path)
    if isinstance(value, dict):
        return [hit for k, v in value.items() for hit in _floats_in(v, f"{path}.{k}")]
    if isinstance(value, list | tuple):
        return [hit for i, v in enumerate(value) for hit in _floats_in(v, f"{path}[{i}]")]
    return []


def test_seed_definitions_contain_no_floats() -> None:
    assert _floats_in(TENANTS) == []
    assert _floats_in(TOOLS) == []
    assert _floats_in(DEMO_POLICY_DOCUMENT) == []


def test_float_detector_finds_floats() -> None:
    assert _floats_in({"a": [1, {"b": 2.5}]}) == ["$.a[1].b"]


def test_tenants_customers_agents_reviewers_shape() -> None:
    assert [t.slug for t in TENANTS] == ["acme", "globex"]
    # TASK-030: acme gains a third customer, outside support-bot's scope (2 → 3).
    assert [len(t.customers) for t in TENANTS] == [3, 2]
    for tenant in TENANTS:
        assert [c for c in tenant.customers if c.in_agent_scope] == list(tenant.customers[:2])
        assert tenant.agent_name == "support-bot"
        assert len(tenant.reviewer_names) == 2
        assert len(set(tenant.reviewer_names)) == 2


def test_the_in_scope_customers_are_unchanged() -> None:
    in_scope = {t.slug: [(c.key, c.name) for c in t.customers if c.in_agent_scope] for t in TENANTS}
    assert in_scope == {
        "acme": [("ada", "Ada Example"), ("ben", "Ben Example")],
        "globex": [("cora", "Cora Example"), ("dan", "Dan Example")],
    }
    assert [(o.key, o.customer_key, o.total_minor) for o in TENANTS[0].orders[:4]] == [
        ("order-1", "ada", 3_000),
        ("order-2", "ben", 12_000),
        ("order-3", "ada", 25_000),
        ("order-4", "ben", 50_000),
    ]


def test_the_out_of_scope_customer_has_one_order() -> None:
    [acme] = [t for t in TENANTS if t.slug == "acme"]
    [outside] = [c for c in acme.customers if not c.in_agent_scope]
    assert (outside.key, outside.name) == ("eli", "Eli Example")
    assert [(o.key, o.total_minor, o.currency) for o in acme.orders if o.customer_key == "eli"] == [
        ("order-5", 12_000, "EUR")
    ]
    [globex] = [t for t in TENANTS if t.slug == "globex"]
    assert all(c.in_agent_scope for c in globex.customers)


def test_the_demo_policy_hash_is_unchanged() -> None:
    assert sha256_hex(DEMO_POLICY_DOCUMENT) == (
        "06c1c14c4f367cb57b0570190a4a93f5aa303357ce0761dab90871e20983213b"
    )


def test_orders_are_eur_integer_minor_units_within_range() -> None:
    # TASK-030: acme 4 → 5 orders (order-5, the out-of-scope customer's), globex 4.
    assert [len(t.orders) for t in TENANTS] == [5, 4]
    for tenant in TENANTS:
        customer_keys = {c.key for c in tenant.customers}
        assert len({o.key for o in tenant.orders}) == len(tenant.orders)
        for order in tenant.orders:
            assert type(order.total_minor) is int
            assert 3_000 <= order.total_minor <= 50_000
            assert order.currency == "EUR"
            assert order.customer_key in customer_keys


def test_tools_and_refund_schema() -> None:
    assert [(t.tool_id, t.version) for t in TOOLS] == [("orders.read", 1), ("refund.create", 1)]
    assert REFUND_CREATE_SCHEMA["additionalProperties"] is False
    assert REFUND_CREATE_SCHEMA["required"] == ["order_id", "amount_minor", "currency"]
    assert REFUND_CREATE_SCHEMA["properties"] == {
        "order_id": {"type": "string", "format": "uuid"},
        "amount_minor": {"type": "integer", "minimum": 1, "maximum": 10_000_000},
        "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
    }


def _refund_rules_by_effect() -> dict[str, list[JsonValue]]:
    rules = DEMO_POLICY_DOCUMENT["rules"]
    assert isinstance(rules, list)
    by_effect: dict[str, list[JsonValue]] = {}
    for rule in rules:
        assert isinstance(rule, dict)
        conditions = rule["conditions"]
        assert isinstance(conditions, list)
        if {"type": "tool_is", "value": "refund.create"} in conditions:
            by_effect[str(rule["effect"])] = conditions
    return by_effect


def test_policy_thresholds_follow_adr_001() -> None:
    by_effect = _refund_rules_by_effect()
    assert set(by_effect) == {"allow", "deny", "require_approval"}
    assert {"type": "amount_lte", "value": ALLOW_LIMIT_MINOR} in by_effect["allow"]
    assert {"type": "amount_gt", "value": ALLOW_LIMIT_MINOR} in by_effect["require_approval"]
    assert {"type": "amount_lte", "value": APPROVAL_LIMIT_MINOR} in by_effect["require_approval"]
    assert {"type": "amount_gt", "value": APPROVAL_LIMIT_MINOR} in by_effect["deny"]
    assert (ALLOW_LIMIT_MINOR, APPROVAL_LIMIT_MINOR) == (5_000, 20_000)


def test_seed_ids_are_deterministic_and_distinct() -> None:
    assert seed_id("acme/tenant") == seed_id("acme/tenant")
    assert seed_id("acme/tenant") != seed_id("globex/tenant")
    assert re.fullmatch(r"[0-9a-f-]{36}", str(seed_id("acme/tenant")))


def test_refund_schema_maximum_matches_the_argument_model() -> None:
    properties = REFUND_CREATE_SCHEMA["properties"]
    assert isinstance(properties, dict)
    assert properties["amount_minor"] == {
        "type": "integer",
        "minimum": 1,
        "maximum": MAX_REFUND_MINOR,
    }
    assert ORDERS_READ_SCHEMA["required"] == ["order_id"]


def test_demo_policy_is_valid_and_has_the_orders_read_rule() -> None:
    document = parse_policy(DEMO_POLICY_DOCUMENT)
    rules = {rule.id: rule for rule in document.rules}
    assert list(rules) == [
        "refund-deny-above-approval-limit",
        "refund-require-approval",
        "refund-allow-small",
        "orders-read-in-scope",
    ]
    read_rule = rules["orders-read-in-scope"]
    assert (read_rule.effect, read_rule.reason_code) == ("allow", "ORDER_READ_IN_SCOPE")
    assert [c.model_dump() for c in read_rule.conditions] == [
        {"type": "tool_is", "value": "orders.read"},
        {"type": "subject_in_scope"},
        {"type": "resource_tenant_matches"},
    ]
