import dataclasses
import re

from agentguard.domain.canonical import JsonValue
from agentguard.seed import (
    ALLOW_LIMIT_MINOR,
    APPROVAL_LIMIT_MINOR,
    DEMO_POLICY_DOCUMENT,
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
    for tenant in TENANTS:
        assert len(tenant.customers) == 2
        assert tenant.agent_name == "support-bot"
        assert len(tenant.reviewer_names) == 2
        assert len(set(tenant.reviewer_names)) == 2


def test_orders_are_eur_integer_minor_units_within_range() -> None:
    for tenant in TENANTS:
        customer_keys = {c.key for c in tenant.customers}
        assert len(tenant.orders) == 4
        assert len({o.key for o in tenant.orders}) == 4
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
        "amount_minor": {"type": "integer", "minimum": 1},
        "currency": {"type": "string", "pattern": "^[A-Z]{3}$"},
    }


def test_policy_thresholds_follow_adr_001() -> None:
    rules = DEMO_POLICY_DOCUMENT["rules"]
    assert isinstance(rules, list)
    by_effect: dict[str, list[JsonValue]] = {}
    for rule in rules:
        assert isinstance(rule, dict)
        conditions = rule["conditions"]
        assert isinstance(conditions, list)
        by_effect[str(rule["effect"])] = conditions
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
