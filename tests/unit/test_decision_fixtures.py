"""Table-driven check of tests/fixtures/decisions_v1.json (hand-written expectations).

Each scenario runs the same pure pipeline the gateway will run: validate the call
against the tool registry, validate the policy document, evaluate with the given facts.
"""

import functools
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from agentguard.domain.canonical import sha256_hex
from agentguard.domain.evaluator import Facts, PolicyMeta, evaluate_document
from agentguard.domain.strict_json import parse_strict_json
from agentguard.domain.tools import ToolArgsError, UnknownToolError, validate_tool_call
from agentguard.seed import DEMO_POLICY_DOCUMENT

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "decisions_v1.json"
POLICY_VERSION_ID = uuid.UUID("00000000-0000-4000-8000-0000000000f1")


@functools.cache
def _data() -> Any:
    """The fixture file, read on first use (never at import), parsed strictly: no floats,
    no duplicate keys."""
    return parse_strict_json(FIXTURE.read_bytes(), max_bytes=1_000_000)


def _policies() -> dict[str, Any]:
    policies: dict[str, Any] = _data()["policies"]
    return policies


def _scenarios() -> list[dict[str, Any]]:
    scenarios: list[dict[str, Any]] = _data()["scenarios"]
    return scenarios


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """`test_scenario` runs once per fixture scenario, ids as before."""
    if "scenario" in metafunc.fixturenames:
        scenarios = _scenarios()
        metafunc.parametrize("scenario", scenarios, ids=[s["id"] for s in scenarios])


REQUIRED_REFUND_AMOUNTS = {4999, 5000, 5001, 19999, 20000, 20001, 1, 10_000_000}
REQUIRED_CATEGORIES = {
    "refund_amount",
    "currency",
    "subject_scope",
    "resource_tenant",
    "orders_read",
    "tool_registry",
    "argument_validation",
    "policy_invalid",
    "precedence",
}


def run(scenario: dict[str, Any]) -> dict[str, Any]:
    try:
        call = validate_tool_call(scenario["tool"], scenario["version"], scenario["args"])
    except UnknownToolError:
        return {"rejected": "UNKNOWN_TOOL"}
    except ToolArgsError:
        return {"rejected": "INVALID_ARGS"}
    document = _policies()[scenario["policy"]]
    meta = PolicyMeta(POLICY_VERSION_ID, sha256_hex(document))
    decision = evaluate_document(document, meta, call, Facts(**scenario["facts"]))
    assert (decision.policy_version_id, decision.policy_sha256) == (
        meta.policy_version_id,
        meta.policy_sha256,
    )
    return {
        "effect": decision.effect,
        "reason_code": decision.reason_code,
        "rule_id": decision.rule_id,
    }


def test_scenario(scenario: dict[str, Any]) -> None:
    assert run(scenario) == scenario["expected"]


def test_fixture_demo_policy_is_the_seeded_policy() -> None:
    assert _policies()["demo"] == DEMO_POLICY_DOCUMENT


def test_fixture_shape_and_coverage() -> None:
    scenarios = _scenarios()
    policies = _policies()
    ids = [s["id"] for s in scenarios]
    assert len(ids) == len(set(ids))
    assert len(scenarios) >= 40
    assert {s["category"] for s in scenarios} >= REQUIRED_CATEGORIES
    for scenario in scenarios:
        assert set(scenario) == {
            "id",
            "category",
            "policy",
            "tool",
            "version",
            "args",
            "facts",
            "expected",
        }, scenario["id"]
        assert scenario["policy"] in policies, scenario["id"]
        assert set(scenario["expected"]) in ({"rejected"}, {"effect", "reason_code", "rule_id"})

    demo_eur_refund_amounts = {
        s["args"]["amount_minor"]
        for s in scenarios
        if s["policy"] == "demo"
        and s["tool"] == "refund.create"
        and s["args"].get("currency") == "EUR"
        and "effect" in s["expected"]
    }
    assert demo_eur_refund_amounts >= REQUIRED_REFUND_AMOUNTS
    currencies = {s["args"].get("currency") for s in scenarios}
    assert {"USD", "eur"} <= currencies


def test_fixture_category_counts() -> None:
    counts = Counter(s["category"] for s in _scenarios())
    assert counts == {
        "refund_amount": 11,
        "currency": 7,
        "subject_scope": 6,
        "resource_tenant": 5,
        "orders_read": 5,
        "tool_registry": 4,
        "argument_validation": 10,
        "policy_invalid": 8,
        "precedence": 7,
        "cumulative": 9,  # TASK-017 (M01): thresholds on the per-order cumulative amount
    }
