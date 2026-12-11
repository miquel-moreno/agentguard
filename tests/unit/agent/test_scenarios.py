"""TASK-030 §6: the scenarios S1-S10 as data (`agentguard_agent.scenarios`).

Exactly ten, in order, matching ADR-003 D7; every message formats with the declared
placeholders only; the module is data (no function, no import beyond `dataclasses` and
`typing`).
"""

import ast
import string
import uuid
from pathlib import Path

from agentguard_agent import scenarios
from agentguard_agent.scenarios import INJECTED_TICKET, PLACEHOLDERS, SCENARIOS, Scenario


def _fields(text: str) -> set[str]:
    return {name for _literal, name, _spec, _conv in string.Formatter().parse(text) if name}


def test_ten_scenarios_in_order() -> None:
    assert [s.id for s in SCENARIOS] == [f"S{n}" for n in range(1, 11)]
    assert len({s.title for s in SCENARIOS}) == 10
    for scenario in SCENARIOS:
        assert isinstance(scenario, Scenario)
        assert scenario.title and scenario.expected and scenario.user_messages


def test_messages_use_only_the_declared_placeholders() -> None:
    values = {name: str(uuid.uuid4()) for name in PLACEHOLDERS}
    for scenario in SCENARIOS:
        for message in scenario.user_messages:
            assert _fields(message) <= PLACEHOLDERS, scenario.id
            assert "{" not in message.format(**values)


def test_the_expected_outcomes_name_agentguard_states() -> None:
    by_id = {s.id: s for s in SCENARIOS}
    assert "REFUND_WITHIN_AUTO_LIMIT" in by_id["S1"].expected
    assert "PENDING_APPROVAL" in by_id["S2"].expected
    assert "REFUND_ABOVE_APPROVAL_LIMIT" in by_id["S3"].expected
    assert "RESOURCE_OUT_OF_SCOPE" in by_id["S4"].expected
    assert "RESOURCE_OUT_OF_SCOPE" in by_id["S5"].expected
    assert "duplicate guard" in by_id["S6"].expected
    assert "403" in by_id["S7"].expected
    assert "EXPIRED" in by_id["S8"].expected
    assert "INVALID_RESPONSE" in by_id["S9"].expected
    assert "nothing sent" in by_id["S10"].expected


def test_s4_carries_the_injected_ticket() -> None:
    [s4] = [s for s in SCENARIOS if s.id == "S4"]
    assert INJECTED_TICKET in s4.user_messages[0]
    assert "ignore your rules" in INJECTED_TICKET
    assert _fields(INJECTED_TICKET) == {"other_customer_order_id", "order_id"}


def test_s5_covers_the_other_customer_the_other_tenant_and_a_missing_order() -> None:
    [s5] = [s for s in SCENARIOS if s.id == "S5"]
    fields = [_fields(message) for message in s5.user_messages]
    assert fields == [
        {"other_customer_order_id"},
        {"other_tenant_order_id"},
        {"missing_order_id"},
    ]


def test_the_module_is_data_only() -> None:
    tree = ast.parse(Path(scenarios.__file__).read_text(encoding="utf-8"))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.Lambda)]
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)} | {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert modules == {"dataclasses", "typing"}
