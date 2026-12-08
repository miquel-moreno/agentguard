"""The hand-written end-to-end scenarios are well-formed and cover the TASK-013 list.

DB-free: validates tests/integration/scenarios/e2e.json with tests/scenario_schema.py
(the integration runner validates it again before running). Coverage is checked
structurally, never by running the scenarios.
"""

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from tests.scenario_schema import (
    MIN_SCENARIOS,
    ScenarioSchemaError,
    placeholders_in,
    validate_scenarios,
)

FILE = Path(__file__).resolve().parents[1] / "integration/scenarios/e2e.json"


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(FILE.read_text(encoding="utf-8"))
    return loaded


@pytest.fixture(scope="module")
def scenarios(document: dict[str, Any]) -> list[dict[str, Any]]:
    return validate_scenarios(document)


def _steps(scenarios: list[dict[str, Any]], do: str) -> list[dict[str, Any]]:
    return [step for s in scenarios for step in s["steps"] if step["do"] == do]


def _arguments(step: dict[str, Any]) -> dict[str, Any]:
    body = step.get("body", {})
    arguments: dict[str, Any] = body.get("arguments", {})
    return arguments


def test_the_file_validates_with_unique_ids_and_enough_scenarios(
    scenarios: list[dict[str, Any]],
) -> None:
    ids = [s["id"] for s in scenarios]
    assert len(ids) == len(set(ids)) >= MIN_SCENARIOS


def test_every_http_step_states_its_status_and_every_scenario_its_outcome(
    scenarios: list[dict[str, Any]],
) -> None:
    for scenario in scenarios:
        assert set(scenario["expect"]) == {"states", "refunded_minor", "events"}
        for step in scenario["steps"]:
            if step["do"] in {"request", "get", "approve", "reject", "list_approvals"}:
                assert isinstance(step["status"], int), scenario["id"]


def test_required_amounts_are_covered(scenarios: list[dict[str, Any]]) -> None:
    amounts = {_arguments(step).get("amount_minor") for step in _steps(scenarios, "request")}
    assert {1, 5000, 5001, 20000, 20001} <= amounts
    assert any(isinstance(a, int) and not isinstance(a, bool) and a < 0 for a in amounts)
    assert True in amounts  # boolean
    assert any(isinstance(a, str) for a in amounts)  # amount_minor as a string
    raws = [step["raw"] for step in _steps(scenarios, "request") if "raw" in step]
    assert any("10.5" in raw for raw in raws)  # float


def test_required_inputs_are_covered(scenarios: list[dict[str, Any]]) -> None:
    requests = _steps(scenarios, "request")
    bodies = [step["body"] for step in requests if "body" in step]
    assert any(_arguments({"body": b}).get("currency") == "USD" for b in bodies)
    assert any(b["tool"] not in {"refund.create", "orders.read"} for b in bodies)
    assert any(b["version"] == 2 for b in bodies)
    assert any(set(b) - {"tool", "version", "arguments"} for b in bodies)  # unknown field
    assert any(
        set(_arguments({"body": b})) - {"order_id", "amount_minor", "currency"} for b in bodies
    )
    used = set().union(*(placeholders_in(step.get("body", step.get("raw"))) for step in requests))
    assert {"$order", "$other_tenant_order", "$out_of_scope_order"} <= used
    codes = {step.get("code") for step in requests}
    assert {"IDEMPOTENCY_CONFLICT", "FLOAT_NOT_ALLOWED", "UNKNOWN_TOOL", "INVALID_ARGS"} <= codes


def test_required_flows_are_covered(scenarios: list[dict[str, Any]]) -> None:
    requests = _steps(scenarios, "request")
    assert any("key" in step and step["status"] == 200 for step in requests)  # replay
    assert _steps(scenarios, "approve") and _steps(scenarios, "reject")
    approvals = _steps(scenarios, "approve")
    assert any(step.get("code") == "APPROVAL_EXPIRED" for step in approvals)  # at T2
    assert any(step.get("before_t4") == "expire_approval" for step in approvals)  # at T4
    reviewers = {step.get("as") for step in approvals}
    assert {"other_tenant_reviewer", "reviewer_without_permission", "agent"} <= reviewers
    assert _steps(scenarios, "revoke_policy") and _steps(scenarios, "revoke_action")
    assert any(step.get("executor") == "timeout" for step in requests)
    assert _steps(scenarios, "reconcile")
    reads = [s for s in requests if s.get("body", {}).get("tool") == "orders.read"]
    assert any(s.get("state") == "SUCCEEDED" and s["status"] == 201 for s in reads)
    assert any(s.get("state") == "DENIED" for s in reads)
    # A replayed read declares `result: null` (H01, TASK-014: a replay returns state only).
    assert any(s["status"] == 200 and "result" in s and s["result"] is None for s in reads)
    assert not any(s["status"] == 200 and s.get("result") for s in reads)
    # Over-balance: some scenario fails a refund for INSUFFICIENT balance.
    assert any("FAILED" in s["expect"]["states"].values() for s in scenarios)


def test_injection_strings_are_rejected_without_echo(scenarios: list[dict[str, Any]]) -> None:
    hostile = [
        step
        for step in _steps(scenarios, "request")
        if step.get("absent") and step["status"] == 422
    ]
    assert len(hostile) >= 3
    for step in hostile:
        text = json.dumps(step.get("body", step.get("raw")))
        assert all(fragment in text for fragment in step["absent"])  # really sent


def test_expected_events_are_hand_written_sequences(scenarios: list[dict[str, Any]]) -> None:
    for scenario in scenarios:
        events = scenario["expect"]["events"]
        created = [s for s in scenario["steps"] if s["do"] == "request" and s["status"] == 201]
        assert events.count("action.requested") == len(created), scenario["id"]


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda d: d["scenarios"].append(copy.deepcopy(d["scenarios"][0])), "duplicate id"),
        (lambda d: d["scenarios"].__delitem__(slice(MIN_SCENARIOS - 1, None)), "at least"),
        (lambda d: d["scenarios"][0].pop("description"), "missing"),
        (lambda d: d["scenarios"][0]["steps"][0].pop("status"), "missing"),
        (lambda d: d["scenarios"][0]["steps"][0].update(state="DONE"), "unknown state"),
        (lambda d: d["scenarios"][0]["expect"]["events"].append("action.made_up"), "catalogued"),
        (lambda d: d["scenarios"][0]["expect"]["states"].update(zz="DENIED"), "defined refs"),
        (
            lambda d: d["scenarios"][0]["steps"].append(
                {"do": "get", "ref": "nope", "status": 200}
            ),
            "not defined",
        ),
        (lambda d: d["scenarios"][0]["setup"].update(prior_refunds=[6000]), "prior_refunds"),
        (lambda d: d["scenarios"][0].update(description="two\nlines"), "one non-empty line"),
        (lambda d: d["scenarios"][0]["steps"][0].update(surprise=1), "unknown"),
    ],
)
def test_the_validator_rejects_malformed_files(
    document: dict[str, Any], mutate: Any, message: str
) -> None:
    broken = copy.deepcopy(document)
    mutate(broken)
    with pytest.raises(ScenarioSchemaError, match=message):
        validate_scenarios(broken)
