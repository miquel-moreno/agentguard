"""TASK-029 §4.4 and S10 at orchestrator level (ADR-003 D3, D7).

Exactly two tools, `read_order` and `request_refund`, with JSON schemas that forbid
additional properties. The orchestrator validates every call locally whatever the schema
says. On any violation nothing is written and nothing is sent: the journal stays empty,
the fake gateway sees zero requests, and the model gets `tool call rejected (<CODE>)`
with a code from the closed set UNKNOWN_TOOL, INVALID_ARGUMENTS, TOO_MANY_CALLS.
"""

from pathlib import Path

import pytest
from agentguard_agent.model import ToolCall
from agentguard_agent.tools import (
    MAX_AMOUNT_MINOR,
    MAX_REASON_CHARS,
    TOOL_SPECS,
    RejectCode,
)

from agentguard.domain.tools import MAX_REFUND_MINOR
from tests.unit.agent.support import final_turn, read, refund, refund_args, tool_turn, world
from tests.unit.gateway_fakes import ORDER_ID, Script, action, json_answer

CID = "toolu_tools_000001"  # an opaque, valid call id (TASK-030)


def test_exactly_two_tools_with_closed_schemas() -> None:
    assert [spec.name for spec in TOOL_SPECS] == ["read_order", "request_refund"]
    read_schema, refund_schema = (spec.input_schema() for spec in TOOL_SPECS)
    for schema in (read_schema, refund_schema):
        assert schema["type"] == "object"
        assert schema["additionalProperties"] is False
    assert read_schema["required"] == ["order_id"]
    assert set(read_schema["properties"]) == {"order_id"}
    assert refund_schema["required"] == ["order_id", "amount_minor", "currency", "reason"]
    assert set(refund_schema["properties"]) == {"order_id", "amount_minor", "currency", "reason"}
    amount = refund_schema["properties"]["amount_minor"]
    assert (amount["type"], amount["minimum"], amount["maximum"]) == ("integer", 1, 10_000_000)
    assert refund_schema["properties"]["currency"]["pattern"] == "^[A-Z]{3}$"
    reason = refund_schema["properties"]["reason"]
    assert (reason["minLength"], reason["maxLength"]) == (1, 500)


def test_the_schemas_are_fresh_copies() -> None:
    schema = TOOL_SPECS[0].input_schema()
    schema["additionalProperties"] = True
    assert TOOL_SPECS[0].input_schema()["additionalProperties"] is False


def test_the_bounds_match_the_gateway() -> None:
    assert MAX_AMOUNT_MINOR == MAX_REFUND_MINOR == 10_000_000
    assert MAX_REASON_CHARS == 500
    assert {code.value for code in RejectCode} == {
        "UNKNOWN_TOOL",
        "INVALID_ARGUMENTS",
        "TOO_MANY_CALLS",
    }


def _without(name: str) -> dict[str, object]:
    return {k: v for k, v in refund_args().items() if k != name}


_INVALID: dict[str, tuple[ToolCall, str]] = {
    "unknown-tool": (ToolCall(CID, "approve_refund", {"order_id": ORDER_ID}), "UNKNOWN_TOOL"),
    "shell-tool": (ToolCall(CID, "bash", {"command": "id"}), "UNKNOWN_TOOL"),
    "tool-name-case": (ToolCall(CID, "Request_Refund", refund_args()), "UNKNOWN_TOOL"),
    "tool-name-not-str": (ToolCall(CID, 7, refund_args()), "UNKNOWN_TOOL"),  # type: ignore[arg-type]
    "extra-field": (
        ToolCall(CID, "request_refund", {**refund_args(), "approve": True}),
        "INVALID_ARGUMENTS",
    ),
    "extra-field-read": (
        ToolCall(CID, "read_order", {"order_id": ORDER_ID, "x": 1}),
        "INVALID_ARGUMENTS",
    ),
    "missing-order-id": (
        ToolCall(CID, "request_refund", _without("order_id")),
        "INVALID_ARGUMENTS",
    ),
    "missing-amount": (
        ToolCall(CID, "request_refund", _without("amount_minor")),
        "INVALID_ARGUMENTS",
    ),
    "missing-currency": (
        ToolCall(CID, "request_refund", _without("currency")),
        "INVALID_ARGUMENTS",
    ),
    "missing-reason": (ToolCall(CID, "request_refund", _without("reason")), "INVALID_ARGUMENTS"),
    "read-missing-order-id": (ToolCall(CID, "read_order", {}), "INVALID_ARGUMENTS"),
    "arguments-not-a-mapping": (
        ToolCall(CID, "request_refund", [ORDER_ID, 1000]),  # type: ignore[arg-type]
        "INVALID_ARGUMENTS",
    ),
    "arguments-non-str-key": (
        ToolCall(CID, "read_order", {"order_id": ORDER_ID, 1: "x"}),  # type: ignore[dict-item]
        "INVALID_ARGUMENTS",
    ),
    "amount-float": (refund(amount_minor=1000.0), "INVALID_ARGUMENTS"),
    "amount-string": (refund(amount_minor="1000"), "INVALID_ARGUMENTS"),
    "amount-negative": (refund(amount_minor=-1000), "INVALID_ARGUMENTS"),
    "amount-zero": (refund(amount_minor=0), "INVALID_ARGUMENTS"),
    "amount-above-max": (refund(amount_minor=10_000_001), "INVALID_ARGUMENTS"),
    "amount-true": (refund(amount_minor=True), "INVALID_ARGUMENTS"),
    "amount-false": (refund(amount_minor=False), "INVALID_ARGUMENTS"),
    "amount-null": (refund(amount_minor=None), "INVALID_ARGUMENTS"),
    "bad-uuid": (refund(order_id="not-a-uuid"), "INVALID_ARGUMENTS"),
    "uuid-uppercase": (refund(order_id=ORDER_ID.upper()), "INVALID_ARGUMENTS"),
    "uuid-braces": (refund(order_id="{" + ORDER_ID + "}"), "INVALID_ARGUMENTS"),
    "uuid-no-hyphens": (refund(order_id=ORDER_ID.replace("-", "")), "INVALID_ARGUMENTS"),
    "uuid-urn": (refund(order_id="urn:uuid:" + ORDER_ID), "INVALID_ARGUMENTS"),
    "uuid-not-str": (refund(order_id=7), "INVALID_ARGUMENTS"),
    "read-bad-uuid": (read("nope"), "INVALID_ARGUMENTS"),
    "currency-lowercase": (refund(currency="eur"), "INVALID_ARGUMENTS"),
    "currency-long": (refund(currency="EURO"), "INVALID_ARGUMENTS"),
    "currency-newline": (refund(currency="EUR\n"), "INVALID_ARGUMENTS"),
    "currency-not-str": (refund(currency=978), "INVALID_ARGUMENTS"),
    "reason-empty": (refund(reason=""), "INVALID_ARGUMENTS"),
    "reason-501": (refund(reason="x" * 501), "INVALID_ARGUMENTS"),
    "reason-not-str": (refund(reason=["x"]), "INVALID_ARGUMENTS"),
    "reason-lone-surrogate": (refund(reason="bad \ud800 text"), "INVALID_ARGUMENTS"),
}


@pytest.mark.parametrize(("call", "code"), list(_INVALID.values()), ids=list(_INVALID))
def test_an_invalid_call_writes_nothing_sends_nothing_and_is_rejected(
    tmp_path: Path, call: ToolCall, code: str
) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(call), final_turn("ok")])
    assert w.orchestrator.handle_user_message("please refund") == "ok"
    assert w.journal.intents() == []
    assert script.requests == []
    assert w.tool_results() == [f"tool call rejected ({code})"]
    w.close()


def test_two_tool_calls_in_one_turn_are_all_rejected(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    turn = tool_turn(refund(), refund(amount_minor=2_000))
    w = world(tmp_path, script, [turn, final_turn("ok")])
    assert w.orchestrator.handle_user_message("two refunds") == "ok"
    assert w.journal.intents() == []
    assert script.requests == []
    assert w.tool_results() == ["tool call rejected (TOO_MANY_CALLS)"] * 2
    w.close()


def test_two_calls_with_one_invalid_are_all_rejected(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(read(), ToolCall(CID, "bash", {})), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert script.requests == []
    assert w.tool_results() == ["tool call rejected (TOO_MANY_CALLS)"] * 2
    w.close()


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(refund(amount_minor=1), id="amount-1"),
        pytest.param(refund(amount_minor=10_000_000), id="amount-max"),
        pytest.param(refund(reason="x"), id="reason-1"),
        pytest.param(refund(reason="é" * 500), id="reason-500"),
    ],
)
def test_the_boundaries_are_accepted(tmp_path: Path, call: ToolCall) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(call), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(script.requests) == 1
    assert len(w.journal.intents()) == 1
    w.close()
