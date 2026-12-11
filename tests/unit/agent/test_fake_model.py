"""TASK-029 §4.2 to §4.3: the `ModelClient` turn types and the `ScriptedModel`.

The scripted model returns its turns in order, fails loudly when the script runs out
(it never improvises) and records a deep copy of every transcript and tool list it
receives, so tests can assert exactly what the model saw.
"""

import dataclasses

import pytest
from agentguard_agent.fake_model import ScriptedModel, ScriptExhaustedError
from agentguard_agent.model import ModelClient, ModelTurn, ToolCall, ToolResult, UserText
from agentguard_agent.tools import TOOL_SPECS

from tests.unit.agent.support import final_turn, read, tool_turn


def test_turns_come_back_in_order_then_the_script_fails_loudly() -> None:
    first, second = tool_turn(read()), final_turn("bye")
    model = ScriptedModel([first, second])
    assert model.next_turn([UserText("hi")], TOOL_SPECS) == first
    assert model.next_turn([UserText("hi")], TOOL_SPECS) == second
    assert model.remaining == 0
    with pytest.raises(ScriptExhaustedError):
        model.next_turn([UserText("hi")], TOOL_SPECS)
    assert issubclass(ScriptExhaustedError, AssertionError)  # a test failure, never an answer


def test_it_records_deep_copies_of_what_it_saw() -> None:
    arguments: dict[str, object] = {"order_id": "x"}
    call = ToolCall("toolu_fake_000001", "read_order", arguments)
    transcript: list[object] = [UserText("hi"), tool_turn(call)]
    model = ScriptedModel([final_turn()])
    model.next_turn(transcript, TOOL_SPECS)  # type: ignore[arg-type]
    arguments["order_id"] = "changed"
    transcript.append(ToolResult("toolu_fake_000001", "later"))
    [seen] = model.transcripts
    assert len(seen) == 2
    turn = seen[1]
    assert isinstance(turn, ModelTurn)
    assert turn.tool_calls[0].arguments == {"order_id": "x"}
    assert [spec.name for spec in model.tool_lists[0]] == ["read_order", "request_refund"]


def test_it_implements_the_protocol() -> None:
    model: ModelClient = ScriptedModel([])
    assert model is not None


def test_the_turn_types_are_frozen() -> None:
    turn = final_turn()
    with pytest.raises(dataclasses.FrozenInstanceError):
        turn.text = "other"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        UserText("a").text = "b"  # type: ignore[misc]
