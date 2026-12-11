"""TASK-030 §3.1 and the orchestrator side of §3.2: call ids, the `other` stop reason and
`ModelUnavailableError`.

- `ToolCall` and `ToolResult` carry an opaque `call_id`; a result is paired with its
  call by id, never by position. The orchestrator copies the id unchanged and never shows
  it in a sentence or a log record.
- `call_id` is untrusted: a non-`str` id, one that does not match
  `^[A-Za-z0-9_-]{1,128}$`, or two calls of one turn sharing an id end the turn with
  `the assistant could not complete this request`; nothing runs and the turn is not kept.
- A turn whose stop is `other` executes nothing.
- `ModelUnavailableError` (fixed message, a code from a closed set) out of `next_turn`:
  a fixed log line with the code, the answer `the assistant is unavailable right now`,
  nothing executed, the failed call adds nothing to the transcript. Any other exception
  from the model propagates.
"""

import logging
import typing
from collections.abc import Sequence
from pathlib import Path

import pytest
from agentguard_agent import messages
from agentguard_agent.fake_model import ScriptedModel
from agentguard_agent.model import (
    ModelTurn,
    ModelUnavailableCode,
    ModelUnavailableError,
    StopReason,
    ToolCall,
    ToolResult,
    ToolSpec,
    TranscriptEntry,
    UserText,
)
from agentguard_agent.orchestrator import Orchestrator

from tests.unit.agent.support import (
    final_turn,
    open_journal,
    read,
    refund,
    refund_args,
    tool_turn,
    world,
)
from tests.unit.gateway_fakes import Script, action, json_answer, refused

DENIED_READ = json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None))
SUCCEEDED = json_answer(201, action("SUCCEEDED", "REFUND_WITHIN_AUTO_LIMIT"))


# --- call ids -------------------------------------------------------------------------------


def test_the_result_carries_the_calls_id_unchanged(tmp_path: Path) -> None:
    w = world(
        tmp_path, Script(DENIED_READ), [tool_turn(read(call_id="toolu_A1-b_2")), final_turn()]
    )
    w.orchestrator.handle_user_message("x")
    last = w.model.transcripts[-1]
    assert isinstance(last[-1], ToolResult)
    assert last[-1].call_id == "toolu_A1-b_2"
    assert last[-1].content == "read not available: DENIED RESOURCE_OUT_OF_SCOPE"
    w.close()


def test_too_many_calls_pairs_each_result_with_its_own_id(tmp_path: Path) -> None:
    turn = tool_turn(read(call_id="first"), refund(call_id="second"))
    w = world(tmp_path, Script(SUCCEEDED), [turn, final_turn()])
    w.orchestrator.handle_user_message("x")
    results = [e for e in w.model.transcripts[-1] if isinstance(e, ToolResult)]
    assert [(r.call_id, r.content) for r in results] == [
        ("first", "tool call rejected (TOO_MANY_CALLS)"),
        ("second", "tool call rejected (TOO_MANY_CALLS)"),
    ]
    w.close()


@pytest.mark.parametrize(
    "call_id",
    [
        pytest.param(7, id="int"),
        pytest.param(None, id="none"),
        pytest.param(b"toolu_1", id="bytes"),
        pytest.param("", id="empty"),
        pytest.param("x" * 129, id="129-chars"),
        pytest.param("a b", id="space"),
        pytest.param("a/b", id="slash"),
        pytest.param("toolu_1\n", id="newline"),
        pytest.param("toolu_é", id="non-ascii"),
        pytest.param("toolu.1", id="dot"),
    ],
)
def test_an_invalid_call_id_ends_the_turn_and_runs_nothing(tmp_path: Path, call_id: object) -> None:
    script = Script(SUCCEEDED)
    bad = ToolCall(call_id, "request_refund", refund_args())  # type: ignore[arg-type]
    w = world(tmp_path, script, [tool_turn(bad), final_turn("never asked")])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    assert script.requests == [] and w.journal.intents() == []
    assert w.model.remaining == 1  # the turn ended; no second model turn
    w.close()


def test_a_call_that_is_not_a_tool_call_ends_the_turn(tmp_path: Path) -> None:
    script = Script(SUCCEEDED)
    turn = ModelTurn(text="", tool_calls=("not a call",), stop="tool_use")  # type: ignore[arg-type]
    w = world(tmp_path, script, [turn])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    assert script.requests == []
    w.close()


def test_two_calls_sharing_an_id_end_the_turn_and_run_nothing(tmp_path: Path) -> None:
    script = Script(SUCCEEDED)
    turn = tool_turn(refund(call_id="same"), read(call_id="same"))
    w = world(tmp_path, script, [turn, final_turn("never asked")])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    assert script.requests == [] and w.journal.intents() == []
    w.close()


def test_a_turn_ended_for_its_ids_is_not_kept(tmp_path: Path) -> None:
    turns = [tool_turn(refund(call_id="bad id")), final_turn("second answer")]
    w = world(tmp_path, Script(SUCCEEDED), turns)
    w.orchestrator.handle_user_message("first")
    assert w.orchestrator.handle_user_message("second") == "second answer"
    seen = w.model.transcripts[-1]
    assert seen == [UserText("first"), UserText("second")]
    w.close()


@pytest.mark.parametrize(
    "call_id", ["a", "A-Z_09", "x" * 128, "toolu_01AbCdEfGhIjKlMnOpQrStUv"], ids=str
)
def test_the_id_boundaries_are_accepted(tmp_path: Path, call_id: str) -> None:
    script = Script(SUCCEEDED)
    w = world(tmp_path, script, [tool_turn(refund(call_id=call_id)), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(script.requests) == 1
    w.close()


def test_the_id_is_never_in_a_sentence_or_a_log_record(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    marker = "toolu_marker_77c1"
    turns = [
        tool_turn(refund(call_id=marker + "a")),
        tool_turn(read(call_id=marker + "b")),
        tool_turn(read(call_id=marker + "c"), read(call_id=marker + "d")),
        tool_turn(refund(call_id=marker + " bad")),
    ]
    w = world(tmp_path, Script(SUCCEEDED, DENIED_READ), turns)
    w.orchestrator.handle_user_message("x")
    for seen in w.model.transcripts:
        for entry in seen:
            if isinstance(entry, ToolResult):
                assert marker not in entry.content
    for record in caplog.records:
        assert marker not in record.getMessage() + repr(record.args)
    w.close()


# --- stop reasons ---------------------------------------------------------------------------


def test_other_is_a_stop_reason() -> None:
    assert set(typing.get_args(StopReason)) == {
        "end_turn",
        "tool_use",
        "max_tokens",
        "refusal",
        "other",
    }


def test_an_other_stop_executes_nothing(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    script = Script(SUCCEEDED)
    turn = ModelTurn(text="t", tool_calls=(refund(),), stop="other")
    w = world(tmp_path, script, [turn])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    assert script.requests == [] and w.journal.intents() == []
    assert "agent turn not completed stop=other" in caplog.text
    w.close()


# --- ModelUnavailableError ------------------------------------------------------------------


class Flaky:
    """A model that raises `error` on the calls whose number is in `failing` (1-based) and
    otherwise plays `turns`; it records what it saw."""

    def __init__(self, turns: Sequence[ModelTurn], failing: set[int], error: Exception) -> None:
        self._inner = ScriptedModel(turns)
        self._failing = failing
        self._error = error
        self.calls = 0
        self.seen: list[list[TranscriptEntry]] = []

    def next_turn(
        self, transcript: Sequence[TranscriptEntry], tools: Sequence[ToolSpec]
    ) -> ModelTurn:
        self.calls += 1
        self.seen.append(list(transcript))
        if self.calls in self._failing:
            raise self._error
        return self._inner.next_turn(transcript, tools)


def _orchestrator(tmp_path: Path, model: Flaky, script: Script) -> tuple[Orchestrator, object]:
    w = world(tmp_path, script, [])
    orchestrator = Orchestrator(model, w.intents, w.reader, w.journal)
    return orchestrator, w


def test_the_error_has_a_fixed_message_and_a_closed_code() -> None:
    assert {code.value for code in ModelUnavailableCode} == {
        "TIMEOUT",
        "CONNECTION",
        "RATE_LIMITED",
        "SERVER_ERROR",
        "BAD_REQUEST",
        "AUTH",
        "OTHER",
    }
    error = ModelUnavailableError(ModelUnavailableCode.RATE_LIMITED)
    assert str(error) == "model unavailable"
    assert error.args == ("model unavailable",)
    assert error.code is ModelUnavailableCode.RATE_LIMITED
    assert ModelUnavailableError("TIMEOUT").code is ModelUnavailableCode.TIMEOUT
    with pytest.raises(ValueError):
        ModelUnavailableError("whatever the provider said")


def test_unavailable_answers_the_fixed_sentence_and_runs_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    script = Script(SUCCEEDED)
    model = Flaky([], {1}, ModelUnavailableError(ModelUnavailableCode.SERVER_ERROR))
    orchestrator, w = _orchestrator(tmp_path, model, script)
    assert orchestrator.handle_user_message("x") == "the assistant is unavailable right now"
    assert messages.MODEL_UNAVAILABLE == "the assistant is unavailable right now"
    assert script.requests == []
    assert "agent model unavailable code=SERVER_ERROR" in caplog.text
    w.close()  # type: ignore[attr-defined]


def test_the_failed_call_adds_nothing_to_the_transcript(tmp_path: Path) -> None:
    script = Script(SUCCEEDED)
    turns = [tool_turn(refund(call_id="r1")), final_turn("done")]
    # call 1: the refund turn; call 2 fails; call 3 (next message) answers.
    model = Flaky(turns, {2}, ModelUnavailableError(ModelUnavailableCode.TIMEOUT))
    orchestrator, w = _orchestrator(tmp_path, model, script)
    assert orchestrator.handle_user_message("first") == messages.MODEL_UNAVAILABLE
    assert len(script.requests) == 1  # the refund of the first turn ran, once
    assert orchestrator.handle_user_message("second") == "done"
    before_failure, at_retry = model.seen[1], model.seen[2]
    assert at_retry == [*before_failure, UserText("second")]
    w.close()  # type: ignore[attr-defined]


def test_any_other_model_exception_propagates(tmp_path: Path) -> None:
    class ModelBugError(RuntimeError):
        pass

    model = Flaky([], {1}, ModelBugError("boom"))
    orchestrator, w = _orchestrator(tmp_path, model, Script(refused))
    with pytest.raises(ModelBugError):
        orchestrator.handle_user_message("x")
    w.close()  # type: ignore[attr-defined]


def test_unavailable_during_recovery_is_not_involved(tmp_path: Path) -> None:
    """Recovery never calls the model: an unavailable model does not block a resend."""
    script = Script(refused, refused, refused, SUCCEEDED)
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")  # NOT_CONFIRMED after 3 refused attempts
    w.close()
    journal = open_journal(tmp_path)
    model = Flaky([], {1}, ModelUnavailableError(ModelUnavailableCode.CONNECTION))
    w2 = world(tmp_path, script, [], journal=journal)
    orchestrator = Orchestrator(model, w2.intents, w2.reader, journal)
    assert orchestrator.handle_user_message("again") == messages.MODEL_UNAVAILABLE
    [stored] = journal.intents()
    assert not journal.is_unresolved(stored.intent_id)  # recovered before the model failed
    w2.close()


def test_tool_call_is_positional_free() -> None:
    """`call_index` is gone: the dataclasses are keyed by `call_id`."""
    assert [f for f in ToolCall.__dataclass_fields__] == ["call_id", "name", "arguments"]
    assert [f for f in ToolResult.__dataclass_fields__] == ["call_id", "content"]
