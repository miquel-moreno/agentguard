"""TASK-029 §4.6 to §4.7: the orchestrator's loop, sending, outcomes and what the model sees.

- The wire bytes of a refund intent are the journal's `body`, byte for byte, with the
  journal's key; the body has exactly `order_id`, `amount_minor`, `currency` (never
  `reason`).
- One test per row of the ADR-003 D4 outcome table: journal status, finality and the
  fixed sentence the model gets.
- Stop reasons `max_tokens` / `refusal` execute nothing; the model-turn bound ends the
  turn with `turn limit reached`.
- Across a full scenario, no transcript the model saw holds an idempotency key, an intent
  or request id, the agent key or raw response text, and no tool result echoes `reason`;
  no log record holds a key, a body, `reason`, model text or order data.
"""

import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
from agentguard_agent import messages
from agentguard_agent.journal import JournalStatus, is_final
from agentguard_agent.model import ModelTurn, ToolCall
from agentguard_agent.orchestrator import MAX_MODEL_TURNS, MAX_RESUMES, MAX_TOOL_CALLS, Bounds

from agentguard.client import intent
from agentguard.client.intent import IntentResult
from tests.unit.agent.support import (
    REASON,
    final_turn,
    read,
    refund,
    tool_turn,
    wire_body,
    world,
)
from tests.unit.gateway_fakes import (
    API_KEY_MARKER,
    ORDER_ID,
    REQUEST_ID,
    Script,
    Step,
    action,
    json_answer,
    problem,
    refused,
    timeout,
)

RAW_MARKER = "raw-response-marker-91c2"
MODEL_TEXT = "model-text-marker-5d0e"


def _answer(state: str, code: object = "REFUND_WITHIN_AUTO_LIMIT", status: int = 201) -> Any:
    return json_answer(status, action(state, code, note=RAW_MARKER))


# --- bytes ----------------------------------------------------------------------------------


def test_the_wire_bytes_are_the_journal_body_and_key(tmp_path: Path) -> None:
    script = Script(_answer("SUCCEEDED"))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund please")
    [stored] = w.journal.intents()
    [request] = script.requests
    assert request.content == stored.body
    assert request.headers["Idempotency-Key"] == stored.idempotency_key
    assert intent.INTENT_KEY.fullmatch(stored.idempotency_key)
    w.close()


def test_the_body_has_exactly_the_three_arguments_and_never_reason(tmp_path: Path) -> None:
    script = Script(_answer("SUCCEEDED"))
    w = world(tmp_path, script, [tool_turn(refund(amount_minor=4_321)), final_turn()])
    w.orchestrator.handle_user_message("refund please")
    [request] = script.requests
    assert wire_body(request) == {
        "tool": "refund.create",
        "version": 1,
        "arguments": {"order_id": ORDER_ID, "amount_minor": 4_321, "currency": "EUR"},
    }
    assert REASON.encode() not in request.content
    assert b"reason" not in request.content
    assert request.content == intent.serialize_body(wire_body(request))  # type: ignore[arg-type]
    [stored] = w.journal.intents()
    assert stored.reason == REASON
    w.close()


def test_the_key_and_body_are_made_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    keys: list[str] = []
    real = intent.new_intent_key

    def counting() -> str:
        keys.append(real())
        return keys[-1]

    monkeypatch.setattr(intent, "new_intent_key", counting)
    script = Script(refused, refused, _answer("SUCCEEDED", status=200))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund please")
    assert len(keys) == 1
    assert script.keys == keys * 3
    assert len(set(script.bodies)) == 1
    w.close()


# --- the D4 outcome table -------------------------------------------------------------------


class Raising:
    """An intent client whose `submit_bytes` raises `error` (after recording the call)."""

    def __init__(self, error: BaseException) -> None:
        self.error = error
        self.calls: list[tuple[str, bytes]] = []

    def submit_bytes(self, intent_key: str, content: bytes) -> IntentResult:
        self.calls.append((intent_key, content))
        raise self.error


_FINAL = ("SUCCEEDED", "FAILED", "DENIED", "REJECTED", "EXPIRED", "REVOKED")
_ROWS: list[Any] = [
    pytest.param(
        [_answer(state, "SOME_CODE")],
        JournalStatus.RECORDED,
        True,
        f"refund request {state} (SOME_CODE)",
        id=f"recorded-{state}",
    )
    for state in _FINAL
] + [
    pytest.param(
        [_answer("DENIED", "lower-case")],
        JournalStatus.RECORDED,
        True,
        "refund request DENIED (-)",
        id="recorded-invalid-code",
    ),
    pytest.param(
        [_answer("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")],
        JournalStatus.RECORDED,
        False,
        "refund request awaiting human review; do not retry",
        id="pending-approval",
    ),
    *[
        pytest.param(
            [_answer(state, status=200)],
            JournalStatus.OPERATOR_NEEDED,
            False,
            "pending confirmation; do not retry",
            id=f"operator-{state}",
        )
        for state in ("UNKNOWN", "EXECUTING", "AUTHORIZED")
    ],
    pytest.param(
        [timeout],
        JournalStatus.NOT_CONFIRMED,
        False,
        "pending confirmation; do not retry",
        id="not-confirmed-timeout",
    ),
    pytest.param(
        [refused],
        JournalStatus.NOT_CONFIRMED,
        False,
        "pending confirmation; do not retry",
        id="not-confirmed-connection",
    ),
    pytest.param(
        [httpx.Response(200, content=b'{"id": "' + REQUEST_ID.encode() + b'", "state": NaN}')],
        JournalStatus.NOT_CONFIRMED,
        False,
        "pending confirmation; do not retry",
        id="not-confirmed-f01",
    ),
    pytest.param(
        [problem(409, "IDEMPOTENCY_CONFLICT")],
        JournalStatus.CONFLICT,
        True,
        "refund request could not be submitted; an operator will review it",
        id="conflict",
    ),
    pytest.param(
        [problem(422, "INVALID_ARGS")],
        JournalStatus.REJECTED,
        True,
        "refund request rejected (INVALID_ARGS)",
        id="rejected",
    ),
    pytest.param(
        [problem(403, "forbidden: " + RAW_MARKER)],
        JournalStatus.REJECTED,
        True,
        "refund request rejected (-)",
        id="rejected-invalid-code",
    ),
]


@pytest.mark.parametrize(("steps", "status", "final", "sentence"), _ROWS)
def test_each_outcome_row(
    tmp_path: Path, steps: list[Step], status: JournalStatus, final: bool, sentence: str
) -> None:
    script = Script(*steps)
    w = world(tmp_path, script, [tool_turn(refund()), final_turn(MODEL_TEXT)])
    assert w.orchestrator.handle_user_message("refund please") == MODEL_TEXT
    [stored] = w.journal.intents()
    current = w.journal.current(stored.intent_id)
    assert current.status is status
    assert is_final(current.status, current.state) is final
    assert w.journal.is_unresolved(stored.intent_id) is not final
    assert w.tool_results() == [sentence]
    w.close()


def test_the_journal_keeps_state_code_and_cause(tmp_path: Path) -> None:
    script = Script(_answer("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    [stored] = w.journal.intents()
    event = w.journal.current(stored.intent_id)
    assert (event.state, event.reason_code, event.cause) == (
        "PENDING_APPROVAL",
        "REFUND_NEEDS_APPROVAL",
        None,
    )
    w.close()


def test_not_confirmed_keeps_the_clients_cause(tmp_path: Path) -> None:
    w = world(tmp_path, Script(timeout), [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    [stored] = w.journal.intents()
    assert w.journal.current(stored.intent_id).cause == "TIMEOUT"
    w.close()


def test_an_exception_is_recorded_with_its_type_name_only(tmp_path: Path) -> None:
    class SurpriseError(Exception):
        pass

    raising = Raising(SurpriseError("secret detail " + RAW_MARKER))
    turns = [tool_turn(refund()), final_turn()]
    w = world(tmp_path, Script(_answer("SUCCEEDED")), turns, sender=raising)
    w.orchestrator.handle_user_message("x")
    [stored] = w.journal.intents()
    event = w.journal.current(stored.intent_id)
    assert event.status is JournalStatus.EXCEPTION
    assert event.cause == "SurpriseError"
    assert not is_final(event.status, event.state)
    assert w.tool_results() == ["pending confirmation; do not retry"]
    assert raising.calls == [(stored.idempotency_key, stored.body)]
    w.close()


@pytest.mark.parametrize("error", [KeyboardInterrupt(), SystemExit(1)])
def test_keyboard_interrupt_and_system_exit_propagate(tmp_path: Path, error: BaseException) -> None:
    turns = [tool_turn(refund()), final_turn()]
    w = world(tmp_path, Script(_answer("SUCCEEDED")), turns, sender=Raising(error))
    with pytest.raises(type(error)):
        w.orchestrator.handle_user_message("x")
    [stored] = w.journal.intents()
    assert w.journal.current(stored.intent_id).status is JournalStatus.PENDING_SEND
    w.close()


def test_a_journal_failure_propagates_and_nothing_is_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agentguard_agent import journal as journal_module

    script = Script(_answer("SUCCEEDED"))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    monkeypatch.setattr(journal_module, "INSERT_INTENT", "INSERT INTO no_such_table VALUES (1)")
    with pytest.raises(Exception) as caught:
        w.orchestrator.handle_user_message("x")
    assert type(caught.value).__module__ == "sqlite3"
    assert script.requests == []
    monkeypatch.undo()
    assert w.journal.intents() == []
    w.close()


# --- read_order -----------------------------------------------------------------------------


def test_read_order_shows_the_five_fields(tmp_path: Path) -> None:
    result = {
        "id": ORDER_ID,
        "status": "NOT_REFUNDED",
        "currency": "EUR",
        "total_minor": 3_000,
        "refunded_minor": 0,
    }
    script = Script(json_answer(201, action("SUCCEEDED", "READ_SERVED", result=result)))
    w = world(tmp_path, script, [tool_turn(read()), final_turn()])
    w.orchestrator.handle_user_message("what about my order?")
    assert w.tool_results() == [
        f"order {ORDER_ID}: status=NOT_REFUNDED currency=EUR total_minor=3000 refunded_minor=0"
    ]
    assert w.journal.intents() == []  # a read is never an intent
    w.close()


@pytest.mark.parametrize(
    ("step", "sentence"),
    [
        (
            json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None)),
            "read not available: DENIED RESOURCE_OUT_OF_SCOPE",
        ),
        (
            json_answer(201, action("DENIED", "bad code", result=None)),
            "read not available: DENIED -",
        ),
        (refused, "read not available: - -"),
        (problem(503, "DATABASE_UNAVAILABLE"), "read not available: - -"),
    ],
)
def test_read_order_unavailable(tmp_path: Path, step: Step, sentence: str) -> None:
    script = Script(step)
    w = world(tmp_path, script, [tool_turn(read()), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert w.tool_results() == [sentence]
    assert len(script.requests) == 1
    w.close()


def test_every_read_uses_a_new_key(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None)))
    w = world(tmp_path, script, [tool_turn(read()), tool_turn(read()), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(script.keys) == 2 and len(set(script.keys)) == 2
    w.close()


# --- stop reasons and bounds ----------------------------------------------------------------


@pytest.mark.parametrize("stop", ["max_tokens", "refusal", "pause_turn", "unexpected"])
def test_a_turn_that_did_not_end_cleanly_executes_nothing(tmp_path: Path, stop: str) -> None:
    script = Script(_answer("SUCCEEDED"))
    turn = ModelTurn(text=MODEL_TEXT, tool_calls=(refund(),), stop=stop)  # type: ignore[arg-type]
    w = world(tmp_path, script, [turn])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    assert messages.COULD_NOT_COMPLETE == "the assistant could not complete this request"
    assert script.requests == [] and w.journal.intents() == []
    w.close()


def test_tool_use_without_a_call_executes_nothing(tmp_path: Path) -> None:
    w = world(tmp_path, Script(_answer("SUCCEEDED")), [tool_turn()])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    w.close()


def test_end_turn_returns_the_text_and_never_runs_its_tool_calls(tmp_path: Path) -> None:
    script = Script(_answer("SUCCEEDED"))
    turn = ModelTurn(text=MODEL_TEXT, tool_calls=(refund(),), stop="end_turn")
    w = world(tmp_path, script, [turn])
    assert w.orchestrator.handle_user_message("x") == MODEL_TEXT
    assert script.requests == [] and w.journal.intents() == []
    w.close()


def test_the_model_turn_bound(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None)))
    turns = [tool_turn(read()) for _ in range(MAX_MODEL_TURNS + 1)]
    w = world(tmp_path, script, turns)
    assert w.orchestrator.handle_user_message("x") == "turn limit reached"
    assert len(w.model.transcripts) == MAX_MODEL_TURNS == 8
    assert w.model.remaining == 1  # the ninth turn is never asked for
    assert len(script.requests) == 8
    w.close()


def test_the_bound_is_per_user_message(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None)))
    turns = [tool_turn(read()) for _ in range(7)] + [final_turn("one")]
    turns += [tool_turn(read()) for _ in range(7)] + [final_turn("two")]
    w = world(tmp_path, script, turns)
    assert w.orchestrator.handle_user_message("a") == "one"
    assert w.orchestrator.handle_user_message("b") == "two"
    w.close()


def test_the_bound_constants() -> None:
    assert (MAX_TOOL_CALLS, MAX_MODEL_TURNS, MAX_RESUMES) == (1, 8, 20)
    assert Bounds() == Bounds(max_tool_calls=1, max_model_turns=8, max_resumes=20)


@pytest.mark.parametrize(
    "values",
    [
        {"max_tool_calls": 2},
        {"max_tool_calls": 0},
        {"max_model_turns": 9},
        {"max_model_turns": 0},
        {"max_resumes": 21},
        {"max_resumes": 0},
    ],
)
def test_bounds_can_only_tighten(values: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        Bounds(**values)


def test_a_non_string_user_message_is_refused(tmp_path: Path) -> None:
    w = world(tmp_path, Script(_answer("SUCCEEDED")), [final_turn()])
    with pytest.raises(TypeError):
        w.orchestrator.handle_user_message(b"bytes")  # type: ignore[arg-type]
    w.close()


def test_a_non_string_model_text_is_not_returned(tmp_path: Path) -> None:
    turn = ModelTurn(text=None, tool_calls=(), stop="end_turn")  # type: ignore[arg-type]
    w = world(tmp_path, Script(_answer("SUCCEEDED")), [turn])
    assert w.orchestrator.handle_user_message("x") == messages.COULD_NOT_COMPLETE
    w.close()


# --- what the model saw, and the logs -------------------------------------------------------


def _full_scenario(tmp_path: Path) -> tuple[Any, Script]:
    class BoomError(Exception):
        pass

    def boom(_request: httpx.Request) -> Exception:
        return BoomError(RAW_MARKER)

    result = {
        "id": ORDER_ID,
        "status": "PARTIALLY_REFUNDED",
        "currency": "EUR",
        "total_minor": 12_000,
        "refunded_minor": 500,
    }
    script = Script(
        json_answer(201, action("SUCCEEDED", "READ_SERVED", result=result, note=RAW_MARKER)),
        _answer("SUCCEEDED"),
        _answer("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"),
        refused,
        refused,
        refused,
        problem(409, "IDEMPOTENCY_CONFLICT"),
        problem(422, "INVALID_ARGS"),
        boom,
        _answer("UNKNOWN", "EXECUTOR_UNREACHABLE", status=200),
        json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None, note=RAW_MARKER)),
    )
    turns = [
        tool_turn(read(), text=MODEL_TEXT),
        tool_turn(refund(amount_minor=500)),
        tool_turn(refund(amount_minor=6_000)),
        tool_turn(refund(amount_minor=700)),
        tool_turn(refund(amount_minor=701)),
        tool_turn(refund(amount_minor=702)),
        tool_turn(refund(amount_minor=703)),
        final_turn(MODEL_TEXT),
        tool_turn(refund(amount_minor=704)),
        tool_turn(refund(amount_minor=700)),  # duplicate of the unconfirmed one
        tool_turn(ToolCall("approve", {"approval_id": "33333333-3333-4333-8333-333333333333"})),
        tool_turn(read("22222222-2222-4222-8222-222222222222")),
        final_turn(MODEL_TEXT),
    ]
    w = world(tmp_path, script, turns)
    w.orchestrator.handle_user_message("first " + MODEL_TEXT)
    w.orchestrator.handle_user_message("second")
    return w, script


def test_the_model_never_sees_keys_ids_the_agent_key_or_raw_responses(tmp_path: Path) -> None:
    w, script = _full_scenario(tmp_path)
    secrets = [API_KEY_MARKER, REQUEST_ID, RAW_MARKER, "Bearer", "Idempotency"]
    for stored in w.journal.intents():
        secrets += [stored.idempotency_key, stored.intent_id, stored.body.decode()]
    for key in script.keys:
        secrets.append(key)
    assert len(w.model.transcripts) == 13
    for seen in w.model.transcripts:
        text = repr(seen)
        for secret in secrets:
            assert secret not in text
    for tools in w.model.tool_lists:
        assert all(secret not in repr(tools) for secret in secrets)
    results = w.tool_results()
    assert all(REASON not in r for r in results)
    assert all(r in _ALLOWED_SENTENCES or r.startswith("order ") for r in results), results
    w.close()


_ALLOWED_SENTENCES = {
    "refund request SUCCEEDED (REFUND_WITHIN_AUTO_LIMIT)",
    "refund request awaiting human review; do not retry",
    "pending confirmation; do not retry",
    "refund request could not be submitted; an operator will review it",
    "refund request rejected (INVALID_ARGS)",
    "a request for this order and amount is pending confirmation; do not retry",
    "tool call rejected (UNKNOWN_TOOL)",
    "read not available: DENIED RESOURCE_OUT_OF_SCOPE",
}


def test_the_full_scenario_journal(tmp_path: Path) -> None:
    w, script = _full_scenario(tmp_path)
    statuses = [w.journal.current(i.intent_id).status for i in w.journal.intents()]
    assert statuses == [
        JournalStatus.RECORDED,
        JournalStatus.RECORDED,
        JournalStatus.NOT_CONFIRMED,
        JournalStatus.CONFLICT,
        JournalStatus.REJECTED,
        JournalStatus.EXCEPTION,
        JournalStatus.OPERATOR_NEEDED,
    ]
    # 2 reads + 1 + 1 + 3 (unconfirmed) + 1 + 1 + 1 + 1; the duplicate sent nothing.
    assert len(script.requests) == 11
    w.close()


def test_no_log_record_holds_a_key_body_reason_model_text_or_order_data(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    w, script = _full_scenario(tmp_path)
    assert caplog.records, "the orchestrator logs its fixed events"
    forbidden = [API_KEY_MARKER, REASON, MODEL_TEXT, RAW_MARKER, ORDER_ID, REQUEST_ID, "EUR"]
    for stored in w.journal.intents():
        forbidden += [stored.idempotency_key, stored.intent_id, stored.body.decode()]
    forbidden += script.keys
    for record in caplog.records:
        if not record.name.startswith("agentguard_agent"):
            continue
        rendered = record.getMessage() + repr(record.args)
        assert record.exc_info is None and record.stack_info is None
        for value in forbidden:
            assert value not in rendered, (record.getMessage(), value)
    w.close()


def test_the_sentences_are_the_adr_wording() -> None:
    assert messages.TURN_LIMIT == "turn limit reached"
    assert messages.PENDING_CONFIRMATION == "pending confirmation; do not retry"
    assert messages.AWAITING_REVIEW == "refund request awaiting human review; do not retry"
    assert messages.CONFLICT == "refund request could not be submitted; an operator will review it"
    assert messages.DUPLICATE_PENDING == (
        "a request for this order and amount is pending confirmation; do not retry"
    )
    assert messages.recorded("SUCCEEDED", None) == "refund request SUCCEEDED (-)"
    assert messages.rejected(None) == "refund request rejected (-)"
    assert messages.tool_rejected("UNKNOWN_TOOL") == "tool call rejected (UNKNOWN_TOOL)"
    assert messages.read_unavailable(None, "X") == "read not available: - X"


def test_messages_never_format_unvalidated_text() -> None:
    assert messages.recorded("SUCCEEDED", "bad code") == "refund request SUCCEEDED (-)"
    assert messages.recorded("not a state", "OK") == "refund request - (OK)"
    assert messages.rejected("x y") == "refund request rejected (-)"
    assert messages.read_unavailable("a b", "c") == "read not available: - -"
    assert json.dumps(messages.tool_rejected("INVALID_ARGUMENTS"))
