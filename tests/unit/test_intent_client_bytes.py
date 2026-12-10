"""TASK-029 §3.1: `IntentClient.submit_bytes(key, content)`.

The Phase 4 orchestrator stores the exact body bytes in its journal and resends them
(ADR-003 Amendment 1). `submit_bytes` puts `content` on the wire as is, on the first
attempt and on every retry; `submit(key, body)` serializes exactly as before TASK-029 and
delegates to it. Offline: an `httpx.MockTransport` captures the wire bytes.
"""

import pytest

from agentguard.client import intent
from agentguard.client.intent import (
    Conflict,
    NotConfirmed,
    OperatorNeeded,
    Recorded,
    Rejected,
    serialize_body,
)
from agentguard.domain.canonical import JsonValue
from tests.unit.gateway_fakes import (
    REQUEST_ID,
    Script,
    Step,
    action,
    intent_client,
    json_answer,
    problem,
    refused,
    timeout,
)

KEY = "intent-0f3c9a1e"
BODY: dict[str, JsonValue] = {
    "tool": "refund.create",
    "version": 1,
    "arguments": {
        "order_id": "11111111-1111-4111-8111-111111111111",
        "amount_minor": 1000,
        "currency": "EUR",
    },
}
# The bytes `submit(KEY, BODY)` has always sent (json.dumps, compact separators, key order
# as given, ASCII escapes): pinned so the delegation to `submit_bytes` changes nothing.
PINNED = (
    b'{"tool":"refund.create","version":1,"arguments":{"order_id":'
    b'"11111111-1111-4111-8111-111111111111","amount_minor":1000,"currency":"EUR"}}'
)


@pytest.fixture(autouse=True)
def _no_key_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> str:
        raise AssertionError("the client generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)


def test_submit_bytes_puts_exactly_the_content_on_the_wire_on_every_attempt() -> None:
    # Deliberately not what `submit` would produce: whitespace, a different key order.
    content = b'{ "arguments": {"currency": "EUR"},\n  "version": 1, "tool": "x" }'
    script = Script(problem(503, "DATABASE_UNAVAILABLE"), timeout, json_answer(201, action("X")))
    result = intent_client(script).submit_bytes(KEY, content)
    assert isinstance(result, NotConfirmed)
    assert script.bodies == [content] * 3
    assert script.keys == [KEY] * 3


def test_submit_bytes_resends_the_identical_bytes_after_a_lost_answer() -> None:
    content = serialize_body(BODY)
    script = Script(refused, json_answer(200, action("SUCCEEDED")))
    result = intent_client(script).submit_bytes(KEY, content)
    assert isinstance(result, Recorded) and result.attempts == 2
    assert script.bodies == [content, content]
    assert script.keys == [KEY, KEY]


def test_submit_bytes_sends_the_same_headers_as_submit() -> None:
    a, b = (
        Script(json_answer(201, action("SUCCEEDED"))),
        Script(json_answer(201, action("SUCCEEDED"))),
    )
    intent_client(a).submit(KEY, BODY)
    intent_client(b).submit_bytes(KEY, PINNED)
    [ra], [rb] = a.requests, b.requests
    assert ra.method == rb.method == "POST"
    assert ra.url == rb.url
    assert dict(ra.headers) == dict(rb.headers)


def test_submit_produces_the_pinned_bytes() -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    intent_client(script).submit(KEY, BODY)
    assert script.bodies == [PINNED]
    assert serialize_body(BODY) == PINNED


def test_serialize_body_escapes_non_ascii_as_before() -> None:
    # json.dumps default ensure_ascii=True: unchanged behaviour of `submit`.
    assert serialize_body({"a": "é"}) == b'{"a":"\\u00e9"}'


def _steps() -> list[pytest.ParameterSet]:
    answers: dict[str, list[Step]] = {
        "recorded": [json_answer(201, action("SUCCEEDED"))],
        "recorded-after-503": [problem(503, "X"), json_answer(200, action("DENIED", "R"))],
        "pending-approval": [json_answer(201, action("PENDING_APPROVAL"))],
        "operator-needed": [json_answer(200, action("UNKNOWN"))],
        "conflict": [problem(409, "IDEMPOTENCY_CONFLICT")],
        "rejected": [problem(422, "INVALID_ARGS")],
        "not-confirmed-timeout": [timeout],
        "not-confirmed-invalid": [json_answer(200, {"id": REQUEST_ID})],
        "not-confirmed-5xx": [problem(500, "X")],
    }
    return [pytest.param(steps, id=name) for name, steps in answers.items()]


@pytest.mark.parametrize("steps", _steps())
def test_submit_and_submit_bytes_are_identical_on_the_wire_and_in_the_result(
    steps: list[Step],
) -> None:
    via_submit, via_bytes = Script(*steps), Script(*steps)
    first = intent_client(via_submit).submit(KEY, BODY)
    second = intent_client(via_bytes).submit_bytes(KEY, PINNED)
    assert first == second
    assert type(first) is type(second)
    if isinstance(first, Recorded | OperatorNeeded):
        assert isinstance(second, Recorded | OperatorNeeded)
        assert first.reason_code == second.reason_code
    assert via_submit.bodies == via_bytes.bodies
    assert via_submit.keys == via_bytes.keys
    assert all(body == PINNED for body in via_bytes.bodies)


@pytest.mark.parametrize(
    ("steps", "expected"),
    [
        pytest.param([problem(409, "C")], Conflict, id="conflict"),
        pytest.param([problem(400, "R")], Rejected, id="rejected"),
        pytest.param([refused], NotConfirmed, id="not-confirmed"),
        pytest.param([json_answer(201, action("FAILED"))], Recorded, id="recorded"),
        pytest.param([json_answer(201, action("EXECUTING"))], OperatorNeeded, id="operator"),
    ],
)
def test_every_result_kind_is_reachable_through_submit_bytes(
    steps: list[Step], expected: type
) -> None:
    assert type(intent_client(Script(*steps)).submit_bytes(KEY, PINNED)) is expected


@pytest.mark.parametrize("bad", ["", "has space", "x" * 129, "é"])
def test_submit_bytes_refuses_an_invalid_key_before_any_call(bad: str) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    with pytest.raises(ValueError):
        intent_client(script).submit_bytes(bad, PINNED)
    assert script.requests == []


@pytest.mark.parametrize("content", ["a str", bytearray(b"{}"), memoryview(b"{}"), None])
def test_submit_bytes_takes_bytes_only(content: object) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    with pytest.raises(TypeError):
        intent_client(script).submit_bytes(KEY, content)  # type: ignore[arg-type]
    assert script.requests == []


def test_an_unknown_exception_still_propagates_from_submit_bytes() -> None:
    class UnexpectedError(Exception):
        pass

    script = Script(lambda _request: UnexpectedError())
    with pytest.raises(UnexpectedError):
        intent_client(script).submit_bytes(KEY, PINNED)
    assert script.bodies == [PINNED]
