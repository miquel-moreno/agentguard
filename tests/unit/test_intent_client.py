"""TASK-017 U5 (external audit finding M05, gate C4): the reference intent client.

One intent = one idempotency key, generated once by the caller and stored with the
intent. `IntentClient.submit(intent_key, body)`:

- 503 or a timeout (or any transport error): re-send the same body with the **same**
  key, at most `max_attempts` attempts with a fixed backoff; never a new key;
- a response in UNKNOWN, EXECUTING or AUTHORIZED: `OperatorNeeded`, no further call;
- 409: `Conflict`; other 4xx: `Rejected`, no retry;
- attempts exhausted: `NotConfirmed` (the outcome may exist: replay the same key later).

Offline: every test uses an injected httpx transport and a fake sleep.
"""

import json
import uuid
from collections.abc import Callable

import httpx
import pytest
from pydantic import SecretStr

from agentguard.client import intent
from agentguard.client.intent import (
    Conflict,
    IntentClient,
    NotConfirmed,
    OperatorNeeded,
    Recorded,
    Rejected,
    new_intent_key,
)
from agentguard.domain.actions import PUBLIC_STATES, ActionState
from agentguard.domain.canonical import JsonValue

API_KEY = SecretStr("ag_test_" + "k" * 40)
KEY = "intent-0f3c9a1e"
REQUEST_ID = "00000000-0000-4000-8000-0000000000a1"
BODY: dict[str, JsonValue] = {
    "tool": "refund.create",
    "version": 1,
    "arguments": {
        "order_id": "11111111-1111-4111-8111-111111111111",
        "amount_minor": 1000,
        "currency": "EUR",
    },
}
BACKOFF = 0.25


def _action(state: str) -> dict[str, object]:
    return {
        "id": REQUEST_ID,
        "state": state,
        "decision": {
            "effect": "allow",
            "reason_code": "REFUND_WITHIN_AUTO_LIMIT",
            "rule_id": "refund-allow-small",
            "policy_version_id": None,
        },
        "correlation_id": REQUEST_ID,
    }


def _json(status: int, document: object) -> httpx.Response:
    return httpx.Response(status, json=document)


def _problem(status: int, code: str) -> httpx.Response:
    return httpx.Response(
        status,
        headers={"content-type": "application/problem+json"},
        content=json.dumps({"status": status, "code": code}).encode(),
    )


class Script:
    """A fake gateway answering from a list of steps (a response or an exception
    factory); records every request it receives."""

    def __init__(self, *steps: httpx.Response | Callable[[httpx.Request], Exception]) -> None:
        self.steps = list(steps)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        step = self.steps.pop(0) if len(self.steps) > 1 else self.steps[0]
        if isinstance(step, httpx.Response):
            return step
        raise step(request)

    @property
    def keys(self) -> list[str]:
        return [r.headers["Idempotency-Key"] for r in self.requests]

    @property
    def bodies(self) -> list[bytes]:
        return [r.content for r in self.requests]


def _timeout(request: httpx.Request) -> Exception:
    return httpx.ReadTimeout("timed out", request=request)


def _refused(request: httpx.Request) -> Exception:
    return httpx.ConnectError("refused", request=request)


def _client(script: Script, sleeps: list[float], max_attempts: int = 3) -> IntentClient:
    return IntentClient(
        "http://gateway.invalid",
        API_KEY,
        transport=httpx.MockTransport(script),
        max_attempts=max_attempts,
        backoff_seconds=BACKOFF,
        sleep=sleeps.append,
    )


@pytest.fixture(autouse=True)
def _no_key_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    """`submit` must never generate a key: any key generation fails the test."""

    def forbidden() -> str:
        raise AssertionError("submit generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)


# --- U5 -----------------------------------------------------------------------------------------


def test_u5_a_503_then_201_resends_the_identical_key_and_body() -> None:
    script = Script(_problem(503, "DATABASE_UNAVAILABLE"), _json(201, _action("SUCCEEDED")))
    sleeps: list[float] = []

    result = _client(script, sleeps).submit(KEY, BODY)

    assert result == Recorded(
        request_id=uuid.UUID(REQUEST_ID), state="SUCCEEDED", http_status=201, attempts=2
    )
    assert script.keys == [KEY, KEY]
    assert script.bodies[0] == script.bodies[1]
    assert sleeps == [BACKOFF]


def test_u5_timeouts_every_time_are_bounded_then_not_confirmed() -> None:
    script = Script(_timeout)
    sleeps: list[float] = []

    result = _client(script, sleeps, max_attempts=4).submit(KEY, BODY)

    assert result == NotConfirmed(attempts=4, cause="TIMEOUT")
    assert script.keys == [KEY] * 4
    assert sleeps == [BACKOFF] * 3


def test_u5_a_200_in_unknown_needs_an_operator_and_stops() -> None:
    script = Script(_json(200, _action("UNKNOWN")))
    sleeps: list[float] = []

    result = _client(script, sleeps).submit(KEY, BODY)

    assert result == OperatorNeeded(request_id=uuid.UUID(REQUEST_ID), state="UNKNOWN")
    assert len(script.requests) == 1 and sleeps == []


@pytest.mark.parametrize("state", ["UNKNOWN", "EXECUTING", "AUTHORIZED"])
@pytest.mark.parametrize("status", [200, 201])
def test_u5_every_undecided_outcome_needs_an_operator(state: str, status: int) -> None:
    script = Script(_json(status, _action(state)))
    result = _client(script, []).submit(KEY, BODY)
    assert result == OperatorNeeded(request_id=uuid.UUID(REQUEST_ID), state=state)
    assert len(script.requests) == 1


def test_u5_a_503_then_unknown_needs_an_operator_without_a_third_call() -> None:
    script = Script(_problem(503, "DATABASE_UNAVAILABLE"), _json(200, _action("UNKNOWN")))
    result = _client(script, []).submit(KEY, BODY)
    assert isinstance(result, OperatorNeeded)
    assert script.keys == [KEY, KEY]


def test_u5_a_409_is_a_conflict() -> None:
    script = Script(_problem(409, "IDEMPOTENCY_CONFLICT"))
    result = _client(script, []).submit(KEY, BODY)
    assert result == Conflict(code="IDEMPOTENCY_CONFLICT")
    assert len(script.requests) == 1


@pytest.mark.parametrize(
    "script",
    [
        pytest.param(Script(_problem(503, "DATABASE_UNAVAILABLE")), id="503"),
        pytest.param(Script(_timeout), id="timeout"),
        pytest.param(Script(_refused), id="connection-refused"),
        pytest.param(
            Script(_problem(503, "X"), _timeout, _refused, _json(200, _action("SUCCEEDED"))),
            id="mixed",
        ),
    ],
)
def test_u5_a_new_key_is_never_sent(script: Script) -> None:
    _client(script, [], max_attempts=4).submit(KEY, BODY)
    assert script.keys and set(script.keys) == {KEY}


@pytest.mark.parametrize("state", ["SUCCEEDED", "PENDING_APPROVAL", "DENIED", "FAILED", "EXPIRED"])
def test_known_states_are_recorded_without_retry(state: str) -> None:
    script = Script(_json(201, _action(state)))
    result = _client(script, []).submit(KEY, BODY)
    assert result == Recorded(
        request_id=uuid.UUID(REQUEST_ID), state=state, http_status=201, attempts=1
    )
    assert len(script.requests) == 1


def test_a_connection_error_then_a_replay_is_recorded() -> None:
    script = Script(_refused, _json(200, _action("SUCCEEDED")))
    result = _client(script, []).submit(KEY, BODY)
    assert result == Recorded(
        request_id=uuid.UUID(REQUEST_ID), state="SUCCEEDED", http_status=200, attempts=2
    )
    assert script.keys == [KEY, KEY]


def test_repeated_503s_end_not_confirmed() -> None:
    script = Script(_problem(503, "DATABASE_UNAVAILABLE"))
    result = _client(script, [], max_attempts=2).submit(KEY, BODY)
    assert result == NotConfirmed(attempts=2, cause="HTTP_503")
    assert script.keys == [KEY, KEY]


@pytest.mark.parametrize(
    ("status", "code"),
    [(400, "IDEMPOTENCY_KEY_INVALID"), (401, "UNAUTHENTICATED"), (422, "INVALID_ARGS")],
)
def test_other_client_errors_are_rejected_without_retry(status: int, code: str) -> None:
    script = Script(_problem(status, code))
    result = _client(script, []).submit(KEY, BODY)
    assert result == Rejected(http_status=status, code=code)
    assert len(script.requests) == 1


def test_a_malformed_success_body_is_retried_with_the_same_key() -> None:
    script = Script(httpx.Response(201, content=b"not json"), _json(200, _action("SUCCEEDED")))
    result = _client(script, []).submit(KEY, BODY)
    assert isinstance(result, Recorded) and result.attempts == 2
    assert script.keys == [KEY, KEY]


# --- TASK-022 (second external review R02): every 2xx is validated --------------------------


def test_the_answer_states_are_the_apis_public_states() -> None:
    # Taken from the API's enum and state machine, not copied: every state except RECEIVED.
    assert {s.value for s in ActionState} - {"RECEIVED"} == intent.ANSWER_STATES
    assert intent.OPERATOR_STATES <= intent.ANSWER_STATES
    assert {s.value for s in PUBLIC_STATES} == intent.ANSWER_STATES


@pytest.mark.parametrize("state", sorted({s.value for s in ActionState} - {"RECEIVED"}))
def test_every_public_state_is_accepted(state: str) -> None:
    script = Script(_json(201, _action(state)))
    result = _client(script, []).submit(KEY, BODY)
    assert isinstance(result, Recorded | OperatorNeeded)
    assert len(script.requests) == 1


@pytest.mark.parametrize(
    "content",
    [
        b"[" * 100_000 + b"]" * 100_000,  # deeper than the JSON parser recurses
        b"\xff\xfe",  # not UTF-8
        b'"a string"',
        b"null",
        b'{"id": "' + REQUEST_ID.encode() + b'"}',  # no state
        b'{"state": "SUCCEEDED"}',  # no id
        b'{"id": "' + REQUEST_ID.encode() + b'", "state": 7}',
        b'{"id": "' + REQUEST_ID.encode() + b'", "state": "succeeded"}',  # exact names only
    ],
)
def test_any_malformed_2xx_is_retried_with_the_same_key_then_not_confirmed(content: bytes) -> None:
    script = Script(httpx.Response(200, content=content))
    result = _client(script, []).submit(KEY, BODY)
    assert result == NotConfirmed(attempts=3, cause="INVALID_RESPONSE")
    assert script.keys == [KEY] * 3
    assert len(set(script.bodies)) == 1


# --- TASK-027 (closing review F01): strict parsing of 2xx bodies ----------------------------


@pytest.mark.parametrize(
    "content",
    [
        # a duplicate key below the top level: ambiguous, the stdlib keeps the last one
        b'{"id": "' + REQUEST_ID.encode() + b'", "state": "SUCCEEDED",'
        b' "decision": {"effect": "deny", "effect": "allow"}}',
        # non-standard constants anywhere in the body
        b'{"id": "' + REQUEST_ID.encode() + b'", "state": "SUCCEEDED", "x": Infinity}',
        b'{"id": "' + REQUEST_ID.encode() + b'", "state": "SUCCEEDED", "x": [-Infinity]}',
    ],
    ids=["nested-duplicate-key", "infinity", "negative-infinity"],
)
def test_an_ambiguous_2xx_body_is_retried_with_the_same_key_then_not_confirmed(
    content: bytes,
) -> None:
    script = Script(httpx.Response(200, content=content))
    result = _client(script, []).submit(KEY, BODY)
    assert result == NotConfirmed(attempts=3, cause="INVALID_RESPONSE")
    assert script.keys == [KEY] * 3
    assert len(set(script.bodies)) == 1


def test_a_body_that_cannot_be_decoded_is_retried_then_not_confirmed() -> None:
    # A streamed body, as a real transport returns it: httpx decodes it while the client
    # reads the answer (inside `post`), and the bytes are not valid deflate.
    requests: list[httpx.Request] = []

    def gateway(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            201,
            headers={"Content-Encoding": "deflate"},
            stream=httpx.ByteStream(b"\x00not-deflate"),
        )

    client = IntentClient(
        "http://gateway.invalid",
        API_KEY,
        transport=httpx.MockTransport(gateway),
        backoff_seconds=BACKOFF,
        sleep=[].append,
    )
    result = client.submit(KEY, BODY)
    assert result == NotConfirmed(attempts=3, cause="INVALID_RESPONSE")
    assert [r.headers["Idempotency-Key"] for r in requests] == [KEY] * 3
    assert len({r.content for r in requests}) == 1


def test_an_unknown_exception_propagates_and_is_never_an_answer() -> None:
    """Only httpx errors are caught: anything else escapes `submit` (the orchestrator
    recovers with the same persisted key, Phase 4 criterion P4-A2)."""

    class UnexpectedError(Exception):
        pass

    def boom(_request: httpx.Request) -> Exception:
        return UnexpectedError()

    script = Script(boom)
    with pytest.raises(UnexpectedError):
        _client(script, []).submit(KEY, BODY)
    assert script.keys == [KEY]


def test_a_deeply_nested_problem_body_is_still_a_plain_rejection() -> None:
    script = Script(httpx.Response(422, content=b"[" * 100_000 + b"]" * 100_000))
    assert _client(script, []).submit(KEY, BODY) == Rejected(http_status=422, code=None)


def test_the_request_carries_the_key_and_the_api_key_only() -> None:
    script = Script(_json(201, _action("SUCCEEDED")))
    _client(script, []).submit(KEY, BODY)
    [request] = script.requests
    assert request.method == "POST" and request.url.path == "/v1/actions"
    assert request.headers["Idempotency-Key"] == KEY
    assert request.headers["Authorization"] == f"Bearer {API_KEY.get_secret_value()}"
    assert json.loads(request.content) == BODY


@pytest.mark.parametrize("bad", ["", "has space", "x" * 129, "é"])
def test_an_invalid_intent_key_is_refused_before_any_call(bad: str) -> None:
    script = Script(_json(201, _action("SUCCEEDED")))
    with pytest.raises(ValueError):
        _client(script, []).submit(bad, BODY)
    assert script.requests == []


@pytest.mark.parametrize("attempts", [0, -1])
def test_max_attempts_must_be_positive(attempts: int) -> None:
    with pytest.raises(ValueError):
        IntentClient("http://gateway.invalid", API_KEY, max_attempts=attempts)


def test_new_intent_key_is_valid_and_unique(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()  # the real generator (the autouse fixture forbids it inside submit)
    keys = {new_intent_key() for _ in range(50)}
    assert len(keys) == 50
    assert all(intent.INTENT_KEY.fullmatch(k) for k in keys)
