"""TASK-035 (post-release review PR-01, acceptance item 4): the reference client keeps an
earlier ambiguity within one `submit_bytes` call.

If an earlier attempt of the call had an unknown outcome (a timeout, a transport error,
a 5xx, an answer that fails the F01 checks) and a later attempt gets a rejection (a 4xx
other than 409) or a conflict (409), the call returns `NotConfirmed` with cause
`PRIOR_ATTEMPT_UNCERTAIN` and stops: the earlier attempt may have committed, the later
answer is about that later attempt only. `answer_code` (left out of equality) is the
later answer's fixed code: its problem `code` when it is a valid code, else
`HTTP_<status>`. A first-attempt rejection or conflict and every other result are
unchanged; `submit` and the wire bytes are unchanged.
"""

import httpx
import pytest

from agentguard.client.intent import (
    PRIOR_ATTEMPT_UNCERTAIN,
    Conflict,
    NotConfirmed,
    Recorded,
    Rejected,
    rejection_code,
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

KEY = "intent-uncertain-0001"
PINNED = b'{"tool":"refund.create","version":1,"arguments":{"order_id":"o","amount_minor":5}}'

AMBIGUOUS: dict[str, Step] = {
    "timeout": timeout,
    "connection-error": refused,
    "503": problem(503, "DATABASE_UNAVAILABLE"),
    "500": problem(500, "INTERNAL_ERROR"),
    "invalid-2xx": json_answer(200, {"id": REQUEST_ID}),
}
LATER: dict[str, tuple[httpx.Response, str]] = {
    "401": (problem(401, "UNAUTHORIZED"), "UNAUTHORIZED"),
    "401-bare": (httpx.Response(401, content=b'{"status":401}'), "HTTP_401"),
    "403": (problem(403, "FORBIDDEN"), "FORBIDDEN"),
    "409": (problem(409, "IDEMPOTENCY_CONFLICT"), "IDEMPOTENCY_CONFLICT"),
    "409-bare": (httpx.Response(409, content=b"not json"), "HTTP_409"),
    "422": (problem(422, "INVALID_ARGS"), "INVALID_ARGS"),
}


def _pairs() -> list[object]:
    return [
        pytest.param(first, later, code, id=f"{a}-then-{b}")
        for a, first in AMBIGUOUS.items()
        for b, (later, code) in LATER.items()
    ]


@pytest.mark.parametrize(("first", "later", "code"), _pairs())
def test_an_ambiguous_attempt_then_a_rejection_is_not_confirmed(
    first: Step, later: httpx.Response, code: str
) -> None:
    script = Script(first, later, json_answer(200, action("SUCCEEDED")))
    result = intent_client(script, max_attempts=3).submit_bytes(KEY, PINNED)
    assert result == NotConfirmed(attempts=2, cause=PRIOR_ATTEMPT_UNCERTAIN)
    assert isinstance(result, NotConfirmed) and result.answer_code == code
    assert script.keys == [KEY, KEY] and script.bodies == [PINNED, PINNED]  # then it stops


def test_the_ambiguity_is_kept_across_several_retries() -> None:
    script = Script(timeout, problem(503, "X"), problem(401, "UNAUTHORIZED"))
    result = intent_client(script, max_attempts=4).submit_bytes(KEY, PINNED)
    assert result == NotConfirmed(attempts=3, cause=PRIOR_ATTEMPT_UNCERTAIN)
    assert len(script.requests) == 3


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (problem(401, "UNAUTHORIZED"), Rejected(401, "UNAUTHORIZED")),
        (problem(422, "INVALID_ARGS"), Rejected(422, "INVALID_ARGS")),
        (problem(409, "IDEMPOTENCY_CONFLICT"), Conflict("IDEMPOTENCY_CONFLICT")),
    ],
    ids=["401", "422", "409"],
)
def test_a_first_attempt_rejection_is_unchanged(answer: httpx.Response, expected: object) -> None:
    script = Script(answer)
    assert intent_client(script).submit_bytes(KEY, PINNED) == expected
    assert len(script.requests) == 1


@pytest.mark.parametrize("first", list(AMBIGUOUS.values()), ids=list(AMBIGUOUS))
def test_an_ambiguous_attempt_then_a_valid_answer_is_still_recorded(first: Step) -> None:
    script = Script(first, json_answer(200, action("SUCCEEDED")))
    result = intent_client(script).submit_bytes(KEY, PINNED)
    assert isinstance(result, Recorded) and result.state == "SUCCEEDED" and result.attempts == 2


def test_exhausted_attempts_keep_their_own_cause() -> None:
    result = intent_client(Script(timeout)).submit_bytes(KEY, PINNED)
    assert result == NotConfirmed(attempts=3, cause="TIMEOUT")
    assert isinstance(result, NotConfirmed) and result.answer_code is None


def test_submit_and_submit_bytes_agree() -> None:
    body: dict[str, JsonValue] = {
        "tool": "refund.create",
        "version": 1,
        "arguments": {"order_id": "o", "amount_minor": 5},
    }
    via_submit = Script(timeout, problem(401, "UNAUTHORIZED"))
    via_bytes = Script(timeout, problem(401, "UNAUTHORIZED"))
    first = intent_client(via_submit).submit(KEY, body)
    second = intent_client(via_bytes).submit_bytes(KEY, PINNED)
    assert first == second
    assert via_submit.bodies == via_bytes.bodies == [PINNED, PINNED]


def test_equality_ignores_the_answer_code() -> None:
    assert NotConfirmed(2, PRIOR_ATTEMPT_UNCERTAIN, answer_code="A") == NotConfirmed(
        2, PRIOR_ATTEMPT_UNCERTAIN, answer_code="B"
    )


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (401, None, "HTTP_401"),
        (403, "FORBIDDEN", "FORBIDDEN"),
        (422, "lower case", "HTTP_422"),
        (409, "X" * 65, "HTTP_409"),
    ],
)
def test_rejection_code(status: int, code: str | None, expected: str) -> None:
    assert rejection_code(status, code) == expected
