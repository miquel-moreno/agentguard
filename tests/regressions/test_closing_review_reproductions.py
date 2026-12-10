"""Regression proof for the Phase 3R closing review (2026-12-10, snapshot `b3aa879`,
finding F01; `docs/audits/2026-12-10_phase3r_closing_review_result.md` §5 F01): the
intent client must never confirm an ambiguous or undecodable 2xx (TASK-027).

The reviewer's three reproductions, each with `max_attempts=3` and no sleep:

- (a) a non-standard constant: `{"id": <uuid>, "state": "SUCCEEDED", "x": NaN}`;
- (b) a duplicate key: `{"id": <uuid>, "state": "FAILED", "state": "SUCCEEDED"}`;
- (c) `Content-Encoding: gzip` with a body that is not gzip (`httpx.DecodingError`).

On `b3aa879` (a) and (b) become `Recorded(state="SUCCEEDED")` after one call and (c)
raises `httpx.DecodingError` out of `submit`. Each must be `NotConfirmed` with cause
`INVALID_RESPONSE`, every attempt carrying the same `Idempotency-Key` and the same body
bytes; and a malformed first answer followed by a valid replay is the valid result.

Every test fails on `b3aa879` **by assertion** and passes on the remediation. They use
only names of `agentguard.client.intent` that exist, with the same signatures, in both
commits (checked with `git show b3aa879:src/agentguard/client/intent.py`):
`IntentClient` (base_url, api_key, transport, max_attempts, backoff_seconds, sleep),
`NotConfirmed` (attempts, cause) and `Recorded` (request_id, state, attempts). No
exception may escape a test: each call to `submit` is wrapped, and the test asserts on
the type of what came back.

    bash scripts/regression-proof --old b3aa879 \
        --file tests/regressions/test_closing_review_reproductions.py

No integration marker: unit tests, run in `make verify`. Offline (`httpx.MockTransport`),
no file written, a fake sleep. Synthetic values only.
"""

import uuid

import httpx
import pytest
from pydantic import SecretStr

from agentguard.client.intent import IntentClient, NotConfirmed, Recorded

API_KEY = SecretStr("ag_test_" + "c" * 40)  # synthetic
INTENT_KEY = "intent-closing-review-f01"
REQUEST_ID = "00000000-0000-4000-8000-0000000027f1"
BODY = {
    "tool": "refund.create",
    "version": 1,
    "arguments": {
        "order_id": "11111111-1111-4111-8111-111111111111",
        "amount_minor": 1000,
        "currency": "EUR",
    },
}
MAX_ATTEMPTS = 3

# (content, headers) of the reviewer's three 2xx answers, verbatim in shape.
NAN_CONSTANT = (
    b'{"id":"' + REQUEST_ID.encode() + b'","state":"SUCCEEDED","x":NaN}',
    {"Content-Type": "application/json"},
)
DUPLICATE_STATE = (
    b'{"id":"' + REQUEST_ID.encode() + b'","state":"FAILED","state":"SUCCEEDED"}',
    {"Content-Type": "application/json"},
)
INVALID_GZIP = (
    b"not gzip",
    {"Content-Type": "application/json", "Content-Encoding": "gzip"},
)
VALID = (
    b'{"id":"' + REQUEST_ID.encode() + b'","state":"SUCCEEDED"}',
    {"Content-Type": "application/json"},
)

CASES = [
    pytest.param(NAN_CONSTANT, id="a-nan-constant"),
    pytest.param(DUPLICATE_STATE, id="b-duplicate-key"),
    pytest.param(INVALID_GZIP, id="c-invalid-gzip"),
]


class _Gateway:
    """A fake gateway answering 200 with the scripted (content, headers) answers (the
    last one repeats); records every request."""

    def __init__(self, *answers: tuple[bytes, dict[str, str]]) -> None:
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        content, headers = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        return httpx.Response(200, content=content, headers=headers)

    @property
    def keys(self) -> list[str]:
        return [r.headers["Idempotency-Key"] for r in self.requests]

    @property
    def bodies(self) -> set[bytes]:
        return {r.content for r in self.requests}


def _submit(gateway: _Gateway) -> object:
    """`submit` once; whatever it returns or raises (an escaped exception is a result too,
    and never a `NotConfirmed`)."""
    sleeps: list[float] = []
    client = IntentClient(
        "http://gateway.invalid",
        API_KEY,
        transport=httpx.MockTransport(gateway),
        max_attempts=MAX_ATTEMPTS,
        backoff_seconds=0.0,
        sleep=sleeps.append,
    )
    try:
        return client.submit(INTENT_KEY, BODY)
    except Exception as escaped:  # the reproduction: nothing may escape
        return escaped
    finally:
        client.close()


@pytest.mark.parametrize("answer", CASES)
def test_f01_an_ambiguous_or_undecodable_2xx_is_never_confirmed(
    answer: tuple[bytes, dict[str, str]],
) -> None:
    gateway = _Gateway(answer)

    result = _submit(gateway)

    assert isinstance(result, NotConfirmed), type(result).__name__
    assert (result.attempts, result.cause) == (MAX_ATTEMPTS, "INVALID_RESPONSE")
    assert gateway.keys == [INTENT_KEY] * MAX_ATTEMPTS
    assert len(gateway.bodies) == 1


@pytest.mark.parametrize("answer", CASES)
def test_f01_a_malformed_first_answer_then_a_valid_replay_is_the_valid_result(
    answer: tuple[bytes, dict[str, str]],
) -> None:
    gateway = _Gateway(answer, VALID)

    result = _submit(gateway)

    assert isinstance(result, Recorded), type(result).__name__
    assert (result.request_id, result.state, result.attempts) == (
        uuid.UUID(REQUEST_ID),
        "SUCCEEDED",
        2,
    )
    assert gateway.keys == [INTENT_KEY] * 2
    assert len(gateway.bodies) == 1
