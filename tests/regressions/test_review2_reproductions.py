"""Regression proof for the second external review (2026-12-09, `071c378`, finding R02;
`docs/audits/2026-12-09_phase3r_review_result.md` §3 R02): the intent client must not
turn a malformed 2xx answer into an exception or into a known state (TASK-022).

Every test fails on `071c378` **by assertion** and passes on the remediation. They use
only names of `agentguard.client.intent` that exist, with the same signatures, in both
commits (checked with `git show 071c378:src/agentguard/client/intent.py`):
`IntentClient` (base_url, api_key, transport, max_attempts, backoff_seconds, sleep),
`NotConfirmed` and `Recorded`. No exception may escape a test: each call to `submit` is
wrapped, and the test asserts on the type of what came back. On `071c378` an integer,
list or null `id` raises `AttributeError` out of `submit`, and an unknown or internal
`state` becomes `Recorded(state=...)`; both are assertion failures here.

    bash scripts/regression-proof --old 071c378 \
        --file tests/regressions/test_review2_reproductions.py

No integration marker: unit tests, run in `make verify`. Offline (`httpx.MockTransport`),
no file written, a fake sleep.
"""

import uuid
from collections.abc import Callable

import httpx
from pydantic import SecretStr

from agentguard.client.intent import IntentClient, NotConfirmed, Recorded

API_KEY = SecretStr("ag_test_" + "r" * 40)  # synthetic
INTENT_KEY = "intent-review2-r02"
REQUEST_ID = "00000000-0000-4000-8000-0000000002a1"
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

# 2xx bodies whose `id` cannot be a request id, or that are not an object at all.
MALFORMED_IDS: tuple[object, ...] = (
    {"id": 123, "state": "SUCCEEDED"},
    {"id": [REQUEST_ID], "state": "SUCCEEDED"},
    {"id": None, "state": "SUCCEEDED"},
    {"id": "not-a-request-id", "state": "SUCCEEDED"},
    [{"id": REQUEST_ID, "state": "SUCCEEDED"}],  # a top-level JSON array
)
# 2xx bodies with a well-formed id and a state outside the API's public states.
NON_PUBLIC_STATES: tuple[object, ...] = (
    {"id": REQUEST_ID, "state": "BOGUS"},
    {"id": REQUEST_ID, "state": "RECEIVED"},  # internal: a request is never stored in it
)


class _Gateway:
    """A fake gateway answering 201 with the scripted JSON documents (the last one
    repeats); records every request."""

    def __init__(self, *documents: object) -> None:
        self.documents = list(documents)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        document = self.documents.pop(0) if len(self.documents) > 1 else self.documents[0]
        return httpx.Response(201, json=document)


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


def _kinds(documents: tuple[object, ...], run: Callable[[_Gateway], object]) -> list[str]:
    return [type(run(_Gateway(document))).__name__ for document in documents]


def test_r02_a_2xx_whose_id_or_body_is_malformed_is_not_confirmed() -> None:
    assert _kinds(MALFORMED_IDS, _submit) == ["NotConfirmed"] * len(MALFORMED_IDS)


def test_r02_a_2xx_with_an_unknown_or_internal_state_is_not_confirmed() -> None:
    assert _kinds(NON_PUBLIC_STATES, _submit) == ["NotConfirmed"] * len(NON_PUBLIC_STATES)


def test_r02_a_malformed_2xx_then_a_valid_replay_is_the_valid_result_same_key_and_body() -> None:
    gateway = _Gateway({"id": 123, "state": "SUCCEEDED"}, {"id": REQUEST_ID, "state": "SUCCEEDED"})

    result = _submit(gateway)

    assert isinstance(result, Recorded), type(result).__name__
    assert (result.request_id, result.state, result.attempts) == (
        uuid.UUID(REQUEST_ID),
        "SUCCEEDED",
        2,
    )
    assert [r.headers["Idempotency-Key"] for r in gateway.requests] == [INTENT_KEY] * 2
    assert len({r.content for r in gateway.requests}) == 1


def test_r02_malformed_on_every_attempt_ends_not_confirmed_with_one_key_and_body() -> None:
    gateway = _Gateway({"id": 123, "state": "SUCCEEDED"})

    result = _submit(gateway)

    assert isinstance(result, NotConfirmed), type(result).__name__
    assert result.attempts == MAX_ATTEMPTS
    assert [r.headers["Idempotency-Key"] for r in gateway.requests] == [INTENT_KEY] * MAX_ATTEMPTS
    assert len({r.content for r in gateway.requests}) == 1
