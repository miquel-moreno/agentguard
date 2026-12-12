"""Regression proof for the v0.1.0 post-release review (2026-12-12, release `9ab7f6b`,
base of the fix `6bd32f6`; finding PR-01,
`docs/audits/2026-12-12_v0.1.0_post_release_review_result.md` §3.1): an intent whose
outcome is uncertain must never become final through a later rejection or conflict, and
an identical refund must never get a new idempotency key while the first may have
committed (TASK-035).

The reviewer's reproduction, as tests (offline, the real journal, client and
orchestrator; `tests.unit.agent.support.world` on the fake gateway):

- (a) a lost answer (timeout), then a 401 in the same `submit_bytes` call; a restart
  whose recovery still gets 401 (the key is revoked); the same refund asked again: on
  `6bd32f6` the 401 makes the intent REJECTED (final), recovery skips it and the repeat
  gets a second intent with a **new** key. Required: one intent, one key, the repeat
  refused by the duplicate guard; then, the credential restored, recovery replays the
  stored key and bytes and the authoritative 2xx resolves the intent;
- (b) the 4xx arriving during `recover()` (the first send's attempts all timed out);
- (c) a 409 after a timeout, in the same call;
- (d) the reference client alone: an ambiguous attempt followed by a 401 or a 409 is not
  a plain `Rejected`/`Conflict` but `NotConfirmed`.

Every test fails on `6bd32f6` **by assertion** and passes on the fix. Only names that
exist, with the same signatures, in both commits are used (checked with `git show
6bd32f6:<path>`): `tests.unit.agent.support` (`world`, `tool_turn`, `refund`,
`final_turn`), `tests.unit.gateway_fakes` (`Script`, `timeout`, `problem`, `action`,
`json_answer`, `intent_client`, `BASE_URL`), `agentguard.client.intent` (`NotConfirmed`,
`Rejected`, `Conflict`) and the journal's `intents`, `current`, `is_unresolved`. The new
journal status is compared by its string value only.

    bash scripts/regression-proof --old 6bd32f6 \
        --file tests/regressions/test_post_release_reproductions.py

No integration marker: unit tests, run in `make verify`. Offline (`httpx.MockTransport`),
files only under `tmp_path`, no sleep. Synthetic values only.
"""

from pathlib import Path

import httpx
import pytest

from agentguard.client.intent import Conflict, NotConfirmed, Rejected
from tests.unit.agent.support import final_turn, refund, tool_turn, world
from tests.unit.gateway_fakes import (
    Script,
    action,
    intent_client,
    json_answer,
    problem,
    timeout,
)

DUPLICATE = "a request for this order and amount is pending confirmation; do not retry"
PENDING = "pending confirmation; do not retry"
KEY = "intent-post-release-pr01"
BODY = b'{"tool":"refund.create","version":1,"arguments":{"order_id":"x","amount_minor":1}}'


def test_a_lost_answer_then_401_then_restart_never_mints_a_second_key(tmp_path: Path) -> None:
    # The first send: the answer is lost (the request may have committed), then 401.
    first = Script(timeout, problem(401, "UNAUTHORIZED"))
    w = world(tmp_path, first, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund")
    [stored] = w.journal.intents()
    assert len(first.keys) == 2 and set(first.keys) == {stored.idempotency_key}
    assert w.journal.is_unresolved(stored.intent_id)
    assert w.journal.current(stored.intent_id).status.value == "NEEDS_RECONCILIATION"
    assert w.tool_results() == [PENDING]
    w.close()

    # Restart, the key still revoked: recovery leaves it unresolved; the repeat is refused.
    second = Script(problem(401, "UNAUTHORIZED"))
    w = world(tmp_path, second, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("same refund again")
    assert len(w.journal.intents()) == 1
    assert second.keys == [stored.idempotency_key]  # recovery's same-key resend only
    assert second.bodies == [stored.body]
    assert w.journal.is_unresolved(stored.intent_id)
    assert w.tool_results() == [DUPLICATE]
    w.close()

    # The credential restored: recovery replays the stored key and bytes; the
    # authoritative answer about the original request resolves the intent.
    third = Script(json_answer(200, action("SUCCEEDED")))
    w = world(tmp_path, third, [])
    summary = w.orchestrator.recover()
    assert (summary.attempted, summary.resolved) == (1, 1)
    assert third.keys == [stored.idempotency_key] and third.bodies == [stored.body]
    assert not w.journal.is_unresolved(stored.intent_id)
    assert w.journal.current(stored.intent_id).state == "SUCCEEDED"
    assert len(w.journal.intents()) == 1
    w.close()


@pytest.mark.parametrize(
    "later",
    [
        problem(401, "UNAUTHORIZED"),
        problem(403, "FORBIDDEN"),
        problem(409, "IDEMPOTENCY_CONFLICT"),
        problem(422, "INVALID_ARGS"),
    ],
    ids=["401", "403", "409", "422"],
)
def test_a_rejection_during_recovery_does_not_finalize_an_uncertain_intent(
    tmp_path: Path, later: httpx.Response
) -> None:
    first = Script(timeout)  # every attempt of the first send: the outcome is unknown
    w = world(tmp_path, first, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund")
    [stored] = w.journal.intents()
    w.close()

    second = Script(later)
    w = world(tmp_path, second, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("same refund again")  # recovery runs first
    assert w.journal.is_unresolved(stored.intent_id)
    assert w.journal.current(stored.intent_id).status.value == "NEEDS_RECONCILIATION"
    assert len(w.journal.intents()) == 1
    assert set(first.keys + second.keys) == {stored.idempotency_key}
    assert w.tool_results() == [DUPLICATE]
    w.close()


def test_a_conflict_after_a_timeout_is_not_final(tmp_path: Path) -> None:
    script = Script(timeout, problem(409, "IDEMPOTENCY_CONFLICT"))
    w = world(tmp_path, script, [tool_turn(refund()), tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund, then the same refund again")
    [stored] = w.journal.intents()
    assert w.journal.is_unresolved(stored.intent_id)
    assert w.journal.current(stored.intent_id).status.value == "NEEDS_RECONCILIATION"
    assert set(script.keys) == {stored.idempotency_key}
    assert w.tool_results() == [PENDING, DUPLICATE]
    w.close()


@pytest.mark.parametrize(
    "later",
    [problem(401, "UNAUTHORIZED"), problem(409, "IDEMPOTENCY_CONFLICT")],
    ids=["401", "409"],
)
def test_the_client_never_returns_a_plain_rejection_after_an_ambiguous_attempt(
    later: httpx.Response,
) -> None:
    script = Script(timeout, later)
    try:
        result: object = intent_client(script).submit_bytes(KEY, BODY)
    except Exception as error:  # a raise must fail by assertion, not as an error
        result = error
    assert not isinstance(result, Rejected | Conflict)
    assert isinstance(result, NotConfirmed)
    assert result.cause == "PRIOR_ATTEMPT_UNCERTAIN"
    assert script.keys == [KEY, KEY] and script.bodies == [BODY, BODY]
