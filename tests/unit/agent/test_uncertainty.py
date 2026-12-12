"""TASK-035 (post-release review PR-01; ADR-003 Amendment 6): uncertainty is sticky.

Once any send of an intent had an unknown outcome (NOT_CONFIRMED, EXCEPTION, an
OPERATOR_NEEDED or PENDING_APPROVAL answer, or a PENDING_SEND left by a crash), a later
`Rejected` or `Conflict` for that intent is **not** final: the orchestrator appends
NEEDS_RECONCILIATION with the answer's fixed code (the problem's `code`, else
`HTTP_<status>`), the intent stays unresolved, the duplicate guard stays engaged and the
model is told `pending confirmation; do not retry`. Recovery keeps resending it with the
stored key and bytes only; a validated 2xx about the original request resolves it. A
fresh, unambiguous rejection is unchanged: final (the positive control).
"""

from pathlib import Path

import httpx
import pytest
from agentguard_agent.journal import Journal, JournalStatus, is_final
from agentguard_agent.orchestrator import RecoverySummary

from agentguard.client import intent
from tests.unit.agent.support import final_turn, open_journal, refund, tool_turn, world
from tests.unit.gateway_fakes import (
    ORDER_ID,
    Script,
    action,
    json_answer,
    problem,
    refused,
    timeout,
)

PENDING = "pending confirmation; do not retry"
DUPLICATE = "a request for this order and amount is pending confirmation; do not retry"
NEEDS = JournalStatus.NEEDS_RECONCILIATION


def _forbid_new_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> str:
        raise AssertionError("a new idempotency key was generated")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)


def _bare_401() -> httpx.Response:
    """The gateway's real 401: a problem without a `code` member."""
    return httpx.Response(
        401,
        headers={"content-type": "application/problem+json", "www-authenticate": "Bearer"},
        content=b'{"type":"about:blank","title":"Unauthorized","status":401}',
    )


def _unconfirmed_first_send(tmp_path: Path) -> str:
    """One intent whose first send timed out on every attempt; the world is closed."""
    w = world(tmp_path, Script(timeout), [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund")
    [stored] = w.journal.intents()
    w.close()
    return stored.intent_id


def _pending_send(journal: Journal) -> str:
    """An intent committed and never answered (a crash right after the journal commit)."""
    body = intent.serialize_body(
        {
            "tool": "refund.create",
            "version": 1,
            "arguments": {"order_id": ORDER_ID, "amount_minor": 1_000, "currency": "EUR"},
        }
    )
    return journal.create_intent(
        idempotency_key="intent-" + "c" * 32,
        order_id=ORDER_ID,
        amount_minor=1_000,
        currency="EUR",
        body=body,
        reason="r",
    ).intent_id


# --- the journal: the status and the sticky property -----------------------------------------


def test_needs_reconciliation_is_not_final_and_engages_the_guard(tmp_path: Path) -> None:
    assert not is_final(NEEDS, None)
    journal = open_journal(tmp_path)
    intent_id = _pending_send(journal)
    journal.append(intent_id, NEEDS, cause="HTTP_401")
    assert journal.is_unresolved(intent_id)
    assert journal.has_unresolved(ORDER_ID, 1_000, "EUR")
    assert [i.intent_id for i in journal.unresolved()] == [intent_id]
    journal.close()


@pytest.mark.parametrize(
    ("status", "state", "uncertain"),
    [
        (JournalStatus.NOT_CONFIRMED, None, True),
        (JournalStatus.EXCEPTION, None, True),
        (JournalStatus.OPERATOR_NEEDED, "UNKNOWN", True),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", True),
        (JournalStatus.NEEDS_RECONCILIATION, None, True),
        (JournalStatus.RECORDED, "SUCCEEDED", False),
        (JournalStatus.REJECTED, None, False),
        (JournalStatus.CONFLICT, None, False),
    ],
)
def test_ever_uncertain_per_status(
    tmp_path: Path, status: JournalStatus, state: str | None, uncertain: bool
) -> None:
    journal = open_journal(tmp_path)
    intent_id = _pending_send(journal)
    assert journal.ever_uncertain(intent_id) is False  # PENDING_SEND alone: never answered
    journal.append(intent_id, status, state=state)
    assert journal.ever_uncertain(intent_id) is uncertain
    journal.close()


def test_the_sticky_property_survives_later_events_and_a_restart(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _pending_send(journal)
    journal.append(intent_id, JournalStatus.NOT_CONFIRMED, cause="TIMEOUT")
    journal.append(intent_id, NEEDS, cause="HTTP_401")
    journal.close()
    reopened = open_journal(tmp_path)
    assert reopened.ever_uncertain(intent_id)
    assert reopened.is_unresolved(intent_id)
    reopened.close()


# --- the orchestrator: a rejection after uncertainty ------------------------------------------


@pytest.mark.parametrize(
    ("later", "cause"),
    [
        (problem(401, "UNAUTHORIZED"), "UNAUTHORIZED"),
        (_bare_401(), "HTTP_401"),
        (problem(403, "FORBIDDEN"), "FORBIDDEN"),
        (problem(409, "IDEMPOTENCY_CONFLICT"), "IDEMPOTENCY_CONFLICT"),
        (problem(422, "INVALID_ARGS"), "INVALID_ARGS"),
        (problem(404, "not a code: raw text"), "HTTP_404"),
    ],
    ids=["401", "401-bare", "403", "409", "422", "invalid-code"],
)
def test_a_rejection_in_recovery_after_a_restart_is_needs_reconciliation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, later: httpx.Response, cause: str
) -> None:
    intent_id = _unconfirmed_first_send(tmp_path)
    _forbid_new_keys(monkeypatch)
    script = Script(later)
    w = world(tmp_path, script, [])
    assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)
    current = w.journal.current(intent_id)
    assert (current.status, current.state, current.reason_code, current.cause) == (
        NEEDS,
        None,
        None,
        cause,
    )
    stored = w.journal.intent(intent_id)
    assert script.keys == [stored.idempotency_key] and script.bodies == [stored.body]
    w.close()


def test_a_rejection_within_the_first_call_after_a_lost_answer(tmp_path: Path) -> None:
    script = Script(timeout, problem(401, "UNAUTHORIZED"))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund")
    [stored] = w.journal.intents()
    current = w.journal.current(stored.intent_id)
    assert (current.status, current.cause) == (NEEDS, "UNAUTHORIZED")
    assert [e.status for e in w.journal.events(stored.intent_id)] == [
        JournalStatus.PENDING_SEND,
        NEEDS,
    ]
    assert w.tool_results() == [PENDING]
    w.close()


def test_a_crash_before_any_outcome_then_a_rejection_is_not_final(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    intent_id = _pending_send(journal)  # the earlier process may have sent it
    journal.close()
    w = world(tmp_path, Script(problem(401, "UNAUTHORIZED")), [])
    w.orchestrator.recover()
    assert w.journal.current(intent_id).status is NEEDS
    assert w.journal.is_unresolved(intent_id)
    w.close()


@pytest.mark.parametrize(
    "first",
    [
        json_answer(201, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        json_answer(200, action("UNKNOWN", "EXECUTOR_UNREACHABLE")),
    ],
    ids=["pending-approval", "operator-needed"],
)
def test_a_known_request_later_rejected_stays_unresolved(
    tmp_path: Path, first: httpx.Response
) -> None:
    script = Script(first, problem(401, "UNAUTHORIZED"))
    w = world(tmp_path, script, [tool_turn(refund(amount_minor=6_000)), final_turn()])
    w.orchestrator.handle_user_message("refund")
    [stored] = w.journal.intents()
    w.orchestrator.recover()  # the key has been revoked since
    assert w.journal.current(stored.intent_id).status is NEEDS
    assert w.journal.has_unresolved(ORDER_ID, 6_000, "EUR")
    w.close()


def test_the_guard_stays_engaged_and_the_model_is_told_pending(tmp_path: Path) -> None:
    _unconfirmed_first_send(tmp_path)
    script = Script(problem(403, "FORBIDDEN"))
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("the same refund again")
    assert len(w.journal.intents()) == 1
    assert len(script.requests) == 1  # recovery's resend only; the repeat sent nothing
    assert w.tool_results() == [DUPLICATE]
    w.close()


def test_recovery_resends_needs_reconciliation_and_a_2xx_resolves_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    intent_id = _unconfirmed_first_send(tmp_path)
    _forbid_new_keys(monkeypatch)
    script = Script(
        problem(401, "UNAUTHORIZED"),
        problem(401, "UNAUTHORIZED"),  # unchanged: nothing appended
        json_answer(200, action("SUCCEEDED")),  # the credential was restored
    )
    w = world(tmp_path, script, [], max_attempts=1)
    assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)
    assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)
    assert w.orchestrator.recover() == RecoverySummary(1, 1, 0, 0)
    assert w.orchestrator.recover() == RecoverySummary(0, 0, 0, 0)  # final: never resent
    stored = w.journal.intent(intent_id)
    assert script.keys == [stored.idempotency_key] * 3
    assert script.bodies == [stored.body] * 3
    assert [(e.status, e.state) for e in w.journal.events(intent_id)] == [
        (JournalStatus.PENDING_SEND, None),
        (JournalStatus.NOT_CONFIRMED, None),
        (NEEDS, None),
        (JournalStatus.RECORDED, "SUCCEEDED"),
    ]
    w.close()


@pytest.mark.parametrize("state", ["DENIED", "EXPIRED", "PENDING_APPROVAL"])
def test_any_validated_2xx_about_the_original_request_is_authoritative(
    tmp_path: Path, state: str
) -> None:
    intent_id = _unconfirmed_first_send(tmp_path)
    w = world(tmp_path, Script(problem(401, "UNAUTHORIZED"), json_answer(200, action(state))), [])
    w.orchestrator.recover()
    w.orchestrator.recover()
    current = w.journal.current(intent_id)
    assert (current.status, current.state) == (JournalStatus.RECORDED, state)
    assert w.journal.is_unresolved(intent_id) is (state == "PENDING_APPROVAL")
    w.close()


def test_a_later_not_confirmed_keeps_it_unresolved(tmp_path: Path) -> None:
    intent_id = _unconfirmed_first_send(tmp_path)
    w = world(tmp_path, Script(problem(401, "UNAUTHORIZED"), refused), [], max_attempts=1)
    w.orchestrator.recover()
    w.orchestrator.recover()
    assert w.journal.current(intent_id).status is JournalStatus.NOT_CONFIRMED
    assert w.journal.is_unresolved(intent_id)
    w.close()


# --- the positive control: a fresh, unambiguous rejection is final as before -----------------


@pytest.mark.parametrize(
    ("answer", "status", "sentence"),
    [
        (
            problem(401, "UNAUTHORIZED"),
            JournalStatus.REJECTED,
            "refund request rejected (UNAUTHORIZED)",
        ),
        (problem(403, "FORBIDDEN"), JournalStatus.REJECTED, "refund request rejected (FORBIDDEN)"),
        (
            problem(422, "INVALID_ARGS"),
            JournalStatus.REJECTED,
            "refund request rejected (INVALID_ARGS)",
        ),
        (
            problem(409, "IDEMPOTENCY_CONFLICT"),
            JournalStatus.CONFLICT,
            "refund request could not be submitted; an operator will review it",
        ),
    ],
    ids=["401", "403", "422", "409"],
)
def test_a_fresh_rejection_stays_final(
    tmp_path: Path, answer: httpx.Response, status: JournalStatus, sentence: str
) -> None:
    script = Script(answer, answer, json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(refund()), tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("refund, then the same refund again")
    first, second = w.journal.intents()  # final: the guard released, a new intent
    assert w.journal.current(first.intent_id).status is status
    assert not w.journal.ever_uncertain(first.intent_id)
    assert first.idempotency_key != second.idempotency_key
    assert w.tool_results()[0] == sentence
    w.close()
    w2 = world(tmp_path, Script(json_answer(200, action("SUCCEEDED"))), [])
    assert w2.orchestrator.recover().attempted == 0  # a final rejection is never resent
    w2.close()
