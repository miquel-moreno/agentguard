"""TASK-029 §4.6 to §4.7: recovery with the same key and the same bytes, and the journal-wide
duplicate-intent guard (ADR-003 D4, Amendment 1).

`recover()` resends every non-final intent, oldest first and at most 20 per run, with its
**stored** key and **stored** body bytes (`submit_bytes`); it never generates a key. A
crash between the journal commit and the send (PENDING_SEND) is resumed like the other
non-final statuses. Final intents (RECORDED with a final state, CONFLICT, REJECTED) are
never resent. The guard refuses a second unresolved intent for the same (order, amount,
currency), within a session and across restarts; nothing is written or sent.
"""

from pathlib import Path

import pytest
from agentguard_agent.journal import Journal, JournalStatus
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
)

DUPLICATE = "a request for this order and amount is pending confirmation; do not retry"


def _forbid_new_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> str:
        raise AssertionError("recovery generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)


def _pending(journal: Journal, n: int, amount: int = 1_000) -> list[str]:
    """`n` intents committed and never sent (a crash right after the journal commit)."""
    ids = []
    for i in range(n):
        body = intent.serialize_body(
            {
                "tool": "refund.create",
                "version": 1,
                "arguments": {"order_id": ORDER_ID, "amount_minor": amount + i, "currency": "EUR"},
            }
        )
        created = journal.create_intent(
            idempotency_key=f"intent-{i:032x}",
            order_id=ORDER_ID,
            amount_minor=amount + i,
            currency="EUR",
            body=body,
            reason="r",
        )
        ids.append(created.intent_id)
    return ids


def test_a_crash_after_commit_before_send_is_sent_once_with_the_stored_key_and_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = open_journal(tmp_path)
    [intent_id] = _pending(journal, 1)
    journal.close()
    _forbid_new_keys(monkeypatch)
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [])
    summary = w.orchestrator.recover()
    stored = w.journal.intent(intent_id)
    assert script.keys == [stored.idempotency_key]
    assert script.bodies == [stored.body]
    current = w.journal.current(intent_id)
    assert (current.status, current.state) == (JournalStatus.RECORDED, "SUCCEEDED")
    assert summary == RecoverySummary(attempted=1, resolved=1, unresolved=0, deferred=0)
    w.close()


def test_not_confirmed_is_resumed_by_a_new_orchestrator(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = Script(refused)
    w1 = world(tmp_path, first, [tool_turn(refund()), final_turn()])
    w1.orchestrator.handle_user_message("refund please")
    [stored] = w1.journal.intents()
    assert w1.journal.current(stored.intent_id).status is JournalStatus.NOT_CONFIRMED
    w1.close()

    _forbid_new_keys(monkeypatch)
    second = Script(json_answer(200, action("SUCCEEDED")))
    w2 = world(tmp_path, second, [])
    w2.orchestrator.recover()
    assert first.keys + second.keys == [stored.idempotency_key] * 4
    assert set(first.bodies + second.bodies) == {stored.body}
    assert w2.journal.current(stored.intent_id).state == "SUCCEEDED"
    w2.close()


def test_an_exception_is_resumed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class BoomError(Exception):
        pass

    first = Script(lambda _request: BoomError())
    w1 = world(tmp_path, first, [tool_turn(refund()), final_turn()])
    w1.orchestrator.handle_user_message("refund please")
    [stored] = w1.journal.intents()
    assert w1.journal.current(stored.intent_id).status is JournalStatus.EXCEPTION
    w1.close()

    _forbid_new_keys(monkeypatch)
    second = Script(json_answer(200, action("SUCCEEDED")))
    w2 = world(tmp_path, second, [])
    w2.orchestrator.recover()
    assert second.keys == [stored.idempotency_key] and second.bodies == [stored.body]
    assert w2.journal.current(stored.intent_id).state == "SUCCEEDED"
    w2.close()


def test_pending_approval_is_resumed_until_it_succeeds_then_never_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = Script(
        json_answer(201, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        json_answer(200, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        json_answer(200, action("SUCCEEDED", "REFUND_NEEDS_APPROVAL")),
    )
    w = world(tmp_path, script, [tool_turn(refund(amount_minor=6_000)), final_turn()])
    w.orchestrator.handle_user_message("refund please")
    [stored] = w.journal.intents()
    _forbid_new_keys(monkeypatch)
    assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)  # still awaiting review
    assert w.orchestrator.recover() == RecoverySummary(1, 1, 0, 0)  # the reviewer approved
    assert w.orchestrator.recover() == RecoverySummary(0, 0, 0, 0)  # final: never resent
    assert script.keys == [stored.idempotency_key] * 3
    assert set(script.bodies) == {stored.body}
    # TASK-031 (decision 8): the unchanged PENDING_APPROVAL of the first recovery is not
    # appended a second time; the change to SUCCEEDED is.
    assert [e.state for e in w.journal.events(stored.intent_id)] == [
        None,
        "PENDING_APPROVAL",
        "SUCCEEDED",
    ]
    w.close()


def test_operator_needed_is_resumed(tmp_path: Path) -> None:
    script = Script(
        json_answer(200, action("UNKNOWN", "EXECUTOR_UNREACHABLE")),
        json_answer(200, action("EXPIRED", "GRANT_EXPIRED")),
    )
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    w.orchestrator.recover()
    [stored] = w.journal.intents()
    assert w.journal.current(stored.intent_id).state == "EXPIRED"
    assert set(script.keys) == {stored.idempotency_key}
    w.close()


@pytest.mark.parametrize(
    "answer",
    [
        json_answer(201, action("SUCCEEDED")),
        json_answer(201, action("DENIED", "REFUND_ABOVE_APPROVAL_LIMIT")),
        problem(409, "IDEMPOTENCY_CONFLICT"),
        problem(422, "INVALID_ARGS"),
    ],
    ids=["succeeded", "denied", "conflict", "rejected"],
)
def test_final_intents_are_never_resent(tmp_path: Path, answer: object) -> None:
    script = Script(answer)  # type: ignore[arg-type]
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(script.requests) == 1
    w.close()
    w2 = world(tmp_path, script, [])
    assert w2.orchestrator.recover() == RecoverySummary(0, 0, 0, 0)
    assert len(script.requests) == 1
    w2.close()


def test_at_most_20_resumes_per_run_oldest_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    journal = open_journal(tmp_path)
    ids = _pending(journal, 25)
    keys = [journal.intent(i).idempotency_key for i in ids]
    journal.close()
    _forbid_new_keys(monkeypatch)
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [])
    assert w.orchestrator.recover() == RecoverySummary(20, 20, 0, 5)
    assert script.keys == keys[:20]
    assert w.orchestrator.recover() == RecoverySummary(5, 5, 0, 0)
    assert script.keys == keys
    w.close()


def test_recovery_continues_after_an_exception_and_counts(tmp_path: Path) -> None:
    class BoomError(Exception):
        pass

    journal = open_journal(tmp_path)
    ids = _pending(journal, 3)
    journal.close()
    script = Script(
        json_answer(201, action("SUCCEEDED")),
        lambda _request: BoomError(),
        json_answer(201, action("PENDING_APPROVAL")),
    )
    w = world(tmp_path, script, [], max_attempts=1)
    assert w.orchestrator.recover() == RecoverySummary(3, 1, 2, 0)
    assert [w.journal.current(i).status for i in ids] == [
        JournalStatus.RECORDED,
        JournalStatus.EXCEPTION,
        JournalStatus.RECORDED,
    ]
    w.close()


def test_recovery_runs_before_the_first_user_message(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    [intent_id] = _pending(journal, 1)
    journal.close()
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [final_turn("hello")])
    assert w.orchestrator.handle_user_message("hi") == "hello"
    assert len(script.requests) == 1
    assert w.journal.current(intent_id).state == "SUCCEEDED"
    w.close()


def test_recovery_runs_only_once_automatically(tmp_path: Path) -> None:
    journal = open_journal(tmp_path)
    _pending(journal, 1)
    journal.close()
    script = Script(json_answer(201, action("PENDING_APPROVAL")))
    w = world(tmp_path, script, [final_turn("a"), final_turn("b")])
    w.orchestrator.handle_user_message("one")
    w.orchestrator.handle_user_message("two")
    assert len(script.requests) == 1
    w.close()


# --- the duplicate-intent guard -------------------------------------------------------------


def test_an_identical_request_while_the_first_is_unresolved_is_refused(tmp_path: Path) -> None:
    script = Script(refused)
    w = world(tmp_path, script, [tool_turn(refund()), tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(w.journal.intents()) == 1
    assert len(script.requests) == 3  # the first intent's attempts only
    assert w.tool_results()[-1] == DUPLICATE
    w.close()


def test_the_guard_holds_across_a_restart(tmp_path: Path) -> None:
    script = Script(refused)
    w1 = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w1.orchestrator.handle_user_message("x")
    w1.close()
    w2 = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w2.orchestrator.handle_user_message("again")  # recovery resends the first: still down
    assert len(w2.journal.intents()) == 1
    assert len(script.requests) == 6  # 3 first send + 3 recovery, none for the duplicate
    assert w2.tool_results() == [DUPLICATE]
    w2.close()


def test_pending_approval_is_unresolved_for_the_guard(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("PENDING_APPROVAL")))
    turns = [tool_turn(refund(amount_minor=6_000)), tool_turn(refund(amount_minor=6_000))]
    w = world(tmp_path, script, [*turns, final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(w.journal.intents()) == 1 and len(script.requests) == 1
    assert w.tool_results()[-1] == DUPLICATE
    w.close()


@pytest.mark.parametrize(
    "other",
    [
        {"amount_minor": 1_001},
        {"currency": "USD"},
        {"order_id": "22222222-2222-4222-8222-222222222222"},
    ],
    ids=["amount", "currency", "order"],
)
def test_a_different_request_is_a_new_intent(tmp_path: Path, other: dict[str, object]) -> None:
    script = Script(refused, refused, refused, json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(refund()), tool_turn(refund(**other)), final_turn()])
    w.orchestrator.handle_user_message("x")
    first, second = w.journal.intents()
    assert first.idempotency_key != second.idempotency_key
    assert script.keys[-1] == second.idempotency_key
    w.close()


def test_after_the_first_is_final_an_identical_request_is_allowed(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("SUCCEEDED")))
    w = world(tmp_path, script, [tool_turn(refund()), tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    first, second = w.journal.intents()
    assert first.idempotency_key != second.idempotency_key
    assert script.keys == [first.idempotency_key, second.idempotency_key]
    w.close()


def test_the_guard_writes_and_sends_nothing(tmp_path: Path) -> None:
    script = Script(refused)
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()])
    w.orchestrator.handle_user_message("x")
    [stored] = w.journal.intents()
    events_before = w.journal.events(stored.intent_id)
    w.close()
    w2 = world(tmp_path, Script(refused), [tool_turn(refund()), final_turn()], max_attempts=1)
    w2.orchestrator.handle_user_message("again")
    assert len(w2.journal.intents()) == 1
    # Recovery's outcome is unchanged (still NOT_CONFIRMED, same cause), so it appends
    # nothing (TASK-031, decision 8); the guard itself appended nothing either.
    assert w2.journal.events(stored.intent_id) == events_before
    w2.close()


# --- unchanged outcomes are not appended (TASK-031, decision 8) -----------------------------


def _outcomes(journal: Journal, intent_id: str) -> list[tuple[object, ...]]:
    return [(e.status, e.state, e.reason_code, e.cause) for e in journal.events(intent_id)]


def test_repeated_recoveries_of_a_pending_approval_leave_exactly_one_such_event(
    tmp_path: Path,
) -> None:
    pending = json_answer(200, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"))
    script = Script(
        json_answer(201, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        pending,
        pending,
        pending,
    )
    w = world(tmp_path, script, [tool_turn(refund(amount_minor=6_000)), final_turn()])
    w.orchestrator.handle_user_message("refund please")
    [stored] = w.journal.intents()
    for _ in range(3):  # each resume is still sent and counted
        assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)
    assert script.keys == [stored.idempotency_key] * 4
    assert _outcomes(w.journal, stored.intent_id) == [
        (JournalStatus.PENDING_SEND, None, None, None),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL", None),
    ]
    w.close()


def test_a_changed_outcome_is_appended(tmp_path: Path) -> None:
    script = Script(
        json_answer(201, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        refused,  # NOT_CONFIRMED: a different status
        json_answer(200, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")),
        json_answer(200, action("PENDING_APPROVAL", "OTHER_REASON")),  # a different code
        json_answer(200, action("UNKNOWN", "EXECUTOR_UNREACHABLE")),
        json_answer(200, action("UNKNOWN", "EXECUTOR_UNREACHABLE")),  # unchanged
        json_answer(200, action("SUCCEEDED", "REFUND_NEEDS_APPROVAL")),
    )
    w = world(
        tmp_path, script, [tool_turn(refund(amount_minor=6_000)), final_turn()], max_attempts=1
    )
    w.orchestrator.handle_user_message("refund please")
    [stored] = w.journal.intents()
    for _ in range(6):
        w.orchestrator.recover()
    assert [
        (status, state, code)
        for status, state, code, _cause in _outcomes(w.journal, stored.intent_id)
    ] == [
        (JournalStatus.PENDING_SEND, None, None),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"),
        (JournalStatus.NOT_CONFIRMED, None, None),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"),
        (JournalStatus.RECORDED, "PENDING_APPROVAL", "OTHER_REASON"),
        (JournalStatus.OPERATOR_NEEDED, "UNKNOWN", "EXECUTOR_UNREACHABLE"),
        (JournalStatus.RECORDED, "SUCCEEDED", "REFUND_NEEDS_APPROVAL"),
    ]
    assert len(script.requests) == 7  # every resume was sent
    w.close()


def test_a_changed_cause_is_appended_and_an_unchanged_exception_is_not(tmp_path: Path) -> None:
    class BoomError(Exception):
        pass

    class OtherError(Exception):
        pass

    script = Script(
        lambda _request: BoomError(),
        lambda _request: BoomError(),  # unchanged: EXCEPTION BoomError
        lambda _request: OtherError(),  # a different cause
        refused,
        refused,  # unchanged: NOT_CONFIRMED with the same cause
    )
    w = world(tmp_path, script, [tool_turn(refund()), final_turn()], max_attempts=1)
    w.orchestrator.handle_user_message("refund please")
    [stored] = w.journal.intents()
    for _ in range(4):
        assert w.orchestrator.recover() == RecoverySummary(1, 0, 1, 0)
    outcomes = _outcomes(w.journal, stored.intent_id)
    assert [(status, cause) for status, _s, _c, cause in outcomes[:3]] == [
        (JournalStatus.PENDING_SEND, None),
        (JournalStatus.EXCEPTION, "BoomError"),
        (JournalStatus.EXCEPTION, "OtherError"),
    ]
    assert [status for status, *_rest in outcomes[3:]] == [JournalStatus.NOT_CONFIRMED]
    w.close()


def test_a_new_intent_always_records_its_first_outcome(tmp_path: Path) -> None:
    """The rule is about recovery only: a first send appends its outcome, even when an
    older intent's current event has the same (status, state, reason_code, cause)."""
    script = Script(json_answer(201, action("PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL")))
    turns = [
        tool_turn(refund(amount_minor=6_000)),
        tool_turn(refund(amount_minor=7_000)),
        final_turn(),
    ]
    w = world(tmp_path, script, turns)
    w.orchestrator.handle_user_message("two refunds")
    for stored in w.journal.intents():
        assert _outcomes(w.journal, stored.intent_id)[-1] == (
            JournalStatus.RECORDED,
            "PENDING_APPROVAL",
            "REFUND_NEEDS_APPROVAL",
            None,
        )
    w.close()
