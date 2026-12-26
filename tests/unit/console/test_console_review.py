"""What the review screens say, worked out without a page (TASK-043; ADR-004 §8 and its state
matrix, Amendment 1 DR-08). The pages themselves are in `test_console_review_pages.py`."""

import itertools
import uuid
from datetime import timedelta
from zoneinfo import ZoneInfo

import pytest

from agentguard.console.catalogue_review import REVIEW
from agentguard.console.formatting import Clock
from agentguard.console.gateway import GatewayApproval
from agentguard.console.review import DecisionView, decision_view, inbox_view, overview_view
from agentguard.console.states import PRESENTATIONS, Mark, Situation, situation
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from tests.unit.console.fakes import (
    START,
    action,
    gateway_approval,
    gateway_overview,
    gateway_queue,
    queue_item,
)
from tests.unit.console.support import LANGUAGES

CLOCK = Clock(ZoneInfo("Europe/Madrid"), START)
GAP = chr(0xA0)
DECIDED = {
    "reviewer_name": "reviewer-bob",
    "is_me": False,
    "channel": None,
    "decided_at": START - timedelta(seconds=30),
}
# The matrix of ADR-004 §8, written out again: (approval, request, in time, decided).
MATRIX = {
    ("PENDING", "PENDING_APPROVAL", True, False): Situation.WAITING,
    ("PENDING", "PENDING_APPROVAL", False, False): Situation.ELAPSED,
    ("APPROVED", "SUCCEEDED", True, True): Situation.REFUNDED,
    ("APPROVED", "FAILED", True, True): Situation.NOT_CARRIED_OUT,
    ("APPROVED", "EXPIRED", True, True): Situation.RAN_OUT,
    ("APPROVED", "REVOKED", True, True): Situation.WITHDRAWN,
    ("APPROVED", "AUTHORIZED", True, True): Situation.UNCONFIRMED,
    ("APPROVED", "EXECUTING", True, True): Situation.UNCONFIRMED,
    ("APPROVED", "UNKNOWN", True, True): Situation.UNKNOWN,
    ("REJECTED", "REJECTED", True, True): Situation.REJECTED,
    ("EXPIRED", "EXPIRED", False, False): Situation.EXPIRED,
    ("REVOKED", "REVOKED", True, False): Situation.REVOKED,
    ("REVOKED", "REVOKED", True, True): Situation.REVOKED_AFTER_APPROVAL,
}


def _view(language: str = "en", **changes: object) -> DecisionView:
    return _shown(gateway_approval(**changes), language)


def _shown(found: GatewayApproval, language: str) -> DecisionView:
    return decision_view(found, "acme", REVIEW[language], language, CLOCK)


# --- the state matrix ---------------------------------------------------------------------


def test_every_pair_of_states_has_the_situation_of_the_matrix() -> None:
    known = {(status, state) for status, state, _, _ in MATRIX}
    for (status, state, in_time, decided), expected in MATRIX.items():
        given = (ApprovalStatus(status), ActionState(state))
        assert situation(*given, in_time=in_time, decided=decided) is expected
    for status, state in itertools.product(ApprovalStatus, ActionState):
        if (status.value, state.value) not in known:
            for in_time, decided in itertools.product((True, False), repeat=2):
                found = situation(status, state, in_time=in_time, decided=decided)
                assert found is Situation.INCONSISTENT, (status, state)
    assert {*MATRIX.values(), Situation.INCONSISTENT} == set(Situation)


def test_what_is_drawn_for_a_state_says_no_more_than_the_state() -> None:
    assert set(PRESENTATIONS) == set(Situation)
    for found, shape in PRESENTATIONS.items():
        executed = shape.steps[3]
        assert (executed is Mark.DONE) == (found is Situation.REFUNDED)
        assert (shape.chip == "c-ok") == (found is Situation.REFUNDED)  # green once
        unsettled = found in (Situation.UNKNOWN, Situation.UNCONFIRMED)
        assert shape.can_refresh == unsettled
        assert (executed is Mark.OPEN) == (unsettled or found is Situation.INCONSISTENT)
        assert (Mark.CURRENT in shape.steps) == (found is Situation.WAITING)


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(("row", "expected"), MATRIX.items(), ids=lambda value: str(value))
def test_the_words_of_a_state(
    language: str, row: tuple[str, str, bool, bool], expected: Situation
) -> None:
    status, state, in_time, decided = row
    view = _view(
        language,
        approval_status=status,
        request_state=state,
        expires_at=START + timedelta(minutes=14 if in_time else -1),
        decided=DECIDED if decided else None,
    )
    words = REVIEW[language].situations[expected.value]
    assert (view.chip, view.message) == (words.chip, words.message)
    assert view.waiting == (expected is Situation.WAITING)
    assert (view.decided is not None) == decided
    assert [step.note for step in view.steps] == ["09:59 CET", *words.notes]
    assert (view.left is not None) == (expected is Situation.WAITING)


def test_who_decided() -> None:
    approved = {"approval_status": "APPROVED", "request_state": "SUCCEEDED"}
    rejected = {"approval_status": "REJECTED", "request_state": "REJECTED"}
    mine = {**DECIDED, "is_me": True}
    for state, decided, es, en in (
        (approved, DECIDED, "Aprobada por reviewer-bob", "Approved by reviewer-bob"),
        (approved, mine, "Aprobada por ti", "Approved by you"),
        (rejected, DECIDED, "Rechazada por reviewer-bob", "Rejected by reviewer-bob"),
        (rejected, mine, "Rechazada por ti", "Rejected by you"),
    ):
        for language, expected, at in (("es", es, "a las"), ("en", en, "at")):
            moment = _view(language, **state, decided=decided).decided
            assert moment is not None
            assert moment.text == f"{expected} {at} 09:59 CET"  # TASK-044: the day in words
            assert moment.utc == "2026-12-13T08:59:30Z"


# --- the brief ----------------------------------------------------------------------------


def test_the_brief_of_a_request_over_the_limit_by_itself() -> None:
    assert _view("en").brief == (
        "The AI agent support-bot asks to refund €60.00 on order 0a1b2c3d. It is above the "
        "automatic limit of €50.00, so a person decides."
    )
    assert _view("es").brief == (
        f"El agente de IA support-bot pide devolver 60,00{GAP}€ del pedido 0a1b2c3d. Supera el "
        f"límite automático de 50,00{GAP}€, así que decide una persona."
    )


def test_the_brief_of_a_small_request_over_the_limit_with_the_earlier_ones() -> None:
    small = {"action": action(3000)}
    assert "€30.00" in _view("en", **small).brief
    assert "the total on the order came to €85.00" in _view("en", **small).brief
    assert f"el acumulado del pedido llegaba a 85,00{GAP}€" in _view("es", **small).brief


def test_the_brief_claims_no_limit_that_is_not_known() -> None:
    """No scale, or a stored amount that is not above it: only who, how much and what."""
    plain = "The AI agent support-bot asks to refund €60.00 on order 0a1b2c3d."
    assert _view("en", scale=None).brief == plain
    inside = {"at_request": {"amount_minor": 5000, "observed_at": START}, "now": None}
    assert _view("en", action=action(5000), cumulative=inside).brief == plain.replace("60", "50")
    nothing = {"at_request": None, "now": None}
    assert "limit" not in _view("en", action=action(5000), cumulative=nothing).brief


def test_the_brief_without_readable_arguments() -> None:
    view = _view("en", action=None, missing={"action": "ARGUMENTS_UNUSABLE"})
    assert view.brief == (
        "The AI agent support-bot made this request, but we cannot read its data."
    )
    assert view.amount is None and view.at_request is None
    assert view.approve == REVIEW["en"].action_approve  # no amount in the link: none to say
    gap = view.amount_gap
    assert gap is not None and gap.reason == REVIEW["en"].gaps["ARGUMENTS_UNUSABLE"]


# --- the exposure -------------------------------------------------------------------------


def test_the_two_readings_are_the_gateways_numbers() -> None:
    view = _view("en")
    assert view.at_request is not None and view.now is not None
    assert view.at_request.title.text == "At the request (09:59 CET)"
    assert view.at_request.total.text == "€85.00"
    assert view.now.title.text == "Now (10:00 CET) · advisory, checked again at execution"
    assert [(part.kind, part.amount.text) for part in view.now.parts] == [
        ("refunded", "€20.00"),
        ("reserved", "€10.00"),
        ("own", "€60.00"),
    ]
    assert view.now.total.text == "€90.00"


def test_the_total_is_never_added_up_here() -> None:
    now = {
        "refunded_before_minor": 1,
        "in_flight_before_minor": 1,
        "own_minor": 1,
        "total_minor": 777,
        "observed_at": START,
    }
    view = _view("en", cumulative={"at_request": None, "now": now}).now
    assert view is not None and view.total.text == "€7.77"


def test_the_ruler() -> None:
    ruler = _view("en").ruler
    assert ruler is not None
    assert [(bar.kind, bar.x, bar.width) for bar in ruler.bars] == [
        ("refunded", "0.00%", "10.00%"),
        ("reserved", "10.00%", "5.00%"),
        ("own", "15.00%", "30.00%"),
    ]
    assert (ruler.automatic_x, ruler.automatic_anchor) == ("25.00%", "start")
    assert (ruler.zero, ruler.automatic, ruler.limit) == ("€0.00", "€50.00 · automatic", "€200.00")
    assert ruler.label == (
        "Total of €90.00. Up to €50.00 is automatic and up to €200.00 a person decides."
    )


def test_the_ruler_stops_at_its_end_and_the_figures_do_not() -> None:
    now = {
        "refunded_before_minor": 15000,
        "in_flight_before_minor": 0,
        "own_minor": 6000,
        "total_minor": 21000,
        "observed_at": START,
    }
    view = _view("en", cumulative={"at_request": None, "now": now})
    assert view.ruler is not None and view.now is not None
    assert [(b.kind, b.x, b.width) for b in view.ruler.bars] == [
        ("refunded", "0.00%", "75.00%"),  # nothing is drawn for the zero
        ("own", "75.00%", "25.00%"),
    ]
    assert view.now.total.text == "€210.00" and "€210.00" in view.ruler.label


def test_a_label_near_the_end_goes_to_the_left_of_its_tick() -> None:
    scale = {"currency": "EUR", "automatic_limit_minor": 15000, "approval_limit_minor": 20000}
    ruler = _view(scale=scale).ruler
    assert ruler is not None
    assert (ruler.automatic_x, ruler.automatic_anchor) == ("75.00%", "end")


@pytest.mark.parametrize("code", ["OTHER_VERSION", "OTHER_SHAPE", "NO_POLICY"])
def test_without_the_scale_there_is_no_ruler_and_the_figures_stay(code: str) -> None:
    view = _view("en", scale=None, missing={"scale": code})
    assert view.ruler is None and view.now is not None
    # The rule is said in words, without a limit that may not be the one that decided.
    assert view.rule == REVIEW["en"].rules["refund-require-approval"]


def test_a_missing_reading_has_a_reason_and_no_zero() -> None:
    missing = {"cumulative.at_request": "NOT_RECORDED", "cumulative.now": "REQUEST_FINISHED"}
    view = _view("en", cumulative={"at_request": None, "now": None}, missing=missing)
    assert view.at_request is None and view.now is None and view.ruler is None
    gaps = [view.at_request_gap, view.now_gap]
    reasons = [REVIEW["en"].gaps[code] for code in missing.values()]
    assert [gap.reason for gap in gaps if gap is not None] == reasons


# --- the rest of the facts ----------------------------------------------------------------


def test_the_rule_and_the_policy() -> None:
    view = _view("en")
    assert (view.rule, view.rule_code) == ("From €50.00 to €200.00 a person decides", None)
    assert view.policy == "acme policy · version 3" and view.policy_published
    policy = {"version": 4, "rule_id": "big-refunds", "status": "revoked", "sha256": "cd" * 32}
    view = _view("en", scale=None, policy=policy)
    assert (view.rule, view.rule_code) == (REVIEW["en"].other_rule, "big-refunds")
    assert not view.policy_published
    view = _view("en", scale=None, policy=None, missing={"policy": "POLICY_NOT_FOUND"})
    assert view.policy is None and view.policy_gap is not None
    assert (view.rule, view.rule_code) == (REVIEW["en"].other_rule, None)


@pytest.mark.parametrize("language", LANGUAGES)
def test_a_code_the_console_does_not_know_is_shown_with_the_general_sentence(
    language: str,
) -> None:
    review = REVIEW[language]
    events = [
        {"event": "unknown", "at": START, "reason_code": None},
        {"event": "action.failed", "at": START, "reason_code": "NEW_CODE"},
    ]
    view = _view(
        language,
        reason_code="TENANT_RULE",
        approval_status="APPROVED",
        request_state="FAILED",
        outcome_reason_code="NEW_CODE",
        events=events,
        decided=DECIDED,
    )
    assert (view.reason, view.reason_code) == (review.other_reason, "TENANT_RULE")
    assert (view.outcome, view.outcome_code) == (review.other_reason, "NEW_CODE")
    assert [event.label for event in view.events] == [
        review.other_event,
        review.events["action.failed"],
    ]
    assert [event.reason for event in view.events] == [None, review.other_reason]


def test_a_blank_customer_name_is_not_available() -> None:
    for name in ("", "   ", chr(0xA0)):
        view = _view(customer={"name": name, "in_agent_scope": True})
        assert view.customer is None
        item = queue_item(customer={"name": name})
        [row] = inbox_view(gateway_queue(item).items, REVIEW["en"], "en", CLOCK, None).rows
        assert row.customer is None


def test_the_technical_details_name_the_request_in_full() -> None:
    found = gateway_approval()
    facts = {fact.label: fact.value for fact in _shown(found, "en").technical}
    assert facts["Request"] == str(found.request_id)
    assert found.action is not None and facts["Order"] == str(found.action.order_id)
    assert facts["Policy version"] == "3 · cdcdcdcdcdcd…"
    assert facts["Argument fingerprint"] == "abababababab…"
    assert facts["Approval deadline"] == "15 min from the request"


# --- the inbox and the overview -----------------------------------------------------------


@pytest.mark.parametrize(
    ("minutes", "es", "en", "urgent"),
    [
        (14, "quedan 14 min", "14 min left", False),
        (6, "quedan 6 min", "6 min left", False),
        (5.9, "quedan 5 min", "5 min left", True),
        (1, "queda 1 min", "1 min left", True),
        (0.5, "queda menos de 1 min", "less than 1 min left", True),
    ],
)
def test_the_time_left_in_the_inbox(minutes: float, es: str, en: str, urgent: bool) -> None:
    items = gateway_queue(queue_item(minutes=minutes)).items
    for language, expected in (("es", es), ("en", en)):
        [row] = inbox_view(items, REVIEW[language], language, CLOCK, None).rows
        assert (row.left, row.urgent) == (expected, urgent)


def test_the_inbox_keeps_the_gateways_order_and_invents_nothing() -> None:
    items = [queue_item(2, 3), queue_item(1, 9, action=None, customer=None)]
    queue = gateway_queue(*items).items
    view = inbox_view(queue, REVIEW["en"], "en", CLOCK, queue[1].approval_id)
    assert [row.approval_id for row in view.rows] == [item["approval_id"] for item in items]
    first, second = view.rows
    assert (first.selected, second.selected) == (False, True)
    for elsewhere in (None, uuid.uuid4()):  # no request, or one that is not on this page
        rows = inbox_view(queue, REVIEW["en"], "en", CLOCK, elsewhere).rows
        assert not any(row.selected for row in rows)
    assert first.amount is not None and first.amount.text == "€60.00"
    assert (second.customer, second.amount, second.order) == (None, None, None)
    assert view.read_at.text == "Read at 10:00 CET."


def test_the_overview_lists_only_states_that_have_a_count() -> None:
    overview = gateway_overview(decided_last_24h={"UNKNOWN": 1, "SUCCEEDED": 3, "FAILED": 0})
    view = overview_view(overview, REVIEW["en"], CLOCK)
    assert [(item.label, item.count) for item in view.decided] == [
        ("Executed", 3),
        ("Unconfirmed", 1),
    ]
