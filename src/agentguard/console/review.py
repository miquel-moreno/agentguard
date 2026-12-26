"""What the overview, the inbox and the decision screen show (TASK-043; ADR-004 §8). Pure: the
gateway's answer, one language and one clock in, texts and drawing numbers out. The templates
only place them.

Nothing here is decided or worked out about money: the sums are the gateway's. A fact that the
gateway gave as `null` is "not available" with its reason, never zero. Every text that came
from the gateway is returned as it is, and the templates escape it. No sentence contains a
customer's name: it has an element of its own, because it can be any text in any direction.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from agentguard.console.catalogue_review import ReviewText, Step
from agentguard.console.confirmation import Verb
from agentguard.console.formatting import Clock, Day, Money, money, percent, share, utc
from agentguard.console.gateway import (
    GatewayApproval,
    GatewayNow,
    GatewayOverview,
    GatewayQueueItem,
    GatewayScale,
)
from agentguard.console.states import PRESENTATIONS, Mark, Situation, situation
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus

URGENT_MINUTES: Final = 5
DIGEST_PREFIX: Final = 12
PUBLISHED: Final = "published"


@dataclass(frozen=True)
class Moment:
    """A text with a time in it, and the time in UTC for `<time datetime>`."""

    text: str
    utc: str


@dataclass(frozen=True)
class Gap:
    """A missing fact: why it is missing."""

    reason: str


def _left(text: ReviewText, clock: Clock, deadline: datetime) -> str:
    minutes = clock.minutes_left(deadline)
    if minutes == 0:
        return text.under_a_minute_left
    if minutes == 1:
        return text.one_minute_left
    return text.minutes_left.format(minutes=minutes)


def _reason(text: ReviewText, code: str) -> str:
    return text.reasons.get(code, text.other_reason)


def when(text: ReviewText, clock: Clock, value: datetime) -> str:
    """`a las 00:12 CET`, `mañana a las 00:12 CET` or `el 2026-12-13 a las 00:12 CET`: the day
    in words from the page's own time (TASK-044)."""
    time = clock.time_of_day(value)
    match clock.day(value):
        case Day.TODAY:
            return text.today_at.format(time=time)
        case Day.TOMORROW:
            return text.tomorrow_at.format(time=time)
        case Day.OTHER:
            return text.day_at.format(date=clock.date(value), time=time)


# --- the overview -------------------------------------------------------------------------


@dataclass(frozen=True)
class StateCount:
    label: str
    count: int


@dataclass(frozen=True)
class OverviewView:
    pending: int
    needs_operator: int
    decided: tuple[StateCount, ...]
    read_at: Moment


def overview_view(overview: GatewayOverview, text: ReviewText, clock: Clock) -> OverviewView:
    counts = overview.decided_last_24h
    return OverviewView(
        pending=overview.pending,
        needs_operator=overview.needs_operator,
        decided=tuple(
            StateCount(text.states[state.value], counts[state])
            for state in ActionState
            if counts.get(state, 0) > 0
        ),
        read_at=_read_at(text, clock),
    )


def _read_at(text: ReviewText, clock: Clock) -> Moment:
    observed = clock.observed_at
    return Moment(text.read_at.format(when=when(text, clock, observed)), utc(observed))


# --- the inbox ----------------------------------------------------------------------------


@dataclass(frozen=True)
class RowView:
    approval_id: uuid.UUID
    customer: str | None
    amount: Money | None
    order: str | None
    left: str
    urgent: bool
    selected: bool  # its request is the one in the detail panel


@dataclass(frozen=True)
class InboxView:
    rows: tuple[RowView, ...]
    read_at: Moment


def inbox_view(
    items: list[GatewayQueueItem],
    text: ReviewText,
    language: str,
    clock: Clock,
    selected: uuid.UUID | None,
) -> InboxView:
    """In the gateway's order: the first to expire first. No row is selected if the request
    in the detail panel is not on this page of the queue (a decided one never is)."""
    return InboxView(
        tuple(
            RowView(
                approval_id=item.approval_id,
                customer=_shown_name(None if item.customer is None else item.customer.name),
                amount=(
                    None
                    if item.action is None
                    else money(item.action.amount_minor, item.action.currency, language)
                ),
                order=(
                    None
                    if item.action is None
                    else text.order_line.format(order=item.action.order_label)
                ),
                left=_left(text, clock, item.expires_at),
                urgent=clock.minutes_left(item.expires_at) <= URGENT_MINUTES,
                selected=item.approval_id == selected,
            )
            for item in items
        ),
        _read_at(text, clock),
    )


def _shown_name(name: str | None) -> str | None:
    """A blank name is no name: it would leave a hole where the person should be."""
    return None if name is None or not name.strip() else name


# --- the decision screen ------------------------------------------------------------------


@dataclass(frozen=True)
class StepView:
    label: str
    note: str
    mark: str
    current: bool


@dataclass(frozen=True)
class PartView:
    """One addend of the total, with the class of its colour."""

    label: str
    amount: Money
    kind: str


@dataclass(frozen=True)
class BarView:
    kind: str
    x: str
    width: str


@dataclass(frozen=True)
class RulerView:
    label: str
    bars: tuple[BarView, ...]
    automatic_x: str
    automatic_anchor: str  # which end of the text is at `automatic_x`
    automatic: str
    zero: str
    limit: str


@dataclass(frozen=True)
class NowView:
    title: Moment
    parts: tuple[PartView, ...]
    total: Money


@dataclass(frozen=True)
class AtRequestView:
    title: Moment
    total: Money


@dataclass(frozen=True)
class EventView:
    time: Moment
    label: str
    name: str
    reason: str | None
    reason_code: str | None


@dataclass(frozen=True)
class Fact:
    label: str
    value: str
    mono: bool = False


@dataclass(frozen=True)
class DecisionView:
    # Immutable: what a confirmation will be bound to (TASK-044).
    request_id: str
    args_fingerprint: str
    waiting: bool
    chip: str
    chip_kind: str
    deadline: Moment | None
    left: str | None
    amount: Money | None
    amount_gap: Gap | None
    customer: str | None
    customer_gap: Gap | None
    in_scope: bool
    brief: str
    reason: str
    reason_code: str
    steps: tuple[StepView, ...]
    message: str
    decided: Moment | None
    outcome: str | None
    outcome_code: str | None
    can_refresh: bool
    order: str | None
    order_total: str | None
    order_total_code: str | None
    order_gap: Gap | None
    rule: str
    rule_code: str | None
    policy: str | None
    policy_gap: Gap | None
    policy_published: bool
    at_request: AtRequestView | None
    at_request_gap: Gap | None
    now: NowView | None
    now_gap: Gap | None
    ruler: RulerView | None
    next_steps: tuple[Step, ...]
    approve: str  # the link to the confirmation page, when `waiting`
    advice: str | None  # what to do, beside the message (UNKNOWN)
    events: tuple[EventView, ...]
    events_truncated: bool
    technical: tuple[Fact, ...]


def _gap(found: GatewayApproval, text: ReviewText, field: str) -> Gap | None:
    code = found.missing.get(field)
    return None if code is None else Gap(text.gaps.get(code, text.other_reason))


def _brief(found: GatewayApproval, text: ReviewText, language: str) -> str:
    """One sentence from stored facts. "Above the automatic limit" is said only with the limit
    of the policy that decided, and only if the stored amount really is above it."""
    action = found.action
    agent = found.agent.name
    if action is None:
        return text.brief_unreadable.format(agent=agent)

    def amount(minor: int) -> str:
        return money(minor, action.currency, language).text

    facts = {
        "agent": agent,
        "amount": amount(action.amount_minor),
        "order": action.order_label,
    }
    scale, at_request = found.scale, found.cumulative.at_request
    if scale is not None:
        limit = scale.automatic_limit_minor
        if action.amount_minor > limit:
            return text.brief_over_limit.format(**facts, limit=amount(limit))
        if at_request is not None and at_request.amount_minor > limit:
            return text.brief_cumulative.format(
                **facts, limit=amount(limit), cumulative=amount(at_request.amount_minor)
            )
    return text.brief_other.format(**facts)


def _steps(
    found: GatewayApproval, state: Situation, text: ReviewText, clock: Clock
) -> tuple[StepView, ...]:
    notes = (clock.text(found.requested_at), *text.situations[state.value].notes)
    marks = PRESENTATIONS[state].steps
    return tuple(
        StepView(label, note, mark.value, mark is Mark.CURRENT)
        for label, note, mark in zip(text.steps, notes, marks, strict=True)
    )


def _decided(found: GatewayApproval, text: ReviewText, clock: Clock) -> Moment | None:
    decided = found.decided
    if decided is None:
        return None
    moment = when(text, clock, decided.decided_at)
    if found.approval_status is ApprovalStatus.REJECTED:
        mine, theirs = text.rejected_by_me, text.rejected_by
    else:  # approved, and possibly revoked later
        mine, theirs = text.approved_by_me, text.approved_by
    sentence = mine if decided.is_me else theirs
    return Moment(sentence.format(name=decided.reviewer_name, when=moment), utc(decided.decided_at))


def _rule(found: GatewayApproval, text: ReviewText, language: str) -> tuple[str, str | None]:
    """The rule in plain language, and its id when it has no translation."""
    rule_id = None if found.policy is None else found.policy.rule_id
    scale = found.scale
    if scale is not None:
        lower = money(scale.automatic_limit_minor, scale.currency, language).text
        upper = money(scale.approval_limit_minor, scale.currency, language).text
        return text.rule_band.format(lower=lower, upper=upper), None
    known = None if rule_id is None else text.rules.get(rule_id)
    return (text.other_rule, rule_id) if known is None else (known, None)


def _now(now: GatewayNow, currency: str, text: ReviewText, language: str, clock: Clock) -> NowView:
    addends = (
        ("refunded", text.already_refunded, now.refunded_before_minor),
        ("reserved", text.reserved, now.in_flight_before_minor),
        ("own", text.this_request, now.own_minor),
    )
    return NowView(
        Moment(text.now.format(time=clock.text(now.observed_at)), utc(now.observed_at)),
        tuple(
            PartView(label, money(minor, currency, language), kind)
            for kind, label, minor in addends
        ),
        money(now.total_minor, currency, language),
    )


def _ruler(now: GatewayNow, scale: GatewayScale, text: ReviewText, language: str) -> RulerView:
    """The parts of the total as bars from zero to the approval limit. What is over the limit
    does not fit: the bars stop at the end, and the figures beside them say how much it is."""

    def amount(minor: int) -> str:
        return money(minor, scale.currency, language).text

    whole = scale.approval_limit_minor
    bars, start = [], 0
    for kind, minor in (
        ("refunded", now.refunded_before_minor),
        ("reserved", now.in_flight_before_minor),
        ("own", now.own_minor),
    ):
        left, right = share(start, whole), share(start + minor, whole)
        if right > left:
            bars.append(BarView(kind, percent(left), percent(right - left)))
        start += minor
    automatic = amount(scale.automatic_limit_minor)
    automatic_at = share(scale.automatic_limit_minor, whole)
    return RulerView(
        label=text.ruler.format(
            total=amount(now.total_minor), automatic=automatic, limit=amount(whole)
        ),
        bars=tuple(bars),
        automatic_x=percent(automatic_at),
        automatic_anchor="start" if automatic_at <= 5_000 else "end",
        automatic=text.automatic_mark.format(limit=automatic),
        zero=amount(0),
        limit=amount(whole),
    )


def _events(found: GatewayApproval, text: ReviewText, clock: Clock) -> tuple[EventView, ...]:
    return tuple(
        EventView(
            time=Moment(clock.precise(event.at), utc(event.at)),
            label=text.events.get(event.event, text.other_event),
            name=event.event,
            reason=None if event.reason_code is None else _reason(text, event.reason_code),
            reason_code=event.reason_code,
        )
        for event in found.events
    )


def _technical(found: GatewayApproval, text: ReviewText) -> tuple[Fact, ...]:
    policy = found.policy
    version = (
        text.not_available
        if policy is None
        else f"{policy.version} · {policy.sha256[:DIGEST_PREFIX]}…"
    )
    minutes = found.approval_window_seconds // 60
    return (
        Fact(text.request, str(found.request_id), mono=True),
        Fact(
            text.order,
            text.not_available if found.action is None else str(found.action.order_id),
            mono=found.action is not None,
        ),
        Fact(text.tool, f"{found.tool.id} · v{found.tool.version}", mono=True),
        Fact(text.agent, found.agent.name, mono=True),
        Fact(text.policy_version, version, mono=policy is not None),
        Fact(text.fingerprint, f"{found.args_fingerprint[:DIGEST_PREFIX]}…", mono=True),
        Fact(text.approval_deadline, text.window.format(minutes=minutes)),
    )


def decision_view(
    found: GatewayApproval, tenant: str, text: ReviewText, language: str, clock: Clock
) -> DecisionView:
    in_time = clock.in_time(found.expires_at)
    state = situation(
        found.approval_status,
        found.request_state,
        in_time=in_time,
        decided=found.decided is not None,
    )
    waiting = state is Situation.WAITING
    words, shape = text.situations[state.value], PRESENTATIONS[state]
    action, order, policy = found.action, found.order, found.policy
    at_request, now, scale = found.cumulative.at_request, found.cumulative.now, found.scale
    amount = None if action is None else money(action.amount_minor, action.currency, language)
    total = None if order is None else money(order.total_minor, order.currency, language)
    customer = None if found.customer is None else _shown_name(found.customer.name)
    rule, rule_code = _rule(found, text, language)

    deadline = left = None
    if waiting:
        deadline = text.expires_at
        left = _left(text, clock, found.expires_at)
    elif state in (Situation.ELAPSED, Situation.EXPIRED):
        deadline = text.expired_at

    return DecisionView(
        request_id=str(found.request_id),
        args_fingerprint=found.args_fingerprint,
        waiting=waiting,
        chip=words.chip,
        chip_kind=shape.chip,
        deadline=(
            None
            if deadline is None
            else Moment(
                deadline.format(when=when(text, clock, found.expires_at)), utc(found.expires_at)
            )
        ),
        left=left,
        amount=amount,
        amount_gap=_gap(found, text, "action"),
        customer=customer,
        customer_gap=_gap(found, text, "customer"),
        in_scope=found.customer is not None and found.customer.in_agent_scope,
        brief=_brief(found, text, language),
        reason=_reason(text, found.reason_code),
        reason_code=found.reason_code,
        steps=_steps(found, state, text, clock),
        message=words.message,
        decided=_decided(found, text, clock),
        outcome=(
            None if found.outcome_reason_code is None else _reason(text, found.outcome_reason_code)
        ),
        outcome_code=found.outcome_reason_code,
        can_refresh=shape.can_refresh,
        order=None if action is None else action.order_label,
        order_total=None if total is None else text.order_total.format(total=total.text),
        order_total_code=None if total is None else total.code_beside,
        order_gap=_gap(found, text, "order"),
        rule=rule,
        rule_code=rule_code,
        policy=(
            None
            if policy is None
            else text.policy_line.format(tenant=tenant, version=policy.version)
        ),
        policy_gap=_gap(found, text, "policy"),
        policy_published=policy is not None and policy.status == PUBLISHED,
        at_request=(
            None
            if at_request is None or action is None
            else AtRequestView(
                Moment(
                    text.at_request.format(time=clock.text(at_request.observed_at)),
                    utc(at_request.observed_at),
                ),
                money(at_request.amount_minor, action.currency, language),
            )
        ),
        at_request_gap=(_gap(found, text, "cumulative.at_request") or _gap(found, text, "action")),
        now=(
            None
            if now is None or action is None
            else _now(now, action.currency, text, language, clock)
        ),
        now_gap=_gap(found, text, "cumulative.now"),
        ruler=None if now is None or scale is None else _ruler(now, scale, text, language),
        next_steps=text.next_steps,
        approve=text.action_approve if amount is None else text.approve.format(amount=amount.text),
        advice=text.unknown_advice if state is Situation.UNKNOWN else None,
        events=_events(found, text, clock),
        events_truncated="events" in found.missing,
        technical=_technical(found, text),
    )


# --- deciding (TASK-044) ------------------------------------------------------------------


def decidable(found: GatewayApproval, clock: Clock) -> bool:
    """Only the stored pair `PENDING`/`PENDING_APPROVAL`, before its deadline, gets a form. T2
    judges the deadline again: this only decides what the page offers."""
    state = situation(
        found.approval_status,
        found.request_state,
        in_time=clock.in_time(found.expires_at),
        decided=found.decided is not None,
    )
    return state is Situation.WAITING


@dataclass(frozen=True)
class ConfirmView:
    """The confirmation page (ADR-004 §8: what, how much, which currency, for whom, which order,
    until when, and what follows). Approve and reject have the same fields."""

    verb: str
    title: str
    action: str
    amount: Money | None
    amount_gap: Gap | None
    currency: str | None
    customer: str | None
    customer_gap: Gap | None
    order: str | None
    order_total: str | None
    order_total_code: str | None
    order_gap: Gap | None
    deadline: Moment
    left: str
    consequence: str
    submit: str


def confirm_view(
    found: GatewayApproval, verb: Verb, text: ReviewText, language: str, clock: Clock
) -> ConfirmView:
    action, order = found.action, found.order
    amount = None if action is None else money(action.amount_minor, action.currency, language)
    total = None if order is None else money(order.total_minor, order.currency, language)
    approving = verb is Verb.APPROVE
    if amount is None:
        submit = text.action_approve if approving else text.action_reject
    else:
        submit = (text.confirm_approve if approving else text.confirm_reject).format(
            amount=amount.text
        )
    return ConfirmView(
        verb=verb.value,
        title=text.confirm_approve_title if approving else text.confirm_reject_title,
        action=text.action_approve if approving else text.action_reject,
        amount=amount,
        amount_gap=_gap(found, text, "action"),
        currency=None if action is None else action.currency,
        customer=None if found.customer is None else _shown_name(found.customer.name),
        customer_gap=_gap(found, text, "customer"),
        order=None if action is None else action.order_label,
        order_total=None if total is None else text.order_total.format(total=total.text),
        order_total_code=None if total is None else total.code_beside,
        order_gap=_gap(found, text, "order"),
        deadline=Moment(
            text.expires_at.format(when=when(text, clock, found.expires_at)),
            utc(found.expires_at),
        ),
        left=_left(text, clock, found.expires_at),
        consequence=text.approve_consequence if approving else text.reject_consequence,
        submit=submit,
    )


@dataclass(frozen=True)
class AttemptNote:
    """What the decision screen says about a decision that the gateway did not record (409).
    From the verb the reviewer tried and the stored state only: never from the `POST` answer."""

    title: str
    text: str
    kind: str  # a colour class of tokens.css


def attempt_note(found: GatewayApproval, verb: Verb, text: ReviewText, clock: Clock) -> AttemptNote:
    decided = found.decided
    if decided is None:
        # Expired or withdrawn before anyone decided: the matrix's words say what it is.
        return AttemptNote(text.not_recorded_title, text.not_recorded, "c-warn")
    moment = when(text, clock, decided.decided_at)
    stored = Verb.REJECT if found.approval_status is ApprovalStatus.REJECTED else Verb.APPROVE
    if decided.is_me and stored is verb:
        # A double submit: the reviewer's own decision, not an error (ADR-004 §8, "Races").
        sentence = text.you_approved if stored is Verb.APPROVE else text.you_rejected
        return AttemptNote(text.recorded, sentence.format(when=moment), "c-neu")
    if decided.is_me:
        sentence = text.you_had_approved if stored is Verb.APPROVE else text.you_had_rejected
        return AttemptNote(text.already_decided, sentence.format(when=moment), "c-warn")
    sentence = text.other_approved if stored is Verb.APPROVE else text.other_rejected
    return AttemptNote(
        text.decided_by_other,
        sentence.format(name=decided.reviewer_name, when=moment),
        "c-warn",
    )
