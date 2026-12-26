"""What the reviewer console reads about requests (TASK-043; ADR-004 §5, Amendment 1 DR-08,
Amendment 5). Runs as `agentguard_gateway`.

**One snapshot.** Each public method is one `REPEATABLE READ, READ ONLY` transaction: every
number on a screen was true at the same instant, and PostgreSQL refuses a write (SQLSTATE
25006) whatever the code says. `now()` is that transaction's time on the database clock, and
it is returned as `observed_at`; no other clock is used. Nothing is locked.

**Scope.** Every statement that finds a request filters by the session's tenant and by the
reviewer's permitted tools, with the rule of `/v1/approvals`
(`agentguard.persistence.approvals`): the counts, the queue, the detail. The joins carry the
tenant. So another tenant's approval, one for a tool the reviewer may not decide on and one
that does not exist are the same `None`.

**Facts.** The amount, the currency and the order of a refund come from the stored canonical
arguments (immutable), never from another table. A fact that is missing or unusable is None
with a `FactGap`, never zero.

The refund totals "now" are the parts of T4's own prefix (`persistence.cumulative`), read
without locks: they inform the reviewer, and T4 will compute them again.
"""

import dataclasses
import datetime
import re
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Final, Protocol

from sqlalchemy import Connection, Engine, Row, text
from sqlalchemy.exc import DataError

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.audit import CATALOGUE, Channel
from agentguard.domain.execution import MAX_STORED_ARGS_BYTES
from agentguard.domain.policy import REASON_CODE_PATTERN
from agentguard.domain.review_facts import ApprovalScale, FactGap, approval_scale, clip_name
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.domain.tools import (
    RefundCreateArgsV1,
    ToolArgsError,
    UnknownToolError,
    validate_tool_call,
)
from agentguard.persistence.approvals import NotAReviewerError
from agentguard.persistence.cumulative import IN_FLIGHT_STATES, cumulative_parts
from agentguard.persistence.policies import PublishedPolicy, load_published_policy

# More events than any request gets from the code paths that exist. If there are more, the
# latest are kept: the one that ended the request is among them.
MAX_EVENTS: Final = 100
UNKNOWN_EVENT: Final = "unknown"
_REASON_CODE: Final = re.compile(REASON_CODE_PATTERN)


# --- what is returned ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Overview:
    pending: int
    decided_last_24h: Mapping[str, int]  # by the request's state now
    needs_operator: int
    observed_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class RefundAction:
    """The validated, immutable arguments of a `refund.create` request."""

    order_id: uuid.UUID
    amount_minor: int
    currency: str


@dataclass(frozen=True, slots=True)
class QueuePosition:
    """The last item of a page: the queue's order is `(expires_at, id)`."""

    expires_at: datetime.datetime
    approval_id: uuid.UUID


@dataclass(frozen=True, slots=True)
class QueueItem:
    approval_id: uuid.UUID
    request_id: uuid.UUID
    action: RefundAction | None
    customer_name: str | None
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class QueuePage:
    items: tuple[QueueItem, ...]
    next_after: QueuePosition | None
    observed_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class CustomerFacts:
    name: str
    in_agent_scope: bool


@dataclass(frozen=True, slots=True)
class OrderFacts:
    total_minor: int
    refunded_minor: int
    currency: str


@dataclass(frozen=True, slots=True)
class PolicyFacts:
    version: int
    rule_id: str | None
    status: str
    sha256: str


@dataclass(frozen=True, slots=True)
class CumulativeNow:
    refunded_before_minor: int
    in_flight_before_minor: int
    own_minor: int

    @property
    def total_minor(self) -> int:
        return self.refunded_before_minor + self.in_flight_before_minor + self.own_minor


@dataclass(frozen=True, slots=True)
class Decided:
    reviewer_name: str
    is_me: bool
    decided_at: datetime.datetime
    channel: str | None = None  # `console`, from the decision's audit event (TASK-044)


@dataclass(frozen=True, slots=True)
class ReviewBinding:
    """What a console decision must name (ADR-004 §5, "Review binding"; TASK-044): both values
    are immutable once the request exists."""

    request_id: uuid.UUID
    args_fingerprint: str


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    event: str  # a name of the audit catalogue, or `unknown`
    at: datetime.datetime
    reason_code: str | None


@dataclass(frozen=True, slots=True)
class ApprovalDetail:
    approval_id: uuid.UUID
    request_id: uuid.UUID
    args_fingerprint: str
    agent_name: str
    tool_id: str
    tool_version: int
    action: RefundAction | None
    customer: CustomerFacts | None
    order: OrderFacts | None
    policy: PolicyFacts | None
    scale: ApprovalScale | None
    reason_code: str
    approval_status: ApprovalStatus
    request_state: ActionState
    requested_at: datetime.datetime
    expires_at: datetime.datetime
    observed_at: datetime.datetime
    cumulative_at_request_minor: int | None
    cumulative_now: CumulativeNow | None
    decided: Decided | None
    outcome_reason_code: str | None
    events: tuple[TimelineEvent, ...]
    missing: Mapping[str, str]  # field -> FactGap or a policy failure's reason code


# --- statements ---------------------------------------------------------------------------

_SNAPSHOT = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_NOW = text("SELECT now()")

# The visibility rule is written out in every statement (no SQL is assembled).
_PENDING = text(
    "SELECT count(*) FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "WHERE a.tenant_id = :tenant_id AND a.status = 'PENDING' AND a.expires_at > now() "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id)"
)
# What a reviewer decided, by what became of it.
_DECIDED = text(
    "SELECT r.state, count(*) AS n FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "WHERE a.tenant_id = :tenant_id AND a.decided_at > now() - interval '24 hours' "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id) "
    "GROUP BY r.state ORDER BY r.state"
)
# UNKNOWN always. EXECUTING and AUTHORIZED on the conditions under which the reconciler picks
# them up (`persistence.reconcile`: `_STUCK_EXECUTIONS`, `_ABANDONED_DISPATCHES`), the grace
# included. Not only approvals: also requests the policy allowed by itself.
_NEEDS_OPERATOR = text(
    "SELECT count(*) FROM action_requests r "
    "LEFT JOIN execution_grants g ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
    "WHERE r.tenant_id = :tenant_id "
    "AND r.state IN ('UNKNOWN', 'EXECUTING', 'AUTHORIZED') "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = r.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id) "
    "AND (r.state = 'UNKNOWN' "
    "OR (r.state = 'EXECUTING' AND (g.id IS NULL OR g.status <> 'ISSUED' "
    "OR g.expires_at + CAST(:grace AS interval) <= now() "
    "OR EXISTS (SELECT 1 FROM refunds f "
    "WHERE f.tenant_id = r.tenant_id AND f.action_request_id = r.id))) "
    "OR (r.state = 'AUTHORIZED' AND g.id IS NULL "
    "AND r.updated_at + CAST(:grace AS interval) <= now()))"
)
# Keyset pagination by (expires_at, id): the position is in the cursor, so a page does not
# depend on the approval it started after still being there.
_QUEUE = text(
    "SELECT a.id, a.expires_at, r.id AS request_id, r.tool_id, r.tool_version, "
    "r.args_canonical, left(c.name, 201) AS customer_name "
    "FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "LEFT JOIN orders o ON o.tenant_id = r.tenant_id AND o.id = r.resource_id "
    "LEFT JOIN customers c ON c.tenant_id = o.tenant_id AND c.id = o.customer_id "
    "WHERE a.tenant_id = :tenant_id AND a.status = 'PENDING' AND a.expires_at > now() "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id) "
    "AND (CAST(:after_expires_at AS timestamptz) IS NULL OR (a.expires_at, a.id) > "
    "(CAST(:after_expires_at AS timestamptz), CAST(:after_id AS uuid))) "
    "ORDER BY a.expires_at, a.id LIMIT :limit"
)
_DETAIL = text(
    "SELECT a.id, a.status, a.expires_at, a.reviewer_id, a.decided_at, w.name AS decided_by, "
    "r.id AS request_id, r.state, r.tool_id, r.tool_version, r.args_canonical, "
    "r.args_fingerprint, r.reason_code, r.rule_id, r.cumulative_minor, r.created_at, "
    "g.name AS agent_name, "
    "v.id AS version_id, v.version, v.status AS policy_status, v.sha256, "
    "o.id AS order_id, o.total_minor, o.refunded_minor, o.currency, "
    "c.id AS customer_id, left(c.name, 201) AS customer_name, "
    "EXISTS (SELECT 1 FROM agent_subject_scopes s WHERE s.tenant_id = r.tenant_id "
    "AND s.agent_id = r.agent_id AND s.customer_id = c.id) AS in_agent_scope, "
    "now() AS observed_at "
    "FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "JOIN agent_principals g ON g.tenant_id = r.tenant_id AND g.id = r.agent_id "
    "LEFT JOIN reviewer_principals w ON w.tenant_id = a.tenant_id AND w.id = a.reviewer_id "
    "LEFT JOIN policy_versions v ON v.tenant_id = r.tenant_id AND v.id = r.policy_version_id "
    "LEFT JOIN orders o ON o.tenant_id = r.tenant_id AND o.id = r.resource_id "
    "LEFT JOIN customers c ON c.tenant_id = o.tenant_id AND c.id = o.customer_id "
    "WHERE a.tenant_id = :tenant_id AND a.id = :approval_id "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id)"
)
# The values a console decision is checked against before T2 (TASK-044), with the scope of
# `_DETAIL`: the session's tenant and the reviewer's permitted tools.
_BINDING = text(
    "SELECT r.id AS request_id, r.args_fingerprint FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "WHERE a.tenant_id = :tenant_id AND a.id = :approval_id "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id)"
)
# Through which door the reviewer's decision came: the `channel` of its audit event, written
# by T2 for the console's routes only (TASK-044). Only after `_DETAIL` found the request.
_CHANNEL = text(
    "SELECT payload ->> 'channel' AS channel FROM audit_events "
    "WHERE tenant_id = :tenant_id AND payload ->> 'request_id' = :request_id "
    "AND event_type IN ('action.approved', 'action.rejected') "
    "ORDER BY id LIMIT 1"
)
# Only after `_DETAIL` found the request in the reviewer's scope. Names, times and reason
# codes: never the actor or the rest of a payload. Served by ix_audit_events_tenant_request.
_EVENTS = text(
    "SELECT event_type, occurred_at, payload ->> 'reason_code' AS reason_code "
    "FROM audit_events "
    "WHERE tenant_id = :tenant_id AND payload ->> 'request_id' = :request_id "
    "ORDER BY id DESC LIMIT :limit"
)


# --- rows to facts ------------------------------------------------------------------------


def _refund(tool_id: str, tool_version: int, args_canonical: str) -> RefundAction | None:
    """The stored arguments as the executor will read them; None if it would refuse them, or
    if the tool is not a refund."""
    try:
        raw = parse_strict_json(args_canonical.encode("utf-8"), MAX_STORED_ARGS_BYTES)
        args = validate_tool_call(tool_id, tool_version, raw).args
    except (StrictJsonError, UnicodeEncodeError, ToolArgsError, UnknownToolError):
        return None
    if not isinstance(args, RefundCreateArgsV1):
        return None
    return RefundAction(args.order_id, args.amount_minor, args.currency)


def _policy(row: Row[Any]) -> PolicyFacts | None:
    if row.version_id is None:
        return None
    rule_id = None if row.rule_id is None else str(row.rule_id)
    return PolicyFacts(int(row.version), rule_id, str(row.policy_status), str(row.sha256))


def _customer(row: Row[Any]) -> CustomerFacts | None:
    if row.customer_id is None:
        return None
    return CustomerFacts(clip_name(str(row.customer_name)), bool(row.in_agent_scope))


def _order(row: Row[Any]) -> OrderFacts | None:
    if row.order_id is None:
        return None
    return OrderFacts(int(row.total_minor), int(row.refunded_minor), str(row.currency))


def _decided(row: Row[Any], reviewer: Principal) -> Decided | None:
    if row.reviewer_id is None or row.decided_at is None:
        return None
    return Decided(str(row.decided_by), row.reviewer_id == reviewer.principal_id, row.decided_at)


def _event(row: Row[Any]) -> TimelineEvent:
    """Another process could have inserted a false event (docs/GUARANTEES.md), so neither
    text is trusted: a name that the catalogue lacks is `unknown`, and a reason code that has
    not the form of one is left out."""
    name = str(row.event_type)
    spec = CATALOGUE.get(name)
    reason = row.reason_code
    usable = isinstance(reason, str) and _REASON_CODE.fullmatch(reason) is not None
    return TimelineEvent(
        name if spec is not None and spec.request_scoped else UNKNOWN_EVENT,
        row.occurred_at,
        reason if usable else None,
    )


def outcome_reason(state: ActionState, events: tuple[TimelineEvent, ...]) -> str | None:
    """The reason of the event that brought the request to its final state."""
    if state not in FINAL_STATES:
        return None
    for event in reversed(events):
        spec = CATALOGUE.get(event.event)
        if spec is not None and spec.leads_to is state:
            return event.reason_code
    return None


def _cumulative_now(
    connection: Connection, tenant_id: uuid.UUID, request_id: uuid.UUID, action: RefundAction
) -> CumulativeNow | FactGap:
    # A savepoint: an amount that PostgreSQL cannot read must not cost the rest of the page.
    try:
        with connection.begin_nested():
            parts = cumulative_parts(connection, tenant_id, action.order_id, request_id)
    except DataError:
        return FactGap.NOT_COMPUTED
    if parts is None:
        return FactGap.ORDER_NOT_FOUND
    if parts.refunded_before_minor < 0 or parts.in_flight_before_minor < 0:
        return FactGap.NOT_COMPUTED
    return CumulativeNow(
        parts.refunded_before_minor, parts.in_flight_before_minor, action.amount_minor
    )


def _scale(
    connection: Connection, tenant_id: uuid.UUID, row: Row[Any], action: RefundAction | None
) -> ApprovalScale | str:
    """The limits of the published policy, if it is the version that decided this request and
    this request fell in its "a person decides" band. Otherwise why there is none."""
    published = load_published_policy(connection, tenant_id)
    if not isinstance(published, PublishedPolicy):
        return published.reason_code
    if published.meta.policy_version_id != row.version_id:
        return FactGap.OTHER_VERSION
    scale = approval_scale(published.document)
    if (
        scale is None
        or action is None
        or (scale.approval_rule_id, scale.currency) != (row.rule_id, action.currency)
    ):
        return FactGap.OTHER_SHAPE
    return scale


def _detail(connection: Connection, reviewer: Principal, row: Row[Any]) -> ApprovalDetail:
    tenant_id = reviewer.tenant_id
    state = ActionState(row.state)
    missing: dict[str, str] = {}

    action = _refund(str(row.tool_id), int(row.tool_version), str(row.args_canonical))
    if action is None:
        missing["action"] = FactGap.ARGUMENTS_UNUSABLE
    customer, order, policy = _customer(row), _order(row), _policy(row)
    if customer is None:
        missing["customer"] = FactGap.ORDER_NOT_FOUND
    if order is None:
        missing["order"] = FactGap.ORDER_NOT_FOUND
    if policy is None:
        missing["policy"] = FactGap.POLICY_NOT_FOUND

    at_request = None if row.cumulative_minor is None else int(row.cumulative_minor)
    if at_request is None:
        missing["cumulative.at_request"] = FactGap.NOT_RECORDED
    now: CumulativeNow | FactGap
    if action is None:
        now = FactGap.ARGUMENTS_UNUSABLE
    elif state.value not in IN_FLIGHT_STATES:
        # Its own reservation is over: a paid refund is already in the refunded part, and
        # adding the request's amount to it would count it twice.
        now = FactGap.REQUEST_FINISHED
    else:
        now = _cumulative_now(connection, tenant_id, row.request_id, action)
    if isinstance(now, FactGap):
        missing["cumulative.now"] = now
    scale = _scale(connection, tenant_id, row, action)
    if not isinstance(scale, ApprovalScale):
        missing["scale"] = str(scale)

    found = connection.execute(
        _EVENTS,
        {"tenant_id": tenant_id, "request_id": str(row.request_id), "limit": MAX_EVENTS + 1},
    ).all()
    if len(found) > MAX_EVENTS:
        missing["events"] = FactGap.TRUNCATED
    events = tuple(_event(event) for event in reversed(found[:MAX_EVENTS]))
    outcome = outcome_reason(state, events)
    if outcome is None and state in FINAL_STATES:
        missing["outcome_reason_code"] = FactGap.NOT_RECORDED
    decided = _decided(row, reviewer)
    if decided is not None:
        # The decision's own event says which door it came through; an API key's, and every
        # decision before TASK-044, says nothing. Any other value is not believed.
        channel = connection.execute(
            _CHANNEL, {"tenant_id": tenant_id, "request_id": str(row.request_id)}
        ).scalar_one_or_none()
        if channel in {c.value for c in Channel}:
            decided = dataclasses.replace(decided, channel=channel)
        else:
            missing["decided.channel"] = FactGap.NOT_RECORDED

    return ApprovalDetail(
        approval_id=row.id,
        request_id=row.request_id,
        args_fingerprint=str(row.args_fingerprint),
        agent_name=str(row.agent_name),
        tool_id=str(row.tool_id),
        tool_version=int(row.tool_version),
        action=action,
        customer=customer,
        order=order,
        policy=policy,
        scale=scale if isinstance(scale, ApprovalScale) else None,
        reason_code=str(row.reason_code),
        approval_status=ApprovalStatus(row.status),
        request_state=state,
        requested_at=row.created_at,
        expires_at=row.expires_at,
        observed_at=row.observed_at,
        cumulative_at_request_minor=at_request,
        cumulative_now=None if isinstance(now, FactGap) else now,
        decided=decided,
        outcome_reason_code=outcome,
        events=events,
        missing={field: str(code) for field, code in missing.items()},
    )


# --- the store ----------------------------------------------------------------------------


class ConsoleReadStore(Protocol):
    def overview(self, reviewer: Principal, grace_seconds: int) -> Overview: ...

    def queue(self, reviewer: Principal, limit: int, after: QueuePosition | None) -> QueuePage: ...

    def detail(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalDetail | None: ...

    def binding(self, reviewer: Principal, approval_id: uuid.UUID) -> ReviewBinding | None: ...


def _scope(reviewer: Principal) -> dict[str, object]:
    if reviewer.principal_type is not PrincipalType.REVIEWER:
        raise NotAReviewerError
    return {"tenant_id": reviewer.tenant_id, "reviewer_id": reviewer.principal_id}


class EngineConsoleReadStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    @contextmanager
    def _snapshot(self) -> Iterator[Connection]:
        """The one transaction of a read. It is rolled back: there is nothing to commit."""
        with self._engine.connect() as connection:
            connection.execute(_SNAPSHOT)  # before any query, or PostgreSQL refuses it
            yield connection

    def overview(self, reviewer: Principal, grace_seconds: int) -> Overview:
        scope = _scope(reviewer)
        grace = datetime.timedelta(seconds=grace_seconds)
        with self._snapshot() as connection:
            return Overview(
                pending=int(connection.execute(_PENDING, scope).scalar_one()),
                decided_last_24h={
                    ActionState(row.state).value: int(row.n)
                    for row in connection.execute(_DECIDED, scope)
                },
                needs_operator=int(
                    connection.execute(_NEEDS_OPERATOR, {**scope, "grace": grace}).scalar_one()
                ),
                observed_at=connection.execute(_NOW).scalar_one(),
            )

    def queue(self, reviewer: Principal, limit: int, after: QueuePosition | None) -> QueuePage:
        parameters = {
            **_scope(reviewer),
            "after_expires_at": None if after is None else after.expires_at,
            "after_id": None if after is None else after.approval_id,
            "limit": limit + 1,  # one more, to know whether there is a next page
        }
        with self._snapshot() as connection:
            rows = connection.execute(_QUEUE, parameters).all()
            observed_at = connection.execute(_NOW).scalar_one()
        items = tuple(
            QueueItem(
                approval_id=row.id,
                request_id=row.request_id,
                action=_refund(str(row.tool_id), int(row.tool_version), str(row.args_canonical)),
                customer_name=(
                    None if row.customer_name is None else clip_name(str(row.customer_name))
                ),
                expires_at=row.expires_at,
            )
            for row in rows[:limit]
        )
        more = len(rows) > limit
        last = QueuePosition(items[-1].expires_at, items[-1].approval_id) if more else None
        return QueuePage(items, last, observed_at)

    def detail(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalDetail | None:
        parameters = {**_scope(reviewer), "approval_id": approval_id}
        with self._snapshot() as connection:
            row = connection.execute(_DETAIL, parameters).one_or_none()
            return None if row is None else _detail(connection, reviewer, row)

    def binding(self, reviewer: Principal, approval_id: uuid.UUID) -> ReviewBinding | None:
        """The request and the fingerprint of an approval in the reviewer's scope; None for the
        identical 404. Read without locks: neither value ever changes."""
        parameters = {**_scope(reviewer), "approval_id": approval_id}
        with self._snapshot() as connection:
            row = connection.execute(_BINDING, parameters).one_or_none()
        if row is None:
            return None
        return ReviewBinding(row.request_id, str(row.args_fingerprint))
