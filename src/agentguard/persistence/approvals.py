"""Approvals, gateway side: the reviewer's decision (T2) and the reviewer read model.

T2 (ADR-002), one transaction on one connection:

1. read the approval without a lock, inside the reviewer's tenant, to learn its request
   and the request's (immutable) `policy_version_id`; not found -> None (404);
2. locks in the global order: shared policy advisory lock -> request `FOR UPDATE` ->
   approval `FOR UPDATE` (the same order as T3/T4, so T2 can neither deadlock with nor
   slip between them);
3. with every lock held, read the approval's status and `expires_at >
   clock_timestamp()`, the policy status, and re-check that the reviewer is permitted
   for the request's tool in this tenant; `agentguard.domain.approvals.decide_review`
   decides;
4. apply it with conditional updates (`… AND status = ANY(...)`, `… AND state =
   ANY(...)`) plus one audit event; the caller commits. A conditional update that hits
   no row (unreachable under the locks) raises ReviewRaceError: the transaction rolls
   back and the store re-reads and reports the current state. Nothing ever overwrites
   a final state.

T2 does not re-check the requesting agent's scope (TASK-015): approving is not an
effect; T4, the linearization point, re-checks tenant and scope after its locks (a scope
lost meanwhile: REVOKED RESOURCE_OUT_OF_SCOPE, no refund, grant never consumed).

Audit events carry the action request's correlation id, so one id follows the whole
chain (requested -> approval_requested -> approved -> grant_issued -> executed). The
reviewer id and the reviewer call's own correlation id go into the payload. Payloads
never hold argument values.

Reads (GET /v1/approvals[/{id}]) are filtered by the reviewer's tenant and by
`reviewer_tool_permissions`, so an approval for a tool the reviewer may not review is
indistinguishable from one that does not exist.
"""

import dataclasses
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import Connection, Engine, Row, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import (
    ApplyReview,
    ApprovalStatus,
    ApprovalView,
    NotPending,
    NotVisible,
    ReviewReason,
    ReviewSnapshot,
    Verdict,
    decide_review,
)
from agentguard.domain.audit import Channel
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.locks import lock_policy_shared
from agentguard.testing.hooks import T2_AFTER_LOCKS, pause_point

REVIEWER_ACTOR_TYPE = "reviewer"
SERVICE_ACTOR = ("service", "gateway")

EVENT_APPROVED = "action.approved"
EVENT_REJECTED = "action.rejected"
EVENT_APPROVAL_EXPIRED = "action.approval_expired"
EVENT_REVOKED = "action.revoked"

_EVENTS = {
    ApprovalStatus.APPROVED: EVENT_APPROVED,
    ApprovalStatus.REJECTED: EVENT_REJECTED,
    ApprovalStatus.EXPIRED: EVENT_APPROVAL_EXPIRED,
    ApprovalStatus.REVOKED: EVENT_REVOKED,
}
# The audit reason of a revocation matches T3/T4 (`action.revoked`, POLICY_NOT_PUBLISHED).
_AUDIT_REASONS = {ReviewReason.POLICY_REVOKED: "POLICY_NOT_PUBLISHED"}


@dataclass(frozen=True, slots=True)
class ReviewOutcome:
    """What T2 committed (or found). `reason` is APPROVED / REJECTED when this call
    decided, else why it did not (APPROVAL_NOT_PENDING, APPROVAL_EXPIRED,
    POLICY_REVOKED)."""

    approval_id: uuid.UUID
    approval_status: ApprovalStatus
    action: StoredAction  # with the request's state after T2
    reason: ReviewReason


@dataclass(frozen=True, slots=True)
class ApprovalPage:
    items: tuple[ApprovalView, ...]
    next_cursor: uuid.UUID | None  # pass as `after` for the next page


class ReviewRaceError(Exception):
    """A conditional update under held locks hit no row; the transaction must roll back."""


class NotAReviewerError(Exception):
    """Only reviewer principals read or decide approvals."""


_LOCATE = text(
    "SELECT a.action_request_id, r.policy_version_id FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "WHERE a.tenant_id = :tenant_id AND a.id = :approval_id"
)
_LOCK_REQUEST = text(
    "SELECT id, state, effect, reason_code, rule_id, policy_version_id, correlation_id, "
    "request_hash, tool_id FROM action_requests "
    "WHERE tenant_id = :tenant_id AND id = :request_id FOR UPDATE"
)
_LOCK_APPROVAL = text(
    "SELECT id FROM approvals WHERE tenant_id = :tenant_id AND id = :approval_id FOR UPDATE"
)
# Separate statements after the locks, so the deadline is judged at this instant.
_CHECK_APPROVAL = text(
    "SELECT status, expires_at > clock_timestamp() AS unexpired FROM approvals "
    "WHERE tenant_id = :tenant_id AND id = :approval_id"
)
_PERMITTED = text(
    "SELECT EXISTS (SELECT 1 FROM reviewer_tool_permissions p "
    "JOIN reviewer_principals v ON v.tenant_id = p.tenant_id AND v.id = p.reviewer_id "
    "WHERE p.tenant_id = :tenant_id AND p.reviewer_id = :reviewer_id "
    "AND p.tool_id = :tool_id AND v.status = 'active')"
)
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)
_DECIDE_APPROVAL = text(
    "UPDATE approvals SET status = :target, reviewer_id = :reviewer_id, "
    "decided_at = clock_timestamp() "
    "WHERE tenant_id = :tenant_id AND id = :approval_id "
    "AND status = ANY(CAST(:allowed_from AS text[]))"
)
_SET_APPROVAL_STATUS = text(
    "UPDATE approvals SET status = :target "
    "WHERE tenant_id = :tenant_id AND id = :approval_id "
    "AND status = ANY(CAST(:allowed_from AS text[]))"
)
_SET_REQUEST_STATE = text(
    "UPDATE action_requests SET state = :target "
    "WHERE tenant_id = :tenant_id AND id = :request_id "
    "AND state = ANY(CAST(:allowed_from AS text[]))"
)
_CURRENT = text(
    "SELECT a.status AS approval_status, r.id, r.state, r.effect, r.reason_code, r.rule_id, "
    "r.policy_version_id, r.correlation_id, r.request_hash "
    "FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "WHERE a.tenant_id = :tenant_id AND a.id = :approval_id"
)
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)

# The reviewer read model. Visibility: the reviewer's tenant and a permission for the
# request's tool. Both statements are written out in full (no SQL is assembled).
_GET_VIEW = text(
    "SELECT a.id, a.status, a.created_at, a.expires_at, r.id AS request_id, "
    "r.state AS request_state, r.tool_id, r.tool_version, r.args_canonical, r.agent_id, "
    "g.name AS agent_name, r.reason_code, r.rule_id, r.policy_version_id "
    "FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "JOIN agent_principals g ON g.tenant_id = r.tenant_id AND g.id = r.agent_id "
    "WHERE a.tenant_id = :tenant_id AND a.id = :approval_id "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id)"
)
# Keyset pagination by (created_at, id). A PENDING approval past its deadline is not
# shown (it can no longer be approved); the expiry sweeper (T-011) will mark it EXPIRED.
# An unknown `after` id yields an empty page.
_LIST_VIEWS = text(
    "SELECT a.id, a.status, a.created_at, a.expires_at, r.id AS request_id, "
    "r.state AS request_state, r.tool_id, r.tool_version, r.args_canonical, r.agent_id, "
    "g.name AS agent_name, r.reason_code, r.rule_id, r.policy_version_id "
    "FROM approvals a "
    "JOIN action_requests r ON r.tenant_id = a.tenant_id AND r.id = a.action_request_id "
    "JOIN agent_principals g ON g.tenant_id = r.tenant_id AND g.id = r.agent_id "
    "WHERE a.tenant_id = :tenant_id AND a.status = :status "
    "AND EXISTS (SELECT 1 FROM reviewer_tool_permissions p WHERE p.tenant_id = a.tenant_id "
    "AND p.reviewer_id = :reviewer_id AND p.tool_id = r.tool_id) "
    "AND (a.status <> 'PENDING' OR a.expires_at > clock_timestamp()) "
    "AND (CAST(:after AS uuid) IS NULL OR (a.created_at, a.id) > "
    "(SELECT c.created_at, c.id FROM approvals c "
    "WHERE c.tenant_id = :tenant_id AND c.id = CAST(:after AS uuid))) "
    "ORDER BY a.created_at, a.id LIMIT :limit"
)


def _require_reviewer(principal: Principal) -> None:
    if principal.principal_type is not PrincipalType.REVIEWER:
        raise NotAReviewerError


def _to_action(row: Row[Any]) -> StoredAction:
    return StoredAction(
        id=row.id,
        state=ActionState(row.state),
        effect=row.effect,
        reason_code=str(row.reason_code),
        rule_id=None if row.rule_id is None else str(row.rule_id),
        policy_version_id=row.policy_version_id,
        correlation_id=row.correlation_id,
        request_hash=str(row.request_hash),
    )


def _to_view(row: Row[Any]) -> ApprovalView:
    return ApprovalView(
        id=row.id,
        status=ApprovalStatus(row.status),
        created_at=row.created_at,
        expires_at=row.expires_at,
        request_id=row.request_id,
        request_state=ActionState(row.request_state),
        tool_id=str(row.tool_id),
        tool_version=int(row.tool_version),
        args_canonical=str(row.args_canonical),
        agent_id=row.agent_id,
        agent_name=str(row.agent_name),
        reason_code=str(row.reason_code),
        rule_id=None if row.rule_id is None else str(row.rule_id),
        policy_version_id=row.policy_version_id,
    )


def _expect_one(connection: Connection, statement: Any, params: dict[str, object]) -> None:
    if connection.execute(statement, params).rowcount != 1:
        raise ReviewRaceError


def _apply(
    connection: Connection,
    reviewer: Principal,
    approval_id: uuid.UUID,
    action: StoredAction,
    decision: ApplyReview,
    reviewer_correlation_id: uuid.UUID,
    channel: Channel | None,
) -> None:
    # Each update may only start from the status / state observed under the locks.
    keys: dict[str, object] = {"tenant_id": reviewer.tenant_id, "approval_id": approval_id}
    approval_params = keys | {
        "target": decision.approval_status.value,
        "allowed_from": [ApprovalStatus.PENDING.value],
    }
    if decision.decided_by_reviewer:
        _expect_one(
            connection, _DECIDE_APPROVAL, approval_params | {"reviewer_id": reviewer.principal_id}
        )
    else:
        _expect_one(connection, _SET_APPROVAL_STATUS, approval_params)
    _expect_one(
        connection,
        _SET_REQUEST_STATE,
        {
            "tenant_id": reviewer.tenant_id,
            "request_id": action.id,
            "target": decision.request_state.value,
            "allowed_from": [ActionState.PENDING_APPROVAL.value],
        },
    )
    actor = (
        (REVIEWER_ACTOR_TYPE, str(reviewer.principal_id))
        if decision.decided_by_reviewer
        else SERVICE_ACTOR
    )
    payload: dict[str, JsonValue] = {
        "request_id": str(action.id),
        "approval_id": str(approval_id),
        "reason_code": _AUDIT_REASONS.get(decision.reason, decision.reason.value),
        "reviewer_id": str(reviewer.principal_id),
        "reviewer_correlation_id": str(reviewer_correlation_id),
    }
    if channel is not None:  # the console's routes only (TASK-044, DR-12)
        payload["channel"] = channel.value
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": reviewer.tenant_id,
            "actor_type": actor[0],
            "actor_id": actor[1],
            "event_type": _EVENTS[decision.approval_status],
            "correlation_id": action.correlation_id,  # the request's: one id per chain
            "payload": canonical_text(payload),
        },
    )


def review_approval(
    connection: Connection,
    reviewer: Principal,
    approval_id: uuid.UUID,
    verdict: Verdict,
    reviewer_correlation_id: uuid.UUID,
    channel: Channel | None = None,
) -> ReviewOutcome | None:
    """Run T2 on `connection` (the caller owns the transaction and commits it).

    None: no such approval visible to this reviewer (map to 404). Raises ReviewRaceError
    if a conditional update under the locks hits no row (the caller rolls back).

    `channel` is written into the audit event's payload and changes nothing else: the
    console's routes pass `Channel.CONSOLE`, the API-key routes nothing (TASK-044, DR-12).
    """
    _require_reviewer(reviewer)
    tenant_id = reviewer.tenant_id
    located = connection.execute(
        _LOCATE, {"tenant_id": tenant_id, "approval_id": approval_id}
    ).one_or_none()
    if located is None:
        return None
    policy_version_id: uuid.UUID | None = located.policy_version_id
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    request_row = connection.execute(
        _LOCK_REQUEST, {"tenant_id": tenant_id, "request_id": located.action_request_id}
    ).one()
    keys = {"tenant_id": tenant_id, "approval_id": approval_id}
    connection.execute(_LOCK_APPROVAL, keys).one()
    pause_point(T2_AFTER_LOCKS)

    approval_row = connection.execute(_CHECK_APPROVAL, keys).one()
    permitted = bool(
        connection.execute(
            _PERMITTED,
            {
                "tenant_id": tenant_id,
                "reviewer_id": reviewer.principal_id,
                "tool_id": request_row.tool_id,
            },
        ).scalar_one()
    )
    policy_status: str | None = None
    if policy_version_id is not None:
        policy_status = connection.execute(
            _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": policy_version_id}
        ).scalar_one_or_none()

    action = _to_action(request_row)
    snapshot = ReviewSnapshot(
        reviewer_permitted=permitted,
        approval_status=ApprovalStatus(approval_row.status),
        approval_unexpired=bool(approval_row.unexpired),
        request_state=action.state,
        policy_status=policy_status,
    )
    decision = decide_review(snapshot, verdict)
    if isinstance(decision, NotVisible):
        return None
    if isinstance(decision, NotPending):
        return ReviewOutcome(
            approval_id, decision.approval_status, action, ReviewReason.APPROVAL_NOT_PENDING
        )
    _apply(connection, reviewer, approval_id, action, decision, reviewer_correlation_id, channel)
    return ReviewOutcome(
        approval_id,
        decision.approval_status,
        dataclasses.replace(action, state=decision.request_state),
        decision.reason,
    )


def current_outcome(
    connection: Connection, reviewer: Principal, approval_id: uuid.UUID
) -> ReviewOutcome | None:
    """The approval's and request's current state, reported as not pending (409)."""
    row = connection.execute(
        _CURRENT, {"tenant_id": reviewer.tenant_id, "approval_id": approval_id}
    ).one_or_none()
    if row is None:
        return None
    return ReviewOutcome(
        approval_id,
        ApprovalStatus(row.approval_status),
        _to_action(row),
        ReviewReason.APPROVAL_NOT_PENDING,
    )


def get_approval(
    connection: Connection, reviewer: Principal, approval_id: uuid.UUID
) -> ApprovalView | None:
    _require_reviewer(reviewer)
    row = connection.execute(
        _GET_VIEW,
        {
            "tenant_id": reviewer.tenant_id,
            "reviewer_id": reviewer.principal_id,
            "approval_id": approval_id,
        },
    ).one_or_none()
    return None if row is None else _to_view(row)


def list_approvals(
    connection: Connection,
    reviewer: Principal,
    status: ApprovalStatus,
    limit: int,
    after: uuid.UUID | None,
) -> ApprovalPage:
    _require_reviewer(reviewer)
    rows = connection.execute(
        _LIST_VIEWS,
        {
            "tenant_id": reviewer.tenant_id,
            "reviewer_id": reviewer.principal_id,
            "status": status.value,
            "after": after,
            "limit": limit + 1,  # one more, to know whether another page exists
        },
    ).all()
    items = tuple(_to_view(row) for row in rows[:limit])
    next_cursor = items[-1].id if len(rows) > limit else None
    return ApprovalPage(items, next_cursor)


class ApprovalStore(Protocol):
    def list(
        self,
        reviewer: Principal,
        status: ApprovalStatus,
        limit: int,
        after: uuid.UUID | None,
    ) -> ApprovalPage:
        """One page of the reviewer's visible approvals with this status."""

    def get(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalView | None:
        """The approval if this reviewer may see it, else None."""

    def review(
        self,
        reviewer: Principal,
        approval_id: uuid.UUID,
        verdict: Verdict,
        correlation_id: uuid.UUID,
        channel: Channel | None = None,
    ) -> ReviewOutcome | None:
        """Run T2 in its own transaction and commit it; None if not visible. `channel`: the
        console's routes only."""


class EngineApprovalStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def list(
        self,
        reviewer: Principal,
        status: ApprovalStatus,
        limit: int,
        after: uuid.UUID | None,
    ) -> ApprovalPage:
        with self._engine.connect() as connection:
            return list_approvals(connection, reviewer, status, limit, after)

    def get(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalView | None:
        with self._engine.connect() as connection:
            return get_approval(connection, reviewer, approval_id)

    def review(
        self,
        reviewer: Principal,
        approval_id: uuid.UUID,
        verdict: Verdict,
        correlation_id: uuid.UUID,
        channel: Channel | None = None,
    ) -> ReviewOutcome | None:
        try:
            with self._engine.begin() as connection:
                return review_approval(
                    connection, reviewer, approval_id, verdict, correlation_id, channel
                )
        except ReviewRaceError:
            # Rolled back; report what the database holds now, never overwrite it.
            with self._engine.connect() as connection:
                return current_outcome(connection, reviewer, approval_id)
