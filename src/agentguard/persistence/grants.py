"""Gateway side of execution: grant issuance (T3) and recording an unknown outcome.

T3 (ADR-002), one transaction, run after T1 (allow) or T2 (approved) committed an
AUTHORIZED request:

1. read the request's `policy_version_id` (immutable, no lock needed);
2. locks in the global order: shared policy advisory lock -> `SELECT … FOR UPDATE` the
   request -> (effect `require_approval`) `SELECT … FOR UPDATE` its approval;
3. read `clock_timestamp()` (and the approval's status and deadline, the policy
   status) now that every lock is held, and let
   `agentguard.domain.approvals.decide_grant` decide:
   - request no longer AUTHORIZED, an effect other than allow/require_approval, or a
     read-only tool (served by the gateway in transaction R, never granted; TASK-013):
     no grant, nothing changes;
   - require_approval whose approval is not APPROVED or has passed its deadline: the
     request becomes EXPIRED (audit `action.expired`), no grant;
   - policy version no longer `published`: the request becomes REVOKED (audit
     `action.revoked`), no grant;
   - otherwise insert the grant (fingerprint = the request's `args_fingerprint`,
     `issued_at` = that clock reading, `expires_at = least(issued_at + 30 s,
     approval.expires_at)`), request AUTHORIZED -> EXECUTING, audit
     `action.grant_issued`;
4. the caller commits, and only then sends the executor the grant id.

T3 never changes an approval: an APPROVED approval stays APPROVED (it is used at most
once because the request leaves AUTHORIZED and a request has at most one grant).

T3 does not re-check the agent's scope (TASK-015): a grant is not an effect, and T4,
the linearization point, re-checks tenant and scope after its locks with the query of
the T1 facts. A scope lost before T4 ends the request REVOKED RESOURCE_OUT_OF_SCOPE
there, with the grant expired, never consumed.

`mark_outcome_unknown` is a conditional `UPDATE … SET state = 'UNKNOWN' WHERE state =
'EXECUTING'`: if T4 already committed a final state, zero rows change and the actual
state is read back instead. A final state is never overwritten.
"""

import uuid
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import Connection, Engine, text

from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import (
    GRANT_TTL,
    ApprovalStatus,
    EndWithoutGrant,
    GrantReason,
    LockedApprovalForGrant,
    RefuseGrant,
    decide_grant,
)
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.tools import is_read_only
from agentguard.persistence.locks import lock_policy_shared
from agentguard.testing.hooks import T3_AFTER_LOCKS, pause_point

GRANT_TTL_SECONDS = int(GRANT_TTL.total_seconds())

ACTOR_TYPE = "service"
ACTOR_ID = "gateway"
EVENT_GRANT_ISSUED = "action.grant_issued"
EVENT_OUTCOME_UNKNOWN = "action.outcome_unknown"
EVENT_REVOKED = "action.revoked"
EVENT_EXPIRED = "action.expired"

REASON_NOT_AUTHORIZED = GrantReason.NOT_AUTHORIZED.value
REASON_APPROVAL_REQUIRED = GrantReason.APPROVAL_REQUIRED.value
REASON_APPROVAL_NOT_VALID = GrantReason.APPROVAL_NOT_VALID.value
REASON_POLICY_NOT_PUBLISHED = GrantReason.POLICY_NOT_PUBLISHED.value

_END_EVENTS = {ActionState.EXPIRED: EVENT_EXPIRED, ActionState.REVOKED: EVENT_REVOKED}


@dataclass(frozen=True, slots=True)
class GrantIssued:
    grant_id: uuid.UUID


@dataclass(frozen=True, slots=True)
class GrantRefused:
    state: ActionState  # the request's state after T3
    reason_code: str


_READ_POLICY_ID = text(
    "SELECT policy_version_id FROM action_requests WHERE tenant_id = :tenant_id AND id = :id"
)
_LOCK_REQUEST = text(
    "SELECT state, effect, tool_id, tool_version, policy_version_id, args_fingerprint, "
    "correlation_id FROM action_requests WHERE tenant_id = :tenant_id AND id = :id FOR UPDATE"
)
_LOCK_APPROVAL = text(
    "SELECT id FROM approvals WHERE tenant_id = :tenant_id AND action_request_id = :id FOR UPDATE"
)
# Separate statements after the locks, so every value is read at this instant.
_READ_APPROVAL = text(
    "SELECT status, expires_at FROM approvals "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id"
)
_CLOCK = text("SELECT clock_timestamp()")
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)
_INSERT_GRANT = text(
    "INSERT INTO execution_grants "
    "(tenant_id, action_request_id, fingerprint, status, issued_at, expires_at) "
    "VALUES (:tenant_id, :id, :fingerprint, 'ISSUED', :issued_at, :expires_at) "
    "RETURNING id"
)
_SET_STATE = text(
    "UPDATE action_requests SET state = :target "
    "WHERE tenant_id = :tenant_id AND id = :id AND state = :current"
)
_MARK_UNKNOWN = text(
    "UPDATE action_requests SET state = 'UNKNOWN' "
    "WHERE tenant_id = :tenant_id AND id = :id AND state = 'EXECUTING' "
    "RETURNING correlation_id"
)
_READ_STATE = text("SELECT state FROM action_requests WHERE tenant_id = :tenant_id AND id = :id")
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)


def _audit(
    connection: Connection,
    tenant_id: uuid.UUID,
    event_type: str,
    correlation_id: uuid.UUID,
    payload: dict[str, JsonValue],
) -> None:
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": ACTOR_ID,
            "event_type": event_type,
            "correlation_id": correlation_id,
            "payload": canonical_text(payload),
        },
    )


def _set_state(
    connection: Connection,
    tenant_id: uuid.UUID,
    request_id: uuid.UUID,
    current: ActionState,
    target: ActionState,
) -> None:
    updated = connection.execute(
        _SET_STATE,
        {
            "tenant_id": tenant_id,
            "id": request_id,
            "current": current.value,
            "target": target.value,
        },
    ).rowcount
    if updated != 1:  # unreachable: the row is locked and its state was just checked
        raise RuntimeError("conditional state update under lock did not hit one row")


def _locked_approval(
    connection: Connection, keys: dict[str, object]
) -> LockedApprovalForGrant | None:
    if connection.execute(_LOCK_APPROVAL, keys).one_or_none() is None:
        return None
    row = connection.execute(_READ_APPROVAL, keys).one()
    return LockedApprovalForGrant(ApprovalStatus(row.status), row.expires_at)


def issue_grant(
    connection: Connection, tenant_id: uuid.UUID, request_id: uuid.UUID
) -> GrantIssued | GrantRefused:
    """Run T3 on `connection` (the caller owns the transaction and commits it)."""
    keys: dict[str, object] = {"tenant_id": tenant_id, "id": request_id}
    policy_version_id: uuid.UUID | None = connection.execute(_READ_POLICY_ID, keys).scalar_one()
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    row = connection.execute(_LOCK_REQUEST, keys).one()
    state = ActionState(row.state)
    needs_approval = state is ActionState.AUTHORIZED and row.effect == "require_approval"
    approval = _locked_approval(connection, keys) if needs_approval else None
    pause_point(T3_AFTER_LOCKS)
    if state is not ActionState.AUTHORIZED:  # nothing else to read
        return GrantRefused(state, REASON_NOT_AUTHORIZED)

    now = connection.execute(_CLOCK).scalar_one()
    policy_status: str | None = None
    if policy_version_id is not None:
        policy_status = connection.execute(
            _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": policy_version_id}
        ).scalar_one_or_none()

    decision = decide_grant(
        request_state=state,
        effect=str(row.effect),
        policy_status=policy_status,
        approval=approval,
        now=now,
        read_only=is_read_only(str(row.tool_id), int(row.tool_version)),
    )
    if isinstance(decision, RefuseGrant):
        return GrantRefused(state, decision.reason.value)
    if isinstance(decision, EndWithoutGrant):
        _set_state(connection, tenant_id, request_id, state, decision.state)
        _audit(
            connection,
            tenant_id,
            _END_EVENTS[decision.state],
            row.correlation_id,
            {"request_id": str(request_id), "reason_code": decision.reason.value},
        )
        return GrantRefused(decision.state, decision.reason.value)

    grant_id: uuid.UUID = connection.execute(
        _INSERT_GRANT,
        {
            "tenant_id": tenant_id,
            "id": request_id,
            "fingerprint": str(row.args_fingerprint),
            "issued_at": decision.issued_at,
            "expires_at": decision.expires_at,
        },
    ).scalar_one()
    _set_state(connection, tenant_id, request_id, state, ActionState.EXECUTING)
    _audit(
        connection,
        tenant_id,
        EVENT_GRANT_ISSUED,
        row.correlation_id,
        {"request_id": str(request_id), "grant_id": str(grant_id)},
    )
    return GrantIssued(grant_id)


def mark_outcome_unknown(
    connection: Connection, tenant_id: uuid.UUID, request_id: uuid.UUID, cause: str
) -> ActionState:
    """EXECUTING -> UNKNOWN (with audit), or the actual state if it already moved on."""
    keys = {"tenant_id": tenant_id, "id": request_id}
    correlation_id: uuid.UUID | None = connection.execute(_MARK_UNKNOWN, keys).scalar_one_or_none()
    if correlation_id is None:
        return ActionState(connection.execute(_READ_STATE, keys).scalar_one())
    _audit(
        connection,
        tenant_id,
        EVENT_OUTCOME_UNKNOWN,
        correlation_id,
        {"request_id": str(request_id), "reason_code": cause},
    )
    return ActionState.UNKNOWN


class GrantStore(Protocol):
    def issue(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> GrantIssued | GrantRefused:
        """Run T3 in its own transaction and commit it."""

    def mark_unknown(self, tenant_id: uuid.UUID, request_id: uuid.UUID, cause: str) -> ActionState:
        """Record an unknown outcome in its own transaction; return the actual state."""


class EngineGrantStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def issue(self, tenant_id: uuid.UUID, request_id: uuid.UUID) -> GrantIssued | GrantRefused:
        with self._engine.begin() as connection:
            return issue_grant(connection, tenant_id, request_id)

    def mark_unknown(self, tenant_id: uuid.UUID, request_id: uuid.UUID, cause: str) -> ActionState:
        with self._engine.begin() as connection:
            return mark_outcome_unknown(connection, tenant_id, request_id, cause)
