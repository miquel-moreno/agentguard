"""Transaction T4 (ADR-002): consume a grant and apply its effect, atomically.

`execute_grant` runs on one connection inside the caller's transaction:

1. read the grant without a lock (only to learn its tenant and request), then the
   request's `policy_version_id` (immutable);
2. take the locks in the global order: shared policy advisory lock -> request row ->
   (approval) -> grant row -> order row, each `FOR UPDATE`. The executor has SELECT
   only on `approvals` (it may never change one, and FOR UPDATE / FOR SHARE would need
   UPDATE), so the approval is not row-locked: it is protected by the request row lock,
   because every writer of an approval (T2, T3, revocation, the sweeper) locks the
   request first;
3. re-read the grant's status and expiry, and the approval's status and deadline
   (`require_approval` only), with `clock_timestamp()` now that every lock is held,
   re-check that the order is in the request's tenant and its customer still in the
   requesting agent's scope (`subject_in_scope`, the query of the T1 facts; TASK-015,
   contract C2 = A; scope rows are read, not locked: a change committed after this read
   does not stop this T4), and let `agentguard.domain.execution.decide_execution`
   decide;
4. apply the decision:
   - refuse: nothing changes except a `action.execution_refused` audit event;
   - conclude: grant -> EXPIRED, request -> the concluded state (when the state machine
     allows it from the current state), audit event; no effect. An expired approval
     stays APPROVED (with its past deadline): the executor never updates approvals;
   - refund: conditional balance update (zero rows -> conclude FAILED with
     INSUFFICIENT_REFUNDABLE_BALANCE), refund row, grant -> CONSUMED, request ->
     SUCCEEDED, audit `action.executed`.
5. the caller commits. The commit is the point of no return: the effect and the
   consumption of the grant become visible together or not at all.

Every conditional UPDATE must hit exactly one row; anything else raises and rolls the
whole transaction back. Audit payloads hold ids and reason codes, never argument values.
"""

import uuid
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import Connection, Engine, Row, text

from agentguard.domain.actions import ActionState, can_transition
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.execution import (
    ApplyRefund,
    Conclude,
    GrantStatus,
    LockedApproval,
    LockedGrant,
    LockedOrder,
    LockedRequest,
    ReasonCode,
    Refuse,
    decide_execution,
)
from agentguard.persistence.locks import lock_policy_shared
from agentguard.persistence.orders import get_agent_order
from agentguard.testing.hooks import T4_AFTER_LOCKS, T4_BEFORE_COMMIT, pause_point

ACTOR_TYPE = "service"
ACTOR_ID = "executor"

EVENT_EXECUTED = "action.executed"
EVENT_REFUSED = "action.execution_refused"
EVENT_EXPIRED = "action.expired"
EVENT_INTEGRITY_ERROR = "action.integrity_error"
EVENT_REVOKED = "action.revoked"
EVENT_FAILED = "action.failed"

_CONCLUSION_EVENTS = {
    ReasonCode.GRANT_EXPIRED: EVENT_EXPIRED,
    ReasonCode.APPROVAL_EXPIRED: EVENT_EXPIRED,
    ReasonCode.INTEGRITY_ERROR: EVENT_INTEGRITY_ERROR,
    ReasonCode.APPROVAL_INTEGRITY_ERROR: EVENT_INTEGRITY_ERROR,
    ReasonCode.POLICY_NOT_PUBLISHED: EVENT_REVOKED,
    # Same terminal state and event as a policy no longer published (TASK-015).
    ReasonCode.RESOURCE_OUT_OF_SCOPE: EVENT_REVOKED,
}


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    grant_id: uuid.UUID
    request_id: uuid.UUID | None  # None only when no such grant exists
    state: ActionState | None  # the request's state after T4
    reason_code: ReasonCode
    decided: bool  # False: refused, nothing changed


class InvariantViolationError(RuntimeError):
    """A conditional update under held locks did not hit exactly one row."""


_READ_GRANT = text("SELECT tenant_id, action_request_id FROM execution_grants WHERE id = :grant_id")
_READ_POLICY_ID = text(
    "SELECT policy_version_id FROM action_requests WHERE tenant_id = :tenant_id AND id = :id"
)
_LOCK_REQUEST = text(
    "SELECT id, tenant_id, agent_id, tool_id, tool_version, resource_id, args_canonical, "
    "args_fingerprint, state, effect, policy_version_id, correlation_id "
    "FROM action_requests WHERE tenant_id = :tenant_id AND id = :id FOR UPDATE"
)
_LOCK_GRANT = text("SELECT id FROM execution_grants WHERE id = :grant_id FOR UPDATE")
_LOCK_ORDER = text(
    "SELECT id, currency, total_minor, refunded_minor FROM orders "
    "WHERE tenant_id = :tenant_id AND id = :order_id FOR UPDATE"
)
# Evaluated after every lock is held, so the expiry is judged at this instant (ADR-002 #1).
_CHECK_GRANT = text(
    "SELECT id, tenant_id, action_request_id, fingerprint, status, "
    "expires_at > clock_timestamp() AS unexpired "
    "FROM execution_grants WHERE id = :grant_id"
)
_CHECK_APPROVAL = text(
    "SELECT id, status, expires_at > clock_timestamp() AS unexpired "
    "FROM approvals WHERE tenant_id = :tenant_id AND action_request_id = :id"
)
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)

_UPDATE_BALANCE = text(
    "UPDATE orders SET refunded_minor = refunded_minor + :amount_minor "
    "WHERE tenant_id = :tenant_id AND id = :order_id AND currency = :currency "
    "AND refunded_minor + :amount_minor <= total_minor"
)
_INSERT_REFUND = text(
    "INSERT INTO refunds (tenant_id, order_id, amount_minor, currency, action_request_id) "
    "VALUES (:tenant_id, :order_id, :amount_minor, :currency, :request_id) RETURNING id"
)
_CONSUME_GRANT = text(
    "UPDATE execution_grants SET status = 'CONSUMED', consumed_at = clock_timestamp() "
    "WHERE id = :grant_id AND status = 'ISSUED'"
)
_EXPIRE_GRANT = text(
    "UPDATE execution_grants SET status = 'EXPIRED' WHERE id = :grant_id AND status = 'ISSUED'"
)
_SET_STATE = text(
    "UPDATE action_requests SET state = :target "
    "WHERE tenant_id = :tenant_id AND id = :id AND state = :current"
)
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)


def _expect_one(connection: Connection, statement: Any, params: dict[str, object]) -> None:
    if connection.execute(statement, params).rowcount != 1:
        raise InvariantViolationError("conditional update under lock did not hit one row")


@dataclass(frozen=True, slots=True)
class _Locked:
    grant: LockedGrant
    request: LockedRequest
    correlation_id: uuid.UUID
    policy_status: str | None
    order: LockedOrder | None
    approval: LockedApproval | None
    subject_in_scope: bool


def subject_in_scope(connection: Connection, request: LockedRequest) -> bool:
    """T4's scope re-check (TASK-015): the request's resource is an order of its tenant
    whose customer is inside the requesting agent's current scope.

    Runs `persistence.orders.get_agent_order`, the very statement the T1 facts run; a
    request without a resource is never in scope (fail closed). Needs SELECT on
    `agent_subject_scopes` (migration 0011).
    """
    if request.resource_id is None:
        return False
    order = get_agent_order(connection, request.tenant_id, request.agent_id, request.resource_id)
    return order is not None


def _to_request(row: Row[Any]) -> LockedRequest:
    return LockedRequest(
        id=row.id,
        tenant_id=row.tenant_id,
        agent_id=row.agent_id,
        tool_id=str(row.tool_id),
        tool_version=int(row.tool_version),
        resource_id=row.resource_id,
        args_canonical=str(row.args_canonical),
        args_fingerprint=str(row.args_fingerprint),
        state=ActionState(row.state),
        effect=str(row.effect),
        policy_version_id=row.policy_version_id,
    )


def _lock_and_read(connection: Connection, grant_id: uuid.UUID) -> _Locked | None:
    located = connection.execute(_READ_GRANT, {"grant_id": grant_id}).one_or_none()
    if located is None:
        return None
    tenant_id: uuid.UUID = located.tenant_id
    request_id: uuid.UUID = located.action_request_id
    keys = {"tenant_id": tenant_id, "id": request_id}

    policy_version_id: uuid.UUID | None = connection.execute(_READ_POLICY_ID, keys).scalar_one()
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    request_row = connection.execute(_LOCK_REQUEST, keys).one()
    connection.execute(_LOCK_GRANT, {"grant_id": grant_id}).one()
    order: LockedOrder | None = None
    if request_row.resource_id is not None:
        order_row = connection.execute(
            _LOCK_ORDER, {"tenant_id": tenant_id, "order_id": request_row.resource_id}
        ).one_or_none()
        if order_row is not None:
            order = LockedOrder(
                id=order_row.id,
                currency=str(order_row.currency),
                total_minor=int(order_row.total_minor),
                refunded_minor=int(order_row.refunded_minor),
            )
    pause_point(T4_AFTER_LOCKS)

    grant_row = connection.execute(_CHECK_GRANT, {"grant_id": grant_id}).one()
    grant = LockedGrant(
        id=grant_row.id,
        tenant_id=grant_row.tenant_id,
        action_request_id=grant_row.action_request_id,
        fingerprint=str(grant_row.fingerprint),
        status=GrantStatus(grant_row.status),
        unexpired=bool(grant_row.unexpired),
    )
    approval: LockedApproval | None = None
    if request_row.effect == "require_approval":
        approval_row = connection.execute(_CHECK_APPROVAL, keys).one_or_none()
        if approval_row is not None:
            approval = LockedApproval(
                id=approval_row.id,
                status=ApprovalStatus(approval_row.status),
                unexpired=bool(approval_row.unexpired),
            )
    policy_status: str | None = None
    if policy_version_id is not None:
        policy_status = connection.execute(
            _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": policy_version_id}
        ).scalar_one_or_none()
    request = _to_request(request_row)
    in_scope = subject_in_scope(connection, request)  # after the pause point, like the rest
    return _Locked(
        grant, request, request_row.correlation_id, policy_status, order, approval, in_scope
    )


def _audit(
    connection: Connection,
    locked: _Locked,
    event_type: str,
    reason: ReasonCode,
    extra: dict[str, JsonValue] | None = None,
) -> None:
    payload: dict[str, JsonValue] = {
        "request_id": str(locked.request.id),
        "grant_id": str(locked.grant.id),
        "reason_code": reason.value,
    }
    payload.update(extra or {})
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": locked.request.tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": ACTOR_ID,
            "event_type": event_type,
            "correlation_id": locked.correlation_id,
            "payload": canonical_text(payload),
        },
    )


def _conclude(connection: Connection, locked: _Locked, decision: Conclude) -> ActionState:
    request = locked.request
    _expect_one(connection, _EXPIRE_GRANT, {"grant_id": locked.grant.id})
    state = request.state
    if can_transition(request.state, decision.state):
        _expect_one(
            connection,
            _SET_STATE,
            {
                "tenant_id": request.tenant_id,
                "id": request.id,
                "current": request.state.value,
                "target": decision.state.value,
            },
        )
        state = decision.state
    event = _CONCLUSION_EVENTS.get(decision.reason, EVENT_FAILED)
    extra: dict[str, JsonValue] = {}
    if locked.approval is not None:
        extra["approval_id"] = str(locked.approval.id)
    _audit(connection, locked, event, decision.reason, extra)
    return state


def _apply_refund(
    connection: Connection, locked: _Locked, refund: ApplyRefund
) -> tuple[ActionState, ReasonCode]:
    request = locked.request
    moved = connection.execute(
        _UPDATE_BALANCE,
        {
            "tenant_id": request.tenant_id,
            "order_id": refund.order_id,
            "currency": refund.currency,
            "amount_minor": refund.amount_minor,
        },
    ).rowcount
    if moved != 1:
        # The locked pre-check passed, so this is defence in depth; still no effect.
        failed = Conclude(ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE)
        return _conclude(connection, locked, failed), failed.reason
    refund_id: uuid.UUID = connection.execute(
        _INSERT_REFUND,
        {
            "tenant_id": request.tenant_id,
            "order_id": refund.order_id,
            "amount_minor": refund.amount_minor,
            "currency": refund.currency,
            "request_id": request.id,
        },
    ).scalar_one()
    _expect_one(connection, _CONSUME_GRANT, {"grant_id": locked.grant.id})
    _expect_one(
        connection,
        _SET_STATE,
        {
            "tenant_id": request.tenant_id,
            "id": request.id,
            "current": ActionState.EXECUTING.value,
            "target": ActionState.SUCCEEDED.value,
        },
    )
    _audit(connection, locked, EVENT_EXECUTED, ReasonCode.EXECUTED, {"refund_id": str(refund_id)})
    return ActionState.SUCCEEDED, ReasonCode.EXECUTED


def execute_grant(connection: Connection, grant_id: uuid.UUID) -> ExecutionOutcome:
    """Run T4 for `grant_id` on `connection`; the caller owns and commits the transaction.

    `t4.before_commit` is reached after every write, with every lock still held.
    """
    outcome = _execute_grant(connection, grant_id)
    pause_point(T4_BEFORE_COMMIT)
    return outcome


def _execute_grant(connection: Connection, grant_id: uuid.UUID) -> ExecutionOutcome:
    locked = _lock_and_read(connection, grant_id)
    if locked is None:
        return ExecutionOutcome(grant_id, None, None, ReasonCode.GRANT_NOT_USABLE, decided=False)

    decision = decide_execution(
        locked.grant,
        locked.request,
        locked.policy_status,
        locked.order,
        locked.approval,
        subject_in_scope=locked.subject_in_scope,
    )
    request = locked.request
    if isinstance(decision, Refuse):
        _audit(connection, locked, EVENT_REFUSED, decision.reason)
        return ExecutionOutcome(grant_id, request.id, request.state, decision.reason, False)
    if isinstance(decision, Conclude):
        state = _conclude(connection, locked, decision)
        return ExecutionOutcome(grant_id, request.id, state, decision.reason, decided=True)
    state, reason = _apply_refund(connection, locked, decision)
    return ExecutionOutcome(grant_id, request.id, state, reason, decided=True)


class ExecutionStore(Protocol):
    def execute(self, grant_id: uuid.UUID) -> ExecutionOutcome:
        """Run T4 in its own transaction and commit it."""


class EngineExecutionStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def execute(self, grant_id: uuid.UUID) -> ExecutionOutcome:
        with self._engine.begin() as connection:
            return execute_grant(connection, grant_id)
