"""Transaction R (TASK-013): the gateway serves a read-only tool's request, no executor.

Run after T1 committed a new AUTHORIZED request for a read-only tool, on the gateway's
own login (`gateway_app`), one transaction:

1. read the request's (immutable) `policy_version_id`, then take the locks in the global
   order: shared policy advisory lock -> request `FOR UPDATE` (pause point
   `read.after_locks`);
2. read the policy status and whether a grant exists, now that the locks are held, and
   let `agentguard.domain.reads.decide_read` decide (still AUTHORIZED, read-only tool,
   `allow`, no grant; policy still `published`, else REVOKED as in T3);
3. run the read with `get_order` for the requesting agent: scoped by the tenant **and**
   the agent's subject scope, never a broader query. The order id is the request's
   stored `resource_id`;
4. request AUTHORIZED -> SUCCEEDED (the 0010 trigger re-checks: read-only tool, no
   grant), audit `action.read_served` `{request_id, reason_code}`: no result data;
5. pause point `read.before_commit`; the caller commits.

The result travels back to the route in memory only. It is never written to a table,
an audit payload or a log line.

`reread` (an idempotent replay of a SUCCEEDED read) runs the same scoped `get_order` in
a read-only transaction: it writes nothing and changes no state.
"""

import uuid
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import Connection, Engine, text

from agentguard.auth.principal import Principal
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.reads import (
    EndRead,
    OrderView,
    ReadReason,
    ReadSnapshot,
    Refuse,
    ServeRead,
    after_read,
    decide_read,
)
from agentguard.domain.tools import is_read_only
from agentguard.persistence.locks import lock_policy_shared
from agentguard.persistence.orders import Order, get_order
from agentguard.testing.hooks import READ_AFTER_LOCKS, READ_BEFORE_COMMIT, pause_point

ACTOR_TYPE = "service"
ACTOR_ID = "gateway"
EVENT_READ_SERVED = "action.read_served"
EVENT_REVOKED = "action.revoked"


@dataclass(frozen=True, slots=True)
class ReadOutcome:
    state: ActionState  # the request's state after R
    reason_code: str
    result: OrderView | None  # set only when the read was served


_READ_POLICY_ID = text(
    "SELECT policy_version_id FROM action_requests "
    "WHERE tenant_id = :tenant_id AND agent_id = :agent_id AND id = :id"
)
_LOCK_REQUEST = text(
    "SELECT state, effect, tool_id, tool_version, resource_id, correlation_id "
    "FROM action_requests "
    "WHERE tenant_id = :tenant_id AND agent_id = :agent_id AND id = :id FOR UPDATE"
)
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)
_GRANT_EXISTS = text(
    "SELECT EXISTS (SELECT 1 FROM execution_grants "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id)"
)
_SET_STATE = text(
    "UPDATE action_requests SET state = :target "
    "WHERE tenant_id = :tenant_id AND id = :id AND state = 'AUTHORIZED'"
)
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)
_READ_ONLY_TRANSACTION = text("SET TRANSACTION READ ONLY")

_END_EVENTS = {ActionState.SUCCEEDED: EVENT_READ_SERVED, ActionState.REVOKED: EVENT_REVOKED}


class ReadInvariantError(RuntimeError):
    """A conditional update under the request lock did not hit exactly one row."""


def _view(order: Order) -> OrderView:
    return OrderView(order.id, order.currency, order.total_minor, order.refunded_minor)


def _finish(
    connection: Connection,
    principal: Principal,
    request_id: uuid.UUID,
    correlation_id: uuid.UUID,
    state: ActionState,
    reason: ReadReason,
) -> None:
    """AUTHORIZED -> `state` and its one audit event (ids and the reason code only)."""
    keys = {"tenant_id": principal.tenant_id, "id": request_id, "target": state.value}
    if connection.execute(_SET_STATE, keys).rowcount != 1:  # unreachable under the lock
        raise ReadInvariantError("conditional state update under lock did not hit one row")
    payload: dict[str, JsonValue] = {"request_id": str(request_id), "reason_code": reason.value}
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": principal.tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": ACTOR_ID,
            "event_type": _END_EVENTS[state],
            "correlation_id": correlation_id,
            "payload": canonical_text(payload),
        },
    )


def serve_read(connection: Connection, principal: Principal, request_id: uuid.UUID) -> ReadOutcome:
    """Run R on `connection` for the agent's own request (the caller commits)."""
    keys: dict[str, object] = {
        "tenant_id": principal.tenant_id,
        "agent_id": principal.principal_id,
        "id": request_id,
    }
    policy_version_id: uuid.UUID | None = connection.execute(_READ_POLICY_ID, keys).scalar_one()
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    row = connection.execute(_LOCK_REQUEST, keys).one()
    pause_point(READ_AFTER_LOCKS)

    state = ActionState(row.state)
    policy_status: str | None = None
    if policy_version_id is not None:
        policy_status = connection.execute(
            _POLICY_STATUS,
            {"tenant_id": principal.tenant_id, "policy_version_id": policy_version_id},
        ).scalar_one_or_none()
    grant_exists = bool(connection.execute(_GRANT_EXISTS, keys).scalar_one())
    decision = decide_read(
        ReadSnapshot(
            request_state=state,
            effect=str(row.effect),
            read_only=is_read_only(str(row.tool_id), int(row.tool_version)),
            grant_exists=grant_exists,
            policy_status=policy_status,
        )
    )
    if isinstance(decision, Refuse):
        return ReadOutcome(state, decision.reason.value, None)

    order: Order | None = None
    end: ServeRead | EndRead
    if isinstance(decision, EndRead):
        end = decision
    else:
        if row.resource_id is not None:
            order = get_order(connection, principal, row.resource_id)
        end = after_read(order is not None)
    _finish(connection, principal, request_id, row.correlation_id, end.state, end.reason)
    pause_point(READ_BEFORE_COMMIT)
    result = _view(order) if isinstance(end, ServeRead) and order is not None else None
    return ReadOutcome(end.state, end.reason.value, result)


def reread(connection: Connection, principal: Principal, order_id: uuid.UUID) -> OrderView | None:
    """The order as the agent may see it now (same scoping as R), or None."""
    connection.execute(_READ_ONLY_TRANSACTION)
    order = get_order(connection, principal, order_id)
    return None if order is None else _view(order)


class ReadStore(Protocol):
    def serve(self, principal: Principal, request_id: uuid.UUID) -> ReadOutcome:
        """Run R in its own transaction and commit it."""

    def reread(self, principal: Principal, order_id: uuid.UUID) -> OrderView | None:
        """Re-run the scoped read in a read-only transaction (replays)."""


class EngineReadStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def serve(self, principal: Principal, request_id: uuid.UUID) -> ReadOutcome:
        with self._engine.begin() as connection:
            return serve_read(connection, principal, request_id)

    def reread(self, principal: Principal, order_id: uuid.UUID) -> OrderView | None:
        with self._engine.begin() as connection:
            return reread(connection, principal, order_id)
