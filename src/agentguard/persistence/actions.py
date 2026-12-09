"""Action requests: submit (decide + persist immutably, idempotent) and read back.

Transaction T1 (ADR-002), all on one connection inside the caller's transaction:

1. look up (tenant, agent, idempotency key); if a row exists this is a replay: compare
   `request_hash` and return the stored row or raise IdempotencyConflictError. The
   policy is not evaluated for a replay;
2. otherwise decide under the tenant's published policy (`decide_request`): shared
   policy lock, then for `refund.create` the order's exclusive advisory lock and the
   order's cumulative amount (TASK-017, audit finding M01), then the evaluator;
3. INSERT … ON CONFLICT (tenant_id, agent_id, idempotency_key) DO NOTHING RETURNING,
   with `cumulative_minor` = the amount the thresholds compared (NULL for other tools
   and when no policy was evaluated; immutable, 0012);
   no row back means a concurrent submission with the same key committed first (the
   insert waited for it): the freshly computed decision is discarded, never stored or
   returned, and the winner's row is handled as a replay;
4. insert the `action.requested` audit event (no argument values);
5. `require_approval` only: insert the PENDING approval (`expires_at = clock_timestamp()
   + approval TTL`) and its `action.approval_requested` audit event, in the same
   transaction, so a request never exists without its approval or vice versa;
6. the caller commits.

Database errors propagate unchanged: this transaction is rolled back and the API answers
503. The 503 never claims that nothing was recorded (TASK-017, audit finding M05): the
commit itself may have succeeded with its answer lost, and later steps (R, T3) run in
their own transactions after T1 committed. Clients replay the same Idempotency-Key to
read the outcome. Every query filters by the tenant and agent taken from the
authenticated principal.
"""

import uuid
from dataclasses import dataclass
from typing import Any, Protocol

from sqlalchemy import Connection, Engine, Row, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import (
    INITIAL_STATE,
    ActionState,
    args_fingerprint,
    normalized_args,
    request_hash,
    resource_id,
)
from agentguard.domain.approvals import DEFAULT_APPROVAL_TTL_SECONDS
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.policy import Effect
from agentguard.domain.tools import ToolCall
from agentguard.persistence.policies import decide_request
from agentguard.testing.hooks import T1_BEFORE_COMMIT, pause_point

AUDIT_ACTOR_TYPE = "agent"
EVENT_REQUESTED = "action.requested"
EVENT_APPROVAL_REQUESTED = "action.approval_requested"
SERVICE_ACTOR_TYPE = "service"
SERVICE_ACTOR_ID = "gateway"


@dataclass(frozen=True, slots=True)
class StoredAction:
    id: uuid.UUID
    state: ActionState
    effect: Effect
    reason_code: str
    rule_id: str | None
    policy_version_id: uuid.UUID | None
    correlation_id: uuid.UUID
    request_hash: str


@dataclass(frozen=True, slots=True)
class SubmitResult:
    action: StoredAction
    created: bool  # False: an idempotent replay of an earlier submission


class IdempotencyConflictError(Exception):
    """The idempotency key was already used for a different request."""

    def __init__(self) -> None:
        super().__init__("IDEMPOTENCY_CONFLICT")


class NotAnAgentError(Exception):
    """Only agent principals submit or read action requests."""


# Column lists are written out in each statement (no SQL is assembled from strings).
_SELECT_BY_KEY = text(
    "SELECT id, state, effect, reason_code, rule_id, policy_version_id, correlation_id, "
    "request_hash FROM action_requests "
    "WHERE tenant_id = :tenant_id AND agent_id = :agent_id "
    "AND idempotency_key = :idempotency_key"
)

_SELECT_BY_ID = text(
    "SELECT id, state, effect, reason_code, rule_id, policy_version_id, correlation_id, "
    "request_hash FROM action_requests "
    "WHERE tenant_id = :tenant_id AND agent_id = :agent_id AND id = :id"
)

_INSERT = text(
    "INSERT INTO action_requests ("
    "id, tenant_id, agent_id, tool_id, tool_version, resource_id, args_canonical, "
    "args_fingerprint, request_hash, idempotency_key, correlation_id, state, effect, "
    "reason_code, rule_id, policy_version_id, policy_sha256, cumulative_minor"
    ") VALUES ("
    ":id, :tenant_id, :agent_id, :tool_id, :tool_version, :resource_id, :args_canonical, "
    ":args_fingerprint, :request_hash, :idempotency_key, :correlation_id, :state, :effect, "
    ":reason_code, :rule_id, :policy_version_id, :policy_sha256, :cumulative_minor"
    ") ON CONFLICT (tenant_id, agent_id, idempotency_key) DO NOTHING "
    "RETURNING id, state, effect, reason_code, rule_id, policy_version_id, correlation_id, "
    "request_hash"
)

# One clock reading for both timestamps.
_INSERT_APPROVAL = text(
    "INSERT INTO approvals (tenant_id, action_request_id, status, created_at, expires_at) "
    "SELECT :tenant_id, :request_id, 'PENDING', c.created_at, "
    "c.created_at + make_interval(secs => CAST(:ttl_seconds AS double precision)) "
    "FROM (SELECT clock_timestamp() AS created_at) AS c "
    "RETURNING id, expires_at"
)

_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)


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


def _require_agent(principal: Principal) -> None:
    if principal.principal_type is not PrincipalType.AGENT:
        raise NotAnAgentError


def _replay(existing: StoredAction, expected_hash: str) -> SubmitResult:
    if existing.request_hash != expected_hash:
        raise IdempotencyConflictError
    return SubmitResult(existing, created=False)


def _find_by_key(
    connection: Connection, principal: Principal, idempotency_key: str
) -> StoredAction | None:
    row = connection.execute(
        _SELECT_BY_KEY,
        {
            "tenant_id": principal.tenant_id,
            "agent_id": principal.principal_id,
            "idempotency_key": idempotency_key,
        },
    ).one_or_none()
    return None if row is None else _to_action(row)


def _audit(
    connection: Connection,
    tenant_id: uuid.UUID,
    actor: tuple[str, str],
    event_type: str,
    correlation_id: uuid.UUID,
    payload: dict[str, JsonValue],
) -> None:
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": actor[0],
            "actor_id": actor[1],
            "event_type": event_type,
            "correlation_id": correlation_id,
            "payload": canonical_text(payload),
        },
    )


def _request_approval(
    connection: Connection, action: StoredAction, tenant_id: uuid.UUID, ttl_seconds: int
) -> None:
    approval = connection.execute(
        _INSERT_APPROVAL,
        {"tenant_id": tenant_id, "request_id": action.id, "ttl_seconds": ttl_seconds},
    ).one()
    _audit(
        connection,
        tenant_id,
        (SERVICE_ACTOR_TYPE, SERVICE_ACTOR_ID),
        EVENT_APPROVAL_REQUESTED,
        action.correlation_id,
        {
            "request_id": str(action.id),
            "approval_id": str(approval.id),
            "expires_at": approval.expires_at.isoformat(),
        },
    )


def submit_action(
    connection: Connection,
    principal: Principal,
    call: ToolCall,
    idempotency_key: str,
    correlation_id: uuid.UUID,
    approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS,
) -> SubmitResult:
    """Run T1 on `connection` (the caller owns the transaction and commits it).

    Raises IdempotencyConflictError if the key was used for a different request.
    `approval_ttl_seconds` is the deadline of the approval a `require_approval` decision
    creates (bounds are enforced by Settings, not here).
    """
    _require_agent(principal)
    args = normalized_args(call)
    expected_hash = request_hash(call.tool_id, call.version, args)

    existing = _find_by_key(connection, principal, idempotency_key)
    if existing is not None:
        return _replay(existing, expected_hash)

    decided = decide_request(connection, principal, call)
    decision = decided.decision
    request_id = uuid.uuid4()
    resource = resource_id(call)
    fingerprint = args_fingerprint(
        tenant_id=principal.tenant_id,
        principal_id=principal.principal_id,
        tool_id=call.tool_id,
        tool_version=call.version,
        resource_id=resource,
        args=args,
        request_id=request_id,
        policy_version_id=decision.policy_version_id,
    )
    inserted = connection.execute(
        _INSERT,
        {
            "id": request_id,
            "tenant_id": principal.tenant_id,
            "agent_id": principal.principal_id,
            "tool_id": call.tool_id,
            "tool_version": call.version,
            "resource_id": resource,
            "args_canonical": canonical_text(args),
            "args_fingerprint": fingerprint,
            "request_hash": expected_hash,
            "idempotency_key": idempotency_key,
            "correlation_id": correlation_id,
            "state": INITIAL_STATE[decision.effect].value,
            "effect": decision.effect,
            "reason_code": decision.reason_code,
            "rule_id": decision.rule_id,
            "policy_version_id": decision.policy_version_id,
            "policy_sha256": decision.policy_sha256,
            "cumulative_minor": decided.cumulative_minor,
        },
    ).one_or_none()

    if inserted is None:
        # Lost a race on the same key: the winner has committed, so it is visible now.
        winner = _find_by_key(connection, principal, idempotency_key)
        if winner is None:  # unreachable: rows are never deleted
            raise RuntimeError("idempotency conflict without a visible row")
        return _replay(winner, expected_hash)

    action = _to_action(inserted)
    payload: dict[str, JsonValue] = {
        "request_id": str(action.id),
        "tool_id": call.tool_id,
        "tool_version": call.version,
        "effect": action.effect,
        "reason_code": action.reason_code,
    }
    _audit(
        connection,
        principal.tenant_id,
        (AUDIT_ACTOR_TYPE, str(principal.principal_id)),
        EVENT_REQUESTED,
        correlation_id,
        payload,
    )
    if action.effect == "require_approval":
        _request_approval(connection, action, principal.tenant_id, approval_ttl_seconds)
    pause_point(T1_BEFORE_COMMIT)  # every T1 write done, nothing committed yet
    return SubmitResult(action, created=True)


def get_action(
    connection: Connection, principal: Principal, action_id: uuid.UUID
) -> StoredAction | None:
    """The request if it belongs to this agent in this tenant, else None (map to 404)."""
    _require_agent(principal)
    row = connection.execute(
        _SELECT_BY_ID,
        {"tenant_id": principal.tenant_id, "agent_id": principal.principal_id, "id": action_id},
    ).one_or_none()
    return None if row is None else _to_action(row)


class ActionStore(Protocol):
    def submit(
        self,
        principal: Principal,
        call: ToolCall,
        idempotency_key: str,
        correlation_id: uuid.UUID,
    ) -> SubmitResult:
        """Run T1 in its own transaction; raise IdempotencyConflictError on a key clash."""

    def get(self, principal: Principal, action_id: uuid.UUID) -> StoredAction | None:
        """Return the principal's own request with this id, else None."""


class EngineActionStore:
    def __init__(
        self, engine: Engine, approval_ttl_seconds: int = DEFAULT_APPROVAL_TTL_SECONDS
    ) -> None:
        self._engine = engine
        self._approval_ttl_seconds = approval_ttl_seconds

    def submit(
        self,
        principal: Principal,
        call: ToolCall,
        idempotency_key: str,
        correlation_id: uuid.UUID,
    ) -> SubmitResult:
        with self._engine.begin() as connection:
            return submit_action(
                connection,
                principal,
                call,
                idempotency_key,
                correlation_id,
                self._approval_ttl_seconds,
            )

    def get(self, principal: Principal, action_id: uuid.UUID) -> StoredAction | None:
        with self._engine.connect() as connection:
            return get_action(connection, principal, action_id)
