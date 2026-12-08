"""Gateway side of execution: grant issuance (T3) and recording an unknown outcome.

T3 (ADR-002), one transaction, run after T1 committed an AUTHORIZED request:

1. read the request's `policy_version_id` (immutable, no lock needed);
2. shared policy advisory lock, then `SELECT … FOR UPDATE` the request (lock order);
3. the request must still be AUTHORIZED with effect `allow` (approvals arrive in T-009:
   until then nothing else gets a grant), else no grant and nothing changes;
4. the policy version must still be `published`, else the request becomes REVOKED
   (audit `action.revoked`) and no grant is issued;
5. insert the grant: fingerprint = the request's `args_fingerprint`, `expires_at =
   clock_timestamp() + 30 s`; request AUTHORIZED -> EXECUTING; audit
   `action.grant_issued`;
6. the caller commits, and only then sends the executor the grant id.

`mark_outcome_unknown` is a conditional `UPDATE … SET state = 'UNKNOWN' WHERE state =
'EXECUTING'`: if T4 already committed a final state, zero rows change and the actual
state is read back instead. A final state is never overwritten.
"""

import uuid
from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import Connection, Engine, text

from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.persistence.locks import lock_policy_shared

GRANT_TTL_SECONDS = 30

ACTOR_TYPE = "service"
ACTOR_ID = "gateway"
EVENT_GRANT_ISSUED = "action.grant_issued"
EVENT_OUTCOME_UNKNOWN = "action.outcome_unknown"
EVENT_REVOKED = "action.revoked"

REASON_NOT_AUTHORIZED = "NOT_AUTHORIZED"
REASON_APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
REASON_POLICY_NOT_PUBLISHED = "POLICY_NOT_PUBLISHED"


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
    "SELECT state, effect, policy_version_id, args_fingerprint, correlation_id "
    "FROM action_requests WHERE tenant_id = :tenant_id AND id = :id FOR UPDATE"
)
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)
# One clock reading for both timestamps.
_INSERT_GRANT = text(
    "INSERT INTO execution_grants "
    "(tenant_id, action_request_id, fingerprint, status, issued_at, expires_at) "
    "SELECT :tenant_id, :id, :fingerprint, 'ISSUED', c.issued_at, "
    "c.issued_at + make_interval(secs => CAST(:ttl_seconds AS double precision)) "
    "FROM (SELECT clock_timestamp() AS issued_at) AS c "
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


def issue_grant(
    connection: Connection, tenant_id: uuid.UUID, request_id: uuid.UUID
) -> GrantIssued | GrantRefused:
    """Run T3 on `connection` (the caller owns the transaction and commits it)."""
    keys = {"tenant_id": tenant_id, "id": request_id}
    policy_version_id: uuid.UUID | None = connection.execute(_READ_POLICY_ID, keys).scalar_one()
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    row = connection.execute(_LOCK_REQUEST, keys).one()
    state = ActionState(row.state)

    if state is not ActionState.AUTHORIZED:
        return GrantRefused(state, REASON_NOT_AUTHORIZED)
    if row.effect != "allow" or policy_version_id is None:
        return GrantRefused(state, REASON_APPROVAL_REQUIRED)

    policy_status = connection.execute(
        _POLICY_STATUS, {"tenant_id": tenant_id, "policy_version_id": policy_version_id}
    ).scalar_one_or_none()
    if policy_status != "published":
        _set_state(connection, tenant_id, request_id, state, ActionState.REVOKED)
        _audit(
            connection,
            tenant_id,
            EVENT_REVOKED,
            row.correlation_id,
            {"request_id": str(request_id), "reason_code": REASON_POLICY_NOT_PUBLISHED},
        )
        return GrantRefused(ActionState.REVOKED, REASON_POLICY_NOT_PUBLISHED)

    grant_id: uuid.UUID = connection.execute(
        _INSERT_GRANT,
        {
            "tenant_id": tenant_id,
            "id": request_id,
            "fingerprint": str(row.args_fingerprint),
            "ttl_seconds": GRANT_TTL_SECONDS,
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
