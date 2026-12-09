"""Revocation, database side (T-012, ADR-002 item 7): one transaction per command.

The per-request rule is pure (`agentguard.domain.revocation.decide_revocation`); this
module locks, reads the snapshot and applies it. Every transaction starts with
`SET LOCAL ROLE agentguard_policy_admin` and `SET LOCAL lock_timeout = '5s'`, so the
revocation (connected as the migration owner) can do only what that role can: change
policy status, request state, approval status and grant status, and append audit
events. It cannot write refunds or orders or read credentials (42501): a revocation
never creates an effect.

`revoke_policy`, one transaction:

1. resolve the tenant and check the version exists in it (unknown -> None);
2. **exclusive** policy advisory lock (`revoke.after_policy_lock`). T1-T4 and the
   reconciler hold the shared lock, so the revocation waits for those in flight and
   new ones wait for it;
3. re-read the policy status: `revoked` -> ALREADY_REVOKED, `draft` -> NOT_PUBLISHED;
   nothing is written;
4. policy `published -> revoked` (`revoked_at = clock_timestamp()`);
5. every non-final request on the version, in `(id)` order: lock request -> approval ->
   grant, then apply the rule (one `action.revoked` per changed request);
6. one `policy.revoked` event `{policy_version_id, reason_code, requests_revoked}`
   (no correlation id: not a request event); `revoke.after_sweep`; commit.

`revoke_action`, one transaction: resolve tenant and request (unknown -> None) ->
**shared** policy lock (`revoke.after_policy_lock`) -> request -> approval -> grant ->
the rule -> `revoke.after_sweep` -> commit. It never touches the policy.

Every update is conditional on the status observed under the locks; one that hits no
row (unreachable while the locks are held) raises RevocationInvariantError and the
whole transaction rolls back. A dry run decides under the same locks and rolls back
without writing anything. Lock timeouts and deadlocks propagate as DBAPIError (the
transaction is rolled back; nothing changed).
"""

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.execution import GrantStatus
from agentguard.domain.revocation import (
    LockedApproval,
    LockedGrant,
    NotRevocable,
    PolicyResult,
    RequestResult,
    RevocationReason,
    RevocationScope,
    RevocationSnapshot,
    Revoke,
    decide_revocation,
    valid_operator,
)
from agentguard.persistence.locks import lock_policy_exclusive, lock_policy_shared
from agentguard.persistence.roles import POLICY_ADMIN_ROLE, SET_ROLE, enter_role
from agentguard.testing.hooks import REVOKE_AFTER_POLICY_LOCK, REVOKE_AFTER_SWEEP, pause_point

ACTOR_TYPE = "operator-cli"
EVENT_ACTION_REVOKED = "action.revoked"
EVENT_POLICY_REVOKED = "policy.revoked"

LOCK_TIMEOUT: Final = "5s"
# lock_not_available (lock_timeout), serialization_failure, deadlock_detected.
LOCK_FAILURE_SQLSTATES: Final = frozenset({"55P03", "40001", "40P01"})

# The states a policy revocation looks at: every state that may still change.
NON_FINAL_STATES: Final = tuple(sorted(s.value for s in ActionState if s not in FINAL_STATES))


@dataclass(frozen=True, slots=True)
class RequestOutcome:
    request_id: uuid.UUID
    from_state: ActionState
    to_state: ActionState | None  # None: nothing changed (or, in a dry run, would)
    result: RequestResult

    def as_json(self) -> dict[str, str | None]:
        return {
            "request_id": str(self.request_id),
            "from_state": self.from_state.value,
            "to_state": None if self.to_state is None else self.to_state.value,
            "result": self.result.value,
        }


def _counts(outcomes: tuple[RequestOutcome, ...], dry_run: bool) -> dict[str, int | bool]:
    results = [o.result for o in outcomes]
    revoked = results.count(RequestResult.REVOKED)
    anomalies = results.count(RequestResult.ANOMALY)
    return {
        "requests_revoked": revoked,
        "not_revoked": len(results) - revoked - anomalies,
        "anomalies": anomalies,
        "dry_run": dry_run,
    }


@dataclass(frozen=True, slots=True)
class PolicyRevocation:
    policy: PolicyResult
    outcomes: tuple[RequestOutcome, ...]
    dry_run: bool

    def summary_json(self) -> dict[str, str | int | bool]:
        return {"policy": self.policy.value, **_counts(self.outcomes, self.dry_run)}


@dataclass(frozen=True, slots=True)
class ActionRevocation:
    outcome: RequestOutcome
    dry_run: bool

    def summary_json(self) -> dict[str, int | bool]:
        return _counts((self.outcome,), self.dry_run)


class RevocationInvariantError(RuntimeError):
    """A conditional update under held locks did not hit exactly one row."""


# --- statements ---------------------------------------------------------------------------

# Literal role and timeout: nothing is interpolated.
_SET_ROLE = SET_ROLE[POLICY_ADMIN_ROLE]
_SET_LOCK_TIMEOUT = text("SET LOCAL lock_timeout = '5s'")
_TENANT = text("SELECT id FROM tenants WHERE slug = :slug")
_POLICY_STATUS = text(
    "SELECT status FROM policy_versions WHERE tenant_id = :tenant_id AND id = :policy_version_id"
)
_REVOKE_POLICY = text(
    "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
    "WHERE tenant_id = :tenant_id AND id = :policy_version_id AND status = 'published'"
)
_SWEEP = text(
    "SELECT id FROM action_requests "
    "WHERE tenant_id = :tenant_id AND policy_version_id = :policy_version_id "
    "AND state = ANY(CAST(:states AS text[])) ORDER BY id"
)
_READ_POLICY_ID = text(
    "SELECT policy_version_id FROM action_requests WHERE tenant_id = :tenant_id AND id = :id"
)
_LOCK_REQUEST = text(
    "SELECT state, correlation_id FROM action_requests "
    "WHERE tenant_id = :tenant_id AND id = :id FOR UPDATE"
)
_LOCK_APPROVAL = text(
    "SELECT id, status FROM approvals "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id FOR UPDATE"
)
_LOCK_GRANT = text(
    "SELECT id, status FROM execution_grants "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id FOR UPDATE"
)
_EXPIRE_GRANT = text(
    "UPDATE execution_grants SET status = 'EXPIRED' "
    "WHERE tenant_id = :tenant_id AND id = :grant_id AND status = 'ISSUED'"
)
_REVOKE_APPROVAL = text(
    "UPDATE approvals SET status = 'REVOKED' "
    "WHERE tenant_id = :tenant_id AND id = :approval_id AND status = :current"
)
_REVOKE_REQUEST = text(
    "UPDATE action_requests SET state = 'REVOKED' "
    "WHERE tenant_id = :tenant_id AND id = :id AND state = :current"
)
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)


# --- helpers ------------------------------------------------------------------------------


def enter_policy_admin_role(connection: Connection) -> None:
    """Drop to `agentguard_policy_admin` and set the lock timeout until the transaction
    ends. Every revocation transaction starts with this; a refused role raises
    `RoleRefusedError` before anything else runs (`agentguard.persistence.roles`)."""
    enter_role(connection, POLICY_ADMIN_ROLE)
    connection.execute(_SET_LOCK_TIMEOUT)


@contextmanager
def policy_admin_transaction(engine: Engine) -> Iterator[Connection]:
    """A transaction with the revocation's privileges, always rolled back (tests)."""
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            enter_policy_admin_role(connection)
            yield connection
        finally:
            transaction.rollback()


def is_lock_failure(error: DBAPIError) -> bool:
    return getattr(error.orig, "sqlstate", None) in LOCK_FAILURE_SQLSTATES


def _run[T](engine: Engine, work: Callable[[Connection], tuple[T, bool]]) -> T:
    """Run `work` in one policy_admin transaction; commit iff it says so."""
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            enter_policy_admin_role(connection)
            result, commit = work(connection)
            if commit:
                transaction.commit()
            else:
                transaction.rollback()
        except BaseException:
            if transaction.is_active:
                transaction.rollback()
            raise
        return result


def _expect_one(connection: Connection, statement: Any, params: dict[str, object]) -> None:
    if connection.execute(statement, params).rowcount != 1:
        raise RevocationInvariantError("conditional update under lock did not hit one row")


def _audit(
    connection: Connection,
    tenant_id: uuid.UUID,
    operator: str,
    event_type: str,
    correlation_id: uuid.UUID | None,
    payload: dict[str, JsonValue],
) -> None:
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": operator,
            "event_type": event_type,
            "correlation_id": correlation_id,
            "payload": canonical_text(payload),
        },
    )


def action_payload(
    request_id: uuid.UUID, reason: RevocationReason, scope: RevocationScope
) -> dict[str, JsonValue]:
    return {"request_id": str(request_id), "reason_code": reason.value, "revocation": scope.value}


def policy_payload(
    policy_version_id: uuid.UUID, reason: RevocationReason, requests_revoked: int
) -> dict[str, JsonValue]:
    return {
        "policy_version_id": str(policy_version_id),
        "reason_code": reason.value,
        "requests_revoked": requests_revoked,
    }


def _check_operator(operator: str) -> None:
    if not valid_operator(operator):  # the CLI validates first; defence in depth
        raise ValueError("invalid operator name")


@dataclass(frozen=True, slots=True)
class _Context:
    tenant_id: uuid.UUID
    reason: RevocationReason
    operator: str
    scope: RevocationScope
    apply: bool


def _apply(
    connection: Connection,
    ctx: _Context,
    request_id: uuid.UUID,
    correlation_id: uuid.UUID,
    decision: Revoke,
) -> None:
    # Lock order is already held; write grant -> approval -> request, then one event.
    if decision.grant_id is not None:
        _expect_one(
            connection, _EXPIRE_GRANT, {"tenant_id": ctx.tenant_id, "grant_id": decision.grant_id}
        )
    if decision.approval_id is not None and decision.approval_from is not None:
        _expect_one(
            connection,
            _REVOKE_APPROVAL,
            {
                "tenant_id": ctx.tenant_id,
                "approval_id": decision.approval_id,
                "current": decision.approval_from.value,
            },
        )
    _expect_one(
        connection,
        _REVOKE_REQUEST,
        {"tenant_id": ctx.tenant_id, "id": request_id, "current": decision.request_from.value},
    )
    _audit(
        connection,
        ctx.tenant_id,
        ctx.operator,
        EVENT_ACTION_REVOKED,
        correlation_id,  # the request's: one id per chain
        action_payload(request_id, ctx.reason, ctx.scope),
    )


def _revoke_locked_request(
    connection: Connection, ctx: _Context, request_id: uuid.UUID
) -> RequestOutcome:
    """Lock request -> approval -> grant (the policy lock is held), decide, apply."""
    keys: dict[str, object] = {"tenant_id": ctx.tenant_id, "id": request_id}
    request = connection.execute(_LOCK_REQUEST, keys).one()
    approval_row = connection.execute(_LOCK_APPROVAL, keys).one_or_none()
    grant_row = connection.execute(_LOCK_GRANT, keys).one_or_none()
    state = ActionState(request.state)
    snapshot = RevocationSnapshot(
        request_state=state,
        approval=None
        if approval_row is None
        else LockedApproval(approval_row.id, ApprovalStatus(approval_row.status)),
        grant=None
        if grant_row is None
        else LockedGrant(grant_row.id, GrantStatus(grant_row.status)),
    )
    decision = decide_revocation(snapshot)
    if isinstance(decision, NotRevocable):
        return RequestOutcome(request_id, state, None, decision.result)
    if ctx.apply:
        _apply(connection, ctx, request_id, request.correlation_id, decision)
    return RequestOutcome(request_id, state, ActionState.REVOKED, RequestResult.REVOKED)


def _tenant_id(connection: Connection, slug: str) -> uuid.UUID | None:
    tenant_id: uuid.UUID | None = connection.execute(_TENANT, {"slug": slug}).scalar_one_or_none()
    return tenant_id


# --- revoke policy ------------------------------------------------------------------------


def _revoke_policy_locked(
    connection: Connection,
    tenant_slug: str,
    policy_version_id: uuid.UUID,
    reason: RevocationReason,
    operator: str,
    apply: bool,
) -> tuple[PolicyRevocation | None, bool]:
    tenant_id = _tenant_id(connection, tenant_slug)
    if tenant_id is None:
        return None, False
    keys: dict[str, object] = {"tenant_id": tenant_id, "policy_version_id": policy_version_id}
    if connection.execute(_POLICY_STATUS, keys).scalar_one_or_none() is None:
        return None, False

    lock_policy_exclusive(connection, policy_version_id)
    pause_point(REVOKE_AFTER_POLICY_LOCK)
    status = connection.execute(_POLICY_STATUS, keys).scalar_one()  # under the lock
    if status != "published":
        result = PolicyResult.ALREADY_REVOKED if status == "revoked" else PolicyResult.NOT_PUBLISHED
        return PolicyRevocation(result, (), dry_run=not apply), False

    if apply:
        _expect_one(connection, _REVOKE_POLICY, keys)
    ctx = _Context(tenant_id, reason, operator, RevocationScope.POLICY, apply)
    request_ids = connection.execute(_SWEEP, keys | {"states": list(NON_FINAL_STATES)}).scalars()
    outcomes = tuple(_revoke_locked_request(connection, ctx, rid) for rid in list(request_ids))
    if apply:
        revoked = sum(1 for o in outcomes if o.result is RequestResult.REVOKED)
        _audit(
            connection,
            tenant_id,
            operator,
            EVENT_POLICY_REVOKED,
            None,  # not a request event
            policy_payload(policy_version_id, reason, revoked),
        )
    pause_point(REVOKE_AFTER_SWEEP)
    return PolicyRevocation(PolicyResult.REVOKED, outcomes, dry_run=not apply), apply


def revoke_policy(
    engine: Engine,
    *,
    tenant_slug: str,
    policy_version_id: uuid.UUID,
    reason: RevocationReason,
    operator: str,
    dry_run: bool,
) -> PolicyRevocation | None:
    """Revoke a policy version and sweep its requests, in one transaction.

    None: no such tenant, or no such version in it (nothing was done). Raises DBAPIError
    on a database error, including a lock timeout (nothing was changed).
    """
    _check_operator(operator)
    return _run(
        engine,
        lambda connection: _revoke_policy_locked(
            connection, tenant_slug, policy_version_id, reason, operator, apply=not dry_run
        ),
    )


# --- revoke action ------------------------------------------------------------------------


def _revoke_action_locked(
    connection: Connection,
    tenant_slug: str,
    request_id: uuid.UUID,
    reason: RevocationReason,
    operator: str,
    apply: bool,
) -> tuple[ActionRevocation | None, bool]:
    tenant_id = _tenant_id(connection, tenant_slug)
    if tenant_id is None:
        return None, False
    located = connection.execute(
        _READ_POLICY_ID, {"tenant_id": tenant_id, "id": request_id}
    ).one_or_none()
    if located is None:
        return None, False
    policy_version_id: uuid.UUID | None = located.policy_version_id
    if policy_version_id is not None:  # NULL only for a NO_POLICY deny (final)
        lock_policy_shared(connection, policy_version_id)
    pause_point(REVOKE_AFTER_POLICY_LOCK)
    ctx = _Context(tenant_id, reason, operator, RevocationScope.ACTION, apply)
    outcome = _revoke_locked_request(connection, ctx, request_id)
    pause_point(REVOKE_AFTER_SWEEP)
    commit = apply and outcome.result is RequestResult.REVOKED
    return ActionRevocation(outcome, dry_run=not apply), commit


def revoke_action(
    engine: Engine,
    *,
    tenant_slug: str,
    request_id: uuid.UUID,
    reason: RevocationReason,
    operator: str,
    dry_run: bool,
) -> ActionRevocation | None:
    """Revoke one action request, in one transaction.

    None: no such tenant, or no such request in it (nothing was done). Raises DBAPIError
    on a database error, including a lock timeout (nothing was changed).
    """
    _check_operator(operator)
    return _run(
        engine,
        lambda connection: _revoke_action_locked(
            connection, tenant_slug, request_id, reason, operator, apply=not dry_run
        ),
    )
