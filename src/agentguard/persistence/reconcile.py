"""The reconciler's database side (T-011, ADR-002): candidates and one transaction each.

The decision is pure (`agentguard.domain.reconcile.decide_reconciliation`); this module
finds candidates, locks, reads the snapshot and applies the decision.

Candidates: one read-only query per kind of stuck request (stuck execution: R1-R4;
abandoned dispatch: R5; overdue approval: R6), each filtered by tenant when given,
ordered by `(updated_at, id)` and limited; the merged list is ordered the same way and
cut to the limit. The SQL holds only the coarse conditions; the exact decision is always
re-made under the locks.

Each candidate gets its own transaction:

1. `SET LOCAL ROLE agentguard_gateway` (`enter_gateway_role`), so the reconciler can do
   nothing the gateway cannot: no refunds, no orders, no policies, no credentials; and
   `SET LOCAL lock_timeout = '5s'`;
2. read the request's (immutable) `policy_version_id` without a lock;
3. lock in the global order: shared policy advisory lock -> request `FOR UPDATE` ->
   approval `FOR UPDATE` (if any) -> grant `FOR UPDATE` (if any). Each row is read by
   the statement that locks it, so its values are the ones that hold while we keep it;
4. read `clock_timestamp()` and whether a refund exists, now that every lock is held;
5. a request whose state moved on since it was selected is skipped as RACED; otherwise
   `decide_reconciliation` decides;
6. a resolution is applied with conditional updates (`… AND status = ANY(...)`, `… AND
   state = ANY(...)`, from what was seen under the locks); zero rows -> roll back and
   report RACED;
7. exactly one audit event (actor `service` / `reconciler`, the request's correlation
   id), then commit. Skips, anomalies and dry runs roll back and write nothing.

A lock timeout, deadlock or serialization failure rolls the candidate back and reports
it as LOCKED; the run continues with the next candidate. Any other database error ends
the run.

The reconciler never touches `refunds` (it only reads whether one exists), `orders`,
`policy_versions` or `api_credentials`, and never calls the executor.
"""

import datetime
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import Connection, Engine, Row, text
from sqlalchemy.exc import DBAPIError

from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import JsonValue, canonical_text
from agentguard.domain.execution import GrantStatus
from agentguard.domain.reconcile import (
    Anomaly,
    ApprovalSnapshot,
    GrantSnapshot,
    ReconcileSnapshot,
    Resolve,
    ResolveReason,
    Skip,
    SkipReason,
    decide_reconciliation,
)
from agentguard.persistence.locks import lock_policy_shared
from agentguard.persistence.roles import GATEWAY_ROLE, SET_ROLE, enter_role
from agentguard.testing.hooks import RECONCILE_AFTER_LOCKS, pause_point

ACTOR_TYPE = "service"
ACTOR_ID = "reconciler"
EVENT_EXPIRED = "action.expired"
EVENT_APPROVAL_EXPIRED = "action.approval_expired"

# The event each resolution writes (its request state is EXPIRED in every case).
RESOLUTION_EVENTS: Final = {
    ResolveReason.RECONCILED_NO_EFFECT: EVENT_EXPIRED,
    ResolveReason.DISPATCH_ABANDONED: EVENT_EXPIRED,
    ResolveReason.APPROVAL_DEADLINE_PASSED: EVENT_APPROVAL_EXPIRED,
}

LOCK_TIMEOUT: Final = "5s"
# lock_not_available (lock_timeout), serialization_failure, deadlock_detected.
LOCK_FAILURE_SQLSTATES: Final = frozenset({"55P03", "40001", "40P01"})


class ResultKind(StrEnum):
    RESOLVED = "resolved"
    SKIPPED = "skipped"
    ANOMALY = "anomaly"


@dataclass(frozen=True, slots=True)
class Candidate:
    request_id: uuid.UUID
    tenant_id: uuid.UUID
    tenant_slug: str
    state: ActionState  # when it was selected
    updated_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class ReconcileOutcome:
    request_id: uuid.UUID
    tenant_slug: str
    from_state: ActionState
    to_state: ActionState | None  # None: nothing changed (or, in a dry run, would)
    result: ResultKind
    reason_code: str

    def as_json(self) -> dict[str, str | None]:
        return {
            "request_id": str(self.request_id),
            "tenant": self.tenant_slug,
            "from_state": self.from_state.value,
            "to_state": None if self.to_state is None else self.to_state.value,
            "result": self.result.value,
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True, slots=True)
class RunSummary:
    resolved: int
    skipped: int
    anomalies: int
    dry_run: bool

    def as_json(self) -> dict[str, int | bool]:
        return {
            "resolved": self.resolved,
            "skipped": self.skipped,
            "anomalies": self.anomalies,
            "dry_run": self.dry_run,
        }


class _RaceError(Exception):
    """A conditional update under held locks hit no row; roll back."""


# --- statements ---------------------------------------------------------------------------

# Literal role and timeout: nothing is interpolated.
_SET_ROLE = SET_ROLE[GATEWAY_ROLE]
_SET_LOCK_TIMEOUT = text("SET LOCAL lock_timeout = '5s'")
_READ_ONLY = text("SET TRANSACTION READ ONLY")
_TENANT = text("SELECT id FROM tenants WHERE slug = :slug")

# Candidates. `:tenant_id` NULL means every tenant. Column lists and conditions are
# written out in each statement (no SQL is assembled from strings).
_STUCK_EXECUTIONS = text(
    "SELECT r.id, r.tenant_id, t.slug AS tenant_slug, r.state, r.updated_at "
    "FROM action_requests r JOIN tenants t ON t.id = r.tenant_id "
    "LEFT JOIN execution_grants g ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
    "WHERE r.state IN ('UNKNOWN', 'EXECUTING') "
    "AND (CAST(:tenant_id AS uuid) IS NULL OR r.tenant_id = CAST(:tenant_id AS uuid)) "
    "AND (g.id IS NULL OR g.status <> 'ISSUED' "
    "OR g.expires_at + CAST(:grace AS interval) <= clock_timestamp() "
    "OR EXISTS (SELECT 1 FROM refunds f "
    "WHERE f.tenant_id = r.tenant_id AND f.action_request_id = r.id)) "
    "ORDER BY r.updated_at, r.id LIMIT :limit"
)
_ABANDONED_DISPATCHES = text(
    "SELECT r.id, r.tenant_id, t.slug AS tenant_slug, r.state, r.updated_at "
    "FROM action_requests r JOIN tenants t ON t.id = r.tenant_id "
    "WHERE r.state = 'AUTHORIZED' "
    "AND (CAST(:tenant_id AS uuid) IS NULL OR r.tenant_id = CAST(:tenant_id AS uuid)) "
    "AND NOT EXISTS (SELECT 1 FROM execution_grants g "
    "WHERE g.tenant_id = r.tenant_id AND g.action_request_id = r.id) "
    "AND r.updated_at + CAST(:grace AS interval) <= clock_timestamp() "
    "ORDER BY r.updated_at, r.id LIMIT :limit"
)
_OVERDUE_APPROVALS = text(
    "SELECT r.id, r.tenant_id, t.slug AS tenant_slug, r.state, r.updated_at "
    "FROM action_requests r JOIN tenants t ON t.id = r.tenant_id "
    "JOIN approvals a ON a.tenant_id = r.tenant_id AND a.action_request_id = r.id "
    "WHERE r.state = 'PENDING_APPROVAL' AND a.status = 'PENDING' "
    "AND (CAST(:tenant_id AS uuid) IS NULL OR r.tenant_id = CAST(:tenant_id AS uuid)) "
    "AND a.expires_at <= clock_timestamp() "
    "ORDER BY r.updated_at, r.id LIMIT :limit"
)
_CANDIDATE_QUERIES = (_STUCK_EXECUTIONS, _ABANDONED_DISPATCHES, _OVERDUE_APPROVALS)

# One candidate, under the locks.
_READ_POLICY_ID = text(
    "SELECT policy_version_id FROM action_requests WHERE tenant_id = :tenant_id AND id = :id"
)
_LOCK_REQUEST = text(
    "SELECT state, updated_at, correlation_id FROM action_requests "
    "WHERE tenant_id = :tenant_id AND id = :id FOR UPDATE"
)
_LOCK_APPROVAL = text(
    "SELECT id, status, expires_at FROM approvals "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id FOR UPDATE"
)
_LOCK_GRANT = text(
    "SELECT id, status, expires_at FROM execution_grants "
    "WHERE tenant_id = :tenant_id AND action_request_id = :id FOR UPDATE"
)
_CLOCK = text("SELECT clock_timestamp()")
_REFUND_EXISTS = text(
    "SELECT EXISTS (SELECT 1 FROM refunds WHERE tenant_id = :tenant_id AND action_request_id = :id)"
)

_EXPIRE_GRANT = text(
    "UPDATE execution_grants SET status = 'EXPIRED' "
    "WHERE tenant_id = :tenant_id AND id = :grant_id "
    "AND status = ANY(CAST(:allowed_from AS text[]))"
)
_EXPIRE_APPROVAL = text(
    "UPDATE approvals SET status = 'EXPIRED' "
    "WHERE tenant_id = :tenant_id AND id = :approval_id "
    "AND status = ANY(CAST(:allowed_from AS text[]))"
)
_SET_REQUEST_STATE = text(
    "UPDATE action_requests SET state = :target "
    "WHERE tenant_id = :tenant_id AND id = :id "
    "AND state = ANY(CAST(:allowed_from AS text[]))"
)
_INSERT_AUDIT = text(
    "INSERT INTO audit_events "
    "(tenant_id, actor_type, actor_id, event_type, correlation_id, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, :correlation_id, "
    "CAST(:payload AS jsonb))"
)


# --- helpers ------------------------------------------------------------------------------


def enter_gateway_role(connection: Connection) -> None:
    """Drop to `agentguard_gateway` and set the lock timeout until the transaction ends.

    Every reconciler transaction starts with this, so the reconciler (connected as the
    migration owner) can do nothing the gateway cannot. A refused role raises
    `RoleRefusedError` before anything else runs (`agentguard.persistence.roles`).
    """
    enter_role(connection, GATEWAY_ROLE)
    connection.execute(_SET_LOCK_TIMEOUT)


@contextmanager
def reconciler_transaction(engine: Engine) -> Iterator[Connection]:
    """A transaction with the reconciler's privileges, always rolled back.

    For inspection (tests); `reconcile_candidate` opens its own transactions.
    """
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            enter_gateway_role(connection)
            yield connection
        finally:
            transaction.rollback()


def is_lock_failure(error: DBAPIError) -> bool:
    return getattr(error.orig, "sqlstate", None) in LOCK_FAILURE_SQLSTATES


def audit_payload(request_id: uuid.UUID, decision: Resolve) -> dict[str, JsonValue]:
    """`{request_id, reason_code}` plus the grant or approval the decision expires."""
    payload: dict[str, JsonValue] = {
        "request_id": str(request_id),
        "reason_code": decision.reason.value,
    }
    if decision.grant_id is not None:
        payload["grant_id"] = str(decision.grant_id)
    if decision.approval_id is not None:
        payload["approval_id"] = str(decision.approval_id)
    return payload


def _to_candidate(row: Row[Any]) -> Candidate:
    return Candidate(
        request_id=row.id,
        tenant_id=row.tenant_id,
        tenant_slug=str(row.tenant_slug),
        state=ActionState(row.state),
        updated_at=row.updated_at,
    )


def _outcome(
    candidate: Candidate,
    from_state: ActionState,
    to_state: ActionState | None,
    result: ResultKind,
    reason_code: str,
) -> ReconcileOutcome:
    return ReconcileOutcome(
        candidate.request_id, candidate.tenant_slug, from_state, to_state, result, reason_code
    )


def _skipped(candidate: Candidate, reason: SkipReason) -> ReconcileOutcome:
    return _outcome(candidate, candidate.state, None, ResultKind.SKIPPED, reason.value)


def _expect_one(connection: Connection, statement: Any, params: dict[str, object]) -> None:
    if connection.execute(statement, params).rowcount != 1:
        raise _RaceError


# --- candidates ---------------------------------------------------------------------------


def select_candidates(
    connection: Connection,
    tenant_id: uuid.UUID | None,
    limit: int,
    grace: datetime.timedelta,
) -> list[Candidate]:
    """At most `limit` candidates over all kinds, oldest `(updated_at, id)` first."""
    params = {"tenant_id": tenant_id, "grace": grace, "limit": limit}
    found: dict[uuid.UUID, Candidate] = {}
    for query in _CANDIDATE_QUERIES:
        for row in connection.execute(query, params).all():
            candidate = _to_candidate(row)
            found.setdefault(candidate.request_id, candidate)
    ordered = sorted(found.values(), key=lambda c: (c.updated_at, c.request_id.bytes))
    return ordered[:limit]


# --- one candidate ------------------------------------------------------------------------


def _apply(
    connection: Connection,
    candidate: Candidate,
    from_state: ActionState,
    correlation_id: uuid.UUID,
    decision: Resolve,
) -> None:
    tenant_id = candidate.tenant_id
    if decision.grant_id is not None:
        _expect_one(
            connection,
            _EXPIRE_GRANT,
            {
                "tenant_id": tenant_id,
                "grant_id": decision.grant_id,
                "allowed_from": [GrantStatus.ISSUED.value],
            },
        )
    if decision.approval_id is not None:
        _expect_one(
            connection,
            _EXPIRE_APPROVAL,
            {
                "tenant_id": tenant_id,
                "approval_id": decision.approval_id,
                "allowed_from": [ApprovalStatus.PENDING.value],
            },
        )
    _expect_one(
        connection,
        _SET_REQUEST_STATE,
        {
            "tenant_id": tenant_id,
            "id": candidate.request_id,
            "target": decision.request_state.value,
            "allowed_from": [from_state.value],
        },
    )
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": ACTOR_ID,
            "event_type": RESOLUTION_EVENTS[decision.reason],
            "correlation_id": correlation_id,  # the request's: one id per chain
            "payload": canonical_text(audit_payload(candidate.request_id, decision)),
        },
    )


def _reconcile_locked(
    connection: Connection, candidate: Candidate, grace: datetime.timedelta, *, apply: bool
) -> tuple[ReconcileOutcome, bool]:
    """Lock, read, decide and (if `apply`) write; returns the outcome and whether the
    transaction must be committed."""
    keys: dict[str, object] = {"tenant_id": candidate.tenant_id, "id": candidate.request_id}
    policy_version_id: uuid.UUID | None = connection.execute(_READ_POLICY_ID, keys).scalar_one()
    if policy_version_id is not None:
        lock_policy_shared(connection, policy_version_id)
    request = connection.execute(_LOCK_REQUEST, keys).one()
    approval_row = connection.execute(_LOCK_APPROVAL, keys).one_or_none()
    grant_row = connection.execute(_LOCK_GRANT, keys).one_or_none()
    pause_point(RECONCILE_AFTER_LOCKS)

    now: datetime.datetime = connection.execute(_CLOCK).scalar_one()
    refund_exists = bool(connection.execute(_REFUND_EXISTS, keys).scalar_one())

    state = ActionState(request.state)
    if state is not candidate.state:
        return _skipped(candidate, SkipReason.RACED), False

    snapshot = ReconcileSnapshot(
        request_state=state,
        request_updated_at=request.updated_at,
        refund_exists=refund_exists,
        grant=None
        if grant_row is None
        else GrantSnapshot(grant_row.id, GrantStatus(grant_row.status), grant_row.expires_at),
        approval=None
        if approval_row is None
        else ApprovalSnapshot(
            approval_row.id, ApprovalStatus(approval_row.status), approval_row.expires_at
        ),
        now=now,
        grace=grace,
    )
    decision = decide_reconciliation(snapshot)
    if isinstance(decision, Skip):
        return _outcome(candidate, state, None, ResultKind.SKIPPED, decision.reason.value), False
    if isinstance(decision, Anomaly):
        return _outcome(candidate, state, None, ResultKind.ANOMALY, decision.kind.value), False
    resolved = _outcome(
        candidate, state, decision.request_state, ResultKind.RESOLVED, decision.reason.value
    )
    if not apply:
        return resolved, False
    _apply(connection, candidate, state, request.correlation_id, decision)
    return resolved, True


def reconcile_candidate(
    engine: Engine, candidate: Candidate, grace: datetime.timedelta, *, dry_run: bool
) -> ReconcileOutcome:
    """Reconcile one candidate in its own transaction (see the module docstring).

    A dry run decides under the same locks and rolls back. Raises SQLAlchemyError for
    any database error other than a lock failure.
    """
    try:
        with engine.connect() as connection:
            transaction = connection.begin()
            try:
                enter_gateway_role(connection)
                outcome, commit = _reconcile_locked(connection, candidate, grace, apply=not dry_run)
                if commit:
                    transaction.commit()
                else:
                    transaction.rollback()
            except BaseException:
                if transaction.is_active:
                    transaction.rollback()
                raise
            return outcome
    except _RaceError:
        return _skipped(candidate, SkipReason.RACED)
    except DBAPIError as error:
        if is_lock_failure(error):
            return _skipped(candidate, SkipReason.LOCKED)
        raise


def run_reconciliation(
    engine: Engine,
    *,
    tenant_slug: str | None,
    limit: int,
    grace: datetime.timedelta,
    dry_run: bool,
    emit: Callable[[ReconcileOutcome], None],
) -> RunSummary | None:
    """One pass: select candidates, reconcile each, `emit` each outcome as it is known.

    None: `tenant_slug` names no tenant (nothing was done). Raises SQLAlchemyError on a
    database error; outcomes emitted before it stand (each was its own transaction).
    """
    with engine.connect() as connection, connection.begin():
        enter_gateway_role(connection)  # first: the role, then the read-only mode
        connection.execute(_READ_ONLY)
        tenant_id: uuid.UUID | None = None
        if tenant_slug is not None:
            tenant_id = connection.execute(_TENANT, {"slug": tenant_slug}).scalar_one_or_none()
            if tenant_id is None:
                return None
        candidates = select_candidates(connection, tenant_id, limit, grace)

    counts = dict.fromkeys(ResultKind, 0)
    for candidate in candidates:
        outcome = reconcile_candidate(engine, candidate, grace, dry_run=dry_run)
        counts[outcome.result] += 1
        emit(outcome)
    return RunSummary(
        resolved=counts[ResultKind.RESOLVED],
        skipped=counts[ResultKind.SKIPPED],
        anomalies=counts[ResultKind.ANOMALY],
        dry_run=dry_run,
    )
