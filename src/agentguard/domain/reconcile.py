"""Reconciliation of stuck requests and overdue approvals (T-011, ADR-002). Pure: no I/O.

The reconciler is an operator-run, single-pass job. It moves requests that can no longer
produce an effect to a final state. It never creates an effect, never retries one and
never guesses one: it does not call the executor and never writes refunds or orders.

Why expiring is safe here: the only effect is local and transactional. A refund row
exists for a request iff T4 committed SUCCEEDED, in the same transaction that consumed
the grant; and T4 applies an effect only for an EXECUTING request whose grant is ISSUED
and unexpired at its single `clock_timestamp()` reading under the locks, and never
changes a request that is not EXECUTING (TASK-016, B04: not even to expire an UNKNOWN
one; this reconciler is its only writer). So, under the request
row lock, a request in UNKNOWN (or EXECUTING) whose ISSUED grant has expired and that has
no refund has had no effect and can never get one. A request AUTHORIZED without a grant
was never dispatched; re-dispatching it late would surprise the caller, so it fails
closed. (For a future external tool, UNKNOWN must be resolved against the provider and
never by expiry alone.)

`decide_reconciliation` judges a snapshot read after every lock is held. First match
wins:

- R1: UNKNOWN, a refund exists -> Anomaly REFUND_WITHOUT_SUCCESS;
- R2: EXECUTING, a refund exists -> Anomaly REFUND_WITHOUT_SUCCESS;
- R3: UNKNOWN or EXECUTING, grant ISSUED, `grant.expires_at + grace <= now`, no refund
  -> grant and request EXPIRED, RECONCILED_NO_EFFECT;
- R4: UNKNOWN or EXECUTING, grant missing or not ISSUED, no refund
  -> Anomaly GRANT_STATE_MISMATCH;
- R5: AUTHORIZED, no grant, `updated_at + grace <= now`
  -> request EXPIRED, DISPATCH_ABANDONED;
- R6: PENDING_APPROVAL, approval PENDING, `approval.expires_at <= now`
  -> approval and request EXPIRED, APPROVAL_DEADLINE_PASSED;
- anything else (already final, deadline or grace not reached) -> Skip.

R6 has no grace: the approval deadline is the rule (T2 and the reviewer list already
treat `expires_at <= clock_timestamp()` as expired). An anomaly changes nothing; an
operator must look at it.
"""

import datetime
import uuid
from dataclasses import dataclass
from enum import StrEnum

from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.execution import GrantStatus

DEFAULT_RECONCILE_GRACE_SECONDS = 60
MIN_RECONCILE_GRACE_SECONDS = 0
MAX_RECONCILE_GRACE_SECONDS = 3_600

DEFAULT_RECONCILE_LIMIT = 100
MIN_RECONCILE_LIMIT = 1
MAX_RECONCILE_LIMIT = 1_000

# The request states the reconciler may start from (everything else is skipped).
STUCK_EXECUTION_STATES: frozenset[ActionState] = frozenset(
    {ActionState.UNKNOWN, ActionState.EXECUTING}
)


class ResolveReason(StrEnum):
    RECONCILED_NO_EFFECT = "RECONCILED_NO_EFFECT"  # R3
    DISPATCH_ABANDONED = "DISPATCH_ABANDONED"  # R5
    APPROVAL_DEADLINE_PASSED = "APPROVAL_DEADLINE_PASSED"  # R6


class AnomalyKind(StrEnum):
    REFUND_WITHOUT_SUCCESS = "REFUND_WITHOUT_SUCCESS"  # R1, R2
    GRANT_STATE_MISMATCH = "GRANT_STATE_MISMATCH"  # R4


class SkipReason(StrEnum):
    NOT_DUE = "NOT_DUE"  # grant, grace or deadline not reached yet
    NOT_RECONCILABLE = "NOT_RECONCILABLE"  # final, or nothing the reconciler may change
    # Set by the persistence layer, never by decide_reconciliation:
    RACED = "RACED"  # the state moved on since the candidate was selected
    LOCKED = "LOCKED"  # lock timeout or serialization failure; try again later


@dataclass(frozen=True, slots=True)
class GrantSnapshot:
    id: uuid.UUID
    status: GrantStatus
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class ApprovalSnapshot:
    id: uuid.UUID
    status: ApprovalStatus
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class ReconcileSnapshot:
    """Everything the decision needs, read after the locks (policy -> request ->
    approval -> grant) are held; `now` is `clock_timestamp()` at that instant."""

    request_state: ActionState
    request_updated_at: datetime.datetime
    refund_exists: bool
    grant: GrantSnapshot | None
    approval: ApprovalSnapshot | None
    now: datetime.datetime
    grace: datetime.timedelta


@dataclass(frozen=True, slots=True)
class Resolve:
    """Move the request to EXPIRED, and the named grant / approval to EXPIRED with it."""

    reason: ResolveReason
    grant_id: uuid.UUID | None = None
    approval_id: uuid.UUID | None = None
    request_state: ActionState = ActionState.EXPIRED


@dataclass(frozen=True, slots=True)
class Skip:
    reason: SkipReason


@dataclass(frozen=True, slots=True)
class Anomaly:
    """Something that cannot happen without tampering or a bug; nothing changes."""

    kind: AnomalyKind


Reconciliation = Resolve | Skip | Anomaly


def _stuck_execution(snapshot: ReconcileSnapshot) -> Reconciliation:
    if snapshot.refund_exists:  # R1, R2
        return Anomaly(AnomalyKind.REFUND_WITHOUT_SUCCESS)
    grant = snapshot.grant
    if grant is None or grant.status is not GrantStatus.ISSUED:  # R4
        return Anomaly(AnomalyKind.GRANT_STATE_MISMATCH)
    if grant.expires_at + snapshot.grace <= snapshot.now:  # R3
        return Resolve(ResolveReason.RECONCILED_NO_EFFECT, grant_id=grant.id)
    return Skip(SkipReason.NOT_DUE)


def _abandoned_dispatch(snapshot: ReconcileSnapshot) -> Reconciliation:
    if snapshot.grant is not None:  # dispatched: T3 moved it to EXECUTING with the grant
        return Skip(SkipReason.NOT_RECONCILABLE)
    if snapshot.request_updated_at + snapshot.grace <= snapshot.now:  # R5
        return Resolve(ResolveReason.DISPATCH_ABANDONED)
    return Skip(SkipReason.NOT_DUE)


def _overdue_approval(snapshot: ReconcileSnapshot) -> Reconciliation:
    approval = snapshot.approval
    if approval is None or approval.status is not ApprovalStatus.PENDING:
        return Skip(SkipReason.NOT_RECONCILABLE)
    if approval.expires_at <= snapshot.now:  # R6: the deadline is the rule, no grace
        return Resolve(ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=approval.id)
    return Skip(SkipReason.NOT_DUE)


def decide_reconciliation(snapshot: ReconcileSnapshot) -> Reconciliation:
    """What the reconciler must do with this locked request (see the module docstring)."""
    state = snapshot.request_state
    if state in STUCK_EXECUTION_STATES:
        return _stuck_execution(snapshot)
    if state is ActionState.AUTHORIZED:
        return _abandoned_dispatch(snapshot)
    if state is ActionState.PENDING_APPROVAL:
        return _overdue_approval(snapshot)
    return Skip(SkipReason.NOT_RECONCILABLE)
