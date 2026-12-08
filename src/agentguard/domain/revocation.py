"""Revocation of a policy version or of a single action request (T-012). Pure: no I/O.

An operator revokes so that no effect can happen afterwards. Both commands
(`python -m agentguard.cli.revoke policy|action`) apply one per-request rule, decided
on a snapshot read under the locks (policy -> request -> approval -> grant):

| Request state      | Changes                                                            |
|--------------------|--------------------------------------------------------------------|
| PENDING_APPROVAL   | approval PENDING -> REVOKED, request -> REVOKED                    |
| AUTHORIZED         | approval APPROVED -> REVOKED (if any), request -> REVOKED          |
| EXECUTING          | grant ISSUED -> EXPIRED, approval APPROVED -> REVOKED (if any),    |
|                    | request -> REVOKED                                                 |
| UNKNOWN            | nothing (no UNKNOWN -> REVOKED transition); the reconciler decides |
| final states       | nothing                                                            |

Each change writes exactly one `action.revoked` audit event, so "one event per state
change" holds; a grant is never left ISSUED on a revoked request, so a later T4 is
refused (grant not ISSUED) before it looks at anything else.

UNKNOWN is not revocable: the gateway does not know whether T4 committed. For the local
refund the reconciler resolves it from the grant and the refund row (expired, unconsumed
grant and no refund -> EXPIRED); a revocation cannot add anything to that, and for a
future external tool only the provider can say whether the effect happened.

A combination that the state machine and the transactions never produce (an approval
or a grant in the wrong status for the request's state) is reported as an anomaly and
nothing changes, like the reconciler's anomalies: it means tampering or a bug and needs
a human.

Operators choose a reason from a fixed list and identify themselves with a short,
restricted name: no free text reaches the database or the logs.
"""

import re
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.execution import GrantStatus

OPERATOR_PATTERN: Final = re.compile(r"[a-z0-9._-]{1,64}")


class RevocationReason(StrEnum):
    """`--reason-code`: the only reasons an operator can give (no free text)."""

    OPERATOR_REQUEST = "OPERATOR_REQUEST"
    SECURITY_INCIDENT = "SECURITY_INCIDENT"
    POLICY_ERROR = "POLICY_ERROR"
    CUSTOMER_REQUEST = "CUSTOMER_REQUEST"


class RevocationScope(StrEnum):
    """The `revocation` field of `action.revoked`: which command revoked the request."""

    POLICY = "policy"
    ACTION = "action"


class RequestResult(StrEnum):
    """The `result` of one request line."""

    REVOKED = "revoked"
    ALREADY_FINAL = "already_final"
    UNKNOWN_NOT_REVOCABLE = "unknown_not_revocable"
    ANOMALY = "anomaly"


class PolicyResult(StrEnum):
    """What `revoke policy` did (or, in a dry run, would do) to the policy version."""

    REVOKED = "revoked"
    ALREADY_REVOKED = "already_revoked"
    NOT_PUBLISHED = "not_published"  # a draft: never published, nothing to revoke


def valid_operator(name: str) -> bool:
    return OPERATOR_PATTERN.fullmatch(name) is not None


@dataclass(frozen=True, slots=True)
class LockedApproval:
    id: uuid.UUID
    status: ApprovalStatus


@dataclass(frozen=True, slots=True)
class LockedGrant:
    id: uuid.UUID
    status: GrantStatus


@dataclass(frozen=True, slots=True)
class RevocationSnapshot:
    """Read by the statements that lock the rows."""

    request_state: ActionState
    approval: LockedApproval | None
    grant: LockedGrant | None


@dataclass(frozen=True, slots=True)
class Revoke:
    """Apply: each update starts only from the status observed under the locks."""

    request_from: ActionState
    approval_id: uuid.UUID | None = None  # approval -> REVOKED from `approval_from`
    approval_from: ApprovalStatus | None = None
    grant_id: uuid.UUID | None = None  # grant ISSUED -> EXPIRED


@dataclass(frozen=True, slots=True)
class NotRevocable:
    result: RequestResult  # ALREADY_FINAL, UNKNOWN_NOT_REVOCABLE or ANOMALY


RevocationDecision = Revoke | NotRevocable

_REVOCABLE_APPROVAL: Final = {
    ActionState.PENDING_APPROVAL: frozenset({ApprovalStatus.PENDING}),
    ActionState.AUTHORIZED: frozenset({ApprovalStatus.APPROVED}),
    ActionState.EXECUTING: frozenset({ApprovalStatus.APPROVED}),
}
# PENDING_APPROVAL always has its approval (created in T1, backfilled by 0007).
_APPROVAL_REQUIRED: Final = frozenset({ActionState.PENDING_APPROVAL})


def decide_revocation(snapshot: RevocationSnapshot) -> RevocationDecision:
    """The per-request rule (module docstring), judged under the locks."""
    state = snapshot.request_state
    if state in FINAL_STATES:
        return NotRevocable(RequestResult.ALREADY_FINAL)
    if state is ActionState.UNKNOWN:
        return NotRevocable(RequestResult.UNKNOWN_NOT_REVOCABLE)
    allowed_approval = _REVOCABLE_APPROVAL.get(state)
    if allowed_approval is None:  # RECEIVED is never stored
        return NotRevocable(RequestResult.ANOMALY)

    approval = snapshot.approval
    if approval is None:
        if state in _APPROVAL_REQUIRED:
            return NotRevocable(RequestResult.ANOMALY)
    elif approval.status not in allowed_approval:
        return NotRevocable(RequestResult.ANOMALY)

    grant = snapshot.grant
    if state is ActionState.EXECUTING:
        # T3 inserts the grant in the transaction that makes the request EXECUTING, and
        # T4 / the reconciler end both together: anything but ISSUED is an anomaly.
        if grant is None or grant.status is not GrantStatus.ISSUED:
            return NotRevocable(RequestResult.ANOMALY)
    elif grant is not None:  # only EXECUTING (and later states) have a grant
        return NotRevocable(RequestResult.ANOMALY)

    return Revoke(
        request_from=state,
        approval_id=None if approval is None else approval.id,
        approval_from=None if approval is None else approval.status,
        grant_id=None if grant is None else grant.id,
    )
