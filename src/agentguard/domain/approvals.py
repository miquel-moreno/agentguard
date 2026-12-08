"""Approvals: status machine, TTL bounds, and the pure decisions of T2 and T3 (ADR-002).

Pure: no I/O. The gateway locks the rows (policy lock -> request -> approval), reads
them into the snapshots below with every expiry judged by `clock_timestamp()` after the
locks are held, and asks these functions what to do.

An approval's `expires_at` bounds the effect's authorization, not only the
reviewer's decision: T2 refuses to approve after it, T3 caps the grant at it
(`grant_expires_at`), and the executor re-checks it in T4 against its single clock
reading after the locks (`authorized_at`). It is not a deadline for T4's commit
(ADR-002 "Time contract", TASK-016).

Status machine (mirrors migration 0007's trigger; a unit test keeps them in sync):

    PENDING  -> APPROVED | REJECTED | EXPIRED | REVOKED
    APPROVED -> REVOKED

`decide_review` (T2), first failure wins:
1. the reviewer must be in the request's tenant and permitted for its tool, else
   NotVisible (404: existence is not revealed);
2. approval PENDING and request PENDING_APPROVAL, else NotPending (409, no change);
3. approval unexpired, else ExpireApproval (approval and request EXPIRED);
4. approve only: the policy version still `published`, else RevokeApproval
   (approval and request REVOKED);
5. Approve (approval APPROVED, request AUTHORIZED) or Reject (both REJECTED).

`decide_grant` (T3), for a request that is still AUTHORIZED:
- effect `allow`: policy published -> issue for 30 s, else revoke;
- effect `require_approval`: the approval must be APPROVED and unexpired (else the
  request EXPIRES without a grant), then policy published -> issue, capped at the
  approval's deadline, else revoke;
- any other effect: refuse, nothing changes.
"""

import datetime
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from agentguard.domain.actions import ActionState

DEFAULT_APPROVAL_TTL_SECONDS = 900
MIN_APPROVAL_TTL_SECONDS = 60
MAX_APPROVAL_TTL_SECONDS = 86_400

GRANT_TTL = datetime.timedelta(seconds=30)

POLICY_PUBLISHED = "published"


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


_A = ApprovalStatus

APPROVAL_TRANSITIONS: Mapping[ApprovalStatus, frozenset[ApprovalStatus]] = MappingProxyType(
    {
        _A.PENDING: frozenset({_A.APPROVED, _A.REJECTED, _A.EXPIRED, _A.REVOKED}),
        _A.APPROVED: frozenset({_A.REVOKED}),
    }
)


def can_transition_approval(current: ApprovalStatus, target: ApprovalStatus) -> bool:
    return target in APPROVAL_TRANSITIONS.get(current, frozenset())


class Verdict(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class ReviewReason(StrEnum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    APPROVAL_NOT_PENDING = "APPROVAL_NOT_PENDING"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    POLICY_REVOKED = "POLICY_REVOKED"


# --- T2 -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReviewSnapshot:
    """What T2 sees once every lock is held."""

    reviewer_permitted: bool  # same tenant, active, permitted for the request's tool
    approval_status: ApprovalStatus
    approval_unexpired: bool  # expires_at > clock_timestamp(), after all locks
    request_state: ActionState
    policy_status: str | None  # None: no policy version, or it no longer exists


@dataclass(frozen=True, slots=True)
class NotVisible:
    """404: the reviewer may not see this approval. Nothing changes."""


@dataclass(frozen=True, slots=True)
class NotPending:
    """409: already decided (or the request moved on). Nothing changes."""

    approval_status: ApprovalStatus
    request_state: ActionState


@dataclass(frozen=True, slots=True)
class ApplyReview:
    """Commit these transitions (approval, then request) and the audit event."""

    approval_status: ApprovalStatus
    request_state: ActionState
    reason: ReviewReason

    @property
    def decided_by_reviewer(self) -> bool:
        """True for APPROVED / REJECTED: reviewer_id and decided_at are recorded."""
        return self.approval_status in (ApprovalStatus.APPROVED, ApprovalStatus.REJECTED)


ReviewDecision = NotVisible | NotPending | ApplyReview

EXPIRE = ApplyReview(ApprovalStatus.EXPIRED, ActionState.EXPIRED, ReviewReason.APPROVAL_EXPIRED)
REVOKE = ApplyReview(ApprovalStatus.REVOKED, ActionState.REVOKED, ReviewReason.POLICY_REVOKED)
APPROVE = ApplyReview(ApprovalStatus.APPROVED, ActionState.AUTHORIZED, ReviewReason.APPROVED)
REJECT = ApplyReview(ApprovalStatus.REJECTED, ActionState.REJECTED, ReviewReason.REJECTED)


def decide_review(snapshot: ReviewSnapshot, verdict: Verdict) -> ReviewDecision:
    """What T2 must do (see the module docstring for the order of the checks)."""
    if not snapshot.reviewer_permitted:
        return NotVisible()
    if (
        snapshot.approval_status is not ApprovalStatus.PENDING
        or snapshot.request_state is not ActionState.PENDING_APPROVAL
    ):
        return NotPending(snapshot.approval_status, snapshot.request_state)
    if not snapshot.approval_unexpired:
        return EXPIRE
    if verdict is Verdict.REJECT:
        return REJECT
    if snapshot.policy_status != POLICY_PUBLISHED:
        return REVOKE
    return APPROVE


# --- T3 -----------------------------------------------------------------------------------


class GrantReason(StrEnum):
    NOT_AUTHORIZED = "NOT_AUTHORIZED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_NOT_VALID = "APPROVAL_NOT_VALID"
    POLICY_NOT_PUBLISHED = "POLICY_NOT_PUBLISHED"
    # Read-only tools are served by the gateway (transaction R) and never get a grant
    # (TASK-013). Only reachable through an approval of a read-only tool's request.
    READ_ONLY_TOOL = "READ_ONLY_TOOL"


@dataclass(frozen=True, slots=True)
class LockedApprovalForGrant:
    status: ApprovalStatus
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class IssueGrant:
    issued_at: datetime.datetime
    expires_at: datetime.datetime


@dataclass(frozen=True, slots=True)
class RefuseGrant:
    """No grant, nothing changes (the request is not AUTHORIZED, or has an unknown effect)."""

    reason: GrantReason


@dataclass(frozen=True, slots=True)
class EndWithoutGrant:
    """No grant; the request moves AUTHORIZED -> `state` (audited)."""

    state: ActionState
    reason: GrantReason


GrantDecision = IssueGrant | RefuseGrant | EndWithoutGrant


def grant_expires_at(
    issued_at: datetime.datetime, approval_expires_at: datetime.datetime | None
) -> datetime.datetime:
    """least(issued_at + 30 s, approval.expires_at); no approval -> issued_at + 30 s."""
    own = issued_at + GRANT_TTL
    return own if approval_expires_at is None else min(own, approval_expires_at)


def decide_grant(
    *,
    request_state: ActionState,
    effect: str,
    policy_status: str | None,
    approval: LockedApprovalForGrant | None,
    now: datetime.datetime,
    read_only: bool = False,
) -> GrantDecision:
    """What T3 must do; `now` is clock_timestamp() read after every lock is held.

    `read_only`: the request's tool can have no effect; such a request never gets a
    grant (RefuseGrant READ_ONLY_TOOL, nothing changes; the reconciler expires an
    AUTHORIZED request that is never served).
    """
    if request_state is not ActionState.AUTHORIZED:
        return RefuseGrant(GrantReason.NOT_AUTHORIZED)
    if read_only:
        return RefuseGrant(GrantReason.READ_ONLY_TOOL)
    if effect == "require_approval":
        if (
            approval is None
            or approval.status is not ApprovalStatus.APPROVED
            or not approval.expires_at > now
        ):
            return EndWithoutGrant(ActionState.EXPIRED, GrantReason.APPROVAL_NOT_VALID)
        deadline: datetime.datetime | None = approval.expires_at
    elif effect == "allow":
        deadline = None
    else:
        return RefuseGrant(GrantReason.APPROVAL_REQUIRED)
    if policy_status != POLICY_PUBLISHED:
        return EndWithoutGrant(ActionState.REVOKED, GrantReason.POLICY_NOT_PUBLISHED)
    return IssueGrant(now, grant_expires_at(now, deadline))


# --- read model ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ApprovalView:
    """An approval as a reviewer sees it (GET /v1/approvals[/{id}])."""

    id: uuid.UUID
    status: ApprovalStatus
    created_at: datetime.datetime
    expires_at: datetime.datetime
    request_id: uuid.UUID
    request_state: ActionState
    tool_id: str
    tool_version: int
    args_canonical: str
    agent_id: uuid.UUID
    agent_name: str
    reason_code: str
    rule_id: str | None
    policy_version_id: uuid.UUID | None
