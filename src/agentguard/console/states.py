"""The state matrix of ADR-004 §8 as data (TASK-043). Pure.

The stored pair (approval status, request state) gives one `Situation`, and the situation
gives everything that the decision screen says about the state: the chip, the four steps of
the lifecycle, whether it offers to read the state again and, through the catalogue, the
words. Only the entries of ELAPSED, EXPIRED, REJECTED and the two REVOKED say that no money
moved, as in the matrix. The three "approved, not carried out" rows say exactly that instead;
UNKNOWN and UNCONFIRMED say neither.

A pair that the matrix does not have is `INCONSISTENT`: the console never guesses.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Final

from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus


class Situation(StrEnum):
    WAITING = "waiting"
    ELAPSED = "elapsed"  # stored as pending, but the deadline has passed
    REFUNDED = "refunded"
    NOT_CARRIED_OUT = "not_carried_out"
    RAN_OUT = "ran_out"  # approved, then the authorization expired
    WITHDRAWN = "withdrawn"  # approved, then revoked before it was carried out
    UNCONFIRMED = "unconfirmed"
    UNKNOWN = "unknown"
    REJECTED = "rejected"
    EXPIRED = "expired"
    REVOKED = "revoked"
    REVOKED_AFTER_APPROVAL = "revoked_after_approval"  # the approval stays shown (DR-08)
    INCONSISTENT = "inconsistent"


_A = ApprovalStatus
_R = ActionState

_MATRIX: Final[Mapping[tuple[ApprovalStatus, ActionState], Situation]] = MappingProxyType(
    {
        (_A.PENDING, _R.PENDING_APPROVAL): Situation.WAITING,
        (_A.APPROVED, _R.SUCCEEDED): Situation.REFUNDED,
        (_A.APPROVED, _R.FAILED): Situation.NOT_CARRIED_OUT,
        (_A.APPROVED, _R.EXPIRED): Situation.RAN_OUT,
        (_A.APPROVED, _R.REVOKED): Situation.WITHDRAWN,
        (_A.APPROVED, _R.AUTHORIZED): Situation.UNCONFIRMED,
        (_A.APPROVED, _R.EXECUTING): Situation.UNCONFIRMED,
        (_A.APPROVED, _R.UNKNOWN): Situation.UNKNOWN,
        (_A.REJECTED, _R.REJECTED): Situation.REJECTED,
        (_A.EXPIRED, _R.EXPIRED): Situation.EXPIRED,
        (_A.REVOKED, _R.REVOKED): Situation.REVOKED,
    }
)


def situation(
    status: ApprovalStatus, state: ActionState, *, in_time: bool, decided: bool
) -> Situation:
    """`in_time`: the approval's deadline has not passed. `decided`: a reviewer decided it."""
    found = _MATRIX.get((status, state), Situation.INCONSISTENT)
    if found is Situation.WAITING and not in_time:
        return Situation.ELAPSED
    if found is Situation.REVOKED and decided:
        return Situation.REVOKED_AFTER_APPROVAL
    return found


class Mark(Enum):
    """How a step of the lifecycle is drawn. Each has its own words too, never colour alone."""

    DONE = "done"
    CURRENT = "current"  # it waits for the reviewer
    OPEN = "open"  # no answer yet, or none that can be trusted
    STOPPED = "stopped"
    NONE = "none"  # not reached


# Requested, approved, authorized, executed.
type Steps = tuple[Mark, Mark, Mark, Mark]
_D, _C, _O, _S, _N = Mark.DONE, Mark.CURRENT, Mark.OPEN, Mark.STOPPED, Mark.NONE


@dataclass(frozen=True)
class Presentation:
    chip: str  # a colour class of tokens.css
    steps: Steps
    can_refresh: bool = False


PRESENTATIONS: Final[Mapping[Situation, Presentation]] = MappingProxyType(
    {
        Situation.WAITING: Presentation("c-warn", (_D, _C, _N, _N)),
        Situation.ELAPSED: Presentation("c-neu", (_D, _S, _N, _N)),
        Situation.REFUNDED: Presentation("c-ok", (_D, _D, _D, _D)),
        Situation.NOT_CARRIED_OUT: Presentation("c-warn", (_D, _D, _D, _S)),
        Situation.RAN_OUT: Presentation("c-warn", (_D, _D, _D, _S)),
        Situation.WITHDRAWN: Presentation("c-warn", (_D, _D, _D, _S)),
        Situation.UNCONFIRMED: Presentation("c-warn", (_D, _D, _D, _O), can_refresh=True),
        Situation.UNKNOWN: Presentation("c-warn", (_D, _D, _D, _O), can_refresh=True),
        Situation.REJECTED: Presentation("c-no", (_D, _S, _N, _N)),
        Situation.EXPIRED: Presentation("c-neu", (_D, _S, _N, _N)),
        Situation.REVOKED: Presentation("c-neu", (_D, _S, _N, _N)),
        Situation.REVOKED_AFTER_APPROVAL: Presentation("c-neu", (_D, _D, _D, _S)),
        Situation.INCONSISTENT: Presentation("c-no", (_D, _O, _O, _O)),
    }
)
