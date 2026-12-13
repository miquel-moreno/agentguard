"""When a console session is good (ADR-004 §6 "Credential lifecycle", Amendment 1 DR-02).

Pure: no I/O and no clock. The console and the gateway each read the session's row with
their own database role, the database's own time in the same query, and ask
`session_refusal`, so that one rule decides in both (TASK-042).

The console's role reads nothing in `public`, so it cannot tell whether the reviewer is
still active. It says so (`ReviewerStanding.JUDGED_BY_GATEWAY`) and takes the gateway's
refusal as the end of the session. The gateway always knows, and never says that (ADR-004
Amendment 4).
"""

from collections.abc import Set
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from agentguard.domain.accounts import AccountStatus, SessionKind

DEFAULT_SESSION_IDLE_SECONDS: Final = 1800
MIN_SESSION_IDLE_SECONDS: Final = 60
DEFAULT_SESSION_ABSOLUTE_SECONDS: Final = 28800
MIN_SESSION_ABSOLUTE_SECONDS: Final = 300
# The idle expiry moves at most this often.
SESSION_EXTENSION_INTERVAL_SECONDS: Final = 60

FULL_ONLY: Final[Set[SessionKind]] = frozenset({SessionKind.FULL})
ANY_KIND: Final[Set[SessionKind]] = frozenset(SessionKind)


class ReviewerStanding(StrEnum):
    """The account's reviewer principal, as the service that asks knows it."""

    ACTIVE = "active"  # exists, is active and belongs to the account's tenant
    NOT_ACTIVE = "not_active"
    JUDGED_BY_GATEWAY = "judged_by_gateway"  # the console only: it cannot read it


class SessionRefusal(StrEnum):
    """Why a session is refused. Fixed codes, for the log only: no answer names one."""

    GENERATION = "GENERATION"
    REVOKED = "REVOKED"
    IDLE_EXPIRED = "IDLE_EXPIRED"
    ABSOLUTE_EXPIRED = "ABSOLUTE_EXPIRED"
    ACCOUNT_NOT_ACTIVE = "ACCOUNT_NOT_ACTIVE"
    REVIEWER_NOT_ACTIVE = "REVIEWER_NOT_ACTIVE"
    MUST_CHANGE_PASSWORD = "MUST_CHANGE_PASSWORD"  # noqa: S105 - a reason code, not a secret
    KIND = "KIND"


@dataclass(frozen=True, slots=True)
class SessionSnapshot:
    """One read of a session, its account and its reviewer, at the database's `now`."""

    kind: SessionKind
    generation: int
    account_generation: int
    revoked: bool
    idle_expires_at: datetime
    absolute_expires_at: datetime
    account_status: AccountStatus
    must_change_password: bool
    reviewer: ReviewerStanding
    now: datetime


def session_refusal(
    snapshot: SessionSnapshot, accepted_kinds: Set[SessionKind]
) -> SessionRefusal | None:
    """None if the session is admissible where `accepted_kinds` are accepted.

    `KIND` comes last, so it means "a live session of the other kind": the console then
    sends the person to the password page instead of the sign-in page."""
    if snapshot.generation != snapshot.account_generation:
        return SessionRefusal.GENERATION
    if snapshot.revoked:
        return SessionRefusal.REVOKED
    if snapshot.now >= snapshot.idle_expires_at:
        return SessionRefusal.IDLE_EXPIRED
    if snapshot.now >= snapshot.absolute_expires_at:
        return SessionRefusal.ABSOLUTE_EXPIRED
    if snapshot.account_status is not AccountStatus.ACTIVE:
        return SessionRefusal.ACCOUNT_NOT_ACTIVE
    if snapshot.reviewer is ReviewerStanding.NOT_ACTIVE:
        return SessionRefusal.REVIEWER_NOT_ACTIVE
    if snapshot.kind is SessionKind.FULL and snapshot.must_change_password:
        return SessionRefusal.MUST_CHANGE_PASSWORD
    if snapshot.kind not in accepted_kinds:
        return SessionRefusal.KIND
    return None
