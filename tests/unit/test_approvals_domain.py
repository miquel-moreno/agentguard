"""DB-free tests of agentguard.domain.approvals (TASK-009).

- the approval status machine, and that migration 0007 (which may not import
  application code) encodes exactly the same statuses and transitions;
- the AGENTGUARD_APPROVAL_TTL_SECONDS bounds (out of range -> Settings() raises, so
  neither the gateway nor any other entrypoint starts);
- T2 (`decide_review`) and T3 (`decide_grant`) decision logic with snapshot fakes,
  including the grant deadline `least(issued_at + 30 s, approval.expires_at)`.
"""

import dataclasses
import datetime
import importlib.util
import re
from pathlib import Path
from types import ModuleType

import pytest
from pydantic import ValidationError

from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import (
    APPROVAL_TRANSITIONS,
    APPROVE,
    DEFAULT_APPROVAL_TTL_SECONDS,
    EXPIRE,
    GRANT_TTL,
    MAX_APPROVAL_TTL_SECONDS,
    MIN_APPROVAL_TTL_SECONDS,
    REJECT,
    REVOKE,
    ApprovalStatus,
    EndWithoutGrant,
    GrantReason,
    IssueGrant,
    LockedApprovalForGrant,
    NotPending,
    NotVisible,
    RefuseGrant,
    ReviewReason,
    ReviewSnapshot,
    Verdict,
    can_transition_approval,
    decide_grant,
    decide_review,
    grant_expires_at,
)
from agentguard.main import create_app
from tests.support import UnusedExecutor

MIGRATION = Path(__file__).resolve().parents[2] / "migrations/versions/0007_approvals.py"
NOW = datetime.datetime(2026, 12, 8, 12, 0, 0, 123456, tzinfo=datetime.UTC)
S = ApprovalStatus


def _load_migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0007_approvals", MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- status machine -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("current", "target", "allowed"),
    [
        (S.PENDING, S.APPROVED, True),
        (S.PENDING, S.REJECTED, True),
        (S.PENDING, S.EXPIRED, True),
        (S.PENDING, S.REVOKED, True),
        (S.APPROVED, S.REVOKED, True),
        (S.APPROVED, S.PENDING, False),
        (S.APPROVED, S.REJECTED, False),
        (S.APPROVED, S.EXPIRED, False),  # an approval used too late stays APPROVED
        (S.REJECTED, S.APPROVED, False),
        (S.EXPIRED, S.APPROVED, False),
        (S.REVOKED, S.APPROVED, False),
        (S.PENDING, S.PENDING, False),
    ],
)
def test_transitions(current: ApprovalStatus, target: ApprovalStatus, allowed: bool) -> None:
    assert can_transition_approval(current, target) is allowed


def test_rejected_expired_and_revoked_are_final() -> None:
    for status in (S.REJECTED, S.EXPIRED, S.REVOKED):
        assert not any(can_transition_approval(status, target) for target in S)


def test_migration_encodes_the_domain_status_machine() -> None:
    migration = _load_migration()
    assert set(migration.STATUSES) == {status.value for status in S}
    assert {k: set(v) for k, v in migration.TRANSITIONS.items()} == {
        k.value: {t.value for t in v} for k, v in APPROVAL_TRANSITIONS.items()
    }


def test_guard_function_sql_lists_exactly_the_domain_transitions() -> None:
    sql = _load_migration()._guard_function_sql()
    assert "CREATE FUNCTION approvals_guard()" in sql
    rendered: dict[str, set[str]] = {}
    for line in sql.splitlines():
        match = re.fullmatch(r"\s*WHEN '([A-Z_]+)' THEN NEW\.status IN \(([^)]*)\)", line)
        if match:
            rendered[match.group(1)] = {t.strip().strip("'") for t in match.group(2).split(",")}
    assert rendered == {k.value: {t.value for t in v} for k, v in APPROVAL_TRANSITIONS.items()}


def test_migration_grants_are_least_privilege() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    assert "GRANT UPDATE (status, reviewer_id, decided_at) ON TABLE {TABLE} TO {GATEWAY}" in source
    assert "GRANT UPDATE (status) ON TABLE {TABLE} TO {POLICY_ADMIN}" in source
    assert "DELETE" not in source.split("def upgrade")[1].split("def downgrade")[0]


# --- TTL setting --------------------------------------------------------------------------


def test_ttl_default_is_fifteen_minutes() -> None:
    assert Settings().approval_ttl_seconds == DEFAULT_APPROVAL_TTL_SECONDS == 900


@pytest.mark.parametrize("ttl", [MIN_APPROVAL_TTL_SECONDS, 900, MAX_APPROVAL_TTL_SECONDS])
def test_ttl_within_bounds_is_accepted(ttl: int) -> None:
    assert Settings(approval_ttl_seconds=ttl).approval_ttl_seconds == ttl


@pytest.mark.parametrize("ttl", [-1, 0, 59, 86_401, 10**9])
def test_ttl_out_of_bounds_is_refused(ttl: int) -> None:
    with pytest.raises(ValidationError):
        Settings(approval_ttl_seconds=ttl)


@pytest.mark.parametrize("value", ["59", "86401", "abc", ""])
def test_app_refuses_to_start_with_an_out_of_range_ttl(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AGENTGUARD_APPROVAL_TTL_SECONDS", value)
    with pytest.raises(ValidationError):
        create_app(executor_client=UnusedExecutor())


def test_app_starts_with_a_ttl_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_APPROVAL_TTL_SECONDS", "60")
    app = create_app(executor_client=UnusedExecutor())
    assert app.state.settings.approval_ttl_seconds == 60


# --- T2 -----------------------------------------------------------------------------------

PENDING = ReviewSnapshot(
    reviewer_permitted=True,
    approval_status=S.PENDING,
    approval_unexpired=True,
    request_state=ActionState.PENDING_APPROVAL,
    policy_status="published",
)


def _review(verdict: Verdict = Verdict.APPROVE, **changes: object) -> object:
    return decide_review(dataclasses.replace(PENDING, **changes), verdict)


@pytest.mark.parametrize("verdict", list(Verdict))
def test_unpermitted_reviewer_sees_nothing_whatever_the_state(verdict: Verdict) -> None:
    assert _review(verdict, reviewer_permitted=False) == NotVisible()
    assert (
        _review(
            verdict, reviewer_permitted=False, approval_status=S.APPROVED, approval_unexpired=False
        )
        == NotVisible()
    )


def test_approve_a_pending_approval() -> None:
    assert _review() == APPROVE
    assert (APPROVE.approval_status, APPROVE.request_state) == (S.APPROVED, ActionState.AUTHORIZED)
    assert APPROVE.decided_by_reviewer


def test_reject_a_pending_approval() -> None:
    assert _review(Verdict.REJECT) == REJECT
    assert (REJECT.approval_status, REJECT.request_state) == (S.REJECTED, ActionState.REJECTED)
    assert REJECT.decided_by_reviewer


@pytest.mark.parametrize("verdict", list(Verdict))
@pytest.mark.parametrize("status", [S.APPROVED, S.REJECTED, S.EXPIRED, S.REVOKED])
def test_decided_approval_is_a_conflict_without_change(
    verdict: Verdict, status: ApprovalStatus
) -> None:
    state = ActionState.EXECUTING
    assert _review(verdict, approval_status=status, request_state=state) == NotPending(
        status, state
    )


@pytest.mark.parametrize("verdict", list(Verdict))
@pytest.mark.parametrize(
    "state", [ActionState.REVOKED, ActionState.EXPIRED, ActionState.AUTHORIZED]
)
def test_request_no_longer_pending_is_a_conflict(verdict: Verdict, state: ActionState) -> None:
    assert _review(verdict, request_state=state) == NotPending(S.PENDING, state)


@pytest.mark.parametrize("verdict", list(Verdict))
def test_expired_approval_expires_both(verdict: Verdict) -> None:
    assert _review(verdict, approval_unexpired=False) == EXPIRE
    assert (EXPIRE.approval_status, EXPIRE.request_state, EXPIRE.reason) == (
        S.EXPIRED,
        ActionState.EXPIRED,
        ReviewReason.APPROVAL_EXPIRED,
    )
    assert not EXPIRE.decided_by_reviewer


def test_expiry_wins_over_a_revoked_policy() -> None:
    assert _review(approval_unexpired=False, policy_status="revoked") == EXPIRE


@pytest.mark.parametrize("policy_status", ["revoked", "draft", None])
def test_approve_under_an_unpublished_policy_revokes_both(policy_status: str | None) -> None:
    assert _review(policy_status=policy_status) == REVOKE
    assert (REVOKE.approval_status, REVOKE.request_state, REVOKE.reason) == (
        S.REVOKED,
        ActionState.REVOKED,
        ReviewReason.POLICY_REVOKED,
    )
    assert not REVOKE.decided_by_reviewer


def test_reject_does_not_need_a_published_policy() -> None:
    assert _review(Verdict.REJECT, policy_status="revoked") == REJECT


def test_every_applied_transition_is_legal() -> None:
    for decision in (APPROVE, REJECT, EXPIRE, REVOKE):
        assert can_transition_approval(S.PENDING, decision.approval_status)


# --- T3 -----------------------------------------------------------------------------------

APPROVED = LockedApprovalForGrant(S.APPROVED, NOW + datetime.timedelta(minutes=10))


def _grant(**changes: object) -> object:
    arguments: dict[str, object] = {
        "request_state": ActionState.AUTHORIZED,
        "effect": "require_approval",
        "policy_status": "published",
        "approval": APPROVED,
        "now": NOW,
    }
    arguments.update(changes)
    return decide_grant(**arguments)


def test_grant_expiry_is_thirty_seconds_without_an_approval() -> None:
    assert grant_expires_at(NOW, None) == NOW + datetime.timedelta(seconds=30)
    assert GRANT_TTL.total_seconds() == 30


@pytest.mark.parametrize(
    ("approval_deadline", "expected"),
    [
        (NOW + datetime.timedelta(minutes=10), NOW + datetime.timedelta(seconds=30)),
        (NOW + datetime.timedelta(seconds=30), NOW + datetime.timedelta(seconds=30)),
        (NOW + datetime.timedelta(seconds=5), NOW + datetime.timedelta(seconds=5)),
        (NOW + datetime.timedelta(microseconds=1), NOW + datetime.timedelta(microseconds=1)),
    ],
)
def test_grant_expiry_is_the_least_of_both_deadlines(
    approval_deadline: datetime.datetime, expected: datetime.datetime
) -> None:
    assert grant_expires_at(NOW, approval_deadline) == expected


def test_allow_gets_a_thirty_second_grant() -> None:
    assert _grant(effect="allow", approval=None) == IssueGrant(
        NOW, NOW + datetime.timedelta(seconds=30)
    )


def test_approved_request_gets_a_grant_capped_at_the_approval_deadline() -> None:
    soon = LockedApprovalForGrant(S.APPROVED, NOW + datetime.timedelta(seconds=7))
    decision = _grant(approval=soon)
    assert decision == IssueGrant(NOW, NOW + datetime.timedelta(seconds=7))
    assert isinstance(decision, IssueGrant)
    assert decision.issued_at < decision.expires_at <= soon.expires_at


@pytest.mark.parametrize(
    "approval",
    [
        None,
        LockedApprovalForGrant(S.PENDING, NOW + datetime.timedelta(minutes=1)),
        LockedApprovalForGrant(S.REJECTED, NOW + datetime.timedelta(minutes=1)),
        LockedApprovalForGrant(S.REVOKED, NOW + datetime.timedelta(minutes=1)),
        LockedApprovalForGrant(S.APPROVED, NOW),  # deadline == now: expired
        LockedApprovalForGrant(S.APPROVED, NOW - datetime.timedelta(seconds=1)),
    ],
)
def test_invalid_approval_expires_the_request_without_a_grant(
    approval: LockedApprovalForGrant | None,
) -> None:
    assert _grant(approval=approval) == EndWithoutGrant(
        ActionState.EXPIRED, GrantReason.APPROVAL_NOT_VALID
    )


def test_approval_is_checked_before_the_policy() -> None:
    assert _grant(approval=None, policy_status="revoked") == EndWithoutGrant(
        ActionState.EXPIRED, GrantReason.APPROVAL_NOT_VALID
    )


@pytest.mark.parametrize("effect", ["allow", "require_approval"])
@pytest.mark.parametrize("policy_status", ["revoked", "draft", None])
def test_unpublished_policy_revokes_without_a_grant(effect: str, policy_status: str | None) -> None:
    assert _grant(effect=effect, policy_status=policy_status) == EndWithoutGrant(
        ActionState.REVOKED, GrantReason.POLICY_NOT_PUBLISHED
    )


@pytest.mark.parametrize(
    "state",
    [ActionState.PENDING_APPROVAL, ActionState.EXECUTING, ActionState.SUCCEEDED],
)
def test_request_not_authorized_is_refused_without_change(state: ActionState) -> None:
    assert _grant(request_state=state) == RefuseGrant(GrantReason.NOT_AUTHORIZED)


def test_unknown_effect_is_refused() -> None:
    assert _grant(effect="deny") == RefuseGrant(GrantReason.APPROVAL_REQUIRED)
