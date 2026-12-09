"""TASK-016 regressions (external audit 2026-12-08, H02 and B04), written before the fix.

Contract (PO decision C2 = A, ADR-002 "Time contract"): inside T4, once every lock is
held, the database clock is read **once** (`authorized_at`). Every deadline is judged
against that one value, strictly: valid iff `authorized_at < expires_at` (equality means
expired). The grant consumption is a conditional update bound to that instant, and
`consumed_at` records it.

- U1: boundaries (equality expires, one microsecond before is valid), grant and approval.
- U2: one clock value: the pure decision takes `authorized_at` (keyword-only, no
  default) and the snapshots carry deadlines, not booleans computed elsewhere; the
  executor reads `clock_timestamp()` in exactly one statement.
- U3: the consumption statement is conditional on status and on the same instant.
- U4: B04, a T4 never expires an UNKNOWN request; EXECUTING keeps its EXPIRED conclusion.
"""

import dataclasses
import datetime
import inspect
import re

import pytest
from sqlalchemy.sql.elements import TextClause

from agentguard.domain import execution as execution_domain
from agentguard.domain.actions import ActionState
from agentguard.domain.execution import (
    ApplyRefund,
    Conclude,
    LockedApproval,
    LockedGrant,
    LockedRequest,
    ReasonCode,
    Refuse,
    decide_execution,
)
from agentguard.executor import service as executor_service
from tests.unit.test_execution_logic import (
    APPROVAL_ROW,
    GRANT_ROW,
    NEEDS_APPROVAL,
    ORDER,
    ORDER_ROW,
    POLICY_ROW,
    REQUEST_ROW,
)

AUTHORIZED_AT = datetime.datetime(2026, 12, 8, 12, 0, 0, 500_000, tzinfo=datetime.UTC)
ONE_MICROSECOND = datetime.timedelta(microseconds=1)
FAR = AUTHORIZED_AT + datetime.timedelta(minutes=10)

REFUND = ApplyRefund(ORDER, 1000, "EUR")
GRANT_EXPIRED = Conclude(ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
APPROVAL_EXPIRED = Conclude(ActionState.EXPIRED, ReasonCode.APPROVAL_EXPIRED)


def _grant(expires_at: datetime.datetime) -> LockedGrant:
    return dataclasses.replace(GRANT_ROW, expires_at=expires_at)


def _approval(expires_at: datetime.datetime) -> LockedApproval:
    return dataclasses.replace(APPROVAL_ROW, expires_at=expires_at)


def _t4(
    *,
    grant: LockedGrant | None = None,
    request: LockedRequest = REQUEST_ROW,
    approval: LockedApproval | None = None,
    authorized_at: datetime.datetime = AUTHORIZED_AT,
) -> object:
    return decide_execution(
        grant if grant is not None else _grant(FAR),
        request,
        "published",
        ORDER_ROW,
        approval,
        subject_in_scope=True,
        authorized_at=authorized_at,
        cumulative_before_minor=0,  # TASK-017: in limit (tests/unit/test_cumulative_limit.py)
        policy=POLICY_ROW,  # TASK-022: tests/unit/test_policy_reevaluation.py
    )


# --- U1: boundaries --------------------------------------------------------------------------


def test_u1_grant_expiring_exactly_at_the_authorization_instant_is_expired() -> None:
    assert _t4(grant=_grant(AUTHORIZED_AT)) == GRANT_EXPIRED


def test_u1_grant_expiring_one_microsecond_after_the_instant_is_valid() -> None:
    assert _t4(grant=_grant(AUTHORIZED_AT + ONE_MICROSECOND)) == REFUND


def test_u1_grant_expired_one_microsecond_before_the_instant_is_expired() -> None:
    assert _t4(grant=_grant(AUTHORIZED_AT - ONE_MICROSECOND)) == GRANT_EXPIRED


def test_u1_approval_expiring_exactly_at_the_authorization_instant_is_expired() -> None:
    approval = _approval(AUTHORIZED_AT)
    assert _t4(request=NEEDS_APPROVAL, approval=approval) == APPROVAL_EXPIRED


def test_u1_approval_expiring_one_microsecond_after_the_instant_is_valid() -> None:
    approval = _approval(AUTHORIZED_AT + ONE_MICROSECOND)
    assert _t4(request=NEEDS_APPROVAL, approval=approval) == REFUND


def test_u1_approval_expired_one_microsecond_before_the_instant_is_expired() -> None:
    approval = _approval(AUTHORIZED_AT - ONE_MICROSECOND)
    assert _t4(request=NEEDS_APPROVAL, approval=approval) == APPROVAL_EXPIRED


# --- U2: one clock value ---------------------------------------------------------------------


def test_u2_authorized_at_is_keyword_only_without_a_default() -> None:
    parameter = inspect.signature(decide_execution).parameters["authorized_at"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        decide_execution(  # type: ignore[call-arg]
            _grant(FAR), REQUEST_ROW, "published", ORDER_ROW, None, subject_in_scope=True
        )


@pytest.mark.parametrize("snapshot", [LockedGrant, LockedApproval])
def test_u2_snapshots_carry_the_deadline_not_a_precomputed_boolean(snapshot: type) -> None:
    fields = {field.name: field.type for field in dataclasses.fields(snapshot)}
    assert "unexpired" not in fields
    assert fields["expires_at"] in (datetime.datetime, "datetime.datetime")
    assert all(kind not in (bool, "bool") for kind in fields.values())


def test_u2_the_decision_depends_only_on_the_instant_passed_in() -> None:
    # The same rows: only `authorized_at` moves, and with it every time decision.
    grant = _grant(AUTHORIZED_AT + datetime.timedelta(seconds=5))
    approval = _approval(AUTHORIZED_AT + datetime.timedelta(seconds=3))
    before = AUTHORIZED_AT
    between = AUTHORIZED_AT + datetime.timedelta(seconds=4)
    after = AUTHORIZED_AT + datetime.timedelta(seconds=6)
    assert _t4(request=NEEDS_APPROVAL, grant=grant, approval=approval, authorized_at=before) == (
        REFUND
    )
    assert _t4(request=NEEDS_APPROVAL, grant=grant, approval=approval, authorized_at=between) == (
        APPROVAL_EXPIRED
    )
    assert _t4(request=NEEDS_APPROVAL, grant=grant, approval=approval, authorized_at=after) == (
        GRANT_EXPIRED
    )


def test_u2_the_pure_decision_never_reads_a_clock() -> None:
    source = inspect.getsource(execution_domain)
    for clock in (".now(", "utcnow", "time.time", "monotonic", "import time"):
        assert clock not in source


def _statements() -> dict[str, str]:
    return {
        name: " ".join(value.text.split())
        for name, value in vars(executor_service).items()
        if isinstance(value, TextClause)
    }


def test_u2_t4_reads_the_database_clock_in_exactly_one_statement() -> None:
    reading = {name: sql for name, sql in _statements().items() if "clock_timestamp" in sql}
    assert list(reading) == ["_AUTHORIZED_AT"]
    assert re.fullmatch(r"SELECT clock_timestamp\(\)( AS \w+)?", reading["_AUTHORIZED_AT"])


def test_u2_the_deadline_reads_return_timestamps_not_comparisons() -> None:
    statements = _statements()
    for name in ("_CHECK_GRANT", "_CHECK_APPROVAL"):
        assert "expires_at" in statements[name]
        assert ">" not in statements[name] and "<" not in statements[name]
        assert "unexpired" not in statements[name]


# --- U3: the consumption is conditional on the same instant ------------------------------


def test_u3_grant_consumption_is_bound_to_the_authorization_instant() -> None:
    sql = _statements()["_CONSUME_GRANT"]
    assert "consumed_at = :authorized_at" in sql
    assert "status = 'ISSUED'" in sql
    assert "expires_at > :authorized_at" in sql
    assert "clock_timestamp" not in sql
    assert sql.startswith("UPDATE execution_grants SET status = 'CONSUMED'")
    assert "WHERE id = :grant_id" in sql


# --- U4: B04, T4 never expires an UNKNOWN request --------------------------------------------

UNKNOWN_REQUEST = dataclasses.replace(REQUEST_ROW, state=ActionState.UNKNOWN)


@pytest.mark.parametrize(
    "expires_at",
    [AUTHORIZED_AT, AUTHORIZED_AT - datetime.timedelta(minutes=1)],
    ids=["at-the-instant", "long-before"],
)
def test_u4_unknown_with_an_expired_grant_is_refused_without_change(
    expires_at: datetime.datetime,
) -> None:
    decision = _t4(grant=_grant(expires_at), request=UNKNOWN_REQUEST)
    assert not isinstance(decision, Conclude)
    assert decision == Refuse(ReasonCode.GRANT_NOT_USABLE)


def test_u4_unknown_with_an_expired_grant_and_an_approval_is_refused_too() -> None:
    request = dataclasses.replace(NEEDS_APPROVAL, state=ActionState.UNKNOWN)
    decision = _t4(grant=_grant(AUTHORIZED_AT), request=request, approval=_approval(AUTHORIZED_AT))
    assert decision == Refuse(ReasonCode.GRANT_NOT_USABLE)


def test_u4_unknown_with_an_unexpired_grant_keeps_its_existing_refusal() -> None:
    # Existing behaviour (ADR-002 implementation notes, TASK-008): refused, nothing changes.
    assert _t4(request=UNKNOWN_REQUEST) == Refuse(ReasonCode.REQUEST_NOT_EXECUTING)


def test_u4_executing_with_an_expired_grant_keeps_the_expired_conclusion() -> None:
    assert _t4(grant=_grant(AUTHORIZED_AT)) == GRANT_EXPIRED
    assert _t4(grant=_grant(AUTHORIZED_AT - datetime.timedelta(minutes=1))) == GRANT_EXPIRED
