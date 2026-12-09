"""DB-free tests of the reconciler (T-011): the pure decision, settings, CLI.

Every row of the cases table in `agentguard.domain.reconcile`, with its boundaries
(grace exactly elapsed, deadline exactly now); the AGENTGUARD_RECONCILE_GRACE_SECONDS
bounds; the CLI's arguments, rendering and exit codes, and that it never echoes input.
The SQL, the locks and the role drop are covered by the owner-run integration tests
(tests/integration/test_reconcile.py).
"""

import datetime
import json
import uuid
from collections.abc import Callable
from typing import cast

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine, TextClause
from sqlalchemy.exc import DBAPIError, OperationalError

from agentguard.cli import reconcile as cli
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.audit import AuditRecord, ChainContext, verify_chain
from agentguard.domain.execution import GrantStatus
from agentguard.domain.reconcile import (
    DEFAULT_RECONCILE_GRACE_SECONDS,
    Anomaly,
    AnomalyKind,
    ApprovalSnapshot,
    GrantSnapshot,
    ReconcileSnapshot,
    Resolve,
    ResolveReason,
    Skip,
    SkipReason,
    decide_reconciliation,
)
from agentguard.persistence import reconcile as persistence
from agentguard.persistence.reconcile import ReconcileOutcome, ResultKind, RunSummary

NOW = datetime.datetime(2026, 12, 8, 12, 0, tzinfo=datetime.UTC)
GRACE = datetime.timedelta(seconds=60)
SECOND = datetime.timedelta(seconds=1)
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
APPROVAL = uuid.UUID("00000000-0000-4000-8000-0000000000b1")
REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
MARKER = "MARKER-7f3a"

S = ActionState


def _grant(
    status: GrantStatus = GrantStatus.ISSUED, expires_at: datetime.datetime = NOW - GRACE
) -> GrantSnapshot:
    return GrantSnapshot(GRANT, status, expires_at)


def _approval(
    status: ApprovalStatus = ApprovalStatus.PENDING, expires_at: datetime.datetime = NOW
) -> ApprovalSnapshot:
    return ApprovalSnapshot(APPROVAL, status, expires_at)


def _snapshot(
    state: ActionState,
    *,
    refund: bool = False,
    grant: GrantSnapshot | None = None,
    approval: ApprovalSnapshot | None = None,
    updated_at: datetime.datetime = NOW - GRACE,
    grace: datetime.timedelta = GRACE,
) -> ReconcileSnapshot:
    return ReconcileSnapshot(state, updated_at, refund, grant, approval, NOW, grace)


# --- the cases table ----------------------------------------------------------------------


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
@pytest.mark.parametrize(
    "grant", [None, _grant(), _grant(GrantStatus.CONSUMED), _grant(expires_at=NOW + GRACE)]
)
def test_r1_r2_a_refund_without_success_is_an_anomaly(
    state: ActionState, grant: GrantSnapshot | None
) -> None:
    decision = decide_reconciliation(_snapshot(state, refund=True, grant=grant))
    assert decision == Anomaly(AnomalyKind.REFUND_WITHOUT_SUCCESS)


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
def test_r3_an_expired_issued_grant_past_the_grace_expires_both(state: ActionState) -> None:
    decision = decide_reconciliation(_snapshot(state, grant=_grant(expires_at=NOW - 2 * GRACE)))
    assert decision == Resolve(ResolveReason.RECONCILED_NO_EFFECT, grant_id=GRANT)
    assert isinstance(decision, Resolve)
    assert decision.request_state is S.EXPIRED and decision.approval_id is None


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
def test_r3_boundary_grace_exactly_elapsed_resolves(state: ActionState) -> None:
    decision = decide_reconciliation(_snapshot(state, grant=_grant(expires_at=NOW - GRACE)))
    assert decision == Resolve(ResolveReason.RECONCILED_NO_EFFECT, grant_id=GRANT)


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
@pytest.mark.parametrize(
    "expires_at",
    [NOW - GRACE + SECOND, NOW, NOW + GRACE],
    ids=["grace-not-elapsed", "expiring-now", "unexpired"],
)
def test_r3_not_due_before_the_grace_has_elapsed(
    state: ActionState, expires_at: datetime.datetime
) -> None:
    decision = decide_reconciliation(_snapshot(state, grant=_grant(expires_at=expires_at)))
    assert decision == Skip(SkipReason.NOT_DUE)


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
def test_r3_with_zero_grace_the_expiry_itself_is_enough(state: ActionState) -> None:
    snapshot = _snapshot(state, grant=_grant(expires_at=NOW), grace=datetime.timedelta(0))
    assert decide_reconciliation(snapshot) == Resolve(
        ResolveReason.RECONCILED_NO_EFFECT, grant_id=GRANT
    )


@pytest.mark.parametrize("state", [S.UNKNOWN, S.EXECUTING])
@pytest.mark.parametrize(
    "grant",
    [None, _grant(GrantStatus.CONSUMED), _grant(GrantStatus.EXPIRED)],
    ids=["missing", "consumed", "expired"],
)
def test_r4_a_missing_or_used_grant_is_an_anomaly(
    state: ActionState, grant: GrantSnapshot | None
) -> None:
    decision = decide_reconciliation(_snapshot(state, grant=grant))
    assert decision == Anomaly(AnomalyKind.GRANT_STATE_MISMATCH)


def test_r5_authorized_without_a_grant_past_the_grace_is_abandoned() -> None:
    decision = decide_reconciliation(_snapshot(S.AUTHORIZED, updated_at=NOW - 2 * GRACE))
    assert decision == Resolve(ResolveReason.DISPATCH_ABANDONED)
    assert isinstance(decision, Resolve)
    assert (decision.grant_id, decision.approval_id) == (None, None)


def test_r5_boundary_grace_exactly_elapsed_resolves() -> None:
    decision = decide_reconciliation(_snapshot(S.AUTHORIZED, updated_at=NOW - GRACE))
    assert decision == Resolve(ResolveReason.DISPATCH_ABANDONED)


def test_r5_not_due_before_the_grace_has_elapsed() -> None:
    decision = decide_reconciliation(_snapshot(S.AUTHORIZED, updated_at=NOW - GRACE + SECOND))
    assert decision == Skip(SkipReason.NOT_DUE)


def test_r5_an_approved_approval_does_not_matter_and_is_not_touched() -> None:
    approved = _approval(ApprovalStatus.APPROVED, expires_at=NOW - GRACE)
    decision = decide_reconciliation(_snapshot(S.AUTHORIZED, approval=approved))
    assert decision == Resolve(ResolveReason.DISPATCH_ABANDONED)


def test_authorized_with_a_grant_is_not_reconcilable() -> None:
    decision = decide_reconciliation(_snapshot(S.AUTHORIZED, grant=_grant()))
    assert decision == Skip(SkipReason.NOT_RECONCILABLE)


def test_r6_an_overdue_pending_approval_expires_both() -> None:
    decision = decide_reconciliation(
        _snapshot(S.PENDING_APPROVAL, approval=_approval(expires_at=NOW - SECOND))
    )
    assert decision == Resolve(ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=APPROVAL)
    assert isinstance(decision, Resolve)
    assert decision.request_state is S.EXPIRED and decision.grant_id is None


def test_r6_boundary_deadline_exactly_now_resolves_without_grace() -> None:
    decision = decide_reconciliation(
        _snapshot(S.PENDING_APPROVAL, approval=_approval(expires_at=NOW), grace=GRACE)
    )
    assert decision == Resolve(ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=APPROVAL)


def test_r6_not_due_before_the_deadline() -> None:
    decision = decide_reconciliation(
        _snapshot(S.PENDING_APPROVAL, approval=_approval(expires_at=NOW + SECOND))
    )
    assert decision == Skip(SkipReason.NOT_DUE)


@pytest.mark.parametrize(
    "approval",
    [None, _approval(ApprovalStatus.APPROVED), _approval(ApprovalStatus.EXPIRED)],
    ids=["missing", "approved", "expired"],
)
def test_pending_approval_without_a_pending_approval_is_not_reconcilable(
    approval: ApprovalSnapshot | None,
) -> None:
    decision = decide_reconciliation(_snapshot(S.PENDING_APPROVAL, approval=approval))
    assert decision == Skip(SkipReason.NOT_RECONCILABLE)


@pytest.mark.parametrize(
    "state",
    [S.DENIED, S.REJECTED, S.EXPIRED, S.REVOKED, S.SUCCEEDED, S.FAILED, S.RECEIVED],
)
def test_final_states_are_never_touched(state: ActionState) -> None:
    snapshot = _snapshot(
        state,
        refund=True,
        grant=_grant(expires_at=NOW - 10 * GRACE),
        approval=_approval(expires_at=NOW - 10 * GRACE),
        updated_at=NOW - 10 * GRACE,
    )
    assert decide_reconciliation(snapshot) == Skip(SkipReason.NOT_RECONCILABLE)


# --- the reconciler's events keep a request's chain valid ---------------------------------

CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")


# TASK-019: verify_chain takes the request row and checks actor ids and payload values,
# so the agent actor id is the agent's UUID, tool_version an int and the reason code a
# rule reason code.
CHAIN_AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000d1")


def _event(n: int, event_type: str, actor: str, **payload: object) -> AuditRecord:
    actor_type, actor_id = ("agent", str(CHAIN_AGENT)) if actor == "agent" else ("service", actor)
    body = {"request_id": str(REQUEST), **payload}
    return AuditRecord(n, event_type, actor_type, actor_id, CORRELATION, body)


def _requested(effect: str) -> AuditRecord:
    return _event(
        1,
        "action.requested",
        "agent",
        tool_id="refund.create",
        tool_version=1,
        effect=effect,
        reason_code="RULE_REASON",
    )


def _resolution_event(n: int, decision: Resolve) -> AuditRecord:
    payload = persistence.audit_payload(REQUEST, decision)
    return AuditRecord(
        n,
        persistence.RESOLUTION_EVENTS[decision.reason],
        persistence.ACTOR_TYPE,
        persistence.ACTOR_ID,
        CORRELATION,
        payload,
    )


_ISSUED = ("action.grant_issued", "gateway", {"grant_id": str(GRANT)})


@pytest.mark.parametrize(
    ("before", "decision"),
    [
        (
            [_requested("allow"), _event(2, *_ISSUED[:2], **_ISSUED[2])],
            Resolve(ResolveReason.RECONCILED_NO_EFFECT, grant_id=GRANT),
        ),
        (
            [
                _requested("allow"),
                _event(2, *_ISSUED[:2], **_ISSUED[2]),
                _event(3, "action.outcome_unknown", "gateway", reason_code="TIMEOUT"),
            ],
            Resolve(ResolveReason.RECONCILED_NO_EFFECT, grant_id=GRANT),
        ),
        ([_requested("allow")], Resolve(ResolveReason.DISPATCH_ABANDONED)),
        (
            [
                _requested("require_approval"),
                _event(
                    2,
                    "action.approval_requested",
                    "gateway",
                    approval_id=str(APPROVAL),
                    expires_at="2026-12-08T12:00:00+00:00",
                ),
            ],
            Resolve(ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=APPROVAL),
        ),
    ],
    ids=["executing", "unknown", "authorized", "pending-approval"],
)
def test_a_resolution_event_ends_a_valid_chain_in_expired(
    before: list[AuditRecord], decision: Resolve
) -> None:
    chain = [*before, _resolution_event(len(before) + 1, decision)]
    effect = str(before[0].payload["effect"])
    context = ChainContext(REQUEST, CHAIN_AGENT, "refund.create", 1, effect)
    assert verify_chain(chain, ActionState.EXPIRED, context) == []


# --- settings -----------------------------------------------------------------------------


def test_grace_default() -> None:
    assert Settings().reconcile_grace_seconds == DEFAULT_RECONCILE_GRACE_SECONDS == 60


@pytest.mark.parametrize("grace", [0, 1, 60, 3600])
def test_grace_in_range(grace: int) -> None:
    assert Settings(reconcile_grace_seconds=grace).reconcile_grace_seconds == grace


@pytest.mark.parametrize("grace", [-1, 3601, 86_400])
def test_grace_out_of_range_raises(grace: int) -> None:
    with pytest.raises(ValidationError):
        Settings(reconcile_grace_seconds=grace)


def test_grace_out_of_range_from_the_environment_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_RECONCILE_GRACE_SECONDS", "3601")
    with pytest.raises(ValidationError):
        Settings()


# --- persistence helpers that need no database --------------------------------------------


class _OrigError(Exception):
    def __init__(self, sqlstate: str) -> None:
        super().__init__("x")
        self.sqlstate = sqlstate


@pytest.mark.parametrize(
    ("sqlstate", "expected"),
    [("55P03", True), ("40001", True), ("40P01", True), ("42501", False), ("23514", False)],
)
def test_lock_failures(sqlstate: str, expected: bool) -> None:
    error = DBAPIError("stmt", {}, _OrigError(sqlstate))
    assert persistence.is_lock_failure(error) is expected


def test_the_role_dropped_to_is_the_gateways() -> None:
    assert persistence.GATEWAY_ROLE == "agentguard_gateway"
    assert persistence.GATEWAY_ROLE in str(persistence._SET_ROLE)
    assert persistence.LOCK_TIMEOUT in str(persistence._SET_LOCK_TIMEOUT)


def test_the_reconciler_writes_no_effect_tables() -> None:
    statements = [v for v in vars(persistence).values() if isinstance(v, TextClause)]
    assert len(statements) > 10
    sql = " ".join(str(statement) for statement in statements).upper()
    for forbidden in (
        "INSERT INTO REFUNDS",
        "UPDATE ORDERS",
        "UPDATE POLICY_VERSIONS",
        "API_CREDENTIALS",
        "DELETE",
    ):
        assert forbidden not in sql


# --- CLI arguments ------------------------------------------------------------------------


def test_defaults() -> None:
    args = cli.parser().parse_args(["run"])
    assert (args.tenant, args.limit, args.grace_seconds, args.dry_run) == (None, 100, None, False)


def test_all_options() -> None:
    args = cli.parser().parse_args(
        ["run", "--tenant", "acme", "--limit", "1000", "--grace-seconds", "0", "--dry-run"]
    )
    assert (args.tenant, args.limit, args.grace_seconds, args.dry_run) == ("acme", 1000, 0, True)


@pytest.mark.parametrize(
    "argv",
    [
        [],
        [MARKER],
        ["run", MARKER],
        ["run", "--limit", "0"],
        ["run", "--limit", "1001"],
        ["run", "--limit", MARKER],
        ["run", "--limit", "-5"],
        ["run", "--limit", "1.5"],
        ["run", "--grace-seconds", "3601"],
        ["run", "--grace-seconds", "-1"],
        ["run", "--grace-seconds", MARKER],
        ["run", f"--{MARKER}"],
        ["run", "--tenant"],
    ],
)
def test_invalid_arguments_exit_2_with_a_fixed_message(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    captured = capsys.readouterr()
    assert excinfo.value.code == cli.EXIT_INVALID == 2
    assert captured.out == ""
    assert captured.err.strip() == cli.INVALID_ARGUMENTS_MESSAGE
    assert MARKER not in captured.err


def test_invalid_settings_exit_2_without_the_value(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENTGUARD_RECONCILE_GRACE_SECONDS", "987654")
    assert cli.main(["run"]) == cli.EXIT_INVALID
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == cli.INVALID_SETTINGS_MESSAGE
    assert "987654" not in captured.err


# --- CLI rendering and exit codes ---------------------------------------------------------


def _outcome(result: ResultKind, reason: str, to_state: ActionState | None) -> ReconcileOutcome:
    return ReconcileOutcome(REQUEST, "acme", S.UNKNOWN, to_state, result, reason)


RESOLVED = _outcome(ResultKind.RESOLVED, "RECONCILED_NO_EFFECT", S.EXPIRED)
SKIPPED = _outcome(ResultKind.SKIPPED, "NOT_DUE", None)
ANOMALY = _outcome(ResultKind.ANOMALY, "REFUND_WITHOUT_SUCCESS", None)


def test_outcome_line() -> None:
    line = cli.outcome_line(RESOLVED)
    assert json.loads(line) == {
        "request_id": str(REQUEST),
        "tenant": "acme",
        "from_state": "UNKNOWN",
        "to_state": "EXPIRED",
        "result": "resolved",
        "reason_code": "RECONCILED_NO_EFFECT",
    }
    assert list(json.loads(line)) == [
        "request_id",
        "tenant",
        "from_state",
        "to_state",
        "result",
        "reason_code",
    ]
    assert json.loads(cli.outcome_line(SKIPPED))["to_state"] is None


def test_summary_line() -> None:
    line = cli.summary_line(RunSummary(resolved=2, skipped=1, anomalies=0, dry_run=True))
    assert json.loads(line) == {"resolved": 2, "skipped": 1, "anomalies": 0, "dry_run": True}
    assert list(json.loads(line)) == ["resolved", "skipped", "anomalies", "dry_run"]


Emit = Callable[[ReconcileOutcome], None]


class FakeRunner:
    def __init__(
        self,
        outcomes: tuple[ReconcileOutcome, ...] = (),
        unknown_tenant: bool = False,
        error: Exception | None = None,
    ) -> None:
        self.outcomes = outcomes
        self.unknown_tenant = unknown_tenant
        self.error = error
        self.calls: list[tuple[str | None, int, datetime.timedelta, bool]] = []

    def __call__(
        self,
        *,
        tenant_slug: str | None,
        limit: int,
        grace: datetime.timedelta,
        dry_run: bool,
        emit: Emit,
    ) -> RunSummary | None:
        self.calls.append((tenant_slug, limit, grace, dry_run))
        if self.unknown_tenant:
            return None
        counts = dict.fromkeys(ResultKind, 0)
        for outcome in self.outcomes:
            emit(outcome)
            counts[outcome.result] += 1
        if self.error is not None:
            raise self.error
        return RunSummary(
            counts[ResultKind.RESOLVED],
            counts[ResultKind.SKIPPED],
            counts[ResultKind.ANOMALY],
            dry_run,
        )


def _run(argv: list[str], runner: FakeRunner, default_grace: int = 60) -> int:
    return cli.run(cli.parser().parse_args(argv), default_grace, runner)


def test_no_anomalies_exit_0(capsys: pytest.CaptureFixture[str]) -> None:
    runner = FakeRunner((RESOLVED, SKIPPED))
    assert _run(["run"], runner) == cli.EXIT_OK == 0
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line) for line in lines] == [
        RESOLVED.as_json(),
        SKIPPED.as_json(),
        {"resolved": 1, "skipped": 1, "anomalies": 0, "dry_run": False},
    ]


def test_nothing_to_do_exit_0(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(["run"], FakeRunner()) == 0
    assert [json.loads(line) for line in capsys.readouterr().out.splitlines()] == [
        {"resolved": 0, "skipped": 0, "anomalies": 0, "dry_run": False}
    ]


def test_anomalies_exit_3(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(["run", "--dry-run"], FakeRunner((RESOLVED, ANOMALY))) == cli.EXIT_ANOMALIES == 3
    summary = json.loads(capsys.readouterr().out.splitlines()[-1])
    assert summary == {"resolved": 1, "skipped": 0, "anomalies": 1, "dry_run": True}


def test_unknown_tenant_exit_2_without_echo(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(["run", "--tenant", MARKER], FakeRunner(unknown_tenant=True)) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == cli.UNKNOWN_TENANT_MESSAGE
    assert MARKER not in captured.err


def test_database_error_exit_1_keeps_the_lines_already_printed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    error = OperationalError(f"SELECT '{MARKER}'", {"slug": MARKER}, Exception(MARKER))
    assert _run(["run", "--tenant", MARKER], FakeRunner((RESOLVED,), error=error)) == 1
    captured = capsys.readouterr()
    assert [json.loads(line) for line in captured.out.splitlines()] == [RESOLVED.as_json()]
    assert captured.err.strip() == cli.DATABASE_ERROR_MESSAGE
    assert MARKER not in captured.err


def test_options_reach_the_runner() -> None:
    runner = FakeRunner()
    _run(["run", "--tenant", "acme", "--limit", "7", "--grace-seconds", "0", "--dry-run"], runner)
    assert runner.calls == [("acme", 7, datetime.timedelta(0), True)]


def test_the_grace_defaults_to_the_setting() -> None:
    runner = FakeRunner()
    _run(["run"], runner, default_grace=120)
    assert runner.calls == [(None, 100, datetime.timedelta(seconds=120), False)]


def test_main_uses_the_setting_when_no_option_is_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AGENTGUARD_RECONCILE_GRACE_SECONDS", "5")
    seen: list[datetime.timedelta] = []

    def fake_run_reconciliation(engine: object, **kwargs: object) -> RunSummary:
        grace = kwargs["grace"]
        assert isinstance(grace, datetime.timedelta)
        seen.append(grace)
        return RunSummary(0, 0, 0, False)

    monkeypatch.setattr(cli, "run_reconciliation", fake_run_reconciliation)
    assert cli.main(["run"], engine=cast(Engine, object())) == 0
    assert seen == [datetime.timedelta(seconds=5)]
