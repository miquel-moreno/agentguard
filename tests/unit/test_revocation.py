"""DB-free tests of revocation (T-012): the per-request rule, the CLI, the audit chain.

Every row of the rule table in `agentguard.domain.revocation` (including UNKNOWN and
every final state) and the anomalies; the CLI's arguments, rendering and exit codes, and
that it never echoes input. The SQL, the locks, the role drop and the races are covered
by the owner-run integration tests (tests/integration/test_revocation*.py).
"""

import json
import uuid
from typing import cast

import pytest
from sqlalchemy import Engine, TextClause
from sqlalchemy.exc import DBAPIError, OperationalError

from agentguard.cli import revoke as cli
from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.audit import AuditRecord, ChainContext, verify_chain
from agentguard.domain.execution import GrantStatus
from agentguard.domain.revocation import (
    LockedApproval,
    LockedGrant,
    NotRevocable,
    PolicyResult,
    RequestResult,
    RevocationReason,
    RevocationSnapshot,
    Revoke,
    decide_revocation,
    valid_operator,
)
from agentguard.persistence import revocation as persistence
from agentguard.persistence.revocation import (
    ActionRevocation,
    PolicyRevocation,
    RequestOutcome,
)

S = ActionState
A = ApprovalStatus
G = GrantStatus
APPROVAL = uuid.UUID("00000000-0000-4000-8000-0000000000b1")
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
VERSION = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
MARKER = "marker-7f3a"


def snap(
    state: ActionState, approval: ApprovalStatus | None = None, grant: GrantStatus | None = None
) -> RevocationSnapshot:
    return RevocationSnapshot(
        request_state=state,
        approval=None if approval is None else LockedApproval(APPROVAL, approval),
        grant=None if grant is None else LockedGrant(GRANT, grant),
    )


# --- the per-request rule -----------------------------------------------------------------


def test_pending_approval_revokes_the_pending_approval_and_the_request() -> None:
    assert decide_revocation(snap(S.PENDING_APPROVAL, A.PENDING)) == Revoke(
        request_from=S.PENDING_APPROVAL, approval_id=APPROVAL, approval_from=A.PENDING
    )


def test_authorized_allow_revokes_only_the_request() -> None:
    assert decide_revocation(snap(S.AUTHORIZED)) == Revoke(request_from=S.AUTHORIZED)


def test_authorized_with_an_approved_approval_revokes_it_too() -> None:
    assert decide_revocation(snap(S.AUTHORIZED, A.APPROVED)) == Revoke(
        request_from=S.AUTHORIZED, approval_id=APPROVAL, approval_from=A.APPROVED
    )


def test_executing_expires_the_issued_grant_and_revokes_the_request() -> None:
    assert decide_revocation(snap(S.EXECUTING, grant=G.ISSUED)) == Revoke(
        request_from=S.EXECUTING, grant_id=GRANT
    )


def test_executing_with_an_approval_revokes_grant_approval_and_request() -> None:
    assert decide_revocation(snap(S.EXECUTING, A.APPROVED, G.ISSUED)) == Revoke(
        request_from=S.EXECUTING, approval_id=APPROVAL, approval_from=A.APPROVED, grant_id=GRANT
    )


@pytest.mark.parametrize("grant", [None, G.ISSUED, G.EXPIRED])
def test_unknown_is_never_revocable(grant: GrantStatus | None) -> None:
    assert decide_revocation(snap(S.UNKNOWN, grant=grant)) == NotRevocable(
        RequestResult.UNKNOWN_NOT_REVOCABLE
    )


@pytest.mark.parametrize("state", sorted(FINAL_STATES))
def test_final_states_are_never_touched(state: ActionState) -> None:
    for approval in (None, A.APPROVED, A.REVOKED):
        for grant in (None, G.CONSUMED, G.EXPIRED):
            assert decide_revocation(snap(state, approval, grant)) == NotRevocable(
                RequestResult.ALREADY_FINAL
            )


def test_the_final_states_are_the_expected_ones() -> None:
    assert {
        S.DENIED,
        S.REJECTED,
        S.EXPIRED,
        S.REVOKED,
        S.SUCCEEDED,
        S.FAILED,
    } == FINAL_STATES


@pytest.mark.parametrize(
    ("state", "approval", "grant"),
    [
        (S.PENDING_APPROVAL, None, None),  # its approval is missing
        (S.PENDING_APPROVAL, A.APPROVED, None),
        (S.PENDING_APPROVAL, A.EXPIRED, None),
        (S.PENDING_APPROVAL, A.REVOKED, None),
        (S.PENDING_APPROVAL, A.PENDING, G.ISSUED),  # a grant before approval
        (S.AUTHORIZED, A.PENDING, None),
        (S.AUTHORIZED, A.REJECTED, None),
        (S.AUTHORIZED, A.REVOKED, None),
        (S.AUTHORIZED, None, G.ISSUED),  # a grant without EXECUTING
        (S.EXECUTING, None, None),  # EXECUTING without a grant
        (S.EXECUTING, None, G.CONSUMED),
        (S.EXECUTING, None, G.EXPIRED),
        (S.EXECUTING, A.PENDING, G.ISSUED),
        (S.EXECUTING, A.REVOKED, G.ISSUED),
        (S.RECEIVED, None, None),  # never stored
    ],
)
def test_impossible_combinations_are_anomalies_that_change_nothing(
    state: ActionState, approval: ApprovalStatus | None, grant: GrantStatus | None
) -> None:
    assert decide_revocation(snap(state, approval, grant)) == NotRevocable(RequestResult.ANOMALY)


def test_every_state_has_a_defined_outcome() -> None:
    for state in ActionState:
        decision = decide_revocation(snap(state))
        assert isinstance(decision, Revoke | NotRevocable)
        if isinstance(decision, Revoke):
            assert state is S.AUTHORIZED  # the only one revocable without approval/grant


def test_a_revocation_never_leaves_a_grant_issued() -> None:
    # Whenever an ISSUED grant exists on a revocable request, the decision expires it.
    for state in ActionState:
        for approval in (None, *A):
            decision = decide_revocation(snap(state, approval, G.ISSUED))
            if isinstance(decision, Revoke):
                assert decision.grant_id == GRANT


# --- operator names and reasons -----------------------------------------------------------


@pytest.mark.parametrize("name", ["alice", "ops.bob", "a-b_c.d", "0", "x" * 64])
def test_valid_operator_names(name: str) -> None:
    assert valid_operator(name)


@pytest.mark.parametrize(
    "name", ["", "Alice", "x" * 65, "a b", "a/b", "ä", "a\nb", "a;drop", "a'b", "a@b"]
)
def test_invalid_operator_names(name: str) -> None:
    assert not valid_operator(name)


def test_the_reason_codes_are_the_agreed_fixed_list() -> None:
    assert {r.value for r in RevocationReason} == {
        "OPERATOR_REQUEST",
        "SECURITY_INCIDENT",
        "POLICY_ERROR",
        "CUSTOMER_REQUEST",
    }


# --- the database side, statically --------------------------------------------------------


def test_the_role_dropped_to_is_policy_admin() -> None:
    assert persistence.POLICY_ADMIN_ROLE == "agentguard_policy_admin"
    assert persistence.POLICY_ADMIN_ROLE in str(persistence._SET_ROLE)
    assert persistence.LOCK_TIMEOUT in str(persistence._SET_LOCK_TIMEOUT)


def test_the_revocation_writes_no_effect_tables() -> None:
    statements = [v for v in vars(persistence).values() if isinstance(v, TextClause)]
    assert len(statements) > 10
    sql = " ".join(str(statement) for statement in statements).upper()
    for forbidden in ("REFUNDS", "ORDERS", "API_CREDENTIALS", "DELETE", "INSERT INTO EXECUTION"):
        assert forbidden not in sql


def test_the_sweep_covers_every_non_final_state() -> None:
    assert set(persistence.NON_FINAL_STATES) == {s.value for s in S if s not in FINAL_STATES}
    assert "UNKNOWN" in persistence.NON_FINAL_STATES  # reported, never changed


def test_updates_are_conditional_on_the_observed_status() -> None:
    assert "status = 'ISSUED'" in str(persistence._EXPIRE_GRANT)
    assert "status = :current" in str(persistence._REVOKE_APPROVAL)
    assert "state = :current" in str(persistence._REVOKE_REQUEST)
    assert "status = 'published'" in str(persistence._REVOKE_POLICY)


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


@pytest.mark.parametrize("operator", ["", "Bad Name", "x" * 65])
def test_the_persistence_entry_points_refuse_an_invalid_operator(operator: str) -> None:
    engine = cast(Engine, object())  # never used: refused before any connection
    with pytest.raises(ValueError, match="invalid operator name"):
        persistence.revoke_policy(
            engine,
            tenant_slug="acme",
            policy_version_id=VERSION,
            reason=RevocationReason.POLICY_ERROR,
            operator=operator,
            dry_run=True,
        )
    with pytest.raises(ValueError, match="invalid operator name"):
        persistence.revoke_action(
            engine,
            tenant_slug="acme",
            request_id=REQUEST,
            reason=RevocationReason.POLICY_ERROR,
            operator=operator,
            dry_run=True,
        )


# --- audit chain ----------------------------------------------------------------------------


CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
# TASK-019: verify_chain takes the request row and checks actor ids and payload values,
# so the agent actor id is the agent's UUID, grant_id a UUID and the reason code a rule
# reason code.
CHAIN_AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000e2")
CONTEXT = ChainContext(REQUEST, CHAIN_AGENT, "refund.create", 1, "allow")


def _event(
    event_id: int, event_type: str, actor: tuple[str, str], payload: dict[str, object]
) -> AuditRecord:
    return AuditRecord(event_id, event_type, actor[0], actor[1], CORRELATION, payload)


@pytest.mark.parametrize("scope", ["policy", "action"])
def test_an_operator_revocation_ends_a_valid_chain(scope: str) -> None:
    rid = str(REQUEST)
    events = [
        _event(
            1,
            "action.requested",
            ("agent", str(CHAIN_AGENT)),
            {
                "request_id": rid,
                "tool_id": "refund.create",
                "tool_version": 1,
                "effect": "allow",
                "reason_code": "RULE_REASON",
            },
        ),
        _event(
            2,
            "action.grant_issued",
            ("service", "gateway"),
            {"request_id": rid, "grant_id": str(GRANT)},
        ),
        _event(
            3,
            "action.revoked",
            ("operator-cli", "alice"),
            {"request_id": rid, "reason_code": "SECURITY_INCIDENT", "revocation": scope},
        ),
    ]
    assert verify_chain(events, S.REVOKED, CONTEXT) == []


def test_a_policy_revoked_event_is_not_part_of_a_request_chain() -> None:
    rid = str(REQUEST)
    events = [
        _event(
            1,
            "action.requested",
            ("agent", str(CHAIN_AGENT)),
            {
                "request_id": rid,
                "tool_id": "refund.create",
                "tool_version": 1,
                "effect": "allow",
                "reason_code": "RULE_REASON",
            },
        ),
        _event(
            2,
            "policy.revoked",
            ("operator-cli", "alice"),
            {"request_id": rid, "policy_version_id": "v", "reason_code": "X"},
        ),
    ]
    kinds = {v.kind.value for v in verify_chain(events, S.AUTHORIZED, CONTEXT)}
    assert "UNKNOWN_EVENT_TYPE" in kinds


# --- CLI arguments --------------------------------------------------------------------------

POLICY_ARGS = [
    "policy",
    "--tenant",
    "acme",
    "--version",
    str(VERSION),
    "--reason-code",
    "SECURITY_INCIDENT",
    "--operator",
    "alice",
]
ACTION_ARGS = [
    "action",
    "--tenant",
    "acme",
    "--request",
    str(REQUEST),
    "--reason-code",
    "CUSTOMER_REQUEST",
    "--operator",
    "ops.bob",
]


def test_policy_arguments() -> None:
    args = cli.parser().parse_args([*POLICY_ARGS, "--dry-run"])
    assert (args.command, args.tenant, args.target, args.reason_code, args.operator) == (
        "policy",
        "acme",
        VERSION,
        RevocationReason.SECURITY_INCIDENT,
        "alice",
    )
    assert args.dry_run is True


def test_action_arguments() -> None:
    args = cli.parser().parse_args(ACTION_ARGS)
    assert (args.command, args.target, args.reason_code, args.operator, args.dry_run) == (
        "action",
        REQUEST,
        RevocationReason.CUSTOMER_REQUEST,
        "ops.bob",
        False,
    )


def _replace(argv: list[str], option: str, value: str) -> list[str]:
    copy = list(argv)
    copy[copy.index(option) + 1] = value
    return copy


def _without(argv: list[str], option: str) -> list[str]:
    copy = list(argv)
    index = copy.index(option)
    del copy[index : index + 2]
    return copy


@pytest.mark.parametrize(
    "argv",
    [
        [],
        [MARKER],
        ["policy"],
        ["action"],
        _replace(POLICY_ARGS, "--version", MARKER),
        _replace(POLICY_ARGS, "--version", "not-a-uuid"),
        _replace(ACTION_ARGS, "--request", MARKER),
        _replace(POLICY_ARGS, "--reason-code", MARKER),
        _replace(POLICY_ARGS, "--reason-code", "operator_request"),  # case matters
        _replace(POLICY_ARGS, "--reason-code", "because the customer asked"),
        _replace(POLICY_ARGS, "--operator", "Alice"),
        _replace(POLICY_ARGS, "--operator", f"{MARKER} with spaces"),
        _replace(POLICY_ARGS, "--operator", "x" * 65),
        _replace(POLICY_ARGS, "--tenant", f"{MARKER}/../x"),
        _replace(POLICY_ARGS, "--tenant", "UPPER"),
        _without(POLICY_ARGS, "--tenant"),
        _without(POLICY_ARGS, "--version"),
        _without(POLICY_ARGS, "--reason-code"),
        _without(POLICY_ARGS, "--operator"),
        _without(ACTION_ARGS, "--request"),
        [*POLICY_ARGS, f"--{MARKER}"],
        [*POLICY_ARGS, "--request", str(REQUEST)],  # policy takes --version only
        [*POLICY_ARGS, "--note", MARKER],  # no free text anywhere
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


# --- CLI rendering and exit codes -----------------------------------------------------------


def _outcome(result: RequestResult, from_state: ActionState = S.AUTHORIZED) -> RequestOutcome:
    to_state = S.REVOKED if result is RequestResult.REVOKED else None
    return RequestOutcome(REQUEST, from_state, to_state, result)


class FakeRunners:
    def __init__(
        self,
        policy: PolicyRevocation | None = None,
        action: ActionRevocation | None = None,
        error: Exception | None = None,
    ) -> None:
        self.policy_result = policy
        self.action_result = action
        self.error = error
        self.calls: list[tuple[str, dict[str, object]]] = []

    def policy(
        self,
        *,
        tenant_slug: str,
        policy_version_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> PolicyRevocation | None:
        self.calls.append(
            (
                "policy",
                {
                    "tenant_slug": tenant_slug,
                    "id": policy_version_id,
                    "reason": reason,
                    "operator": operator,
                    "dry_run": dry_run,
                },
            )
        )
        if self.error is not None:
            raise self.error
        return self.policy_result

    def action(
        self,
        *,
        tenant_slug: str,
        request_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> ActionRevocation | None:
        self.calls.append(
            (
                "action",
                {
                    "tenant_slug": tenant_slug,
                    "id": request_id,
                    "reason": reason,
                    "operator": operator,
                    "dry_run": dry_run,
                },
            )
        )
        if self.error is not None:
            raise self.error
        return self.action_result


def _run(argv: list[str], runners: FakeRunners) -> int:
    return cli.run(cli.parser().parse_args(argv), runners.policy, runners.action)


def _lines(capsys: pytest.CaptureFixture[str]) -> list[dict[str, object]]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_arguments_reach_the_runner() -> None:
    runners = FakeRunners(policy=PolicyRevocation(PolicyResult.REVOKED, (), False))
    _run([*POLICY_ARGS, "--dry-run"], runners)
    assert runners.calls == [
        (
            "policy",
            {
                "tenant_slug": "acme",
                "id": VERSION,
                "reason": RevocationReason.SECURITY_INCIDENT,
                "operator": "alice",
                "dry_run": True,
            },
        )
    ]


def test_a_policy_revocation_prints_one_line_per_request_then_a_summary_exit_0(
    capsys: pytest.CaptureFixture[str],
) -> None:
    outcomes = (
        _outcome(RequestResult.REVOKED, S.PENDING_APPROVAL),
        _outcome(RequestResult.UNKNOWN_NOT_REVOCABLE, S.UNKNOWN),
        _outcome(RequestResult.ANOMALY, S.EXECUTING),
    )
    runners = FakeRunners(policy=PolicyRevocation(PolicyResult.REVOKED, outcomes, False))
    assert _run(POLICY_ARGS, runners) == cli.EXIT_OK == 0
    lines = _lines(capsys)
    assert lines == [
        {
            "request_id": str(REQUEST),
            "from_state": "PENDING_APPROVAL",
            "to_state": "REVOKED",
            "result": "revoked",
        },
        {
            "request_id": str(REQUEST),
            "from_state": "UNKNOWN",
            "to_state": None,
            "result": "unknown_not_revocable",
        },
        {
            "request_id": str(REQUEST),
            "from_state": "EXECUTING",
            "to_state": None,
            "result": "anomaly",
        },
        {
            "policy": "revoked",
            "requests_revoked": 1,
            "not_revoked": 1,
            "anomalies": 1,
            "dry_run": False,
        },
    ]
    assert list(lines[0]) == ["request_id", "from_state", "to_state", "result"]


def test_a_policy_with_no_open_request_is_still_revoked_exit_0(
    capsys: pytest.CaptureFixture[str],
) -> None:
    runners = FakeRunners(policy=PolicyRevocation(PolicyResult.REVOKED, (), True))
    assert _run(POLICY_ARGS, runners) == 0
    assert _lines(capsys) == [
        {
            "policy": "revoked",
            "requests_revoked": 0,
            "not_revoked": 0,
            "anomalies": 0,
            "dry_run": True,
        }
    ]


@pytest.mark.parametrize("result", [PolicyResult.ALREADY_REVOKED, PolicyResult.NOT_PUBLISHED])
def test_nothing_to_revoke_on_the_policy_exit_4(
    result: PolicyResult, capsys: pytest.CaptureFixture[str]
) -> None:
    runners = FakeRunners(policy=PolicyRevocation(result, (), False))
    assert _run(POLICY_ARGS, runners) == cli.EXIT_NOTHING_TO_REVOKE == 4
    [summary] = _lines(capsys)
    assert summary["policy"] == result.value


def test_a_revoked_action_exit_0(capsys: pytest.CaptureFixture[str]) -> None:
    runners = FakeRunners(action=ActionRevocation(_outcome(RequestResult.REVOKED), False))
    assert _run(ACTION_ARGS, runners) == 0
    line, summary = _lines(capsys)
    assert line["result"] == "revoked" and line["to_state"] == "REVOKED"
    assert summary == {"requests_revoked": 1, "not_revoked": 0, "anomalies": 0, "dry_run": False}


@pytest.mark.parametrize(
    ("result", "from_state"),
    [
        (RequestResult.ALREADY_FINAL, S.SUCCEEDED),
        (RequestResult.UNKNOWN_NOT_REVOCABLE, S.UNKNOWN),
        (RequestResult.ANOMALY, S.EXECUTING),
    ],
)
def test_an_action_that_cannot_be_revoked_exit_4_and_the_line_says_which(
    result: RequestResult, from_state: ActionState, capsys: pytest.CaptureFixture[str]
) -> None:
    runners = FakeRunners(action=ActionRevocation(_outcome(result, from_state), False))
    assert _run(ACTION_ARGS, runners) == 4
    line, _summary = _lines(capsys)
    assert (line["from_state"], line["to_state"], line["result"]) == (
        from_state.value,
        None,
        result.value,
    )


@pytest.mark.parametrize("argv", [POLICY_ARGS, ACTION_ARGS])
def test_unknown_target_exit_2_without_echo(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(argv, FakeRunners()) == cli.EXIT_INVALID
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == cli.UNKNOWN_TARGET_MESSAGE
    for value in ("acme", str(VERSION), str(REQUEST)):
        assert value not in captured.err


def test_database_error_exit_1_without_echo(capsys: pytest.CaptureFixture[str]) -> None:
    error = OperationalError(f"SELECT '{MARKER}'", {"slug": MARKER}, Exception(MARKER))
    assert _run(POLICY_ARGS, FakeRunners(error=error)) == cli.EXIT_DATABASE_ERROR == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == cli.DATABASE_ERROR_MESSAGE
    assert MARKER not in captured.err


def test_lock_timeout_exit_1_with_its_own_fixed_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    error = OperationalError(f"SELECT '{MARKER}'", {}, _OrigError("55P03"))
    assert _run(ACTION_ARGS, FakeRunners(error=error)) == 1
    captured = capsys.readouterr()
    assert captured.err.strip() == cli.LOCKED_MESSAGE
    assert MARKER not in captured.err


def test_main_runs_the_persistence_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, object]] = []

    def fake_policy(engine: object, **kwargs: object) -> PolicyRevocation:
        seen.append(("policy", kwargs["policy_version_id"]))
        return PolicyRevocation(PolicyResult.ALREADY_REVOKED, (), False)

    def fake_action(engine: object, **kwargs: object) -> ActionRevocation:
        seen.append(("action", kwargs["request_id"]))
        return ActionRevocation(_outcome(RequestResult.REVOKED), False)

    monkeypatch.setattr(cli, "revoke_policy", fake_policy)
    monkeypatch.setattr(cli, "revoke_action", fake_action)
    engine = cast(Engine, object())
    assert cli.main(POLICY_ARGS, engine=engine) == 4
    assert cli.main(ACTION_ARGS, engine=engine) == 0
    assert seen == [("policy", VERSION), ("action", REQUEST)]
