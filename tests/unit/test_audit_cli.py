"""DB-free tests of the trace CLI (output, exit codes, arguments) and migration 0008.

The SQL of the trace and the triggers themselves are covered by the owner-run
integration tests (tests/integration/test_audit.py).
"""

import datetime
import json
import uuid
from pathlib import Path
from typing import cast

import pytest
from sqlalchemy import Engine, create_engine

from agentguard.cli import audit as cli
from agentguard.domain.actions import ActionState
from agentguard.domain.audit import AuditRecord, ChainViolation, ViolationKind

REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
WHEN = datetime.datetime(2026, 12, 8, 10, 0, tzinfo=datetime.UTC)
MARKER = "MARKER-3e9d"
MIGRATION = (
    Path(__file__).resolve().parents[2] / "migrations" / "versions" / "0008_audit_append_only.py"
)


def _event(n: int, event_type: str = "action.requested") -> cli.TracedEvent:
    record = AuditRecord(
        n, event_type, "agent", "a1", CORRELATION, {"request_id": str(REQUEST), "effect": "deny"}
    )
    return cli.TracedEvent(record, WHEN)


# --- rendering and exit codes -------------------------------------------------------------


def test_request_trace_prints_events_then_the_verdict() -> None:
    trace = cli.Trace((_event(1),), cli.RequestVerdict(REQUEST, ActionState.DENIED, ()))

    lines, code = cli.render(trace)

    assert code == cli.EXIT_OK == 0
    assert [json.loads(line) for line in lines] == [
        {
            "id": 1,
            "occurred_at": "2026-12-08T10:00:00+00:00",
            "event_type": "action.requested",
            "actor_type": "agent",
            "actor_id": "a1",
            "correlation_id": str(CORRELATION),
            "payload": {"request_id": str(REQUEST), "effect": "deny"},
        },
        {"request_id": str(REQUEST), "current_state": "DENIED", "violations": []},
    ]
    assert list(json.loads(lines[0])) == [
        "id",
        "occurred_at",
        "event_type",
        "actor_type",
        "actor_id",
        "correlation_id",
        "payload",
    ]


def test_violations_exit_3_and_are_listed() -> None:
    violation = ChainViolation(ViolationKind.ILLEGAL_TRANSITION, 2, "x: DENIED -> SUCCEEDED")
    trace = cli.Trace(
        (_event(1), _event(2, "action.executed")),
        cli.RequestVerdict(REQUEST, ActionState.DENIED, (violation,)),
    )

    lines, code = cli.render(trace)

    assert code == cli.EXIT_VIOLATIONS == 3
    assert json.loads(lines[-1])["violations"] == [
        {"kind": "ILLEGAL_TRANSITION", "event_id": 2, "detail": "x: DENIED -> SUCCEEDED"}
    ]


def test_correlation_trace_has_no_verdict_line() -> None:
    lines, code = cli.render(cli.Trace((_event(1), _event(2)), None))
    assert code == 0
    assert [json.loads(line)["id"] for line in lines] == [1, 2]


def test_database_error_is_exit_1_with_a_fixed_message(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # SQLite rejects the PostgreSQL SET TRANSACTION: any SQLAlchemyError takes this path.
    engine = create_engine("sqlite://")
    try:
        code = cli.main(["trace", "--tenant", MARKER, "--request", str(REQUEST)], engine=engine)
    finally:
        engine.dispose()
    captured = capsys.readouterr()
    assert code == cli.EXIT_DATABASE_ERROR == 1
    assert captured.out == ""
    assert captured.err == cli.DATABASE_ERROR_MESSAGE + "\n"


# --- arguments ----------------------------------------------------------------------------


def test_arguments() -> None:
    args = cli.parser().parse_args(["trace", "--tenant", "acme", "--request", str(REQUEST)])
    assert (args.tenant, args.request, args.correlation) == ("acme", REQUEST, None)
    args = cli.parser().parse_args(
        ["trace", "--tenant", "acme", "--correlation", str(CORRELATION).upper()]
    )
    assert (args.request, args.correlation) == (None, CORRELATION)


@pytest.mark.parametrize(
    "argv",
    [
        ["trace", "--request", str(REQUEST)],  # tenant is required
        ["trace", "--tenant", "acme"],  # one target is required
        ["trace", "--tenant", "acme", "--request", str(REQUEST), "--correlation", str(REQUEST)],
        ["trace", "--tenant", "acme", "--request", MARKER],
        ["trace", "--tenant", "acme", "--request", REQUEST.hex],  # hyphenated only
        ["trace", "--tenant", "acme", "--correlation", f"urn:uuid:{REQUEST}{MARKER}"],
    ],
)
def test_invalid_arguments_exit_2_without_echoing_values(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.parser().parse_args(argv)
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert MARKER not in captured.err
    assert REQUEST.hex not in captured.err


def test_not_found_message_is_fixed() -> None:
    assert cli.NOT_FOUND_MESSAGE == "error: no such tenant, request or correlation id"
    assert cli.EXIT_NOT_FOUND == 2


# --- --correlation lists, --request verifies (B02, TASK-019) --------------------------------


class _FakeConnection:
    def __enter__(self) -> "_FakeConnection":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def begin(self) -> "_FakeConnection":
        return self

    def execute(self, *args: object) -> None:
        return None


class _FakeEngine:
    def connect(self) -> _FakeConnection:
        return _FakeConnection()


def _run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], argv: list[str]
) -> tuple[int, str, str]:
    monkeypatch.setattr(cli, "trace_correlation", lambda *a: cli.Trace((_event(1),), None))
    verdict = cli.RequestVerdict(REQUEST, ActionState.DENIED, ())
    monkeypatch.setattr(cli, "trace_request", lambda *a: cli.Trace((_event(1),), verdict))
    code = cli.run(cast(Engine, _FakeEngine()), cli.parser().parse_args(argv))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_correlation_trace_says_it_lists_and_does_not_verify(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["trace", "--tenant", "acme", "--correlation", str(CORRELATION)]
    code, out, err = _run(monkeypatch, capsys, argv)
    assert code == 0
    assert [json.loads(line)["id"] for line in out.splitlines()] == [1]  # stdout stays JSON
    assert err == cli.CORRELATION_NOTICE + "\n"
    assert "does not verify" in cli.CORRELATION_NOTICE and "--request" in cli.CORRELATION_NOTICE


def test_request_trace_prints_no_notice(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["trace", "--tenant", "acme", "--request", str(REQUEST)]
    code, _out, err = _run(monkeypatch, capsys, argv)
    assert (code, err) == (0, "")


# --- migration 0008 -----------------------------------------------------------------------


def _section(name: str) -> str:
    source = MIGRATION.read_text(encoding="utf-8")
    body = source.split(f"def {name}() -> None:")[1]
    return body.split("\ndef ")[0]


def test_migration_installs_both_triggers_with_the_pseudo_constraint() -> None:
    source = MIGRATION.read_text(encoding="utf-8")
    upgrade = _section("upgrade")
    assert "ERRCODE = 'check_violation'" in source
    assert "CONSTRAINT = '{CONSTRAINT}'" in source
    assert 'CONSTRAINT = "audit_events_append_only"' in source
    assert "BEFORE UPDATE OR DELETE ON {TABLE} " in upgrade
    assert "FOR EACH ROW EXECUTE FUNCTION {FUNCTION}()" in upgrade
    assert "BEFORE TRUNCATE ON {TABLE} " in upgrade
    assert "FOR EACH STATEMENT EXECUTE FUNCTION {FUNCTION}()" in upgrade
    assert "(tenant_id, (payload->>'request_id'), id)" in upgrade
    assert "(tenant_id, correlation_id, id)" in upgrade


def test_migration_downgrade_removes_everything_and_touches_no_rows() -> None:
    downgrade = _section("downgrade")
    for statement in (
        "DROP INDEX {CORRELATION_INDEX}",
        "DROP INDEX {REQUEST_INDEX}",
        "DROP TRIGGER {TRUNCATE_TRIGGER} ON {TABLE}",
        "DROP TRIGGER {ROW_TRIGGER} ON {TABLE}",
        "DROP FUNCTION {FUNCTION}()",
    ):
        assert statement in downgrade
    for word in ("DELETE", "UPDATE", "TRUNCATE ", "GRANT"):
        assert word not in downgrade.replace("TRUNCATE_TRIGGER", "")
