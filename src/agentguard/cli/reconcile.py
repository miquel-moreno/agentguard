"""Operator CLI: reconcile stuck requests and expire overdue approvals (T-011).

    python -m agentguard.cli.reconcile run [--tenant <slug>] [--limit N]
                                           [--grace-seconds S] [--dry-run]

One idempotent, single-pass run (`agentguard.persistence.reconcile.run_reconciliation`).
It never creates, retries or guesses an effect, never calls the executor, and every
transaction drops to the `agentguard_gateway` role. Scheduling is out of scope for
v0.1: the operator runs it (or the demo runs it before showing results).

- `--tenant`: only that tenant's requests (default: every tenant);
- `--limit`: at most N candidates in this run, 1-1000 (default 100);
- `--grace-seconds`: overrides AGENTGUARD_RECONCILE_GRACE_SECONDS, 0-3600 (default 60);
  how long after a grant's expiry, or after an AUTHORIZED request's last change, the
  request is expired. Approval deadlines get no grace;
- `--dry-run`: decide under the same locks, then roll back: nothing is written.

Prints one JSON line per candidate on stdout, as soon as it is decided:
`{"request_id", "tenant", "from_state", "to_state", "result", "reason_code"}` with
`result` "resolved" | "skipped" | "anomaly" (`to_state` null unless resolved), then
`{"resolved", "skipped", "anomalies", "dry_run"}`.

Exit codes: 0 no anomalies; 3 anomalies found (they change nothing: an operator must
look at them); 2 unknown tenant, invalid arguments or settings (one fixed message, no
input echoed); 1 database error or a refused role (fixed message; lines already printed
stand, each candidate was its own transaction). Connects with
AGENTGUARD_ADMIN_DATABASE_URL (runs in the `migrate` container); `SET LOCAL ROLE
agentguard_gateway` is the first statement of every transaction
(`agentguard.persistence.roles`, TASK-020).
"""

import argparse
import datetime
import json
import re
import sys
from collections.abc import Callable, Sequence
from typing import NoReturn, Protocol

from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError

from agentguard.cli.startup import refuse_unsafe_test_hooks
from agentguard.config import Settings
from agentguard.db import build_admin_engine
from agentguard.domain.reconcile import (
    DEFAULT_RECONCILE_LIMIT,
    MAX_RECONCILE_GRACE_SECONDS,
    MAX_RECONCILE_LIMIT,
    MIN_RECONCILE_GRACE_SECONDS,
    MIN_RECONCILE_LIMIT,
)
from agentguard.persistence.reconcile import ReconcileOutcome, RunSummary, run_reconciliation
from agentguard.persistence.roles import ROLE_REFUSED_MESSAGE, RoleRefusedError

EXIT_OK = 0
EXIT_DATABASE_ERROR = 1
EXIT_INVALID = 2
EXIT_ANOMALIES = 3

INVALID_ARGUMENTS_MESSAGE = "error: invalid arguments (see --help)"
INVALID_SETTINGS_MESSAGE = "error: invalid AGENTGUARD_* settings"
UNKNOWN_TENANT_MESSAGE = "error: no such tenant"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the reconciliation"

_DIGITS = re.compile(r"[0-9]{1,7}")


class _Parser(argparse.ArgumentParser):
    """argparse's own messages can quote the offending input; print a fixed one."""

    def error(self, message: str) -> NoReturn:
        print(INVALID_ARGUMENTS_MESSAGE, file=sys.stderr)
        raise SystemExit(EXIT_INVALID)


def _bounded_int(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        if _DIGITS.fullmatch(value) is None or not low <= int(value) <= high:
            raise argparse.ArgumentTypeError("out of range")  # never shown (see _Parser)
        return int(value)

    return parse


def parser() -> argparse.ArgumentParser:
    root = _Parser(prog="python -m agentguard.cli.reconcile")
    commands = root.add_subparsers(dest="command", required=True)  # subparsers are _Parser
    run = commands.add_parser("run", help="one reconciliation pass")
    run.add_argument("--tenant", help="tenant slug (default: every tenant)")
    run.add_argument(
        "--limit",
        type=_bounded_int(MIN_RECONCILE_LIMIT, MAX_RECONCILE_LIMIT),
        default=DEFAULT_RECONCILE_LIMIT,
        help=f"most candidates in this run, {MIN_RECONCILE_LIMIT}-{MAX_RECONCILE_LIMIT}",
    )
    run.add_argument(
        "--grace-seconds",
        type=_bounded_int(MIN_RECONCILE_GRACE_SECONDS, MAX_RECONCILE_GRACE_SECONDS),
        default=None,
        help="overrides AGENTGUARD_RECONCILE_GRACE_SECONDS "
        f"({MIN_RECONCILE_GRACE_SECONDS}-{MAX_RECONCILE_GRACE_SECONDS})",
    )
    run.add_argument("--dry-run", action="store_true", help="decide, then roll back")
    return root


class Runner(Protocol):
    def __call__(
        self,
        *,
        tenant_slug: str | None,
        limit: int,
        grace: datetime.timedelta,
        dry_run: bool,
        emit: Callable[[ReconcileOutcome], None],
    ) -> RunSummary | None:
        """One pass (see `run_reconciliation`)."""


def _line(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def outcome_line(outcome: ReconcileOutcome) -> str:
    return _line(outcome.as_json())


def summary_line(summary: RunSummary) -> str:
    return _line(summary.as_json())


def exit_code(summary: RunSummary) -> int:
    return EXIT_ANOMALIES if summary.anomalies else EXIT_OK


def run(args: argparse.Namespace, default_grace_seconds: int, runner: Runner) -> int:
    grace_seconds = default_grace_seconds if args.grace_seconds is None else args.grace_seconds

    def emit(outcome: ReconcileOutcome) -> None:
        print(outcome_line(outcome), flush=True)

    try:
        summary = runner(
            tenant_slug=None if args.tenant is None else str(args.tenant),
            limit=int(args.limit),
            grace=datetime.timedelta(seconds=grace_seconds),
            dry_run=bool(args.dry_run),
            emit=emit,
        )
    except RoleRefusedError:
        print(ROLE_REFUSED_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    if summary is None:
        print(UNKNOWN_TENANT_MESSAGE, file=sys.stderr)
        return EXIT_INVALID
    print(summary_line(summary))
    return exit_code(summary)


def main(argv: Sequence[str] | None = None, *, engine: Engine | None = None) -> int:
    """`engine` replaces the admin engine (tests); argument errors exit with 2."""
    args = parser().parse_args(argv)
    try:
        settings = Settings()
    except ValidationError:  # its message would quote the offending value
        print(INVALID_SETTINGS_MESSAGE, file=sys.stderr)
        return EXIT_INVALID
    refuse_unsafe_test_hooks(settings)
    try:
        admin = engine if engine is not None else build_admin_engine(settings)
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR

    def runner(
        *,
        tenant_slug: str | None,
        limit: int,
        grace: datetime.timedelta,
        dry_run: bool,
        emit: Callable[[ReconcileOutcome], None],
    ) -> RunSummary | None:
        return run_reconciliation(
            admin, tenant_slug=tenant_slug, limit=limit, grace=grace, dry_run=dry_run, emit=emit
        )

    try:
        return run(args, settings.reconcile_grace_seconds, runner)
    finally:
        if engine is None:
            admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
