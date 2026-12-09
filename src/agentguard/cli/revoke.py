"""Operator CLI: revoke a policy version or a single action request (T-012).

    python -m agentguard.cli.revoke policy --tenant <slug> --version <uuid>
        --reason-code <CODE> --operator <name> [--dry-run]
    python -m agentguard.cli.revoke action --tenant <slug> --request <uuid>
        --reason-code <CODE> --operator <name> [--dry-run]

Runs in the `migrate` container with AGENTGUARD_ADMIN_DATABASE_URL and drops to
`agentguard_policy_admin` in its one transaction (`agentguard.persistence.revocation`).
A revocation never creates an effect; see `agentguard.domain.revocation` for the
per-request rule (PENDING_APPROVAL / AUTHORIZED / EXECUTING -> REVOKED; UNKNOWN and
final states are left alone).

- `--reason-code`: OPERATOR_REQUEST | SECURITY_INCIDENT | POLICY_ERROR | CUSTOMER_REQUEST
  (no free text anywhere);
- `--operator`: `^[a-z0-9._-]{1,64}$`, recorded as the audit actor id;
- `--dry-run`: decide under the same locks, then roll back: nothing is written.

Prints one JSON line per request `{"request_id", "from_state", "to_state", "result"}`
(`result` "revoked" | "already_final" | "unknown_not_revocable" | "anomaly"; `to_state`
null unless revoked), then a summary `{["policy",] "requests_revoked", "not_revoked",
"anomalies", "dry_run"}` (`policy` "revoked" | "already_revoked" | "not_published").

Exit codes: 0 done; 4 nothing to revoke (policy already revoked or never published;
the request is final, UNKNOWN or an anomaly: the line says which); 2 unknown tenant,
version or request, invalid arguments or settings (one fixed message, no input echoed);
1 database error, including a lock timeout or a refused role (fixed message; nothing was
changed). `SET LOCAL ROLE agentguard_policy_admin` is the first statement of the
transaction (`agentguard.persistence.roles`, TASK-020).
"""

import argparse
import json
import re
import sys
import uuid
from collections.abc import Sequence
from typing import NoReturn, Protocol

from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from agentguard.cli.startup import refuse_unsafe_test_hooks
from agentguard.config import Settings
from agentguard.db import build_admin_engine
from agentguard.domain.revocation import (
    PolicyResult,
    RequestResult,
    RevocationReason,
    valid_operator,
)
from agentguard.persistence.revocation import (
    ActionRevocation,
    PolicyRevocation,
    is_lock_failure,
    revoke_action,
    revoke_policy,
)
from agentguard.persistence.roles import ROLE_REFUSED_MESSAGE, RoleRefusedError

EXIT_OK = 0
EXIT_DATABASE_ERROR = 1
EXIT_INVALID = 2
EXIT_NOTHING_TO_REVOKE = 4

INVALID_ARGUMENTS_MESSAGE = "error: invalid arguments (see --help)"
INVALID_SETTINGS_MESSAGE = "error: invalid AGENTGUARD_* settings"
UNKNOWN_TARGET_MESSAGE = "error: no such tenant, policy version or request"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the revocation"
LOCKED_MESSAGE = "error: a lock could not be obtained in time; nothing was changed"

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


class _Parser(argparse.ArgumentParser):
    """argparse's own messages can quote the offending input; print a fixed one."""

    def error(self, message: str) -> NoReturn:
        print(INVALID_ARGUMENTS_MESSAGE, file=sys.stderr)
        raise SystemExit(EXIT_INVALID)


def _invalid() -> argparse.ArgumentTypeError:
    return argparse.ArgumentTypeError("invalid")  # never shown (see _Parser)


def _uuid(value: str) -> uuid.UUID:
    if _UUID_TEXT.fullmatch(value) is None:
        raise _invalid()
    return uuid.UUID(value)


def _slug(value: str) -> str:
    if _SLUG.fullmatch(value) is None:
        raise _invalid()
    return value


def _reason(value: str) -> RevocationReason:
    if value not in RevocationReason.__members__:
        raise _invalid()
    return RevocationReason(value)


def _operator(value: str) -> str:
    if not valid_operator(value):
        raise _invalid()
    return value


def parser() -> argparse.ArgumentParser:
    root = _Parser(prog="python -m agentguard.cli.revoke")
    commands = root.add_subparsers(dest="command", required=True)  # subparsers are _Parser
    reasons = " | ".join(RevocationReason)
    for name, target, help_text in (
        ("policy", "--version", "revoke a policy version and its open requests"),
        ("action", "--request", "revoke one action request"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--tenant", required=True, type=_slug, help="tenant slug")
        command.add_argument(target, required=True, type=_uuid, dest="target", help="UUID")
        command.add_argument("--reason-code", required=True, type=_reason, help=reasons)
        command.add_argument(
            "--operator", required=True, type=_operator, help="^[a-z0-9._-]{1,64}$"
        )
        command.add_argument("--dry-run", action="store_true", help="decide, then roll back")
    return root


class PolicyRunner(Protocol):
    def __call__(
        self,
        *,
        tenant_slug: str,
        policy_version_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> PolicyRevocation | None:
        """`revoke_policy` bound to an engine."""


class ActionRunner(Protocol):
    def __call__(
        self,
        *,
        tenant_slug: str,
        request_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> ActionRevocation | None:
        """`revoke_action` bound to an engine."""


def _line(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def _print_result(result: PolicyRevocation | ActionRevocation) -> int:
    if isinstance(result, PolicyRevocation):
        for outcome in result.outcomes:
            print(_line(outcome.as_json()))
        print(_line(result.summary_json()))
        return EXIT_OK if result.policy is PolicyResult.REVOKED else EXIT_NOTHING_TO_REVOKE
    print(_line(result.outcome.as_json()))
    print(_line(result.summary_json()))
    revoked = result.outcome.result is RequestResult.REVOKED
    return EXIT_OK if revoked else EXIT_NOTHING_TO_REVOKE


def run(args: argparse.Namespace, policy: PolicyRunner, action: ActionRunner) -> int:
    tenant_slug = str(args.tenant)
    target: uuid.UUID = args.target
    reason = RevocationReason(args.reason_code)
    operator = str(args.operator)
    dry_run = bool(args.dry_run)
    try:
        result: PolicyRevocation | ActionRevocation | None
        if args.command == "policy":
            result = policy(
                tenant_slug=tenant_slug,
                policy_version_id=target,
                reason=reason,
                operator=operator,
                dry_run=dry_run,
            )
        else:
            result = action(
                tenant_slug=tenant_slug,
                request_id=target,
                reason=reason,
                operator=operator,
                dry_run=dry_run,
            )
    except RoleRefusedError:
        print(ROLE_REFUSED_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    except DBAPIError as error:
        print(LOCKED_MESSAGE if is_lock_failure(error) else DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    if result is None:
        print(UNKNOWN_TARGET_MESSAGE, file=sys.stderr)
        return EXIT_INVALID
    return _print_result(result)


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

    def policy(
        *,
        tenant_slug: str,
        policy_version_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> PolicyRevocation | None:
        return revoke_policy(
            admin,
            tenant_slug=tenant_slug,
            policy_version_id=policy_version_id,
            reason=reason,
            operator=operator,
            dry_run=dry_run,
        )

    def action(
        *,
        tenant_slug: str,
        request_id: uuid.UUID,
        reason: RevocationReason,
        operator: str,
        dry_run: bool,
    ) -> ActionRevocation | None:
        return revoke_action(
            admin,
            tenant_slug=tenant_slug,
            request_id=request_id,
            reason=reason,
            operator=operator,
            dry_run=dry_run,
        )

    try:
        return run(args, policy, action)
    finally:
        if engine is None:
            admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
