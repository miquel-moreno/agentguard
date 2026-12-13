"""Operator CLI for the reviewer console's accounts (TASK-041, ADR-004 §6).

    python -m agentguard.cli.accounts create --tenant <slug> --reviewer <name>
        --login <login> --operator <name>
    python -m agentguard.cli.accounts disable --tenant <slug> --login <login> --operator <name>
    python -m agentguard.cli.accounts reset --tenant <slug> --login <login> --operator <name>
    python -m agentguard.cli.accounts purge [--dry-run]

Runs in the one-shot `console-admin` container (it needs the `console` image: Argon2) with
AGENTGUARD_ADMIN_DATABASE_URL, and drops to `agentguard_console_admin` (`purge`:
`agentguard_console_purge`) as the first statement of its one transaction
(`agentguard.persistence.accounts`).

- `create` binds a login to an existing, active reviewer that has no account. `reset` gives
  an account a new temporary password, re-enables it and lifts its hard stop. Both print
  the **temporary password exactly once, alone on stdout**, after the commit; every message
  goes to stderr. It works for one sign-in, for 24 hours. Never paste it into evidence, an
  issue or a chat: if it is lost or seen, run `reset`.
- `disable` and `reset` end every session of the account. Neither touches the reviewer's API
  key, and the fixed `API_KEY_HINT` says so.
- `--login`: `^[a-z0-9][a-z0-9._-]{2,63}$`, unique across tenants;
- `--operator`: `^[a-z0-9._-]{1,64}$`, recorded as the audit actor id;
- `purge` deletes sessions revoked or expired more than 7 days ago, and failure counters
  idle for more than 24 hours with no active block, except hard-stopped ones. It prints one
  JSON line `{"sessions", "throttle", "dry_run"}`; with `--dry-run` it only counts.

Exit codes: 0 done (also an account that was already disabled); 2 invalid arguments or
settings, an unknown tenant, reviewer or account, a reviewer that already has an account, or
a login already in use; 1 database error, including a lock timeout or a refused role, with
nothing changed. Every message is fixed: no input, password or driver text is ever echoed.
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from typing import Final, NoReturn

from pydantic import ValidationError
from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from agentguard.auth.principal import PRINCIPAL_NAME_PATTERN
from agentguard.cli.startup import refuse_unsafe_startup
from agentguard.config import Settings
from agentguard.console.passwords import Passwords, new_temporary_password
from agentguard.db import build_admin_engine
from agentguard.domain.accounts import valid_login_name
from agentguard.domain.revocation import valid_operator
from agentguard.persistence.accounts import (
    CreateResult,
    DisableResult,
    ResetResult,
    create_account,
    disable_account,
    purge,
    reset_account,
)
from agentguard.persistence.revocation import is_lock_failure
from agentguard.persistence.roles import ROLE_REFUSED_MESSAGE, RoleRefusedError

EXIT_OK = 0
EXIT_DATABASE_ERROR = 1
EXIT_INVALID = 2

INVALID_ARGUMENTS_MESSAGE = "error: invalid arguments (see --help)"
INVALID_SETTINGS_MESSAGE = "error: invalid AGENTGUARD_* settings"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the account command"
LOCKED_MESSAGE = "error: a lock could not be obtained in time; nothing was changed"
UNKNOWN_ACCOUNT_MESSAGE = "error: no such tenant or account"
CREATE_REFUSALS: Final = {
    CreateResult.UNKNOWN_REVIEWER: "error: no such tenant or active reviewer",
    CreateResult.REVIEWER_HAS_ACCOUNT: "error: this reviewer already has an account",
    CreateResult.LOGIN_TAKEN: "error: this login name is already in use",
}

CREATED_MESSAGE = "created"
RESET_MESSAGE = "reset: the account is active and its sessions have ended"
DISABLED_MESSAGE = "disabled: sign-in is refused and its sessions have ended"
ALREADY_DISABLED_MESSAGE = "already disabled; nothing was changed"
SHOWN_ONCE_HINT = (
    "note: the line on stdout is the temporary password, shown only once; it expires in "
    "24 hours and must be changed at the first sign-in. Never paste it into evidence or chat"
)
API_KEY_HINT = (
    "note: the reviewer's API key is not affected (use agentguard.cli.keys revoke to stop it)"
)

_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_PRINCIPAL_NAME = re.compile(PRINCIPAL_NAME_PATTERN)


class _Parser(argparse.ArgumentParser):
    """argparse's own messages can quote the offending input; print a fixed one."""

    def error(self, message: str) -> NoReturn:
        print(INVALID_ARGUMENTS_MESSAGE, file=sys.stderr)
        raise SystemExit(EXIT_INVALID)


def _invalid() -> argparse.ArgumentTypeError:
    return argparse.ArgumentTypeError("invalid")  # never shown (see _Parser)


def _slug(value: str) -> str:
    if _SLUG.fullmatch(value) is None:
        raise _invalid()
    return value


def _reviewer(value: str) -> str:
    if _PRINCIPAL_NAME.fullmatch(value) is None:
        raise _invalid()
    return value


def _login(value: str) -> str:
    if not valid_login_name(value):
        raise _invalid()
    return value


def _operator(value: str) -> str:
    if not valid_operator(value):
        raise _invalid()
    return value


def parser() -> argparse.ArgumentParser:
    root = _Parser(prog="python -m agentguard.cli.accounts")
    commands = root.add_subparsers(dest="command", required=True)  # subparsers are _Parser
    for name, help_text in (
        ("create", "create the account of an existing reviewer (prints a temporary password)"),
        ("disable", "refuse sign-in and end every session of an account"),
        ("reset", "new temporary password; re-enables the account (prints it)"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--tenant", required=True, type=_slug, help="tenant slug")
        if name == "create":
            command.add_argument(
                "--reviewer", required=True, type=_reviewer, help="reviewer principal name"
            )
        command.add_argument(
            "--login", required=True, type=_login, help="^[a-z0-9][a-z0-9._-]{2,63}$"
        )
        command.add_argument(
            "--operator", required=True, type=_operator, help="^[a-z0-9._-]{1,64}$"
        )
    purge_command = commands.add_parser("purge", help="delete old sessions and failure counters")
    purge_command.add_argument("--dry-run", action="store_true", help="count, delete nothing")
    return root


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def _hand_over(message: str, password: str) -> int:
    """After the commit, so a printed password always works."""
    _say(message)
    _say(SHOWN_ONCE_HINT)
    _say(API_KEY_HINT)
    print(password)
    return EXIT_OK


def _create(engine: Engine, args: argparse.Namespace, passwords: Passwords) -> int:
    password = new_temporary_password()
    result = create_account(
        engine,
        tenant_slug=args.tenant,
        reviewer_name=args.reviewer,
        login_name=args.login,
        password_hash=passwords.hash(password),
        operator=args.operator,
    )
    if result is not CreateResult.CREATED:
        _say(CREATE_REFUSALS[result])
        return EXIT_INVALID
    return _hand_over(CREATED_MESSAGE, password)


def _disable(engine: Engine, args: argparse.Namespace) -> int:
    result = disable_account(
        engine, tenant_slug=args.tenant, login_name=args.login, operator=args.operator
    )
    if result is DisableResult.UNKNOWN_ACCOUNT:
        _say(UNKNOWN_ACCOUNT_MESSAGE)
        return EXIT_INVALID
    _say(DISABLED_MESSAGE if result is DisableResult.DISABLED else ALREADY_DISABLED_MESSAGE)
    _say(API_KEY_HINT)
    return EXIT_OK


def _reset(engine: Engine, args: argparse.Namespace, passwords: Passwords) -> int:
    password = new_temporary_password()
    result = reset_account(
        engine,
        tenant_slug=args.tenant,
        login_name=args.login,
        password_hash=passwords.hash(password),
        operator=args.operator,
    )
    if result is ResetResult.UNKNOWN_ACCOUNT:
        _say(UNKNOWN_ACCOUNT_MESSAGE)
        return EXIT_INVALID
    return _hand_over(RESET_MESSAGE, password)


def _purge(engine: Engine, args: argparse.Namespace) -> int:
    dry_run = bool(args.dry_run)
    counts = purge(engine, dry_run=dry_run)
    line = {"sessions": counts.sessions, "throttle": counts.throttle, "dry_run": dry_run}
    print(json.dumps(line, separators=(",", ":")))
    return EXIT_OK


def run(engine: Engine, args: argparse.Namespace, passwords: Passwords) -> int:
    try:
        if args.command == "create":
            return _create(engine, args, passwords)
        if args.command == "disable":
            return _disable(engine, args)
        if args.command == "reset":
            return _reset(engine, args, passwords)
        return _purge(engine, args)
    except RoleRefusedError:
        _say(ROLE_REFUSED_MESSAGE)
    except DBAPIError as error:
        _say(LOCKED_MESSAGE if is_lock_failure(error) else DATABASE_ERROR_MESSAGE)
    except SQLAlchemyError:
        _say(DATABASE_ERROR_MESSAGE)
    return EXIT_DATABASE_ERROR


def main(argv: Sequence[str] | None = None, *, engine: Engine | None = None) -> int:
    """`engine` replaces the admin engine (tests); argument errors exit with 2."""
    args = parser().parse_args(argv)
    try:
        settings = Settings()
    except ValidationError:  # its message would quote the offending value
        _say(INVALID_SETTINGS_MESSAGE)
        return EXIT_INVALID
    refuse_unsafe_startup(settings)
    try:
        admin = engine if engine is not None else build_admin_engine(settings)
    except SQLAlchemyError:
        _say(DATABASE_ERROR_MESSAGE)
        return EXIT_DATABASE_ERROR
    try:
        return run(admin, args, Passwords())
    finally:
        if engine is None:
            admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
