"""Database operator commands. Run as the migration owner:

    python -m agentguard.cli.db bootstrap-logins

`bootstrap-logins` (idempotent) creates or alters one login per service:

- `gateway_app`: LOGIN, member of `agentguard_gateway`, password from
  AGENTGUARD_GATEWAY_DB_PASSWORD;
- `executor_app`: LOGIN, member of `agentguard_executor`, password from
  AGENTGUARD_EXECUTOR_DB_PASSWORD;
- `console_app`: LOGIN, member of `agentguard_console`, password from
  AGENTGUARD_CONSOLE_DB_PASSWORD (TASK-041).

The three passwords are required (there are no defaults in code) and must be 16-128
characters of `[A-Za-z0-9._~-]`, so they can be embedded in a database URL unescaped.
With AGENTGUARD_ENV=prod a development password (a compose.yaml default, `dev-only-*`)
is refused before connecting (`agentguard.config.refuse_development_secrets`, TASK-020).
Every run (re)sets NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION, the
password, the group membership and `lock_timeout`.

The plaintext password never leaves this process: libpq hashes it client-side into a
SCRAM-SHA-256 verifier (`PQencryptPasswordConn`), and only the verifier is sent. Neither
is ever printed or logged, and database errors are reported by type only, because their
message can quote the statement.

Connects with AGENTGUARD_ADMIN_DATABASE_URL; the group roles must already exist
(migrations 0003 and 0015).
"""

import argparse
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import psycopg
from pydantic import SecretStr
from sqlalchemy import Connection
from sqlalchemy.exc import SQLAlchemyError

from agentguard.cli.startup import refuse_unsafe_startup
from agentguard.config import (
    CONSOLE_DATABASE_LOGIN,
    LOGIN_SECRETS,
    ConfigurationError,
    Settings,
    refuse_development_secrets,
)
from agentguard.db import build_admin_engine

LOCK_TIMEOUT = "5s"

_PASSWORD = re.compile(r"[A-Za-z0-9._~-]{16,128}")
_SCRAM_VERIFIER = re.compile(
    r"SCRAM-SHA-256\$[0-9]{1,10}:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+"
)


@dataclass(frozen=True, slots=True)
class Login:
    name: str
    group: str
    env_var: str


GATEWAY_LOGIN = Login("gateway_app", "agentguard_gateway", "AGENTGUARD_GATEWAY_DB_PASSWORD")
EXECUTOR_LOGIN = Login("executor_app", "agentguard_executor", "AGENTGUARD_EXECUTOR_DB_PASSWORD")
CONSOLE_LOGIN = Login(
    CONSOLE_DATABASE_LOGIN, "agentguard_console", "AGENTGUARD_CONSOLE_DB_PASSWORD"
)
LOGINS = (GATEWAY_LOGIN, EXECUTOR_LOGIN, CONSOLE_LOGIN)

# Role names are the fixed constants above; nothing user-supplied is interpolated except
# the verifier, which is validated against _SCRAM_VERIFIER first.
_CREATE_ROLE_IF_ABSENT = """
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = '{login}') THEN
        CREATE ROLE {login} NOLOGIN;
    END IF;
EXCEPTION
    WHEN duplicate_object THEN NULL;
END
$$
"""
_ALTER_ROLE = (
    "ALTER ROLE {login} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS "
    "NOREPLICATION INHERIT PASSWORD '{verifier}'"
)
_GRANT_GROUP = "GRANT {group} TO {login}"
_SET_LOCK_TIMEOUT = "ALTER ROLE {login} SET lock_timeout = '{lock_timeout}'"


class BootstrapError(Exception):
    """An operator error whose message is safe to print (never contains a password)."""


def required_passwords(settings: Settings) -> dict[str, SecretStr]:
    """Login name -> password from the environment; BootstrapError if one is unusable."""
    configured = {
        GATEWAY_LOGIN.name: settings.gateway_db_password,
        EXECUTOR_LOGIN.name: settings.executor_db_password,
        CONSOLE_LOGIN.name: settings.console_db_password,
    }
    passwords: dict[str, SecretStr] = {}
    for login in LOGINS:
        password = configured[login.name]
        if password is None or _PASSWORD.fullmatch(password.get_secret_value()) is None:
            raise BootstrapError(
                f"{login.env_var} must be set to 16-128 characters of [A-Za-z0-9._~-]"
            )
        passwords[login.name] = password
    return passwords


def _scram_verifier(connection: Connection, login: str, password: SecretStr) -> str:
    driver = connection.connection.driver_connection
    if not isinstance(driver, psycopg.Connection):
        raise BootstrapError("bootstrap-logins needs the psycopg driver")
    verifier = driver.pgconn.encrypt_password(
        password.get_secret_value().encode("utf-8"), login.encode("utf-8"), b"scram-sha-256"
    ).decode("ascii")
    if _SCRAM_VERIFIER.fullmatch(verifier) is None:
        raise BootstrapError("unexpected password verifier format")
    return verifier


def bootstrap_logins(connection: Connection, passwords: Mapping[str, SecretStr]) -> list[str]:
    """Create or alter every service login on `connection` (caller owns the transaction)."""
    done: list[str] = []
    for login in LOGINS:
        verifier = _scram_verifier(connection, login.name, passwords[login.name])
        # exec_driver_sql: no bind-parameter parsing (a verifier can contain "=:").
        connection.exec_driver_sql(_CREATE_ROLE_IF_ABSENT.format(login=login.name))
        connection.exec_driver_sql(_ALTER_ROLE.format(login=login.name, verifier=verifier))
        connection.exec_driver_sql(_GRANT_GROUP.format(group=login.group, login=login.name))
        connection.exec_driver_sql(
            _SET_LOCK_TIMEOUT.format(login=login.name, lock_timeout=LOCK_TIMEOUT)
        )
        done.append(login.name)
    return done


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m agentguard.cli.db")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "bootstrap-logins",
        help="create or alter the gateway_app, executor_app and console_app logins",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _parser().parse_args(argv)  # bootstrap-logins is the only command
    settings = Settings()
    refuse_unsafe_startup(settings)  # test hooks, prod: a development owner password
    try:
        # prod: never set a development password (TASK-020, M08); before connecting.
        refuse_development_secrets(settings, LOGIN_SECRETS)
    except ConfigurationError as error:
        print(f"error: {error}", file=sys.stderr)  # a fixed text, never the value
        return 1
    try:
        passwords = required_passwords(settings)
        engine = build_admin_engine(settings)
        try:
            with engine.begin() as connection:
                done = bootstrap_logins(connection, passwords)
        finally:
            engine.dispose()
    except BootstrapError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except SQLAlchemyError as error:
        # Never print the message: it can quote the statement (and with it the verifier).
        name = type(error).__name__
        print(f"error: database error during bootstrap-logins: {name}", file=sys.stderr)
        return 1
    print(f"bootstrap-logins: {', '.join(done)} ready", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
