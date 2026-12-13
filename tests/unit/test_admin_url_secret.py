"""U1 (TASK-021, TASK-020 review leftover 2): with AGENTGUARD_ENV=prod, migrations,
`bootstrap-logins`, the seed and every operator CLI refuse an owner (admin) database URL
whose password is a development value.

Same list (`KNOWN_DEVELOPMENT_SECRETS`), same rule (`is_development_secret`: a known
value, `dev-only-*`, or shorter than the database-password minimum of 16) and the same
fixed message (`development_secret_message`) as the service secrets. The refusal comes
before any engine is built (nothing connects), is one fixed line on stderr that never
contains the value, and exits 2. `dev` and `test` accept anything.
"""

from collections.abc import Callable
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config

from agentguard import config, seed
from agentguard.cli import accounts as accounts_cli
from agentguard.cli import audit as audit_cli
from agentguard.cli import db as db_cli
from agentguard.cli import keys as keys_cli
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.cli.startup import EXIT_REFUSED, refuse_unsafe_startup
from agentguard.config import ConfigurationError, Settings

ROOT = Path(__file__).resolve().parents[2]
NAME = "AGENTGUARD_ADMIN_DATABASE_URL"

# A clearly fake value that passes the rule (not shipped, no dev-only- prefix, long
# enough): the positive control. Not a secret.
GOOD_PASSWORD = "unit-test-owner-password-0123"  # noqa: S105 - a fake test value
_ID = "00000000-0000-4000-8000-000000000001"


def _url(password: str | None) -> str:
    credentials = "agentguard" if password is None else f"agentguard:{password}"
    return f"postgresql+psycopg://{credentials}@db:5432/agentguard"


BAD_PASSWORDS = [
    *sorted(config.KNOWN_DEVELOPMENT_SECRETS),
    "dev-only-" + "x" * 40,  # long enough, but marked as a development value
    "s" * (config.MIN_DB_PASSWORD_LENGTH - 1),  # too short
]


def _settings(env: str, password: str | None) -> Settings:
    return Settings.model_validate({"env": env, "admin_database_url": _url(password)})


# --- the rule -----------------------------------------------------------------------------


def test_the_admin_url_is_its_own_secret_list() -> None:
    assert config.ADMIN_SECRETS == (NAME,)


def test_the_message_is_the_service_secrets_message_for_the_admin_url() -> None:
    message = config.development_secret_message(NAME)
    assert message.startswith(f"the password in {NAME} is a development value")
    assert "AGENTGUARD_ENV=prod" in message
    assert f"at least {config.MIN_DB_PASSWORD_LENGTH} characters" in message


@pytest.mark.parametrize("password", BAD_PASSWORDS)
def test_prod_refuses_a_development_owner_password(password: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        config.refuse_development_secrets(_settings("prod", password), config.ADMIN_SECRETS)
    assert str(raised.value) == config.development_secret_message(NAME)
    assert password not in str(raised.value)


def test_prod_refuses_an_owner_url_without_a_password() -> None:
    with pytest.raises(ConfigurationError):
        config.refuse_development_secrets(_settings("prod", None), config.ADMIN_SECRETS)


def test_prod_refuses_the_built_in_placeholder_url() -> None:
    # AGENTGUARD_ADMIN_DATABASE_URL unset: the code's placeholder holds a compose default.
    settings = Settings.model_validate({"env": "prod"})
    with pytest.raises(ConfigurationError):
        config.refuse_development_secrets(settings, config.ADMIN_SECRETS)


def test_prod_accepts_a_generated_owner_password() -> None:
    config.refuse_development_secrets(_settings("prod", GOOD_PASSWORD), config.ADMIN_SECRETS)


@pytest.mark.parametrize("env", ["dev", "test"])
@pytest.mark.parametrize("password", BAD_PASSWORDS)
def test_dev_and_test_accept_development_owner_passwords(env: str, password: str) -> None:
    config.refuse_development_secrets(_settings(env, password), config.ADMIN_SECRETS)
    refuse_unsafe_startup(_settings(env, password))


# --- the shared startup check -------------------------------------------------------------


@pytest.mark.parametrize("password", BAD_PASSWORDS)
def test_startup_exits_2_with_the_fixed_line(
    password: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        refuse_unsafe_startup(_settings("prod", password))
    captured = capsys.readouterr()
    assert raised.value.code == EXIT_REFUSED == 2
    assert captured.out == ""
    assert captured.err == f"error: {config.development_secret_message(NAME)}\n"
    assert password not in captured.err


# --- every operator CLI, the seed and bootstrap-logins ------------------------------------

_CLIS: list[tuple[str, Callable[[], object]]] = [
    ("accounts", lambda: accounts_cli.main(["purge", "--dry-run"])),
    ("audit", lambda: audit_cli.main(["trace", "--tenant", "acme", "--correlation", _ID])),
    ("db", lambda: db_cli.main(["bootstrap-logins"])),
    ("keys", lambda: keys_cli.main(["revoke", "--prefix", "abcdefghijkl"])),
    ("reconcile", lambda: reconcile_cli.main(["run", "--dry-run"])),
    (
        "revoke",
        lambda: revoke_cli.main(
            [
                "action",
                "--tenant",
                "acme",
                "--request",
                _ID,
                "--reason-code",
                "OPERATOR_REQUEST",
                "--operator",
                "alice",
            ]
        ),
    ),
    ("seed", seed.main),
]
_MODULES = (accounts_cli, audit_cli, db_cli, keys_cli, reconcile_cli, revoke_cli, seed)


@pytest.fixture
def no_database(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_settings: Settings) -> None:
        raise AssertionError("must not connect")

    for module in _MODULES:
        monkeypatch.setattr(module, "build_admin_engine", refuse)


def _prod_environment(monkeypatch: pytest.MonkeyPatch, password: str) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "prod")
    monkeypatch.delenv("AGENTGUARD_TEST_HOOKS", raising=False)
    monkeypatch.setenv(NAME, _url(password))
    # bootstrap-logins' own passwords are good: only the owner's URL is at fault.
    monkeypatch.setenv("AGENTGUARD_GATEWAY_DB_PASSWORD", GOOD_PASSWORD)
    monkeypatch.setenv("AGENTGUARD_EXECUTOR_DB_PASSWORD", GOOD_PASSWORD + "x")
    monkeypatch.setenv("AGENTGUARD_CONSOLE_DB_PASSWORD", GOOD_PASSWORD + "y")


@pytest.mark.usefixtures("no_database")
@pytest.mark.parametrize("password", BAD_PASSWORDS)
@pytest.mark.parametrize(("name", "start"), _CLIS, ids=[name for name, _ in _CLIS])
def test_every_cli_refuses_a_development_owner_password_in_prod(
    name: str,
    start: Callable[[], object],
    password: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _prod_environment(monkeypatch, password)
    with pytest.raises(SystemExit) as raised:
        start()
    captured = capsys.readouterr()
    assert raised.value.code == 2, name
    assert captured.out == ""
    assert captured.err == f"error: {config.development_secret_message(NAME)}\n"
    assert password not in captured.err


@pytest.mark.parametrize("password", BAD_PASSWORDS)
def test_migrations_refuse_a_development_owner_password_in_prod(
    password: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # `alembic upgrade head` as the migrate container runs it: no explicit sqlalchemy.url,
    # so migrations/env.py reads the owner URL from the settings and must refuse it before
    # building an engine (nothing listens at db:5432 here; a connection attempt would
    # surface as a database error, not as this exit).
    _prod_environment(monkeypatch, password)
    alembic = Config()  # no ini file: the test process's logging stays untouched
    alembic.set_main_option("script_location", str(ROOT / "migrations"))
    with pytest.raises(SystemExit) as raised:
        command.upgrade(alembic, "head")
    captured = capsys.readouterr()
    assert raised.value.code == 2
    assert captured.err == f"error: {config.development_secret_message(NAME)}\n"
    assert password not in captured.err
