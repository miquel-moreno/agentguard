"""U3 (TASK-020, external audit M08): with AGENTGUARD_ENV=prod the gateway, the executor
and `bootstrap-logins` refuse to start on a development secret.

A secret is refused when it equals a value shipped in compose.yaml, starts with
`dev-only-` or is shorter than its minimum (executor token 32, database password 16).
The executor token and each service database password are checked: the apps check the
token and the password in their own AGENTGUARD_DATABASE_URL, `bootstrap-logins` the two
login passwords it sets. The refusal is a fixed message that never contains the value.
With `dev` and `test` the same values are accepted.

The single list of known development values lives in `agentguard.config`; this test
keeps it equal to the defaults shipped in compose.yaml, parsed from the file.
"""

import re
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml
from fastapi import FastAPI
from pydantic import SecretStr

from agentguard import config
from agentguard.cli import db as db_cli
from agentguard.config import ConfigurationError, Settings
from agentguard.executor.main import create_app as create_executor_app
from agentguard.main import create_app as create_gateway_app

COMPOSE = Path(__file__).resolve().parents[2] / "compose.yaml"

# Clearly fake values that pass the check (not shipped anywhere, no dev-only- prefix,
# long enough): the positive control. Not secrets.
GOOD_TOKEN = "unit-test-executor-token-" + "0123456789abcdef"
GOOD_LOGIN_VALUE = "unit-test-login-password-0123"


def _url(password: str | None, login: str = "gateway_app") -> str:
    credentials = login if password is None else f"{login}:{password}"
    return f"postgresql+psycopg://{credentials}@db:5432/agentguard"


# --- the list of known development values -------------------------------------------------

_DEFAULT = re.compile(r"\$\{([A-Z0-9_]+):-([^}]*)\}")
_SECRET_VARIABLE = re.compile(r"PASSWORD|TOKEN|KEY")


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


def compose_secret_defaults() -> set[str]:
    """Every default `${VAR:-value}` of a secret variable in compose.yaml."""
    document = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    return {
        default
        for text in _strings(document)
        for name, default in _DEFAULT.findall(text)
        if _SECRET_VARIABLE.search(name)
    }


def test_the_known_list_equals_the_values_shipped_in_compose_yaml() -> None:
    shipped = compose_secret_defaults()
    assert shipped  # the parse found them
    assert frozenset(shipped) == config.KNOWN_DEVELOPMENT_SECRETS


def test_the_rule() -> None:
    assert config.DEVELOPMENT_SECRET_PREFIX == "dev-only-"  # noqa: S105 - a marker
    assert (config.MIN_EXECUTOR_TOKEN_LENGTH, config.MIN_DB_PASSWORD_LENGTH) == (32, 16)
    assert config.SERVICE_SECRETS == ("AGENTGUARD_EXECUTOR_TOKEN", "AGENTGUARD_DATABASE_URL")
    assert config.LOGIN_SECRETS == (
        "AGENTGUARD_GATEWAY_DB_PASSWORD",
        "AGENTGUARD_EXECUTOR_DB_PASSWORD",
        "AGENTGUARD_CONSOLE_DB_PASSWORD",
    )
    assert config.CONSOLE_DATABASE_SECRETS == ("AGENTGUARD_CONSOLE_DATABASE_URL",)


# --- the values refused, per secret -------------------------------------------------------


def _bad_values(minimum: int) -> list[str]:
    return [
        *sorted(config.KNOWN_DEVELOPMENT_SECRETS),
        "dev-only-" + "x" * 40,  # long enough, but marked as a development value
        "s" * (minimum - 1),  # too short
    ]


TOKEN_VALUES = _bad_values(32)
PASSWORD_VALUES = _bad_values(16)


def _gateway(settings: Settings) -> FastAPI:
    return create_gateway_app(settings)


def _executor(settings: Settings) -> FastAPI:
    return create_executor_app(settings)


APPS: dict[str, Callable[[Settings], FastAPI]] = {"gateway": _gateway, "executor": _executor}


def _settings(env: str, *, token: str = GOOD_TOKEN, url: str = _url(GOOD_LOGIN_VALUE)) -> Settings:
    return Settings.model_validate(
        {"env": env, "executor_token": SecretStr(token), "database_url": url}
    )


def _assert_refused_without_echo(run: Callable[[], object], value: str, name: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        run()
    message = str(raised.value)
    assert value not in message
    assert name in message


@pytest.mark.parametrize("value", TOKEN_VALUES)
@pytest.mark.parametrize("app", sorted(APPS))
def test_prod_refuses_a_development_executor_token(app: str, value: str) -> None:
    settings = _settings("prod", token=value)
    _assert_refused_without_echo(lambda: APPS[app](settings), value, "AGENTGUARD_EXECUTOR_TOKEN")


@pytest.mark.parametrize("value", PASSWORD_VALUES)
@pytest.mark.parametrize("app", sorted(APPS))
def test_prod_refuses_a_development_database_password(app: str, value: str) -> None:
    settings = _settings("prod", url=_url(value))
    _assert_refused_without_echo(lambda: APPS[app](settings), value, "AGENTGUARD_DATABASE_URL")


@pytest.mark.parametrize("app", sorted(APPS))
def test_prod_refuses_a_database_url_without_a_password(app: str) -> None:
    settings = _settings("prod", url=_url(None))
    with pytest.raises(ConfigurationError) as raised:
        APPS[app](settings)
    assert "AGENTGUARD_DATABASE_URL" in str(raised.value)


@pytest.mark.parametrize("app", sorted(APPS))
def test_prod_starts_with_non_development_secrets(app: str) -> None:
    assert APPS[app](_settings("prod")) is not None


@pytest.mark.parametrize("env", ["dev", "test"])
@pytest.mark.parametrize("app", sorted(APPS))
def test_dev_and_test_accept_development_values(app: str, env: str) -> None:
    compose_value = "dev-only-not-a-secret-executor-token-0123456789"
    assert compose_value in config.KNOWN_DEVELOPMENT_SECRETS
    for password in PASSWORD_VALUES:
        assert APPS[app](_settings(env, token=compose_value, url=_url(password))) is not None


@pytest.mark.parametrize("env", ["dev", "test"])
def test_the_check_itself_accepts_everything_outside_prod(env: str) -> None:
    for value in {*TOKEN_VALUES, *PASSWORD_VALUES}:
        settings = Settings.model_validate(
            {
                "env": env,
                "executor_token": SecretStr(value),
                "database_url": _url(value),
                "gateway_db_password": SecretStr(value),
                "executor_db_password": SecretStr(value),
                "console_db_password": SecretStr(value),
                "console_database_url": SecretStr(_url(value, login="console_app")),
            }
        )
        config.refuse_development_secrets(settings, config.SERVICE_SECRETS)
        config.refuse_development_secrets(settings, config.LOGIN_SECRETS)
        config.refuse_development_secrets(settings, config.CONSOLE_DATABASE_SECRETS)


@pytest.mark.parametrize("value", PASSWORD_VALUES)
def test_prod_refuses_a_development_password_in_the_consoles_url(value: str) -> None:
    url = SecretStr(_url(value, login="console_app"))
    settings = Settings.model_validate({"env": "prod", "console_database_url": url})
    with pytest.raises(config.ConfigurationError) as raised:
        config.refuse_development_secrets(settings, config.CONSOLE_DATABASE_SECRETS)
    expected = config.development_secret_message("AGENTGUARD_CONSOLE_DATABASE_URL")
    assert str(raised.value) == expected
    assert value not in str(raised.value)


def test_the_message_is_fixed_per_setting() -> None:
    for name in (
        *config.SERVICE_SECRETS,
        *config.LOGIN_SECRETS,
        *config.CONSOLE_DATABASE_SECRETS,
    ):
        message = config.development_secret_message(name)
        assert name in message and "AGENTGUARD_ENV=prod" in message


# --- bootstrap-logins ---------------------------------------------------------------------


@pytest.fixture
def no_database(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_settings: Settings) -> None:
        raise AssertionError("must not connect")

    monkeypatch.setattr(db_cli, "build_admin_engine", refuse)


@pytest.mark.usefixtures("no_database")
@pytest.mark.parametrize("value", PASSWORD_VALUES)
@pytest.mark.parametrize("variable", config.LOGIN_SECRETS)
def test_bootstrap_refuses_a_development_password_in_prod(
    variable: str,
    value: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "prod")
    monkeypatch.delenv("AGENTGUARD_TEST_HOOKS", raising=False)
    # A generated owner URL: since TASK-021 a development owner password is refused first
    # (tests/unit/test_admin_url_secret.py); this test is about the login passwords.
    monkeypatch.setenv(
        "AGENTGUARD_ADMIN_DATABASE_URL", _url(GOOD_LOGIN_VALUE + "-owner", login="agentguard")
    )
    monkeypatch.setenv("AGENTGUARD_GATEWAY_DB_PASSWORD", GOOD_LOGIN_VALUE)
    monkeypatch.setenv("AGENTGUARD_EXECUTOR_DB_PASSWORD", GOOD_LOGIN_VALUE + "x")
    monkeypatch.setenv("AGENTGUARD_CONSOLE_DB_PASSWORD", GOOD_LOGIN_VALUE + "y")
    monkeypatch.setenv(variable, value)

    code = db_cli.main(["bootstrap-logins"])
    captured = capsys.readouterr()

    assert code == 1
    assert captured.out == ""
    assert variable in captured.err
    assert value not in captured.err


@pytest.mark.parametrize("env", ["dev", "test"])
def test_bootstrap_accepts_the_compose_passwords_outside_prod(env: str) -> None:
    settings = Settings.model_validate(
        {
            "env": env,
            "gateway_db_password": SecretStr("dev-only-not-a-secret-gateway-db"),
            "executor_db_password": SecretStr("dev-only-not-a-secret-executor-db"),
            "console_db_password": SecretStr("dev-only-not-a-secret-console-db"),
        }
    )
    config.refuse_development_secrets(settings, config.LOGIN_SECRETS)
    logins = {"gateway_app", "executor_app", "console_app"}
    assert set(db_cli.required_passwords(settings)) == logins


def test_bootstrap_accepts_non_development_passwords_in_prod() -> None:
    settings = Settings.model_validate(
        {
            "env": "prod",
            "gateway_db_password": SecretStr(GOOD_LOGIN_VALUE),
            "executor_db_password": SecretStr(GOOD_LOGIN_VALUE + "x"),
            "console_db_password": SecretStr(GOOD_LOGIN_VALUE + "y"),
        }
    )
    config.refuse_development_secrets(settings, config.LOGIN_SECRETS)
