"""The console refuses to start on anything but an exact local configuration (TASK-039;
ADR-004 §3, Amendment 1 DR-01 and DR-10): exit 2, a fixed line, never the value."""

import secrets
from collections.abc import Callable
from zoneinfo import ZoneInfo

import pytest
from pydantic import SecretStr, ValidationError

from agentguard import config, serve
from agentguard.config import ConfigurationError, Settings
from agentguard.console.app import create_app
from agentguard.console.settings import (
    GATEWAY_URL_MESSAGE,
    ORIGIN_MESSAGE,
    TIMEZONE_MESSAGE,
    console_config,
)
from tests.unit.console.support import ORIGIN, database_url, settings

DEVELOPMENT_TOKEN = "dev-only-not-a-secret-console-token-0123456"  # noqa: S105 - compose.yaml's


def test_a_valid_configuration() -> None:
    given = settings()
    found = console_config(given)
    assert (found.origin, found.host) == (ORIGIN, "127.0.0.1:8002")
    assert found.token is given.console_token
    assert found.timezone == ZoneInfo("Europe/Madrid")
    assert found.gateway_url == "http://app:8000"


@pytest.mark.parametrize(
    "origin", ["http://127.0.0.1:8002", "http://localhost:8002", "http://localhost:65535"]
)
def test_the_two_loopback_origins_are_accepted(origin: str) -> None:
    assert console_config(settings(console_origin=origin)).origin == origin


BAD_ORIGINS = [
    None,
    "",
    "https://127.0.0.1:8002",  # HTTPS is not supported in v0.2
    "https://localhost:8002",
    "https://console.example.com",
    "http://console.example.com:8002",
    "http://192.168.1.10:8002",
    "http://0.0.0.0:8002",
    "http://127.0.0.2:8002",
    "http://127.1:8002",
    "http://[::1]:8002",
    "http://127.0.0.1",  # no port
    "http://127.0.0.1:",
    "http://127.0.0.1:80",  # a browser's Host and Origin would have no port
    "http://127.0.0.1:0",
    "http://127.0.0.1:08002",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:8002/",  # trailing slash
    "http://127.0.0.1:8002/es",
    "http://127.0.0.1:8002?x",
    "http://127.0.0.1:8002#x",
    "http://user@127.0.0.1:8002",
    "http://user:pass@127.0.0.1:8002",
    "http://127.0.0.1:8002@evil.example",
    "http://localhost.evil.example:8002",
    "HTTP://127.0.0.1:8002",
    "http://LOCALHOST:8002",
    " http://127.0.0.1:8002",
    "http://127.0.0.1:8002\n",
    "http://127.0.0.1:٨٠٠٢",  # digits, but not ASCII
    "http://127.0.0.1:8002,http://localhost:8002",
    "null",
    "*",
]


@pytest.mark.parametrize("origin", BAD_ORIGINS)
def test_any_other_origin_is_refused(origin: str | None) -> None:
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_origin=origin))
    assert str(raised.value) == ORIGIN_MESSAGE


BAD_TOKENS: dict[str, Callable[[], str]] = {
    "empty": lambda: "",
    "42 characters": lambda: secrets.token_urlsafe(32)[:-1],
    "44 characters": lambda: secrets.token_urlsafe(32) + "A",
    "longer": lambda: secrets.token_urlsafe(48),
    "padded base64": lambda: secrets.token_urlsafe(32)[:-1] + "=",
    "a dot": lambda: secrets.token_urlsafe(32)[:-1] + ".",
    "a line break": lambda: secrets.token_urlsafe(32) + "\n",
    "hexadecimal": lambda: secrets.token_hex(32),
}


@pytest.mark.parametrize("name", sorted(BAD_TOKENS))
def test_a_token_that_is_not_256_generated_bits_is_refused(name: str) -> None:
    value = BAD_TOKENS[name]()
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_token=SecretStr(value)))
    assert str(raised.value) == config.CONSOLE_TOKEN_MESSAGE
    assert not value or value not in str(raised.value)


def test_the_console_needs_the_token() -> None:
    with pytest.raises(ConfigurationError, match="AGENTGUARD_CONSOLE_TOKEN"):
        create_app(settings(console_token=None))


def test_the_development_token_is_known_and_refused_in_prod_only() -> None:
    assert DEVELOPMENT_TOKEN in config.KNOWN_DEVELOPMENT_SECRETS
    token = SecretStr(DEVELOPMENT_TOKEN)
    for env in ("dev", "test"):
        assert create_app(settings(console_token=token, env=env)) is not None
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_token=token, env="prod"))
    assert str(raised.value) == config.development_secret_message("AGENTGUARD_CONSOLE_TOKEN")
    assert DEVELOPMENT_TOKEN not in str(raised.value)
    assert create_app(settings(env="prod")) is not None  # a generated one starts


# --- the database URL (TASK-041) ----------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        None,
        "",
        "AGSENTINEL",
        "postgresql://console_app:AGSENTINEL@db:5432/agentguard",  # no explicit driver
        "sqlite:///AGSENTINEL",
        "postgresql+psycopg://db:5432/agentguard",  # no login
        "postgresql+psycopg://agentguard:AGSENTINEL@db:5432/agentguard",  # the owner
        "postgresql+psycopg://gateway_app:AGSENTINEL@db:5432/agentguard",
        "postgresql+psycopg://executor_app:AGSENTINEL@db:5432/agentguard",
        "postgresql+psycopg://console_app2:AGSENTINEL@db:5432/agentguard",
        "postgresql+psycopg://console_app:AGSENTINEL@db:5432/agentguard?user=agentguard",
        "postgresql+psycopg://console_app:AGSENTINEL@db:5432/agentguard?options=-crole%3Dx",
    ],
)
def test_the_database_url_names_the_consoles_own_login_only(url: str | None) -> None:
    given = None if url is None else SecretStr(url)
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_database_url=given))
    assert str(raised.value) == config.CONSOLE_DATABASE_URL_MESSAGE
    assert "AGSENTINEL" not in str(raised.value)


def test_a_development_database_password_is_refused_in_prod_only() -> None:
    development = "dev-only-not-a-secret-console-db"  # compose.yaml's
    assert development in config.KNOWN_DEVELOPMENT_SECRETS
    url = SecretStr(f"postgresql+psycopg://console_app:{development}@db:5432/agentguard")
    for env in ("dev", "test"):
        assert create_app(settings(console_database_url=url, env=env)) is not None
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_database_url=url, env="prod"))
    expected = config.development_secret_message("AGENTGUARD_CONSOLE_DATABASE_URL")
    assert str(raised.value) == expected
    assert development not in str(raised.value)


@pytest.mark.parametrize("name", ["", "Madrid", "Europe", "Europe/Madrid ", "../etc/passwd", "+1"])
def test_an_unknown_time_zone_is_refused(name: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_timezone=name))
    assert str(raised.value) == TIMEZONE_MESSAGE


@pytest.mark.parametrize(
    "url",
    [
        "",
        "https://app:8000",
        "http://app",
        "http://app:8000/",
        "http://app:8000/healthz",
        "http://user:pass@app:8000",
        "http://app.example.com:8000",  # not a name of the internal network
        "http://127.0.0.1:8000",
        "http://2130706433:8000",  # 127.0.0.1 as a number
        "http://0x7f000001:8000",
        "http://localhost:8000",
        "http://App:8000",
        "http://app:99999",
        "http://app:8000\n",
    ],
)
def test_a_gateway_url_off_the_internal_network_is_refused(url: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(console_gateway_url=url))
    assert str(raised.value) == GATEWAY_URL_MESSAGE


# --- the session durations (TASK-042) -----------------------------------------------------

IDLE, ABSOLUTE = "console_session_idle_seconds", "console_session_absolute_seconds"


def test_the_default_session_durations() -> None:
    found = console_config(settings())
    assert (found.session_idle_seconds, found.session_absolute_seconds) == (1800, 28800)


@pytest.mark.parametrize(
    ("name", "good", "bad"),
    [(IDLE, (60, 1800), (0, 59, 1801, -1, "x", "")), (ABSOLUTE, (300, 28800), (299, 28801, None))],
)
def test_the_range_of_a_duration(
    name: str, good: tuple[object, ...], bad: tuple[object, ...]
) -> None:
    for value in good:
        assert getattr(console_config(settings(**{name: value})), name.removeprefix("console_"))
    for value in bad:
        with pytest.raises(ValidationError):
            settings(**{name: value})


def test_prod_only_starts_with_the_default_durations() -> None:
    def prod(**changes: object) -> Settings:
        return settings(env="prod", **changes)

    assert console_config(prod()).session_idle_seconds == 1800
    assert console_config(prod(**{IDLE: 1800, ABSOLUTE: 28800})) is not None
    for changed in ({IDLE: 1799}, {IDLE: 60}, {ABSOLUTE: 28799}, {ABSOLUTE: 300}):
        with pytest.raises(ConfigurationError) as raised:
            create_app(prod(**changed))
        assert str(raised.value) == config.SESSION_DURATIONS_MESSAGE


def test_debug_and_test_hooks_follow_the_rules_of_the_other_services() -> None:
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(debug=True, env="prod"))
    assert str(raised.value) == config.DEBUG_OUTSIDE_DEV_MESSAGE
    with pytest.raises(ConfigurationError) as raised:
        create_app(settings(test_hooks=True, env="dev"))
    assert str(raised.value) == config.TEST_HOOKS_OUTSIDE_TEST_MESSAGE
    assert create_app(settings(debug=True, env="dev")).debug is False  # never a debug page


# --- through the launcher -----------------------------------------------------------------


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    servers: list[object] = []
    monkeypatch.setattr(serve, "_run", servers.append)
    monkeypatch.setattr(serve, "server_config", lambda app, **kwargs: (app, kwargs))
    monkeypatch.setenv("AGENTGUARD_CONSOLE_TOKEN", secrets.token_urlsafe(32))
    monkeypatch.setenv("AGENTGUARD_CONSOLE_ORIGIN", ORIGIN)
    monkeypatch.setenv("AGENTGUARD_CONSOLE_DATABASE_URL", database_url().get_secret_value())
    return servers


ARGUMENTS = ["console", "--host", "127.0.0.1", "--port", "8002"]


def test_the_launcher_starts_the_console(started: list[object]) -> None:
    assert serve.main(ARGUMENTS) == 0
    assert len(started) == 1


@pytest.mark.parametrize(
    ("variable", "value", "message"),
    [
        ("AGENTGUARD_CONSOLE_ORIGIN", "https://AGSENTINEL.example", ORIGIN_MESSAGE),
        ("AGENTGUARD_CONSOLE_TOKEN", "AGSENTINEL", config.CONSOLE_TOKEN_MESSAGE),
        ("AGENTGUARD_CONSOLE_TIMEZONE", "AGSENTINEL/Zone", TIMEZONE_MESSAGE),
        ("AGENTGUARD_CONSOLE_GATEWAY_URL", "http://AGSENTINEL/", GATEWAY_URL_MESSAGE),
        (
            "AGENTGUARD_CONSOLE_DATABASE_URL",
            "postgresql+psycopg://AGSENTINEL@db/x",
            config.CONSOLE_DATABASE_URL_MESSAGE,
        ),
        (
            "AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS",
            "59",
            "invalid settings: console_session_idle_seconds",
        ),
        (
            "AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS",
            "AGSENTINEL",
            "invalid settings: console_session_absolute_seconds",
        ),
    ],
)
def test_the_launcher_refuses_with_exit_2_and_a_fixed_line(
    variable: str,
    value: str,
    message: str,
    started: list[object],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv(variable, value)
    assert serve.main(ARGUMENTS) == 2
    assert started == []
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"error: {message}\n"


def test_the_token_is_never_in_a_repr() -> None:
    given = settings()
    assert given.console_token is not None
    assert given.console_database_url is not None
    shown = repr((given, console_config(given)))
    assert given.console_token.get_secret_value() not in shown
    assert given.console_database_url.get_secret_value() not in shown
    assert isinstance(given, Settings)
