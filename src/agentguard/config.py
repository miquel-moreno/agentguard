"""Application settings, read from environment variables prefixed with AGENTGUARD_.

Each running service connects with its own login (`AGENTGUARD_DATABASE_URL`: the
gateway as `gateway_app`, the executor as `executor_app`). Migrations, the seed and the
operator CLIs connect with `AGENTGUARD_ADMIN_DATABASE_URL` (the migration owner).

Secrets have no defaults here: the executor token and the login passwords must come
from the environment. They are `SecretStr`, so they never appear in a repr or a log.
With AGENTGUARD_ENV=prod a development secret (a compose.yaml default, a `dev-only-`
value or one too short) is refused at startup (`refuse_development_secrets`, TASK-020),
the owner URL's password included (TASK-021).
"""

import re
from collections.abc import Iterable
from typing import Final, Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from agentguard.domain.approvals import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    MAX_APPROVAL_TTL_SECONDS,
    MIN_APPROVAL_TTL_SECONDS,
)
from agentguard.domain.reconcile import (
    DEFAULT_RECONCILE_GRACE_SECONDS,
    MAX_RECONCILE_GRACE_SECONDS,
    MIN_RECONCILE_GRACE_SECONDS,
)
from agentguard.domain.sessions import (
    DEFAULT_SESSION_ABSOLUTE_SECONDS,
    DEFAULT_SESSION_IDLE_SECONDS,
    MIN_SESSION_ABSOLUTE_SECONDS,
    MIN_SESSION_IDLE_SECONDS,
)

# Local-development placeholder only (nothing listens there in the sandbox); real
# deployments set both URLs.
_PLACEHOLDER_URL = "postgresql+psycopg://agentguard:not-a-real-password@localhost:5432/agentguard"

MIN_EXECUTOR_TOKEN_LENGTH: Final = 32
# The form of `secrets.token_urlsafe(32)`: 256 random bits (ADR-004 Amendment 1, DR-10).
CONSOLE_TOKEN_LENGTH: Final = 43
_CONSOLE_TOKEN = re.compile(f"[A-Za-z0-9_-]{{{CONSOLE_TOKEN_LENGTH}}}")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTGUARD_", extra="ignore")

    database_url: str = _PLACEHOLDER_URL
    admin_database_url: str = _PLACEHOLDER_URL
    db_connect_timeout_seconds: int = 2
    # FastAPI debug. Only with an explicit AGENTGUARD_ENV=dev or test; anything else
    # (prod, or the env left unset) makes the gateway and the executor refuse to start
    # (`refuse_debug_outside_dev_or_test`, TASK-018).
    debug: bool = False

    # Gateway -> executor. The executor publishes no port; this is the Compose DNS name.
    executor_url: str = "http://executor:8001"
    executor_timeout_seconds: float = 5.0
    # Shared service token (gateway sends it, executor checks it). Required by both.
    executor_token: SecretStr | None = None

    # Deadline of a new approval (T1), counted from its creation. It bounds the effect,
    # not only the review: T3 caps the grant at it and T4 re-checks it. Out of range ->
    # Settings() raises, so the app refuses to start.
    approval_ttl_seconds: int = Field(
        default=DEFAULT_APPROVAL_TTL_SECONDS,
        ge=MIN_APPROVAL_TTL_SECONDS,
        le=MAX_APPROVAL_TTL_SECONDS,
    )

    # Reconciler (`python -m agentguard.cli.reconcile run`): how long after a grant's
    # expiry (UNKNOWN / EXECUTING) or the last change of an AUTHORIZED request without a
    # grant it waits before expiring the request. Not applied to approval deadlines.
    # Out of range -> Settings() raises; `--grace-seconds` overrides it within the bounds.
    reconcile_grace_seconds: int = Field(
        default=DEFAULT_RECONCILE_GRACE_SECONDS,
        ge=MIN_RECONCILE_GRACE_SECONDS,
        le=MAX_RECONCILE_GRACE_SECONDS,
    )

    # Read only by `python -m agentguard.cli.db bootstrap-logins`.
    gateway_db_password: SecretStr | None = None
    executor_db_password: SecretStr | None = None
    console_db_password: SecretStr | None = None

    # Reviewer console (ADR-004 §3, TASK-039). The token is the console's service token
    # towards the gateway: required by the console, optional in the gateway, which mounts
    # no console route without it. The others are read by the console only and validated in
    # `agentguard.console.settings`. The URL is the console's own login, `console_app`
    # (TASK-041), and the only database URL that process reads.
    console_database_url: SecretStr | None = None
    console_token: SecretStr | None = None
    console_origin: str | None = None
    console_timezone: str = "Europe/Madrid"
    console_gateway_url: str = "http://app:8000"
    # How long a console session lives without activity, and at most (TASK-042, ADR-004 §6).
    # The console sets the expiries; the gateway only reads them from the session row, but
    # it checks the same settings, so that one service cannot run with values the other one
    # refuses. Out of range -> Settings() raises. Shorter values are for the test and browser
    # stacks: with AGENTGUARD_ENV=prod only the defaults start
    # (`refuse_changed_session_durations`).
    console_session_idle_seconds: int = Field(
        default=DEFAULT_SESSION_IDLE_SECONDS,
        ge=MIN_SESSION_IDLE_SECONDS,
        le=DEFAULT_SESSION_IDLE_SECONDS,
    )
    console_session_absolute_seconds: int = Field(
        default=DEFAULT_SESSION_ABSOLUTE_SECONDS,
        ge=MIN_SESSION_ABSOLUTE_SECONDS,
        le=DEFAULT_SESSION_ABSOLUTE_SECONDS,
    )

    # Deployment environment. Only `test` may enable the test pause points.
    env: Literal["dev", "test", "prod"] = "dev"
    # AGENTGUARD_TEST_HOOKS=1 allows installing pause points (`agentguard.testing.hooks`).
    # With any env other than `test`, the gateway, the executor and every CLI refuse to
    # start (`refuse_test_hooks_outside_test`).
    test_hooks: bool = False


class ConfigurationError(RuntimeError):
    """A required setting is missing or invalid. The message never contains its value."""


TEST_HOOKS_OUTSIDE_TEST_MESSAGE = "AGENTGUARD_TEST_HOOKS=1 is only allowed with AGENTGUARD_ENV=test"


def pause_points_permitted(settings: Settings) -> bool:
    """True iff pause points may be installed: test hooks on and the `test` env."""
    return settings.test_hooks and settings.env == "test"


def refuse_test_hooks_outside_test(settings: Settings) -> None:
    """ConfigurationError (fixed message) if test hooks are on outside the `test` env.

    Called at startup by the gateway, the executor and every operator CLI.
    """
    if settings.test_hooks and settings.env != "test":
        raise ConfigurationError(TEST_HOOKS_OUTSIDE_TEST_MESSAGE)


DEBUG_OUTSIDE_DEV_MESSAGE = (
    "AGENTGUARD_DEBUG=true is only allowed with AGENTGUARD_ENV=dev or AGENTGUARD_ENV=test"
)
_DEBUG_ENVS = frozenset({"dev", "test"})


def refuse_debug_outside_dev_or_test(settings: Settings) -> None:
    """ConfigurationError (fixed message) if debug is on and the env is not an explicitly
    set `dev` or `test`: `prod`, or AGENTGUARD_ENV left unset (its default `dev` does not
    count, so a deployment that forgets the env cannot run in debug).

    Called at startup by the gateway and the executor (TASK-018, audit finding M02).
    """
    explicit = "env" in settings.model_fields_set
    if settings.debug and not (explicit and settings.env in _DEBUG_ENVS):
        raise ConfigurationError(DEBUG_OUTSIDE_DEV_MESSAGE)


SESSION_DURATIONS_MESSAGE: Final = (
    "with AGENTGUARD_ENV=prod, AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS must be "
    f"{DEFAULT_SESSION_IDLE_SECONDS} and AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS "
    f"{DEFAULT_SESSION_ABSOLUTE_SECONDS} (the defaults)"
)


def refuse_changed_session_durations(settings: Settings) -> None:
    """ConfigurationError (fixed message) if AGENTGUARD_ENV=prod and a session duration is
    not the default. Called at startup by the console and the gateway (TASK-042)."""
    if settings.env == "prod" and (
        settings.console_session_idle_seconds != DEFAULT_SESSION_IDLE_SECONDS
        or settings.console_session_absolute_seconds != DEFAULT_SESSION_ABSOLUTE_SECONDS
    ):
        raise ConfigurationError(SESSION_DURATIONS_MESSAGE)


# --- development secrets outside dev/test (TASK-020, external audit M08) -----------------

# The single list of the development values shipped in compose.yaml (its `${VAR:-…}`
# defaults of POSTGRES_PASSWORD, the three login passwords and the two service tokens).
# tests/unit/test_development_secrets.py parses compose.yaml and keeps both equal.
KNOWN_DEVELOPMENT_SECRETS: Final = frozenset(
    {
        "not-a-real-password",
        "dev-only-not-a-secret-gateway-db",
        "dev-only-not-a-secret-executor-db",
        "dev-only-not-a-secret-console-db",
        "dev-only-not-a-secret-executor-token-0123456789",
        "dev-only-not-a-secret-console-token-0123456",
    }
)
# Every development value is marked with this prefix (the convention of compose.yaml).
DEVELOPMENT_SECRET_PREFIX: Final = "dev-only-"  # noqa: S105 - a marker, not a secret
# bootstrap-logins' own minimum for the login passwords (`agentguard.cli.db`).
MIN_DB_PASSWORD_LENGTH: Final = 16

# What each process checks: the gateway and the executor their token and their own database
# URL's password, the console and the gateway the console token (TASK-039), the console its
# own database URL's password (TASK-041), bootstrap-logins the three login passwords it
# sets, and everything that connects as the migration owner (alembic, bootstrap-logins, the
# seed, every operator CLI) the owner URL's password (TASK-021, TASK-020 review leftover).
SERVICE_SECRETS: Final = ("AGENTGUARD_EXECUTOR_TOKEN", "AGENTGUARD_DATABASE_URL")
LOGIN_SECRETS: Final = (
    "AGENTGUARD_GATEWAY_DB_PASSWORD",
    "AGENTGUARD_EXECUTOR_DB_PASSWORD",
    "AGENTGUARD_CONSOLE_DB_PASSWORD",
)
ADMIN_SECRETS: Final = ("AGENTGUARD_ADMIN_DATABASE_URL",)
CONSOLE_SECRETS: Final = ("AGENTGUARD_CONSOLE_TOKEN",)
CONSOLE_DATABASE_SECRETS: Final = ("AGENTGUARD_CONSOLE_DATABASE_URL",)

_SECRET_MINIMUMS: Final = {
    "AGENTGUARD_EXECUTOR_TOKEN": MIN_EXECUTOR_TOKEN_LENGTH,
    "AGENTGUARD_CONSOLE_TOKEN": CONSOLE_TOKEN_LENGTH,
    "AGENTGUARD_DATABASE_URL": MIN_DB_PASSWORD_LENGTH,
    "AGENTGUARD_ADMIN_DATABASE_URL": MIN_DB_PASSWORD_LENGTH,
    "AGENTGUARD_GATEWAY_DB_PASSWORD": MIN_DB_PASSWORD_LENGTH,
    "AGENTGUARD_EXECUTOR_DB_PASSWORD": MIN_DB_PASSWORD_LENGTH,
    "AGENTGUARD_CONSOLE_DB_PASSWORD": MIN_DB_PASSWORD_LENGTH,
    "AGENTGUARD_CONSOLE_DATABASE_URL": MIN_DB_PASSWORD_LENGTH,
}
# Settings whose value is a database URL: the password inside it is what is checked.
_URL_SECRETS: Final = frozenset(
    {
        "AGENTGUARD_DATABASE_URL",
        "AGENTGUARD_ADMIN_DATABASE_URL",
        "AGENTGUARD_CONSOLE_DATABASE_URL",
    }
)


def development_secret_message(name: str) -> str:
    """The fixed refusal for one setting: its name, the rule, never its value."""
    subject = f"the password in {name}" if name in _URL_SECRETS else name
    return (
        f"{subject} is a development value: AGENTGUARD_ENV=prod needs a generated secret "
        f"(not a compose.yaml default, not {DEVELOPMENT_SECRET_PREFIX}*, at least "
        f"{_SECRET_MINIMUMS[name]} characters; scripts/gen-demo-secrets)"
    )


def is_development_secret(value: str, minimum: int) -> bool:
    """True if `value` is a known development value, marked `dev-only-`, or too short.

    A rule against shipped and marked values, not an entropy test: generate secrets with
    scripts/gen-demo-secrets."""
    return (
        value in KNOWN_DEVELOPMENT_SECRETS
        or value.startswith(DEVELOPMENT_SECRET_PREFIX)
        or len(value) < minimum
    )


def _secret_value(settings: Settings, name: str) -> str | None:
    """The value to check for `name`; None when it is not set (a missing token or login
    password is refused by its own check). A database URL without a password counts as
    the empty password."""
    if name in _URL_SECRETS:
        console_url = settings.console_database_url
        url = {
            "AGENTGUARD_DATABASE_URL": settings.database_url,
            "AGENTGUARD_ADMIN_DATABASE_URL": settings.admin_database_url,
            "AGENTGUARD_CONSOLE_DATABASE_URL": (
                None if console_url is None else console_url.get_secret_value()
            ),
        }[name]
        if url is None:
            return None
        try:
            password = make_url(url).password
        except ArgumentError:
            return ""  # unparsable: refused as an empty password, never echoed
        return "" if password is None else str(password)
    secret = {
        "AGENTGUARD_EXECUTOR_TOKEN": settings.executor_token,
        "AGENTGUARD_CONSOLE_TOKEN": settings.console_token,
        "AGENTGUARD_GATEWAY_DB_PASSWORD": settings.gateway_db_password,
        "AGENTGUARD_EXECUTOR_DB_PASSWORD": settings.executor_db_password,
        "AGENTGUARD_CONSOLE_DB_PASSWORD": settings.console_db_password,
    }[name]
    return None if secret is None else secret.get_secret_value()


def refuse_development_secrets(settings: Settings, names: Iterable[str]) -> None:
    """ConfigurationError (fixed message, never the value) if AGENTGUARD_ENV=prod and one
    of `names` (SERVICE_SECRETS, LOGIN_SECRETS, ADMIN_SECRETS, CONSOLE_SECRETS,
    CONSOLE_DATABASE_SECRETS) holds a development value.
    `dev` and `test` accept anything: their fake values are the point of those
    environments.

    Called at startup by the gateway, the executor (SERVICE_SECRETS), bootstrap-logins
    (LOGIN_SECRETS) (TASK-020, external audit M08), and by alembic, the seed and every
    operator CLI (ADMIN_SECRETS, through `agentguard.cli.startup.refuse_unsafe_startup`;
    TASK-021)."""
    if settings.env != "prod":
        return
    for name in names:
        value = _secret_value(settings, name)
        if value is not None and is_development_secret(value, _SECRET_MINIMUMS[name]):
            raise ConfigurationError(development_secret_message(name))


def require_executor_token(settings: Settings) -> SecretStr:
    """The executor service token, or ConfigurationError if absent or too short."""
    token = settings.executor_token
    if token is None or len(token.get_secret_value()) < MIN_EXECUTOR_TOKEN_LENGTH:
        raise ConfigurationError(
            f"AGENTGUARD_EXECUTOR_TOKEN must be set to at least "
            f"{MIN_EXECUTOR_TOKEN_LENGTH} characters"
        )
    return token


CONSOLE_TOKEN_MESSAGE: Final = (
    "AGENTGUARD_CONSOLE_TOKEN must have the form of secrets.token_urlsafe(32): exactly "
    f"{CONSOLE_TOKEN_LENGTH} characters of [A-Za-z0-9_-]"
)


def optional_console_token(settings: Settings) -> SecretStr | None:
    """The console service token, None if it is not set, or ConfigurationError if it is
    set to anything but the generated form (an empty value included)."""
    token = settings.console_token
    if token is not None and _CONSOLE_TOKEN.fullmatch(token.get_secret_value()) is None:
        raise ConfigurationError(CONSOLE_TOKEN_MESSAGE)
    return token


def require_console_token(settings: Settings) -> SecretStr:
    """The console service token, or ConfigurationError if absent or malformed."""
    token = optional_console_token(settings)
    if token is None:
        raise ConfigurationError(CONSOLE_TOKEN_MESSAGE)
    return token


# The console's login (`agentguard.cli.db bootstrap-logins`, role `agentguard_console`).
CONSOLE_DATABASE_LOGIN: Final = "console_app"
CONSOLE_DATABASE_URL_MESSAGE: Final = (
    "AGENTGUARD_CONSOLE_DATABASE_URL must be a postgresql+psycopg:// URL of the login "
    f"{CONSOLE_DATABASE_LOGIN}"
)


def require_console_database_url(settings: Settings) -> SecretStr:
    """The console's own database URL, or ConfigurationError if it is absent or names any
    other login: the console never connects as the owner or as another service."""
    url = settings.console_database_url
    try:
        parsed = None if url is None else make_url(url.get_secret_value())
    except ArgumentError:
        parsed = None
    if (
        url is None
        or parsed is None
        or parsed.drivername != "postgresql+psycopg"
        or parsed.username != CONSOLE_DATABASE_LOGIN
        or parsed.query  # libpq takes `?user=…` and `?host=…` from there
    ):
        raise ConfigurationError(CONSOLE_DATABASE_URL_MESSAGE)
    return url
