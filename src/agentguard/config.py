"""Application settings, read from environment variables prefixed with AGENTGUARD_.

Each running service connects with its own login (`AGENTGUARD_DATABASE_URL`: the
gateway as `gateway_app`, the executor as `executor_app`). Migrations, the seed and the
operator CLIs connect with `AGENTGUARD_ADMIN_DATABASE_URL` (the migration owner).

Secrets have no defaults here: the executor token and the login passwords must come
from the environment. They are `SecretStr`, so they never appear in a repr or a log.
"""

from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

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

# Local-development placeholder only (nothing listens there in the sandbox); real
# deployments set both URLs.
_PLACEHOLDER_URL = "postgresql+psycopg://agentguard:not-a-real-password@localhost:5432/agentguard"

MIN_EXECUTOR_TOKEN_LENGTH = 32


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


def require_executor_token(settings: Settings) -> SecretStr:
    """The executor service token, or ConfigurationError if absent or too short."""
    token = settings.executor_token
    if token is None or len(token.get_secret_value()) < MIN_EXECUTOR_TOKEN_LENGTH:
        raise ConfigurationError(
            f"AGENTGUARD_EXECUTOR_TOKEN must be set to at least "
            f"{MIN_EXECUTOR_TOKEN_LENGTH} characters"
        )
    return token
