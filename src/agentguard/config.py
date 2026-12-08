"""Application settings, read from environment variables prefixed with AGENTGUARD_.

Each running service connects with its own login (`AGENTGUARD_DATABASE_URL`: the
gateway as `gateway_app`, the executor as `executor_app`). Migrations, the seed and the
operator CLIs connect with `AGENTGUARD_ADMIN_DATABASE_URL` (the migration owner).

Secrets have no defaults here: the executor token and the login passwords must come
from the environment. They are `SecretStr`, so they never appear in a repr or a log.
"""

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

# Local-development placeholder only (nothing listens there in the sandbox); real
# deployments set both URLs.
_PLACEHOLDER_URL = "postgresql+psycopg://agentguard:not-a-real-password@localhost:5432/agentguard"

MIN_EXECUTOR_TOKEN_LENGTH = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTGUARD_", extra="ignore")

    database_url: str = _PLACEHOLDER_URL
    admin_database_url: str = _PLACEHOLDER_URL
    db_connect_timeout_seconds: int = 2
    debug: bool = False

    # Gateway -> executor. The executor publishes no port; this is the Compose DNS name.
    executor_url: str = "http://executor:8001"
    executor_timeout_seconds: float = 5.0
    # Shared service token (gateway sends it, executor checks it). Required by both.
    executor_token: SecretStr | None = None

    # Read only by `python -m agentguard.cli.db bootstrap-logins`.
    gateway_db_password: SecretStr | None = None
    executor_db_password: SecretStr | None = None


class ConfigurationError(RuntimeError):
    """A required setting is missing or invalid. The message never contains its value."""


def require_executor_token(settings: Settings) -> SecretStr:
    """The executor service token, or ConfigurationError if absent or too short."""
    token = settings.executor_token
    if token is None or len(token.get_secret_value()) < MIN_EXECUTOR_TOKEN_LENGTH:
        raise ConfigurationError(
            f"AGENTGUARD_EXECUTOR_TOKEN must be set to at least "
            f"{MIN_EXECUTOR_TOKEN_LENGTH} characters"
        )
    return token
