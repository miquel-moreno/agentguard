"""Application settings, read from environment variables prefixed with AGENTGUARD_."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="AGENTGUARD_", extra="ignore")

    # Local-development placeholder only; real deployments set AGENTGUARD_DATABASE_URL.
    database_url: str = (
        "postgresql+psycopg://agentguard:not-a-real-password@localhost:5432/agentguard"
    )
    db_connect_timeout_seconds: int = 2
    debug: bool = False
