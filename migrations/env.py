"""Alembic environment. URL precedence: explicit sqlalchemy.url option, then the admin URL.

Migrations run as the migration owner (AGENTGUARD_ADMIN_DATABASE_URL), never as a
service login. When the URL comes from the settings, the operator CLIs' startup checks
run first (`agentguard.cli.startup.refuse_unsafe_startup`): with AGENTGUARD_ENV=prod a
development owner password exits 2 with a fixed line before any engine is built
(TASK-021). An explicit sqlalchemy.url is the test harness's own database.
"""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from agentguard.cli.startup import refuse_unsafe_startup
from agentguard.config import Settings

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

# No ORM models yet; autogenerate gets real metadata once domain tables exist.
target_metadata = None


def _database_url() -> str:
    explicit = config.get_main_option("sqlalchemy.url")
    if explicit:
        return explicit
    settings = Settings()
    refuse_unsafe_startup(settings)
    return settings.admin_database_url


def run_migrations_offline() -> None:
    context.configure(
        url=_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_database_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
