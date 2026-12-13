"""Fixtures shared by integration tests (owner-run: need PostgreSQL via docker compose).

Module-scoped fixtures give every test module its own fresh database, migrated to head
and seeded once. Per-test work runs in a transaction that is always rolled back, so
tests in a module cannot affect each other.

`gateway_engine` / `executor_engine` / `console_engine` connect to the module database as the
real service logins, which `service_logins` (re)creates once per session with
`bootstrap_logins` and the passwords from AGENTGUARD_GATEWAY_DB_PASSWORD /
AGENTGUARD_EXECUTOR_DB_PASSWORD / AGENTGUARD_CONSOLE_DB_PASSWORD.
"""

from collections.abc import Iterator

import pytest
from pydantic import SecretStr
from sqlalchemy import Connection, Engine, create_engine

from agentguard.cli.db import (
    CONSOLE_LOGIN,
    EXECUTOR_LOGIN,
    GATEWAY_LOGIN,
    BootstrapError,
    bootstrap_logins,
    required_passwords,
)
from agentguard.config import Settings
from agentguard.db import build_admin_engine, build_console_engine, build_engine
from agentguard.seed import apply_seed
from tests.integration.dbutil import fresh_database, migrate
from tests.integration.services import login_url


@pytest.fixture
def fresh_database_url() -> Iterator[str]:
    with fresh_database() as url:
        yield url


@pytest.fixture(scope="module")
def module_database_url() -> Iterator[str]:
    with fresh_database() as url:
        migrate(url)
        yield url


@pytest.fixture(scope="module")
def module_engine(module_database_url: str) -> Iterator[Engine]:
    engine = create_engine(module_database_url)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def first_seed_counts(module_engine: Engine) -> dict[str, int]:
    with module_engine.begin() as connection:
        return apply_seed(connection)


@pytest.fixture
def db(module_engine: Engine, first_seed_counts: dict[str, int]) -> Iterator[Connection]:
    """Superuser connection on the seeded module database, rolled back after the test."""
    with module_engine.connect() as connection:
        transaction = connection.begin()
        try:
            yield connection
        finally:
            transaction.rollback()


@pytest.fixture(scope="session")
def service_logins() -> dict[str, SecretStr]:
    """Create or update the three service logins; return login name -> password."""
    settings = Settings()
    try:
        passwords = required_passwords(settings)
    except BootstrapError as error:
        pytest.fail(str(error))
    engine = build_admin_engine(settings)
    try:
        with engine.begin() as connection:
            bootstrap_logins(connection, passwords)
    finally:
        engine.dispose()
    return passwords


def _login_engine(database_url: str, login: str, logins: dict[str, SecretStr]) -> Engine:
    url = login_url(database_url, login, logins[login])
    return build_engine(Settings(database_url=url))


@pytest.fixture(scope="module")
def gateway_engine(
    module_database_url: str,
    first_seed_counts: dict[str, int],
    service_logins: dict[str, SecretStr],
) -> Iterator[Engine]:
    engine = _login_engine(module_database_url, GATEWAY_LOGIN.name, service_logins)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def executor_engine(
    module_database_url: str,
    first_seed_counts: dict[str, int],
    service_logins: dict[str, SecretStr],
) -> Iterator[Engine]:
    engine = _login_engine(module_database_url, EXECUTOR_LOGIN.name, service_logins)
    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture(scope="module")
def console_engine(
    module_database_url: str,
    first_seed_counts: dict[str, int],
    service_logins: dict[str, SecretStr],
) -> Iterator[Engine]:
    """The engine the running console builds (`build_console_engine`), on this database."""
    name = CONSOLE_LOGIN.name
    url = SecretStr(login_url(module_database_url, name, service_logins[name]))
    engine = build_console_engine(Settings(console_database_url=url))
    try:
        yield engine
    finally:
        engine.dispose()
