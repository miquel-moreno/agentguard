"""Fixtures shared by integration tests (owner-run: need PostgreSQL via docker compose).

Module-scoped fixtures give every test module its own fresh database, migrated to head
and seeded once. Per-test work runs in a transaction that is always rolled back, so
tests in a module cannot affect each other.
"""

from collections.abc import Iterator

import pytest
from sqlalchemy import Connection, Engine, create_engine

from agentguard.seed import apply_seed
from tests.integration.dbutil import fresh_database, migrate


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
