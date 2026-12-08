"""Integration: api_credentials schema constraints and migration round trip (0004).

Credential values are generated at test time; nothing secret is stored in the repo.
Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import uuid

import pytest
from sqlalchemy import Connection, create_engine, text
from sqlalchemy.exc import DBAPIError

from agentguard.auth.keys import generate_key, hash_key
from agentguard.seed import seed_id
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    FOREIGN_KEY_VIOLATION,
    GATEWAY,
    UNIQUE_VIOLATION,
    downgrade,
    expect_sqlstate,
    migrate,
)

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
ACME_AGENT = seed_id("acme/agent/support-bot")
ACME_REVIEWER = seed_id("acme/reviewer/reviewer-alice")
GLOBEX_AGENT = seed_id("globex/agent/support-bot")

_INSERT = (
    "INSERT INTO api_credentials "
    "(tenant_id, principal_type, agent_id, reviewer_id, key_prefix, key_hash) "
    "VALUES (:tenant_id, :principal_type, :agent_id, :reviewer_id, :key_prefix, :key_hash)"
)


def _params(**overrides: object) -> dict[str, object]:
    key = generate_key()
    params: dict[str, object] = {
        "tenant_id": ACME,
        "principal_type": "agent",
        "agent_id": ACME_AGENT,
        "reviewer_id": None,
        "key_prefix": key.prefix,
        "key_hash": hash_key(key),
    }
    params.update(overrides)
    return params


def _expect_check(db: Connection, params: dict[str, object], constraints: set[str]) -> None:
    # Several CHECKs may fail at once; PostgreSQL reports one of them.
    with pytest.raises(DBAPIError) as excinfo:
        db.execute(text(_INSERT), params)
    orig = excinfo.value.orig
    assert getattr(orig, "sqlstate", None) == CHECK_VIOLATION, orig
    assert getattr(getattr(orig, "diag", None), "constraint_name", None) in constraints, orig


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({}, id="agent"),
        pytest.param(
            {"principal_type": "reviewer", "agent_id": None, "reviewer_id": ACME_REVIEWER},
            id="reviewer",
        ),
    ],
)
def test_valid_credentials_are_accepted(db: Connection, overrides: dict[str, object]) -> None:
    result = db.execute(text(_INSERT), _params(**overrides))
    assert result.rowcount == 1


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"reviewer_id": ACME_REVIEWER}, id="agent-with-both-ids"),
        pytest.param({"agent_id": None}, id="agent-without-agent_id"),
        pytest.param(
            {"agent_id": None, "reviewer_id": ACME_REVIEWER}, id="agent-with-reviewer_id-only"
        ),
        pytest.param({"principal_type": "reviewer"}, id="reviewer-with-agent_id-only"),
    ],
)
def test_principal_must_match_principal_type(db: Connection, overrides: dict[str, object]) -> None:
    _expect_check(db, _params(**overrides), {"ck_api_credentials_one_principal"})


def test_unknown_principal_type_is_rejected(db: Connection) -> None:
    _expect_check(
        db,
        _params(principal_type="operator"),
        {"ck_api_credentials_principal_type", "ck_api_credentials_one_principal"},
    )


def test_principal_of_another_tenant_is_rejected(db: Connection) -> None:
    expect_sqlstate(
        db,
        _INSERT,
        _params(agent_id=GLOBEX_AGENT),
        FOREIGN_KEY_VIOLATION,
        "fk_api_credentials_agent",
    )


def test_reviewer_id_must_reference_a_reviewer(db: Connection) -> None:
    expect_sqlstate(
        db,
        _INSERT,
        _params(principal_type="reviewer", agent_id=None, reviewer_id=ACME_AGENT),
        FOREIGN_KEY_VIOLATION,
        "fk_api_credentials_reviewer",
    )


@pytest.mark.parametrize(
    "key_hash",
    [
        pytest.param("A" * 64, id="uppercase"),
        pytest.param("g" * 64, id="not-hex"),
        pytest.param("a" * 63, id="too-short"),
    ],
)
def test_key_hash_must_be_lowercase_hex(db: Connection, key_hash: str) -> None:
    expect_sqlstate(
        db, _INSERT, _params(key_hash=key_hash), CHECK_VIOLATION, "ck_api_credentials_key_hash_hex"
    )


@pytest.mark.parametrize("prefix", ["short", "ABCDEFGHIJKL", "abc_def_ghij", "abcdefghijklm"])
def test_key_prefix_format_is_enforced(db: Connection, prefix: str) -> None:
    expect_sqlstate(
        db,
        _INSERT,
        _params(key_prefix=prefix),
        CHECK_VIOLATION,
        "ck_api_credentials_key_prefix_format",
    )


def test_key_prefix_is_unique(db: Connection) -> None:
    first = _params()
    db.execute(text(_INSERT), first)
    expect_sqlstate(
        db,
        _INSERT,
        _params(key_prefix=first["key_prefix"]),
        UNIQUE_VIOLATION,
        "uq_api_credentials_key_prefix",
    )


def test_downgrade_to_0003_drops_table_and_keeps_core_grants(fresh_database_url: str) -> None:
    engine = create_engine(fresh_database_url)
    exists_sql = text("SELECT to_regclass('public.api_credentials') IS NOT NULL")
    gateway_reads_orders = text(
        "SELECT has_table_privilege(:role, 'public.orders', 'SELECT')"
    ).bindparams(role=GATEWAY)
    try:
        migrate(fresh_database_url)
        downgrade(fresh_database_url, "0003_app_roles")
        with engine.connect() as connection:
            assert connection.execute(exists_sql).scalar_one() is False
            assert connection.execute(gateway_reads_orders).scalar_one() is True

        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert connection.execute(exists_sql).scalar_one() is True
            privilege = connection.execute(
                text("SELECT has_table_privilege(:role, 'public.api_credentials', 'SELECT')"),
                {"role": GATEWAY},
            ).scalar_one()
            assert privilege is True
    finally:
        engine.dispose()


def test_credential_ids_are_generated(db: Connection) -> None:
    new_id = db.execute(text(_INSERT + " RETURNING id"), _params()).scalar_one()
    assert isinstance(new_id, uuid.UUID)
