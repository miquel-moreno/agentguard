"""Integration: the demo seed is complete and idempotent. Owner-run only."""

import json

import pytest
from sqlalchemy import Connection, Engine, func, select, table, text

from agentguard import seed
from agentguard.domain.canonical import sha256_hex

pytestmark = pytest.mark.integration

# TASK-030: customers 4 → 5 and orders 8 → 9 (acme's out-of-scope customer `eli` and
# `order-5`); agent_subject_scopes stays 4.
EXPECTED_FIRST_RUN = {
    "tenants": 2,
    "customers": 5,
    "agent_principals": 2,
    "reviewer_principals": 4,
    "agent_subject_scopes": 4,
    "tool_definitions": 2,
    "reviewer_tool_permissions": 4,
    "policy_versions": 2,
    "orders": 9,
}


def _row_counts(connection: Connection) -> dict[str, int]:
    return {
        name: connection.execute(select(func.count()).select_from(table(name))).scalar_one()
        for name in seed.SEEDED_TABLES
    }


def test_first_run_inserts_the_expected_rows(first_seed_counts: dict[str, int]) -> None:
    assert first_seed_counts == EXPECTED_FIRST_RUN


def test_second_run_inserts_nothing_and_counts_are_identical(
    module_engine: Engine, first_seed_counts: dict[str, int]
) -> None:
    with module_engine.connect() as connection:
        before = _row_counts(connection)

    with module_engine.begin() as connection:
        second = seed.apply_seed(connection)

    with module_engine.connect() as connection:
        after = _row_counts(connection)

    assert second == dict.fromkeys(seed.SEEDED_TABLES, 0)
    assert after == before == EXPECTED_FIRST_RUN


def test_cli_main_reports_zero_new_rows_on_rerun(
    module_database_url: str,
    first_seed_counts: dict[str, int],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("AGENTGUARD_DATABASE_URL", module_database_url)
    # The seed connects with the admin URL (TASK-008); point it at this module's database.
    monkeypatch.setenv("AGENTGUARD_ADMIN_DATABASE_URL", module_database_url)

    assert seed.main() == 0

    assert "seed complete: 0 new rows" in capsys.readouterr().out


def test_stored_policy_hash_matches_document_after_jsonb_round_trip(db: Connection) -> None:
    rows = db.execute(text("SELECT document::text, sha256, status FROM policy_versions")).all()

    assert len(rows) == 2
    for document_text, stored_sha256, status in rows:
        assert status == "published"
        assert stored_sha256 == sha256_hex(json.loads(document_text))
        assert stored_sha256 == sha256_hex(seed.DEMO_POLICY_DOCUMENT)


def test_agents_are_scoped_only_to_customers_of_their_tenant(db: Connection) -> None:
    rows = db.execute(
        text(
            "SELECT t.slug, count(*) FROM agent_subject_scopes s "
            "JOIN customers c ON c.tenant_id = s.tenant_id AND c.id = s.customer_id "
            "JOIN tenants t ON t.id = s.tenant_id GROUP BY t.slug ORDER BY t.slug"
        )
    ).all()
    assert [(r[0], r[1]) for r in rows] == [("acme", 2), ("globex", 2)]


def test_the_out_of_scope_customer_is_seeded_without_a_scope(db: Connection) -> None:
    """TASK-030: acme's third customer exists with one order, and support-bot's scope is
    still exactly ada and ben."""
    acme = seed.seed_id("acme/tenant")
    outside = seed.seed_id("acme/customer/eli")
    agent = seed.seed_id("acme/agent/support-bot")
    assert (
        db.execute(
            text("SELECT name FROM customers WHERE tenant_id = :t AND id = :c"),
            {"t": acme, "c": outside},
        ).scalar_one()
        == "Eli Example"
    )
    orders = db.execute(
        text(
            "SELECT id, total_minor, currency FROM orders WHERE tenant_id = :t AND customer_id = :c"
        ),
        {"t": acme, "c": outside},
    ).all()
    assert [tuple(r) for r in orders] == [(seed.seed_id("acme/order-5"), 12_000, "EUR")]
    scoped = (
        db.execute(
            text(
                "SELECT customer_id FROM agent_subject_scopes "
                "WHERE tenant_id = :t AND agent_id = :a ORDER BY customer_id"
            ),
            {"t": acme, "a": agent},
        )
        .scalars()
        .all()
    )
    assert scoped == sorted([seed.seed_id("acme/customer/ada"), seed.seed_id("acme/customer/ben")])
