"""Integration: the demo seed is complete and idempotent. Owner-run only."""

import json

import pytest
from sqlalchemy import Connection, Engine, func, select, table, text

from agentguard import seed
from agentguard.domain.canonical import sha256_hex

pytestmark = pytest.mark.integration

EXPECTED_FIRST_RUN = {
    "tenants": 2,
    "customers": 4,
    "agent_principals": 2,
    "reviewer_principals": 4,
    "agent_subject_scopes": 4,
    "tool_definitions": 2,
    "reviewer_tool_permissions": 4,
    "policy_versions": 2,
    "orders": 8,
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
