"""TASK-022 (second external review R06, decision C4 refined item 5): the order of
reservations is `action_requests.reservation_seq`, a monotonic number a database
sequence assigns at the T1 insert while T1 holds the order lock (migration
`0014_reservation_seq`). It replaces `(created_at, id)`: two requests with the same
`created_at` are ordered by their sequence numbers, never by their UUIDs, and a clock
step backwards changes nothing.

DB-free: the cumulative queries' text and the migration's statements. The behaviour
(backfill order, equal timestamps, immutability, grants, round trip) is covered by the
owner-run tests/integration/test_reservation_seq.py.
"""

import functools
import importlib.util
import re
from pathlib import Path
from types import ModuleType

from agentguard.persistence import cumulative

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"


@functools.cache
def _migration() -> ModuleType:
    """Migration 0014, loaded on first use (never at import)."""
    path = _VERSIONS / "0014_reservation_seq.py"
    spec = importlib.util.spec_from_file_location("migration_0014", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sql(statement: object) -> str:
    return " ".join(str(statement).split())


# --- the cumulative queries -------------------------------------------------------------------


def test_t4_orders_and_filters_by_the_reservation_sequence_only() -> None:
    sql = _sql(cumulative.T4_CUMULATIVE_BEFORE)
    assert "created_at" not in sql
    # Earlier in-flight reservations count; refunds of later reservations are taken out.
    assert "r.reservation_seq < x.reservation_seq" in sql
    assert "later.reservation_seq > x.reservation_seq" in sql
    # No tie-breaker by id: the sequence is unique, so there are no ties.
    assert re.search(r"\b[xr]\.id\b", sql) is None


def test_t1_never_orders_by_time() -> None:
    # T1 runs before its own insert, under the order lock: every reservation that exists
    # on the order has a lower sequence number than the one the insert will draw, so the
    # whole set is the prefix (see the persistence.cumulative docstring).
    sql = _sql(cumulative.T1_CUMULATIVE_BEFORE)
    assert "created_at" not in sql


def test_equal_timestamps_do_not_matter_to_the_sql_shape() -> None:
    # The old ordering compared row values `(created_at, id)`; none is left in either query.
    for statement in (cumulative.T1_CUMULATIVE_BEFORE, cumulative.T4_CUMULATIVE_BEFORE):
        assert re.search(r"\(\s*\w*\.?created_at\s*,", _sql(statement)) is None


# --- migration 0014 -----------------------------------------------------------------------------

SEQUENCE = "action_requests_reservation_seq"
UPGRADE = (
    f"CREATE SEQUENCE {SEQUENCE} AS bigint START WITH 1 INCREMENT BY 1 MINVALUE 1 "
    "NO MAXVALUE NO CYCLE CACHE 1",
    "ALTER TABLE action_requests ADD COLUMN reservation_seq bigint",
    "ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard",
    "UPDATE action_requests r SET reservation_seq = o.seq FROM "
    "(SELECT id, row_number() OVER (ORDER BY created_at, id) AS seq FROM action_requests) o "
    "WHERE r.id = o.id",
    "ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard",
    "SELECT setval('action_requests_reservation_seq', "
    "COALESCE((SELECT max(reservation_seq) FROM action_requests), 0) + 1, false)",
    "ALTER TABLE action_requests ALTER COLUMN reservation_seq SET NOT NULL",
    f"ALTER TABLE action_requests ALTER COLUMN reservation_seq SET DEFAULT nextval('{SEQUENCE}')",
    f"ALTER SEQUENCE {SEQUENCE} OWNED BY action_requests.reservation_seq",
    "ALTER TABLE action_requests ADD CONSTRAINT uq_action_requests_reservation_seq "
    "UNIQUE (reservation_seq)",
    "CREATE INDEX ix_action_requests_reservation "
    "ON action_requests (tenant_id, resource_id, tool_id, reservation_seq)",
    f"REVOKE ALL ON SEQUENCE {SEQUENCE} FROM PUBLIC",
    f"GRANT USAGE ON SEQUENCE {SEQUENCE} TO agentguard_gateway",
)
DOWNGRADE = (
    "DROP INDEX ix_action_requests_reservation",
    "ALTER TABLE action_requests DROP CONSTRAINT uq_action_requests_reservation_seq",
    "ALTER TABLE action_requests DROP COLUMN reservation_seq",
    f"DROP SEQUENCE IF EXISTS {SEQUENCE}",
)


def test_revision_chain() -> None:
    assert (_migration().revision, _migration().down_revision) == (
        "0014_reservation_seq",
        "0013_operator_roles",
    )
    assert len(_migration().revision) <= 32


def test_the_upgrade_is_exactly_as_specified() -> None:
    assert _migration().UPGRADE == UPGRADE


def test_the_downgrade_drops_everything_again() -> None:
    assert _migration().DOWNGRADE == DOWNGRADE


def test_the_sequence_never_caches_or_cycles() -> None:
    # CACHE 1: a later nextval() is always greater, whichever session calls it (a cache
    # per session would hand out numbers out of call order).
    create = _migration().UPGRADE[0]
    assert "CACHE 1" in create and "NO CYCLE" in create


def test_the_backfill_follows_the_old_order_with_the_guard_bypassed_only_around_it() -> None:
    statements = _migration().UPGRADE
    disable = statements.index(
        "ALTER TABLE action_requests DISABLE TRIGGER trg_action_requests_guard"
    )
    enable = statements.index(
        "ALTER TABLE action_requests ENABLE TRIGGER trg_action_requests_guard"
    )
    assert enable == disable + 2
    assert "ORDER BY created_at, id" in statements[disable + 1]


def test_only_the_gateway_gets_the_sequence_and_nothing_else_is_granted() -> None:
    grants = [s for s in _migration().UPGRADE if s.startswith("GRANT")]
    assert grants == [f"GRANT USAGE ON SEQUENCE {SEQUENCE} TO agentguard_gateway"]
