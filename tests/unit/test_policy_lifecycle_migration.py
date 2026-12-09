"""DB-free checks of migration 0011 (TASK-015): the policy lifecycle trigger's rendered
SQL and transition table, and the executor's one new grant. The trigger's behaviour is
covered by the owner-run tests/integration/test_policy_lifecycle.py."""

import functools
import importlib.util
from pathlib import Path
from types import ModuleType

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"


def _load(name: str) -> ModuleType:
    path = _VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@functools.cache
def _migration() -> ModuleType:
    """Migration 0011, loaded on first use (never at import)."""
    return _load("0011_scope_guard_policy_lifecycle.py")


def test_revision_chain() -> None:
    assert (_migration().revision, _migration().down_revision) == (
        "0011_policy_lifecycle",
        "0010_read_only_tools",
    )


def test_the_transition_table_is_monotonic_towards_revocation() -> None:
    assert dict(_migration().STATUS_TRANSITIONS) == {
        "draft": ("draft", "published"),
        "published": ("published", "revoked"),
        "revoked": ("revoked",),
    }
    assert _migration().FROZEN_STATUSES == ("published", "revoked")
    assert _migration().REVOCATION == ("published", "revoked")


def test_the_function_renders_every_transition_and_the_constraint_name() -> None:
    sql = _migration()._function_sql()
    assert "WHEN 'draft' THEN NEW.status IN ('draft', 'published')" in sql
    assert "WHEN 'published' THEN NEW.status IN ('published', 'revoked')" in sql
    assert "WHEN 'revoked' THEN NEW.status IN ('revoked')" in sql
    assert "ELSE false" in sql  # an unknown status fails closed
    assert sql.count("CONSTRAINT = 'policy_versions_immutable'") == 4
    assert sql.count("ERRCODE = 'check_violation'") == 4
    assert "(to_jsonb(NEW) - 'status' - 'revoked_at')" in sql
    assert "OLD.status IN ('published', 'revoked')" in sql
    assert "SET search_path = pg_catalog, pg_temp" in sql


def test_the_grant_and_its_downgrade_are_exact_inverses() -> None:
    assert _migration().GRANT_SCOPE_READ == (
        "GRANT SELECT ON TABLE agent_subject_scopes TO agentguard_executor"
    )
    assert _migration().REVOKE_SCOPE_READ == (
        "REVOKE SELECT ON TABLE agent_subject_scopes FROM agentguard_executor"
    )
