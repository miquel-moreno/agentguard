"""Integration: policy version lifecycle trigger (0011, TASK-015, audit finding M06).

`trg_policy_versions_immutable` binds every role, the table owner included (like 0008):

- once a version is `published` or `revoked`, its identity and content (`id`,
  `tenant_id`, `version`, `document`, `sha256`, `published_at`) never change, and it
  is never deleted;
- the status only moves forward: draft -> draft | published, published -> published |
  revoked, revoked -> revoked (identical row only); `revoked_at` is set only by
  published -> revoked. Anything else (in particular revoked -> published) raises
  SQLSTATE 23514 with the constraint name `policy_versions_immutable`.

Rolled-back cases run on the seeded `acme` version as the superuser (the migration
owner) or with `SET LOCAL ROLE agentguard_policy_admin`, the only application role with
UPDATE on the table (columns `status`, `revoked_at`); the gateway and the executor have
none (42501, tests/integration/test_roles.py). The real revocation is committed on an
isolated tenant. Owner-run only.
"""

import uuid

import pytest
from sqlalchemy import Connection, Engine, create_engine, text

from agentguard.domain.revocation import PolicyResult, RevocationReason
from agentguard.persistence.revocation import revoke_policy
from agentguard.seed import seed_id
from tests.integration.dbutil import (
    CHECK_VIOLATION,
    EXECUTOR,
    INSUFFICIENT_PRIVILEGE,
    POLICY_ADMIN,
    downgrade,
    expect_sqlstate,
    migrate,
    set_local_role,
)
from tests.integration.services import make_tenant

pytestmark = pytest.mark.integration

CONSTRAINT = "policy_versions_immutable"
ACME = seed_id("acme/tenant")
ACME_POLICY = seed_id("acme/policy/1")
DRAFT = uuid.UUID("00000000-0000-4000-8000-0000000d4af7")
OWNER = "owner"

_REVOKE = (
    "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
    "WHERE id = :target AND status = 'published'"
)
# A draft that carries `published_at`, so that only the trigger can reject its moves.
_INSERT_DRAFT = (
    "INSERT INTO policy_versions (id, tenant_id, version, status, document, sha256, "
    "published_at) SELECT :draft, tenant_id, 2, 'draft', document, sha256, clock_timestamp() "
    "FROM policy_versions WHERE id = :policy"
)


def _setup(db: Connection, start: str) -> uuid.UUID:
    """Bring the target version into `start` (as the owner); return its id."""
    if start == "revoked":
        assert db.execute(text(_REVOKE), {"target": ACME_POLICY}).rowcount == 1
        return ACME_POLICY
    if start == "draft":
        db.execute(text(_INSERT_DRAFT), {"draft": DRAFT, "policy": ACME_POLICY})
        return DRAFT
    assert start == "published"
    return ACME_POLICY


def _as(db: Connection, role: str) -> None:
    if role != OWNER:
        set_local_role(db, role)


# (role, starting status, statement) that must fail with 23514 policy_versions_immutable.
_REJECTED = [
    # content of a published version, alone or with a consistent hash
    (OWNER, "published", "UPDATE policy_versions SET document = CAST('{}' AS jsonb)"),
    (OWNER, "published", "UPDATE policy_versions SET sha256 = repeat('0', 64)"),
    (
        OWNER,
        "published",
        "UPDATE policy_versions SET document = jsonb_set(document, '{rules,0,id}', '\"x\"'), "
        "sha256 = repeat('b', 64)",
    ),
    # identity of a published version
    (OWNER, "published", "UPDATE policy_versions SET tenant_id = gen_random_uuid()"),
    (OWNER, "published", "UPDATE policy_versions SET version = 7"),
    (OWNER, "published", "UPDATE policy_versions SET id = gen_random_uuid()"),
    (OWNER, "published", "UPDATE policy_versions SET published_at = clock_timestamp()"),
    # status going backwards, or revoked_at without the revocation
    (OWNER, "published", "UPDATE policy_versions SET status = 'draft'"),
    (OWNER, "published", "UPDATE policy_versions SET revoked_at = clock_timestamp()"),
    (POLICY_ADMIN, "published", "UPDATE policy_versions SET status = 'draft'"),
    # nothing leaves revoked
    (OWNER, "revoked", "UPDATE policy_versions SET status = 'published'"),
    (OWNER, "revoked", "UPDATE policy_versions SET status = 'published', revoked_at = NULL"),
    (OWNER, "revoked", "UPDATE policy_versions SET status = 'draft', revoked_at = NULL"),
    (OWNER, "revoked", "UPDATE policy_versions SET revoked_at = clock_timestamp()"),
    (OWNER, "revoked", "UPDATE policy_versions SET document = CAST('{}' AS jsonb)"),
    (OWNER, "revoked", "UPDATE policy_versions SET sha256 = repeat('0', 64)"),
    (POLICY_ADMIN, "revoked", "UPDATE policy_versions SET status = 'published'"),
    (
        POLICY_ADMIN,
        "revoked",
        "UPDATE policy_versions SET status = 'published', revoked_at = NULL",
    ),
    (POLICY_ADMIN, "revoked", "UPDATE policy_versions SET revoked_at = clock_timestamp()"),
    # a draft is never revoked without being published first
    (
        OWNER,
        "draft",
        "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp()",
    ),
    (
        POLICY_ADMIN,
        "draft",
        "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp()",
    ),
    # a published or revoked version is never deleted
    (OWNER, "published", "DELETE FROM policy_versions"),
    (OWNER, "revoked", "DELETE FROM policy_versions"),
]


@pytest.mark.parametrize(
    ("role", "start", "sql"),
    _REJECTED,
    ids=[f"{role}-{start}-{i}" for i, (role, start, _) in enumerate(_REJECTED)],
)
def test_the_trigger_rejects_changes_outside_the_lifecycle(
    db: Connection, role: str, start: str, sql: str
) -> None:
    target = _setup(db, start)
    _as(db, role)
    expect_sqlstate(
        db, f"{sql} WHERE id = :target", {"target": target}, CHECK_VIOLATION, CONSTRAINT
    )


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE policy_versions SET document = CAST('{}' AS jsonb)",
        "UPDATE policy_versions SET sha256 = repeat('0', 64)",
    ],
    ids=["document", "sha256"],
)
def test_policy_admin_cannot_even_reach_the_content_columns(db: Connection, sql: str) -> None:
    # Its UPDATE covers `status` and `revoked_at` only: privileges fail first (42501).
    set_local_role(db, POLICY_ADMIN)
    expect_sqlstate(
        db, f"{sql} WHERE id = :target", {"target": ACME_POLICY}, INSUFFICIENT_PRIVILEGE
    )


# --- still allowed -------------------------------------------------------------------------


@pytest.mark.parametrize("role", [OWNER, POLICY_ADMIN])
def test_published_to_revoked_is_allowed(db: Connection, role: str) -> None:
    _as(db, role)
    assert db.execute(text(_REVOKE), {"target": ACME_POLICY}).rowcount == 1


def test_a_draft_is_editable_and_publishable_after_the_previous_version_is_revoked(
    db: Connection,
) -> None:
    _setup(db, "draft")
    edited = db.execute(
        text(
            "UPDATE policy_versions SET document = CAST('{}' AS jsonb), "
            "sha256 = repeat('c', 64) WHERE id = :draft"
        ),
        {"draft": DRAFT},
    )
    assert edited.rowcount == 1  # drafts are not yet protected content
    assert db.execute(text(_REVOKE), {"target": ACME_POLICY}).rowcount == 1
    published = db.execute(
        text(
            "UPDATE policy_versions SET status = 'published', published_at = clock_timestamp() "
            "WHERE id = :draft AND status = 'draft'"
        ),
        {"draft": DRAFT},
    )
    assert published.rowcount == 1
    deleted = db.execute(
        text("DELETE FROM policy_versions WHERE status = 'draft' AND tenant_id = :t"), {"t": ACME}
    )
    assert deleted.rowcount == 0  # the only draft is now published


def test_a_draft_may_be_deleted(db: Connection) -> None:
    _setup(db, "draft")
    deleted = db.execute(text("DELETE FROM policy_versions WHERE id = :d"), {"d": DRAFT})
    assert deleted.rowcount == 1


def test_an_identical_update_of_a_published_or_revoked_version_is_allowed(
    db: Connection,
) -> None:
    same = "UPDATE policy_versions SET status = status WHERE id = :target"
    assert db.execute(text(same), {"target": ACME_POLICY}).rowcount == 1
    _setup(db, "revoked")
    assert db.execute(text(same), {"target": ACME_POLICY}).rowcount == 1


def test_inserting_a_published_version_is_the_seed_publish_path(db: Connection) -> None:
    assert db.execute(text(_REVOKE), {"target": ACME_POLICY}).rowcount == 1
    inserted = db.execute(
        text(
            "INSERT INTO policy_versions (tenant_id, version, status, document, sha256, "
            "published_at) SELECT tenant_id, 2, 'published', document, sha256, "
            "clock_timestamp() FROM policy_versions WHERE id = :p"
        ),
        {"p": ACME_POLICY},
    )
    assert inserted.rowcount == 1


def test_the_real_revocation_works_and_its_version_can_never_be_republished(
    module_engine: Engine, first_seed_counts: dict[str, int]
) -> None:
    tenant = make_tenant(module_engine)
    result = revoke_policy(
        module_engine,
        tenant_slug=tenant.slug,
        policy_version_id=tenant.policy_id,
        reason=RevocationReason.SECURITY_INCIDENT,
        operator="ops.alice",
        dry_run=False,
    )
    assert result is not None and result.policy is PolicyResult.REVOKED

    with module_engine.connect() as connection, connection.begin():
        expect_sqlstate(
            connection,
            "UPDATE policy_versions SET status = 'published', revoked_at = NULL WHERE id = :p",
            {"p": tenant.policy_id},
            CHECK_VIOLATION,
            CONSTRAINT,
        )
    with module_engine.connect() as connection:
        row = connection.execute(
            text("SELECT status, revoked_at FROM policy_versions WHERE id = :p"),
            {"p": tenant.policy_id},
        ).one()
    assert row.status == "revoked" and row.revoked_at is not None


# --- migration 0011 round trip -------------------------------------------------------------


def _executor_reads_scopes(connection: Connection) -> bool:
    readable: bool = connection.execute(
        text("SELECT has_table_privilege(:role, 'agent_subject_scopes', 'SELECT')"),
        {"role": EXECUTOR},
    ).scalar_one()
    return readable


def _trigger_exists(connection: Connection) -> bool:
    found = connection.execute(
        text(
            "SELECT count(*) FROM pg_trigger "
            "WHERE tgname = 'trg_policy_versions_immutable' AND NOT tgisinternal"
        )
    ).scalar_one()
    return bool(found)


def test_0011_downgrades_and_upgrades_again(fresh_database_url: str) -> None:
    migrate(fresh_database_url)
    engine = create_engine(fresh_database_url)
    try:
        with engine.connect() as connection:
            assert _trigger_exists(connection) and _executor_reads_scopes(connection)
        downgrade(fresh_database_url, "0010_read_only_tools")
        with engine.connect() as connection:
            assert not _trigger_exists(connection)
            assert not _executor_reads_scopes(connection)
            function = connection.execute(
                text("SELECT count(*) FROM pg_proc WHERE proname = 'policy_versions_immutable'")
            ).scalar_one()
            assert function == 0
        migrate(fresh_database_url)
        with engine.connect() as connection:
            assert _trigger_exists(connection) and _executor_reads_scopes(connection)
    finally:
        engine.dispose()
