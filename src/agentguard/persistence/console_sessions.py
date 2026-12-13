"""The gateway's own read of a console session (ADR-004 §2 "P2", §6; TASK-042).

Runs as `agentguard_gateway`, read only, with the column grants of migration 0015: six
columns of `console.accounts`, eight of `console.sessions`, never the password hash or the
login name. One query gives the session, its account, the reviewer and the tenant, with the
database's own time, and `agentguard.domain.sessions.session_refusal` decides.

The only bound parameter is the token's SHA-256: the token itself is never sent to the
database.
"""

from dataclasses import dataclass
from typing import Protocol

from sqlalchemy import Engine, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.accounts import AccountStatus, SessionKind
from agentguard.domain.sessions import ReviewerStanding, SessionSnapshot


@dataclass(frozen=True, slots=True)
class ConsoleSessionRecord:
    """`principal` is None if the account's reviewer does not exist in its tenant."""

    snapshot: SessionSnapshot
    principal: Principal | None
    tenant_name: str


class ConsoleSessionStore(Protocol):
    def find(self, token_hash: str) -> ConsoleSessionRecord | None:
        """The session with this token hash, or None."""

    def permitted_tools(self, principal: Principal) -> list[str]:
        """The tools the reviewer may decide on, sorted."""


# The joins use the composite (tenant_id, id) key, so the reviewer is always looked up in
# the account's own tenant. `now()` is the database clock, at the read itself: this
# transaction has no other statement.
_SELECT_SESSION = text(
    "SELECT s.kind, s.credential_generation AS generation, "
    "s.revoked_at IS NOT NULL AS revoked, s.idle_expires_at, s.absolute_expires_at, "
    "a.credential_generation AS account_generation, a.status AS account_status, "
    "a.must_change_password, t.id AS tenant_id, t.slug AS tenant_slug, t.name AS tenant_name, "
    "r.id AS reviewer_id, r.name AS reviewer_name, r.status AS reviewer_status, now() AS now "
    "FROM console.sessions s "
    "JOIN console.accounts a ON a.id = s.account_id "
    "JOIN tenants t ON t.id = a.tenant_id "
    "LEFT JOIN reviewer_principals r ON r.tenant_id = a.tenant_id AND r.id = a.reviewer_id "
    "WHERE s.token_hash = :token_hash"
)
# The permission rule of T2 (`agentguard.persistence.approvals`), for every tool at once.
_SELECT_TOOLS = text(
    "SELECT p.tool_id FROM reviewer_tool_permissions p "
    "JOIN reviewer_principals v ON v.tenant_id = p.tenant_id AND v.id = p.reviewer_id "
    "WHERE p.tenant_id = :tenant_id AND p.reviewer_id = :reviewer_id AND v.status = 'active' "
    "ORDER BY p.tool_id"
)


class EngineConsoleSessionStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def find(self, token_hash: str) -> ConsoleSessionRecord | None:
        with self._engine.connect() as connection:
            row = connection.execute(_SELECT_SESSION, {"token_hash": token_hash}).one_or_none()
        if row is None:
            return None
        active = row.reviewer_id is not None and row.reviewer_status == "active"
        principal = (
            None
            if row.reviewer_id is None
            else Principal(
                tenant_id=row.tenant_id,
                tenant_slug=str(row.tenant_slug),
                principal_type=PrincipalType.REVIEWER,
                principal_id=row.reviewer_id,
                name=str(row.reviewer_name),
            )
        )
        snapshot = SessionSnapshot(
            kind=SessionKind(row.kind),
            generation=row.generation,
            account_generation=row.account_generation,
            revoked=bool(row.revoked),
            idle_expires_at=row.idle_expires_at,
            absolute_expires_at=row.absolute_expires_at,
            account_status=AccountStatus(row.account_status),
            must_change_password=bool(row.must_change_password),
            reviewer=ReviewerStanding.ACTIVE if active else ReviewerStanding.NOT_ACTIVE,
            now=row.now,
        )
        return ConsoleSessionRecord(snapshot, principal, str(row.tenant_name))

    def permitted_tools(self, principal: Principal) -> list[str]:
        parameters = {"tenant_id": principal.tenant_id, "reviewer_id": principal.principal_id}
        with self._engine.connect() as connection:
            return [str(t) for t in connection.execute(_SELECT_TOOLS, parameters).scalars()]
