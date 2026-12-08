"""Credential lookup for request authentication (read-only; runs as agentguard_gateway).

The only bound parameter is the public key prefix: neither the key nor its hash is ever
sent to the database, so they cannot appear in SQL logs or database error messages.
"""

from dataclasses import dataclass, field
from typing import Protocol

from sqlalchemy import Engine, text

from agentguard.auth.principal import Principal, PrincipalType


@dataclass(frozen=True, slots=True)
class CredentialRecord:
    key_hash: str = field(repr=False)
    revoked: bool
    principal_active: bool
    principal: Principal


class CredentialStore(Protocol):
    def find_by_prefix(self, prefix: str) -> CredentialRecord | None:
        """Return the credential with this prefix, or None if there is none."""


# Joins use the composite (tenant_id, id) keys, so the principal is always looked up
# inside the credential's tenant.
_SELECT_BY_PREFIX = text(
    "SELECT c.key_hash, c.revoked_at IS NOT NULL AS revoked, c.principal_type, "
    "t.id AS tenant_id, t.slug AS tenant_slug, "
    "COALESCE(a.id, r.id) AS principal_id, "
    "COALESCE(a.name, r.name) AS principal_name, "
    "COALESCE(a.status, r.status) AS principal_status "
    "FROM api_credentials c "
    "JOIN tenants t ON t.id = c.tenant_id "
    "LEFT JOIN agent_principals a "
    "  ON c.principal_type = 'agent' AND a.tenant_id = c.tenant_id AND a.id = c.agent_id "
    "LEFT JOIN reviewer_principals r "
    "  ON c.principal_type = 'reviewer' AND r.tenant_id = c.tenant_id AND r.id = c.reviewer_id "
    "WHERE c.key_prefix = :prefix"
)


class EngineCredentialStore:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def find_by_prefix(self, prefix: str) -> CredentialRecord | None:
        with self._engine.connect() as connection:
            row = connection.execute(_SELECT_BY_PREFIX, {"prefix": prefix}).one_or_none()
        if row is None or row.principal_id is None:
            return None
        return CredentialRecord(
            key_hash=str(row.key_hash),
            revoked=bool(row.revoked),
            principal_active=row.principal_status == "active",
            principal=Principal(
                tenant_id=row.tenant_id,
                tenant_slug=str(row.tenant_slug),
                principal_type=PrincipalType(row.principal_type),
                principal_id=row.principal_id,
                name=str(row.principal_name),
            ),
        )
