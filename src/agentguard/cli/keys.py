"""Operator CLI for API keys.

    python -m agentguard.cli.keys issue --tenant <slug> --agent <name>
    python -m agentguard.cli.keys issue --tenant <slug> --reviewer <name>
    python -m agentguard.cli.keys revoke --prefix <prefix>

`issue` prints the plaintext key exactly once, alone on stdout (messages go to stderr),
so it can be captured with `$(...)`. Only the prefix and sha256 hash are stored; the key
cannot be shown again. Issue and revoke each write an audit event with
actor_type=operator-cli whose payload holds neither the key nor its hash.

Revoking a key is a credential revocation, not an authorization revocation (ADR-002,
"Revocation"; TASK-015): every later call with the key is refused (the credential is
checked on each call), but requests the key already got authorized or pending approval
are not cancelled. `revoke` says so on stderr with the fixed line `REVOKE_HINT`, which
never echoes any input.

Connects with AGENTGUARD_ADMIN_DATABASE_URL (the migration owner; the service logins
cannot write api_credentials) and drops to `agentguard_key_admin` as the first statement
of its transaction (TASK-020, M07; migration 0013): it can read tenants and principals,
insert a credential, read it back without its hash, set `revoked_at`, and append audit
events; nothing on orders, refunds, requests, grants, approvals or policies. A refused
role prints `ROLE_REFUSED_MESSAGE` and exits 1 with nothing done; any other database
error prints `DATABASE_ERROR_MESSAGE` and exits 1 (never the driver's text).
"""

import argparse
import json
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import SQLAlchemyError

from agentguard.auth.keys import ApiKey, generate_key, hash_key, is_valid_prefix
from agentguard.auth.principal import PrincipalType
from agentguard.cli.startup import refuse_unsafe_test_hooks
from agentguard.config import Settings
from agentguard.db import build_admin_engine
from agentguard.persistence.roles import (
    KEY_ADMIN_ROLE,
    ROLE_REFUSED_MESSAGE,
    RoleRefusedError,
    enter_role,
)

ACTOR_TYPE = "operator-cli"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the key command"
ACTOR_ID = "agentguard.cli.keys"
EVENT_ISSUED = "api_credential.issued"
EVENT_REVOKED = "api_credential.revoked"

# Printed after every successful `revoke`; a constant, so it can never echo input.
REVOKE_HINT = (
    "note: this blocks new calls with the key only; requests already authorized or "
    "pending approval are not cancelled (use agentguard.cli.revoke action or "
    "revoke policy to stop them)"
)


class KeyCommandError(Exception):
    """An operator error whose message is safe to print (never contains key material)."""


@dataclass(frozen=True, slots=True)
class IssuedKey:
    credential_id: uuid.UUID
    tenant_id: uuid.UUID
    principal_type: PrincipalType
    principal_id: uuid.UUID
    key: ApiKey  # ApiKey's repr hides the secret


class RevokeOutcome(StrEnum):
    REVOKED = "revoked"
    ALREADY_REVOKED = "already_revoked"
    NOT_FOUND = "not_found"


_SELECT_PRINCIPAL = {
    PrincipalType.AGENT: text(
        "SELECT t.id AS tenant_id, p.id AS principal_id, p.status "
        "FROM tenants t JOIN agent_principals p ON p.tenant_id = t.id "
        "WHERE t.slug = :tenant_slug AND p.name = :name"
    ),
    PrincipalType.REVIEWER: text(
        "SELECT t.id AS tenant_id, p.id AS principal_id, p.status "
        "FROM tenants t JOIN reviewer_principals p ON p.tenant_id = t.id "
        "WHERE t.slug = :tenant_slug AND p.name = :name"
    ),
}

_INSERT_CREDENTIAL = text(
    "INSERT INTO api_credentials "
    "(tenant_id, principal_type, agent_id, reviewer_id, key_prefix, key_hash) "
    "VALUES (:tenant_id, :principal_type, :agent_id, :reviewer_id, :key_prefix, :key_hash) "
    "RETURNING id"
)

_REVOKE_CREDENTIAL = text(
    "UPDATE api_credentials SET revoked_at = clock_timestamp() "
    "WHERE key_prefix = :key_prefix AND revoked_at IS NULL "
    "RETURNING id, tenant_id, principal_type, COALESCE(agent_id, reviewer_id) AS principal_id"
)

_CREDENTIAL_EXISTS = text("SELECT 1 FROM api_credentials WHERE key_prefix = :key_prefix")

_INSERT_AUDIT = text(
    "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
    "VALUES (:tenant_id, :actor_type, :actor_id, :event_type, CAST(:payload AS jsonb))"
)


def _audit(
    connection: Connection, tenant_id: uuid.UUID, event_type: str, payload: dict[str, str]
) -> None:
    connection.execute(
        _INSERT_AUDIT,
        {
            "tenant_id": tenant_id,
            "actor_type": ACTOR_TYPE,
            "actor_id": ACTOR_ID,
            "event_type": event_type,
            "payload": json.dumps(payload, sort_keys=True),
        },
    )


def issue_key(
    connection: Connection, tenant_slug: str, principal_type: PrincipalType, name: str
) -> IssuedKey:
    """Create a credential for an active principal; caller owns the transaction."""
    row = connection.execute(
        _SELECT_PRINCIPAL[principal_type], {"tenant_slug": tenant_slug, "name": name}
    ).one_or_none()
    if row is None:
        raise KeyCommandError(f"no {principal_type} named {name!r} in tenant {tenant_slug!r}")
    if row.status != "active":
        raise KeyCommandError(f"{principal_type} {name!r} in tenant {tenant_slug!r} is disabled")

    tenant_id: uuid.UUID = row.tenant_id
    principal_id: uuid.UUID = row.principal_id
    key = generate_key()
    credential_id: uuid.UUID = connection.execute(
        _INSERT_CREDENTIAL,
        {
            "tenant_id": tenant_id,
            "principal_type": principal_type.value,
            "agent_id": principal_id if principal_type is PrincipalType.AGENT else None,
            "reviewer_id": principal_id if principal_type is PrincipalType.REVIEWER else None,
            "key_prefix": key.prefix,
            "key_hash": hash_key(key),
        },
    ).scalar_one()
    _audit(
        connection,
        tenant_id,
        EVENT_ISSUED,
        {
            "credential_id": str(credential_id),
            "key_prefix": key.prefix,
            "principal_type": principal_type.value,
            "principal_id": str(principal_id),
            "principal_name": name,
        },
    )
    return IssuedKey(credential_id, tenant_id, principal_type, principal_id, key)


def revoke_key(connection: Connection, prefix: str) -> RevokeOutcome:
    """Set revoked_at on the credential with `prefix`; caller owns the transaction."""
    if not is_valid_prefix(prefix):
        raise KeyCommandError("prefix must be 12 characters from [a-z0-9]")
    row = connection.execute(_REVOKE_CREDENTIAL, {"key_prefix": prefix}).one_or_none()
    if row is None:
        exists = connection.execute(_CREDENTIAL_EXISTS, {"key_prefix": prefix}).first()
        return RevokeOutcome.NOT_FOUND if exists is None else RevokeOutcome.ALREADY_REVOKED
    _audit(
        connection,
        row.tenant_id,
        EVENT_REVOKED,
        {
            "credential_id": str(row.id),
            "key_prefix": prefix,
            "principal_type": str(row.principal_type),
            "principal_id": str(row.principal_id),
        },
    )
    return RevokeOutcome.REVOKED


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m agentguard.cli.keys")
    commands = parser.add_subparsers(dest="command", required=True)

    issue = commands.add_parser("issue", help="issue a new API key (printed once)")
    issue.add_argument("--tenant", required=True, help="tenant slug")
    principal = issue.add_mutually_exclusive_group(required=True)
    principal.add_argument("--agent", help="agent principal name")
    principal.add_argument("--reviewer", help="reviewer principal name")

    revoke = commands.add_parser("revoke", help="revoke an API key by its prefix")
    revoke.add_argument("--prefix", required=True, help="12-character key prefix")
    return parser


def _run(engine: Engine, args: argparse.Namespace) -> IssuedKey | RevokeOutcome:
    with engine.begin() as connection:
        enter_role(connection, KEY_ADMIN_ROLE)  # first statement (TASK-020, M07)
        if args.command == "issue":
            if args.agent is not None:
                principal_type, name = PrincipalType.AGENT, str(args.agent)
            else:
                principal_type, name = PrincipalType.REVIEWER, str(args.reviewer)
            return issue_key(connection, str(args.tenant), principal_type, name)
        return revoke_key(connection, str(args.prefix))


def main(argv: Sequence[str] | None = None, *, engine: Engine | None = None) -> int:
    """`engine` replaces the admin engine (tests)."""
    args = _parser().parse_args(argv)
    settings = Settings()
    refuse_unsafe_test_hooks(settings)
    admin = engine if engine is not None else build_admin_engine(settings)
    try:
        result = _run(admin, args)
    except KeyCommandError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except RoleRefusedError:
        print(ROLE_REFUSED_MESSAGE, file=sys.stderr)
        return 1
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)  # never the driver's message
        return 1
    finally:
        if engine is None:
            admin.dispose()

    # Reached only after the transaction committed, so a printed key is always usable.
    if isinstance(result, IssuedKey):
        print(
            f"issued {result.principal_type} key in tenant {args.tenant} "
            f"with prefix {result.key.prefix}; store it now, it is shown only once",
            file=sys.stderr,
        )
        print(result.key.value)
        return 0
    if result is RevokeOutcome.NOT_FOUND:
        print(f"error: no credential with prefix {args.prefix}", file=sys.stderr)
        return 1
    print(f"{result}: {args.prefix}", file=sys.stderr)
    print(REVOKE_HINT, file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
