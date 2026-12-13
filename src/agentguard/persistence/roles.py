"""The database role each operator CLI drops to (TASK-020, external audit M07).

The operator CLIs connect with AGENTGUARD_ADMIN_DATABASE_URL (the migration owner) and,
as the first statement of every transaction, run `SET LOCAL ROLE <role>`, so the
transaction can do only what that role may:

| CLI                          | role                      | granted by      |
|------------------------------|---------------------------|-----------------|
| `agentguard.cli.audit`       | `agentguard_auditor`      | 0013            |
| `agentguard.cli.keys`        | `agentguard_key_admin`    | 0013            |
| `agentguard.cli.revoke`      | `agentguard_policy_admin` | 0003, 0009      |
| `agentguard.cli.reconcile`   | `agentguard_gateway`      | 0003, 0005-0007 |
| `agentguard.cli.accounts`    | `agentguard_console_admin`| 0015            |
| `… accounts purge`           | `agentguard_console_purge`| 0015            |

`agentguard.cli.db` (bootstrap-logins), `agentguard.seed` and Alembic stay the owner:
schema and setup operations, run only by a human.

`SET LOCAL ROLE` limits the transaction; it is not a credential boundary: the session
is still authenticated as the owner and could `RESET ROLE` (M07). It protects against a
wrong or overreaching statement in the CLI, not against someone with the owner's
credentials. Separate operator logins are the production step (docs/THREAT_MODEL.md).

Fail closed: when the database refuses the role (42501 without the right to set it,
22023 / 42704 when it does not exist) `enter_role` raises `RoleRefusedError` before any
other statement; every CLI then prints `ROLE_REFUSED_MESSAGE` and exits 1. Any other
error of that statement propagates as the database error it is (the CLI's own fixed
database-error line, exit 1). Either way the transaction rolls back and nothing ran.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from sqlalchemy import Connection, TextClause, text
from sqlalchemy.exc import DBAPIError

AUDITOR_ROLE: Final = "agentguard_auditor"
KEY_ADMIN_ROLE: Final = "agentguard_key_admin"
POLICY_ADMIN_ROLE: Final = "agentguard_policy_admin"
GATEWAY_ROLE: Final = "agentguard_gateway"
CONSOLE_ADMIN_ROLE: Final = "agentguard_console_admin"
CONSOLE_PURGE_ROLE: Final = "agentguard_console_purge"

CLI_ROLES: Mapping[str, str] = MappingProxyType(
    {
        "audit": AUDITOR_ROLE,
        "keys": KEY_ADMIN_ROLE,
        "revoke": POLICY_ADMIN_ROLE,
        "reconcile": GATEWAY_ROLE,
        "accounts": CONSOLE_ADMIN_ROLE,
        "accounts purge": CONSOLE_PURGE_ROLE,
    }
)

# Literal statements, one per role; nothing is interpolated at run time.
SET_ROLE: Mapping[str, TextClause] = MappingProxyType(
    {
        AUDITOR_ROLE: text("SET LOCAL ROLE agentguard_auditor"),
        KEY_ADMIN_ROLE: text("SET LOCAL ROLE agentguard_key_admin"),
        POLICY_ADMIN_ROLE: text("SET LOCAL ROLE agentguard_policy_admin"),
        GATEWAY_ROLE: text("SET LOCAL ROLE agentguard_gateway"),
        CONSOLE_ADMIN_ROLE: text("SET LOCAL ROLE agentguard_console_admin"),
        CONSOLE_PURGE_ROLE: text("SET LOCAL ROLE agentguard_console_purge"),
    }
)

# insufficient_privilege, invalid_parameter_value (SET ROLE to a role that does not
# exist), undefined_object.
ROLE_REFUSED_SQLSTATES: Final = frozenset({"42501", "22023", "42704"})

ROLE_REFUSED_MESSAGE: Final = "error: the database refused the operator role; nothing was done"


class RoleRefusedError(Exception):
    """The database refused `SET LOCAL ROLE`; nothing else ran in the transaction."""


def enter_role(connection: Connection, role: str) -> None:
    """`SET LOCAL ROLE role` until the transaction ends; RoleRefusedError if refused.

    Must be the first statement of the transaction (the callers guarantee it)."""
    statement = SET_ROLE[role]  # KeyError: a programming error, not input
    try:
        connection.execute(statement)
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) in ROLE_REFUSED_SQLSTATES:
            raise RoleRefusedError(role) from None
        raise
