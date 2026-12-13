"""The console's reviewer accounts: names, fixed codes, retention and keys (ADR-004 §4, §6).

Pure: no I/O, no hashing of passwords (that is `agentguard.console.passwords`). Shared by
the account CLI and, from TASK-042, the console, so that both compute the same throttle key.
"""

import hashlib
import re
from enum import StrEnum
from typing import Final

# The CHECK on `console.accounts.login_name` (migration 0015; a unit test keeps both equal).
LOGIN_NAME_PATTERN: Final = "[a-z0-9][a-z0-9._-]{2,63}"
_LOGIN_NAME = re.compile(LOGIN_NAME_PATTERN)

TEMPORARY_PASSWORD_LIFETIME_HOURS: Final = 24

# `accounts purge` (DR-07; docs/ARCHITECTURE.md, "Reviewer accounts").
SESSION_RETENTION_DAYS: Final = 7
THROTTLE_RETENTION_HOURS: Final = 24
# From this many consecutive verified failures on, a password works again only after an
# operator `reset`. The purge never deletes such a row.
HARD_STOP_FAILURES: Final = 100


class AccountStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"


class SessionKind(StrEnum):
    FULL = "full"
    PASSWORD_CHANGE = "password_change"  # noqa: S105 - a session kind, not a secret


class SessionRevokeReason(StrEnum):
    SIGN_OUT = "SIGN_OUT"
    ROTATED = "ROTATED"
    PASSWORD_CHANGED = "PASSWORD_CHANGED"  # noqa: S105 - a reason code, not a secret
    ACCOUNT_DISABLED = "ACCOUNT_DISABLED"
    ACCOUNT_RESET = "ACCOUNT_RESET"


class ThrottleKind(StrEnum):
    ACCOUNT = "account"
    SOURCE = "source"


def valid_login_name(name: str) -> bool:
    return _LOGIN_NAME.fullmatch(name) is not None


def account_throttle_key(login_name: str) -> str:
    """`sign_in_throttle.key_hash` of the `account` row of a login name.

    The key comes from the name, not from the account id, so that an unknown name can be
    throttled exactly like a known one. Only for a name that `valid_login_name` accepts:
    people type passwords into the wrong field, and a hash of one must never be stored."""
    if not valid_login_name(login_name):
        raise ValueError("not a login name")
    material = f"ag-console-throttle-v1\n{ThrottleKind.ACCOUNT}\n{login_name}"
    return hashlib.sha256(material.encode("ascii")).hexdigest()
