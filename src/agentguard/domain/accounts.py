"""The console's reviewer accounts: names, fixed codes, retention and keys (ADR-004 §4, §6).

Pure: no I/O, no hashing of passwords (that is `agentguard.console.passwords`). Shared by
the account CLI and the console (TASK-042), so that both compute the same throttle key.
"""

import hashlib
import hmac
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


# --- throttling (ADR-004 §6; DR-07; TASK-042) ---------------------------------------------

# An account waits after this many consecutive failures, a source address after that many
# in the window: 1 minute, doubling with each further failure up to 15 minutes.
ACCOUNT_FAILURE_LIMIT: Final = 5
SOURCE_FAILURE_LIMIT: Final = 30
FIRST_WAIT_SECONDS: Final = 60
LONGEST_WAIT_SECONDS: Final = 900
# A source's counter starts again when its last failure is older than this.
SOURCE_WINDOW_SECONDS: Final = 900
# Only a checked and wrong password of an existing account may take a counter to
# HARD_STOP_FAILURES. Every other failure, and every source, stops one below, where the
# purge may still delete the row.
UNVERIFIED_FAILURES_CAP: Final = HARD_STOP_FAILURES - 1
UNKNOWN_LOGIN_BUCKETS: Final = 4096
_UNKNOWN_LOGIN_CONTEXT: Final = b"ag-console-unknown-login-v1"


class SecurityEvent(StrEnum):
    """`console.security_events.event_type`."""

    SIGN_IN_SUCCEEDED = "sign_in.succeeded"
    SIGN_IN_FAILED = "sign_in.failed"
    SIGN_IN_THROTTLED = "sign_in.throttled"
    SESSION_REVOKED = "session.revoked"
    PASSWORD_CHANGED = "password.changed"  # noqa: S105 - an event name, not a secret
    # The current password of a change was wrong, or the account had to wait (TASK-043).
    PASSWORD_REFUSED = "password.refused"  # noqa: S105 - an event name, not a secret


class SignInReason(StrEnum):
    """`reason_code` of the `sign_in.*` events and of `password.refused` (WRONG_PASSWORD,
    ACCOUNT_WAIT or HARD_STOPPED). For the operator: no answer names one."""

    # sign_in.succeeded: the kind of session
    FULL_SESSION = "FULL_SESSION"
    PASSWORD_CHANGE_SESSION = "PASSWORD_CHANGE_SESSION"  # noqa: S105 - a reason code
    # sign_in.failed
    MALFORMED = "MALFORMED"
    UNKNOWN_LOGIN = "UNKNOWN_LOGIN"
    WRONG_PASSWORD = "WRONG_PASSWORD"  # noqa: S105 - a reason code
    ACCOUNT_DISABLED = "ACCOUNT_DISABLED"
    HARD_STOPPED = "HARD_STOPPED"
    TEMPORARY_EXPIRED = "TEMPORARY_EXPIRED"
    CREDENTIALS_CHANGED = "CREDENTIALS_CHANGED"  # between the check and the sign-in
    # sign_in.throttled
    ACCOUNT_WAIT = "ACCOUNT_WAIT"
    SOURCE_WAIT = "SOURCE_WAIT"


def valid_login_name(name: str) -> bool:
    return _LOGIN_NAME.fullmatch(name) is not None


def account_throttle_key(login_name: str) -> str:
    """`sign_in_throttle.key_hash` of the `account` row of a login name.

    The key of an existing account: one name is one account for ever (unique, and 0015 makes
    it immutable), and `accounts reset` clears the row by it. A name without an account uses
    `unknown_login_throttle_key`. Only for a name that `valid_login_name` accepts: people
    type passwords into the wrong field, and a hash of one must never be stored."""
    if not valid_login_name(login_name):
        raise ValueError("not a login name")
    material = f"ag-console-throttle-v1\n{ThrottleKind.ACCOUNT}\n{login_name}"
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def unknown_login_throttle_key(secret: str, login_name: str) -> str:
    """The `account` row for a well-formed name that has no account: one of 4096 buckets, so
    that made-up names cannot fill the table. The bucket is keyed with the console's service
    token, so nobody outside can tell which names share one. 64 digits that are nearly all
    zero: never the SHA-256 of a real account."""
    if not valid_login_name(login_name):
        raise ValueError("not a login name")
    material = _UNKNOWN_LOGIN_CONTEXT + login_name.encode("ascii")
    digest = hmac.new(secret.encode("ascii"), material, hashlib.sha256).digest()
    return f"{int.from_bytes(digest) % UNKNOWN_LOGIN_BUCKETS:064x}"


def source_throttle_key(peer_address: str) -> str:
    """The `source` row of the address the connection comes from, as the server sees it.
    Never an address that a header claims."""
    return hashlib.sha256(peer_address.encode("utf-8")).hexdigest()
