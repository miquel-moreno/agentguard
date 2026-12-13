"""The one rule that admits a console session, in the console and in the gateway (TASK-042;
ADR-004 §6, Amendment 1 DR-02), and the keys of the throttle (DR-07)."""

import hashlib
import hmac
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from agentguard.domain import accounts, sessions
from agentguard.domain.accounts import (
    AccountStatus,
    SessionKind,
    account_throttle_key,
    source_throttle_key,
    unknown_login_throttle_key,
)
from agentguard.domain.sessions import (
    ANY_KIND,
    FULL_ONLY,
    ReviewerStanding,
    SessionRefusal,
    SessionSnapshot,
    session_refusal,
)

NOW = datetime(2026, 12, 13, 9, 0, tzinfo=UTC)
SECOND = timedelta(seconds=1)
GOOD = SessionSnapshot(
    kind=SessionKind.FULL,
    generation=3,
    account_generation=3,
    revoked=False,
    idle_expires_at=NOW + SECOND,
    absolute_expires_at=NOW + 2 * SECOND,
    account_status=AccountStatus.ACTIVE,
    must_change_password=False,
    reviewer=ReviewerStanding.ACTIVE,
    now=NOW,
)
TEMPORARY = replace(GOOD, kind=SessionKind.PASSWORD_CHANGE, must_change_password=True)


def test_a_session_that_meets_every_condition() -> None:
    assert session_refusal(GOOD, FULL_ONLY) is None
    assert session_refusal(GOOD, ANY_KIND) is None
    assert session_refusal(TEMPORARY, ANY_KIND) is None


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"generation": 2}, SessionRefusal.GENERATION),
        ({"account_generation": 4}, SessionRefusal.GENERATION),
        ({"revoked": True}, SessionRefusal.REVOKED),
        ({"idle_expires_at": NOW}, SessionRefusal.IDLE_EXPIRED),  # `now < expiry` is needed
        ({"idle_expires_at": NOW - SECOND}, SessionRefusal.IDLE_EXPIRED),
        ({"absolute_expires_at": NOW}, SessionRefusal.ABSOLUTE_EXPIRED),
        ({"account_status": AccountStatus.DISABLED}, SessionRefusal.ACCOUNT_NOT_ACTIVE),
        ({"reviewer": ReviewerStanding.NOT_ACTIVE}, SessionRefusal.REVIEWER_NOT_ACTIVE),
        ({"must_change_password": True}, SessionRefusal.MUST_CHANGE_PASSWORD),
    ],
)
def test_each_condition_alone_refuses(changes: dict[str, object], expected: SessionRefusal) -> None:
    broken = replace(GOOD, **changes)  # type: ignore[arg-type]
    assert session_refusal(broken, FULL_ONLY) is expected
    assert session_refusal(broken, ANY_KIND) is expected


def test_a_temporary_passwords_session_is_never_enough_for_a_full_one() -> None:
    assert session_refusal(TEMPORARY, FULL_ONLY) is SessionRefusal.KIND


def test_the_kind_is_judged_last() -> None:
    """`KIND` sends the person to the password page, so it must mean a live session."""
    for changes in ({"revoked": True}, {"idle_expires_at": NOW}, {"generation": 1}):
        dead = replace(TEMPORARY, **changes)
        assert session_refusal(dead, FULL_ONLY) not in (None, SessionRefusal.KIND)


def test_what_the_console_cannot_know_is_left_to_the_gateway() -> None:
    unknown = replace(GOOD, reviewer=ReviewerStanding.JUDGED_BY_GATEWAY)
    assert session_refusal(unknown, FULL_ONLY) is None


def test_the_durations_are_the_adrs() -> None:
    assert (sessions.DEFAULT_SESSION_IDLE_SECONDS, sessions.MIN_SESSION_IDLE_SECONDS) == (1800, 60)
    assert sessions.DEFAULT_SESSION_ABSOLUTE_SECONDS == 8 * 3600
    assert sessions.MIN_SESSION_ABSOLUTE_SECONDS == 300
    assert sessions.SESSION_EXTENSION_INTERVAL_SECONDS == 60


# --- the throttle's numbers and keys ------------------------------------------------------


def test_the_throttles_numbers_are_the_adrs() -> None:
    assert (accounts.ACCOUNT_FAILURE_LIMIT, accounts.SOURCE_FAILURE_LIMIT) == (5, 30)
    assert (accounts.FIRST_WAIT_SECONDS, accounts.LONGEST_WAIT_SECONDS) == (60, 900)
    assert accounts.SOURCE_WINDOW_SECONDS == 900
    assert (accounts.HARD_STOP_FAILURES, accounts.UNVERIFIED_FAILURES_CAP) == (100, 99)


def test_an_unknown_name_falls_into_one_of_4096_buckets() -> None:
    secret = secrets.token_urlsafe(32)
    keys = {unknown_login_throttle_key(secret, f"name-{n}") for n in range(20000)}
    assert 3900 < len(keys) <= 4096
    assert all(len(key) == 64 and int(key, 16) < 4096 for key in keys)
    # A bucket can never be the row of a real account.
    assert account_throttle_key("name-1") not in keys


def test_the_bucket_is_the_briefs_formula() -> None:
    secret = secrets.token_urlsafe(32)
    message = b"ag-console-unknown-login-v1" + b"alice.console"
    digest = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    found = unknown_login_throttle_key(secret, "alice.console")
    assert int(found, 16) == int(digest, 16) % 4096


def test_only_a_login_name_gets_a_key() -> None:
    """People type passwords into the wrong field."""
    for text in ("", "Not A Login", "a" * 65, "ñandu"):
        with pytest.raises(ValueError, match="not a login name"):
            unknown_login_throttle_key(secrets.token_urlsafe(32), text)


def test_the_source_key_is_the_hash_of_the_peer() -> None:
    address = "198.51.100.9"
    assert source_throttle_key(address) == hashlib.sha256(address.encode()).hexdigest()
