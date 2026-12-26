"""The confirmation token (TASK-044; ADR-004 §5 "Review binding", Amendment 1 DR-03,
Amendment 6). Pure: no app, no database.

- the signed bytes are pinned by a vector (the context, then RFC 8785 JCS of six strings);
- the token is `HMAC-SHA256(session token, those bytes)` and is not the form token: the two
  sign different messages;
- every bound field, changed, fails: the account, the approval (the path's id), the request,
  the fingerprint, the verb, the time; so does another session's token;
- `issued_at` is fresh for 10 minutes and at most 5 s in the future.

Session tokens are generated when a test runs; none is written here.
"""

import hashlib
import hmac
import secrets
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import pytest

from agentguard.console.confirmation import (
    ACTION_FIELD,
    CONFIRM_CONTEXT,
    DECISION_FIELDS,
    FINGERPRINT_FIELD,
    FUTURE_SKEW_SECONDS,
    ISSUED_AT_FIELD,
    REQUEST_FIELD,
    TOKEN_FIELD,
    VALIDITY_SECONDS,
    Confirmation,
    Verb,
    confirmation_token,
    confirmed,
    issued_at_text,
    signed_bytes,
)
from agentguard.console.session import csrf_token, new_session_token

ACCOUNT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
APPROVAL = uuid.UUID("11111111-0000-4000-8000-000000000001")
REQUEST = uuid.UUID("22222222-0000-4000-8000-000000000001")
FINGERPRINT = "ab" * 32
NOW = datetime(2026, 12, 20, 9, 4, 0, 123456, tzinfo=UTC)
ISSUED = "2026-12-20T09:04:00.123456Z"

VECTOR = (
    b"ag-console-confirm-v1\n"
    b'{"account_id":"00000000-0000-4000-8000-00000000000a",'
    b'"action":"approve",'
    b'"approval_id":"11111111-0000-4000-8000-000000000001",'
    b'"args_fingerprint":"abababababababababababababababababababababababababababababababab",'
    b'"issued_at":"2026-12-20T09:04:00.123456Z",'
    b'"request_id":"22222222-0000-4000-8000-000000000001"}'
)


def _binding(**changes: object) -> Confirmation:
    base = Confirmation(ACCOUNT, APPROVAL, REQUEST, FINGERPRINT, Verb.APPROVE, ISSUED)
    return replace(base, **changes)


def _form(session: str, binding: Confirmation, **changes: str) -> dict[str, str]:
    form = {
        TOKEN_FIELD: confirmation_token(session, binding),
        ISSUED_AT_FIELD: binding.issued_at,
        REQUEST_FIELD: str(binding.request_id),
        FINGERPRINT_FIELD: binding.args_fingerprint,
        ACTION_FIELD: binding.action.value,
    }
    return {**form, **changes}


def _check(
    session: str,
    form: dict[str, str],
    *,
    account: uuid.UUID = ACCOUNT,
    approval: uuid.UUID = APPROVAL,
    verb: Verb = Verb.APPROVE,
    now: datetime = NOW,
) -> Confirmation | None:
    return confirmed(
        form, session_token=session, account_id=account, approval_id=approval, verb=verb, now=now
    )


# --- the bytes ----------------------------------------------------------------------------


def test_the_signed_bytes_are_the_vector() -> None:
    assert signed_bytes(_binding()) == VECTOR
    assert VECTOR.startswith(CONFIRM_CONTEXT)


def test_the_token_is_the_hmac_of_the_vector_with_the_session_token() -> None:
    session = new_session_token()
    expected = hmac.new(session.encode("ascii"), VECTOR, hashlib.sha256).hexdigest()
    assert confirmation_token(session, _binding()) == expected


def test_issued_at_is_utc_with_microseconds() -> None:
    assert issued_at_text(NOW) == ISSUED
    madrid = NOW.astimezone(ZoneInfo("Europe/Madrid"))
    assert issued_at_text(madrid) == ISSUED
    assert issued_at_text(NOW.replace(microsecond=0)) == "2026-12-20T09:04:00.000000Z"


def test_it_is_not_the_form_token() -> None:
    """Domain separation: the form token signs `ag-console-csrf-v1`, never these bytes."""
    session = new_session_token()
    assert confirmation_token(session, _binding()) != csrf_token(session)
    assert not VECTOR.startswith(b"ag-console-csrf-v1")
    form = _form(session, _binding(), **{TOKEN_FIELD: csrf_token(session)})
    assert _check(session, form) is None


def test_the_form_has_exactly_the_declared_fields() -> None:
    assert set(_form(new_session_token(), _binding())) == DECISION_FIELDS


# --- what it binds ------------------------------------------------------------------------


def test_the_confirmation_that_was_issued_is_accepted() -> None:
    session = new_session_token()
    assert _check(session, _form(session, _binding())) == _binding()
    rejecting = _binding(action=Verb.REJECT)
    assert _check(session, _form(session, rejecting), verb=Verb.REJECT) == rejecting


@pytest.mark.parametrize(
    "change",
    [
        {"account_id": uuid.UUID(int=7)},
        {"approval_id": uuid.UUID(int=8)},
        {"request_id": uuid.UUID(int=9)},
        {"args_fingerprint": "cd" * 32},
        {"action": Verb.REJECT},
        {"issued_at": "2026-12-20T09:04:00.123457Z"},
    ],
    ids=lambda change: next(iter(change)),
)
def test_a_token_for_anything_else_fails(change: dict[str, object]) -> None:
    """The token of another binding, with this page's fields: each bound field counts."""
    session = new_session_token()
    other = confirmation_token(session, _binding(**change))
    assert _check(session, _form(session, _binding(), **{TOKEN_FIELD: other})) is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        (REQUEST_FIELD, str(uuid.UUID(int=9))),
        (FINGERPRINT_FIELD, "cd" * 32),
        (ISSUED_AT_FIELD, "2026-12-20T09:03:59.123456Z"),
    ],
)
def test_a_changed_field_fails(field: str, value: str) -> None:
    session = new_session_token()
    assert _check(session, _form(session, _binding(), **{field: value})) is None


def test_another_account_another_approval_or_the_other_verb_fails() -> None:
    session = new_session_token()
    form = _form(session, _binding())
    assert _check(session, form, account=uuid.UUID(int=7)) is None
    assert _check(session, form, approval=uuid.UUID(int=8)) is None  # the path's id
    assert _check(session, form, verb=Verb.REJECT) is None  # the route's verb
    swapped = _form(session, _binding(), **{ACTION_FIELD: Verb.REJECT.value})
    assert _check(session, swapped, verb=Verb.REJECT) is None


def test_another_sessions_token_fails() -> None:
    mine, theirs = new_session_token(), new_session_token()
    assert _check(mine, _form(theirs, _binding())) is None


@pytest.mark.parametrize(
    "token",
    ["", "0" * 64, "AB" * 32, "x" * 65, "é" * 64],
)
def test_no_other_token_passes(token: str) -> None:
    session = new_session_token()
    assert _check(session, _form(session, _binding(), **{TOKEN_FIELD: token})) is None


@pytest.mark.parametrize(
    ("field", "value"),
    [
        (REQUEST_FIELD, f" {REQUEST}"),
        (REQUEST_FIELD, f"{{{REQUEST}}}"),
        (REQUEST_FIELD, REQUEST.hex),
        (FINGERPRINT_FIELD, ("AB" * 32)),
        (FINGERPRINT_FIELD, "ab" * 31),
        (ISSUED_AT_FIELD, "2026-12-20T09:04:00Z"),
        (ISSUED_AT_FIELD, "2026-12-20 09:04:00.123456Z"),
        (ISSUED_AT_FIELD, "2026-12-20T09:04:00.123456+00:00"),
        (ISSUED_AT_FIELD, "2026-13-20T09:04:00.123456Z"),
        (ACTION_FIELD, "APPROVE"),
    ],
)
def test_another_spelling_of_a_field_fails_before_the_hmac(field: str, value: str) -> None:
    """Even signed: a token is issued for one spelling only."""
    session = new_session_token()
    binding = _binding()
    form = _form(session, binding, **{field: value})
    assert _check(session, form) is None


# --- freshness ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("age", "fresh"),
    [
        (timedelta(0), True),
        (timedelta(seconds=VALIDITY_SECONDS), True),
        (timedelta(seconds=VALIDITY_SECONDS, microseconds=1), False),
        (timedelta(hours=1), False),
        (timedelta(seconds=-FUTURE_SKEW_SECONDS), True),
        (timedelta(seconds=-FUTURE_SKEW_SECONDS, microseconds=-1), False),
        (timedelta(minutes=-10), False),
    ],
)
def test_ten_minutes_and_a_small_skew(age: timedelta, fresh: bool) -> None:
    session = new_session_token()
    form = _form(session, _binding())
    assert (_check(session, form, now=NOW + age) is not None) is fresh


def test_the_bounds_are_the_stated_ones() -> None:
    assert (VALIDITY_SECONDS, FUTURE_SKEW_SECONDS) == (600, 5)


def test_nothing_secret_is_in_a_repr() -> None:
    session = new_session_token()
    token = confirmation_token(session, _binding())
    assert token not in repr(_binding()) and session not in repr(_binding())
    assert secrets.compare_digest(token, confirmation_token(session, _binding()))
