"""The confirmation of one decision (ADR-004 §5 "Review binding", Amendment 1 DR-03;
TASK-044, Amendment 6).

The confirmation page puts in its form what the reviewer was shown and a token that binds
it to their session:

    HMAC-SHA256(session token, "ag-console-confirm-v1\\n" ‖ JCS{account_id, approval_id,
                request_id, args_fingerprint, action, issued_at})

in lower-case hexadecimal. Every member is a string: the three ids in the canonical form of
a UUID (lower case, hyphenated), `args_fingerprint` as the gateway gave it (64 lower-case
hex digits), `action` `approve` or `reject`, and `issued_at` the database's `now()` of the
console's own read of the session, in UTC with microseconds: `2026-12-20T09:04:00.123456Z`.
The key is the session token's ASCII bytes, as for the form token (`session.csrf_token`),
whose message is `ag-console-csrf-v1`: the two never sign the same bytes.

`confirmed` checks a posted form in the order of the brief: the verb is the route's, the
token verifies (so the path's approval id is the one it was issued for: the id is part of
what it signs), and it is fresh: `issued_at` at most `VALIDITY_SECONDS` before the
database's `now()` and at most `FUTURE_SKEW_SECONDS` after it. The deadline of the approval
is not judged here: T2 judges it.

Nothing here logs, and the token is never in a URL.
"""

import hashlib
import hmac
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final

from agentguard.domain.canonical import JsonValue, canonical_json

CONFIRM_CONTEXT: Final = b"ag-console-confirm-v1\n"
VALIDITY_SECONDS: Final = 600
FUTURE_SKEW_SECONDS: Final = 5

TOKEN_FIELD: Final = "confirmation"  # noqa: S105 - a form field's name, not a secret
ISSUED_AT_FIELD: Final = "issued_at"
REQUEST_FIELD: Final = "request_id"
FINGERPRINT_FIELD: Final = "args_fingerprint"
ACTION_FIELD: Final = "action"
# What a decision form carries besides the form token (`forms.CSRF_FIELD`).
DECISION_FIELDS: Final = frozenset(
    {TOKEN_FIELD, ISSUED_AT_FIELD, REQUEST_FIELD, FINGERPRINT_FIELD, ACTION_FIELD}
)

_ISSUED_AT: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_UUID: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")


class Verb(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


@dataclass(frozen=True, slots=True)
class Confirmation:
    """What the token binds. `issued_at` is the text that is signed and posted."""

    account_id: uuid.UUID
    approval_id: uuid.UUID
    request_id: uuid.UUID
    args_fingerprint: str
    action: Verb
    issued_at: str


def issued_at_text(moment: datetime) -> str:
    """An aware time as it is signed: UTC, microseconds, `Z`."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _issued_at(text: str) -> datetime | None:
    if _ISSUED_AT.fullmatch(text) is None:
        return None
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def signed_bytes(confirmation: Confirmation) -> bytes:
    """The context and the JCS of the six members (RFC 8785, UTF-8)."""
    members: dict[str, JsonValue] = {
        "account_id": str(confirmation.account_id),
        "approval_id": str(confirmation.approval_id),
        "request_id": str(confirmation.request_id),
        "args_fingerprint": confirmation.args_fingerprint,
        "action": confirmation.action.value,
        "issued_at": confirmation.issued_at,
    }
    return CONFIRM_CONTEXT + canonical_json(members)


def confirmation_token(session_token: str, confirmation: Confirmation) -> str:
    key = session_token.encode("ascii")
    return hmac.new(key, signed_bytes(confirmation), hashlib.sha256).hexdigest()


def confirmed(
    form: Mapping[str, str],
    *,
    session_token: str,
    account_id: uuid.UUID,
    approval_id: uuid.UUID,
    verb: Verb,
    now: datetime,
) -> Confirmation | None:
    """The confirmation of a posted decision form (exactly `DECISION_FIELDS`), or None.

    `approval_id` is the path's, `verb` the route's, `now` the database's at the session's
    read. A None is the one answer for every failure: which check failed is not said."""
    if form[ACTION_FIELD] != verb.value:
        return None
    if _UUID.fullmatch(form[REQUEST_FIELD]) is None:
        return None
    if _DIGEST.fullmatch(form[FINGERPRINT_FIELD]) is None:
        return None
    issued = _issued_at(form[ISSUED_AT_FIELD])
    if issued is None:
        return None
    confirmation = Confirmation(
        account_id=account_id,
        approval_id=approval_id,
        request_id=uuid.UUID(form[REQUEST_FIELD]),
        args_fingerprint=form[FINGERPRINT_FIELD],
        action=verb,
        issued_at=form[ISSUED_AT_FIELD],
    )
    expected = confirmation_token(session_token, confirmation)
    if not hmac.compare_digest(form[TOKEN_FIELD].encode("utf-8"), expected.encode("ascii")):
        return None
    if issued < now - timedelta(seconds=VALIDITY_SECONDS):
        return None
    if issued > now + timedelta(seconds=FUTURE_SKEW_SECONDS):
        return None
    return confirmation
