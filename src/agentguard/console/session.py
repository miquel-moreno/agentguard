"""What the console knows about the browser's session (ADR-004 §6, §7; TASK-042).

- `token_hash`: what is stored of a session token. The token itself is only in the browser's
  cookie;
- `csrf_token`: the form token of a session, `HMAC-SHA256(session token,
  "ag-console-csrf-v1")` in hexadecimal. It is computed from the cookie of the request, so
  nothing is stored and a page can be rendered without asking the database; it is useless
  for finding the session token;
- `SessionView`: an admitted session, as the routes use it. Admission itself is the shared
  rule `agentguard.domain.sessions.session_refusal`, on the console's own read.
"""

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

from agentguard.domain.accounts import SessionKind

_CSRF_CONTEXT: Final = b"ag-console-csrf-v1"


def new_session_token() -> str:
    """256 random bits: 43 characters of [A-Za-z0-9_-]."""
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def csrf_token(session_token: str) -> str:
    return hmac.new(session_token.encode("ascii"), _CSRF_CONTEXT, hashlib.sha256).hexdigest()


@dataclass(frozen=True, slots=True)
class SessionView:
    """One admitted session. `token` and `csrf_token` are never shown in a repr."""

    token: str = field(repr=False)
    session_id: uuid.UUID
    account_id: uuid.UUID
    login_name: str = field(repr=False)
    generation: int
    kind: SessionKind
    ends_at: datetime  # the idle expiry, which is never past the absolute one
    # The database's `now()` when the console read the session (its own connection): the
    # clock of a confirmation token's `issued_at` and of its freshness (TASK-044).
    now: datetime

    @property
    def csrf_token(self) -> str:
        return csrf_token(self.token)
