"""Reference client for submitting one intent safely (TASK-017, audit finding M05).

The client contract (ADR-002 "Client contract", docs/ARCHITECTURE.md "State semantics
for clients"):

- **One intent = one idempotency key.** The caller generates the key once
  (`new_intent_key`) when it forms the intent, stores it with the intent, and passes
  it to every `submit` for that intent. `submit` never generates a key.
- **503, timeout or any transport error: replay the same key.** The gateway may have
  committed (T1) before the failure, or its answer may have been lost; a replay with
  the same key reads the stored request and never creates a second one. `submit`
  re-sends the identical body with the identical key, at most `max_attempts` times in
  total, with a fixed backoff; then it returns `NotConfirmed` (the outcome may exist:
  replay the same key later, never a new one).
- **UNKNOWN, EXECUTING or AUTHORIZED in an answer: `OperatorNeeded`.** The decision
  was taken but its effect is not (yet) known; a new key would be a second intent and
  could refund twice. No further call is made; an operator reconciles the request.
- **409: `Conflict`** (the key was used for a different body); other 4xx: `Rejected`
  (nothing to retry: fix the call). Any other state (SUCCEEDED, PENDING_APPROVAL,
  DENIED, REJECTED, EXPIRED, REVOKED, FAILED): `Recorded`.
- **Every 2xx is validated** (TASK-022, second external review R02): the body is a JSON
  object, `id` a string that parses as a UUID and `state` a string in the API's public
  states (`agentguard.domain.actions.PUBLIC_STATES`, the states a stored request can be
  in; never RECEIVED or an unknown name). Anything else is treated like a lost answer:
  `INVALID_RESPONSE`, the same key and body again, and `NotConfirmed` once the attempts
  are exhausted. A malformed answer never raises out of `submit` and never becomes a
  known state.

Phase 4 condition: the orchestrator persists the intent and its key outside the model
before the first `submit`, and never creates a new intent (a new key) after
`NotConfirmed` or `OperatorNeeded`: it replays the same key later or hands over to an
operator. The model never decides retries.

Only httpx; the transport is injectable, so the client is testable offline. Nothing is
logged; the API key never leaves the Authorization header.
"""

import json
import re
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Final

import httpx
from pydantic import SecretStr

from agentguard.domain.actions import PUBLIC_STATES
from agentguard.domain.canonical import JsonValue

ACTIONS_PATH: Final = "/v1/actions"
IDEMPOTENCY_KEY_HEADER: Final = "Idempotency-Key"
INTENT_KEY: Final = re.compile(r"[A-Za-z0-9_-]{1,128}")  # the gateway's key format

# The only `state` values a 2xx may carry (the API's own enum, not a copied list).
ANSWER_STATES: Final = frozenset(state.value for state in PUBLIC_STATES)
# Decided, but the effect is not known (yet): never resolved by a new key.
OPERATOR_STATES: Final = frozenset({"UNKNOWN", "EXECUTING", "AUTHORIZED"})
# Answers worth replaying with the same key (the outcome may exist).
RETRYABLE_STATUSES: Final = frozenset({502, 503, 504})

DEFAULT_MAX_ATTEMPTS: Final = 3
DEFAULT_BACKOFF_SECONDS: Final = 1.0
DEFAULT_TIMEOUT_SECONDS: Final = 10.0


def new_intent_key() -> str:
    """A fresh idempotency key for a **new** intent; store it with the intent."""
    return f"intent-{uuid.uuid4().hex}"


@dataclass(frozen=True, slots=True)
class Recorded:
    """The request exists and its state is known (final, or awaiting a reviewer)."""

    request_id: uuid.UUID
    state: str
    http_status: int
    attempts: int


@dataclass(frozen=True, slots=True)
class OperatorNeeded:
    """Decided, outcome not known: do not retry with a new key; an operator reconciles."""

    request_id: uuid.UUID
    state: str


@dataclass(frozen=True, slots=True)
class Conflict:
    """409: the key belongs to a different request (or another conflict)."""

    code: str | None


@dataclass(frozen=True, slots=True)
class Rejected:
    """A 4xx other than 409: the call itself is not acceptable; nothing to retry."""

    http_status: int
    code: str | None


@dataclass(frozen=True, slots=True)
class NotConfirmed:
    """Every attempt failed (503, timeout, transport error, unreadable answer). The
    request may exist: replay the same key later; never create a new intent for it."""

    attempts: int
    cause: str


IntentResult = Recorded | OperatorNeeded | Conflict | Rejected | NotConfirmed


class _RetryableError(Exception):
    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


def _document(response: httpx.Response) -> object:
    """The parsed body, or None when it is not JSON (also too deeply nested to parse)."""
    try:
        document: object = json.loads(response.content)
    except (ValueError, RecursionError):  # ValueError includes UnicodeDecodeError
        return None
    return document


def _code(response: httpx.Response) -> str | None:
    document = _document(response)
    code = document.get("code") if isinstance(document, dict) else None
    return code if isinstance(code, str) else None


def _action(response: httpx.Response) -> tuple[uuid.UUID, str]:
    """`(id, state)` of a 200/201 action body, or `_RetryableError("INVALID_RESPONSE")`
    for anything else: not a JSON object, an `id` that is not a UUID string, a `state`
    outside the public states. Types are checked before use, so nothing else is raised."""
    document = _document(response)
    if not isinstance(document, dict):
        raise _RetryableError("INVALID_RESPONSE")
    raw_id = document.get("id")
    state = document.get("state")
    if not isinstance(raw_id, str) or not isinstance(state, str) or state not in ANSWER_STATES:
        raise _RetryableError("INVALID_RESPONSE")
    try:
        request_id = uuid.UUID(raw_id)
    except ValueError:
        raise _RetryableError("INVALID_RESPONSE") from None
    return request_id, state


class IntentClient:
    def __init__(
        self,
        base_url: str,
        api_key: SecretStr,
        *,
        transport: httpx.BaseTransport | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        backoff_seconds: float = DEFAULT_BACKOFF_SECONDS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if backoff_seconds < 0:
            raise ValueError("backoff_seconds must not be negative")
        self._api_key = api_key
        self._max_attempts = max_attempts
        self._backoff_seconds = backoff_seconds
        self._sleep = sleep
        # trust_env=False: no proxy or netrc from the environment sees the API key.
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout_seconds,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )

    def close(self) -> None:
        self._client.close()

    def submit(self, intent_key: str, body: Mapping[str, JsonValue]) -> IntentResult:
        """Submit the intent identified by `intent_key` (see the module docstring)."""
        if not isinstance(intent_key, str) or INTENT_KEY.fullmatch(intent_key) is None:
            raise ValueError("intent_key must be 1-128 characters of [A-Za-z0-9_-]")
        content = json.dumps(dict(body), separators=(",", ":")).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Content-Type": "application/json",
            IDEMPOTENCY_KEY_HEADER: intent_key,
        }
        cause = "NOT_ATTEMPTED"
        for attempt in range(1, self._max_attempts + 1):
            if attempt > 1:
                self._sleep(self._backoff_seconds)
            try:
                return self._attempt(content, headers, attempt)
            except _RetryableError as retry:
                cause = retry.cause
        return NotConfirmed(attempts=self._max_attempts, cause=cause)

    def _attempt(self, content: bytes, headers: Mapping[str, str], attempt: int) -> IntentResult:
        try:
            response = self._client.post(ACTIONS_PATH, content=content, headers=dict(headers))
        except httpx.TimeoutException:
            raise _RetryableError("TIMEOUT") from None
        except httpx.TransportError:
            raise _RetryableError("CONNECTION_ERROR") from None
        status = response.status_code
        if status in (200, 201):
            request_id, state = _action(response)
            if state in OPERATOR_STATES:
                return OperatorNeeded(request_id=request_id, state=state)
            return Recorded(
                request_id=request_id, state=state, http_status=status, attempts=attempt
            )
        if status == 409:
            return Conflict(code=_code(response))
        if status in RETRYABLE_STATUSES:
            raise _RetryableError(f"HTTP_{status}")
        if 400 <= status < 500:
            return Rejected(http_status=status, code=_code(response))
        raise _RetryableError(f"HTTP_{status}")  # any other answer: the outcome is not confirmed
