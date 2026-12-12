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
- **An earlier ambiguity is kept** (TASK-035, post-release review PR-01). A `Conflict`
  or a `Rejected` is returned only when it answers the call's **first** attempt. If an
  earlier attempt of the same call ended without a trusted answer (any retryable cause
  above: a timeout, a transport error, a 502/503/504 or other 5xx, an answer that fails
  the checks below) and a later attempt gets a 409 or another 4xx, the call returns
  `NotConfirmed` with cause `PRIOR_ATTEMPT_UNCERTAIN` at once (no further attempt):
  the earlier attempt may have committed, and a 401 (a key revoked meanwhile), a 403 or
  a 409 is an answer about the later attempt only, never proof that nothing exists.
  `NotConfirmed.answer_code` then carries that later answer's fixed code
  (`rejection_code`: its problem `code` when valid, else `HTTP_<status>`); it is left
  out of equality. The caller keeps the intent unresolved and replays the same key
  later, exactly as for any other `NotConfirmed`.
- **A 200/201 is trusted only after these checks** (TASK-022, second external review
  R02; TASK-027, closing review F01). Exactly what is validated:
  - the body is decoded (its `Content-Encoding`); a body that cannot be decoded
    (`httpx.DecodingError`, or any other `httpx.HTTPError` while the answer is read) is
    unconfirmed;
  - the body is parsed strictly (`agentguard.domain.strict_json.parse_strict_json`, at
    most `MAX_RESPONSE_BYTES`): UTF-8 without a byte-order mark, no duplicate key at any
    depth, no `NaN`/`Infinity`/`-Infinity`, no fraction or exponent (the gateway answers
    with strings, integers and null only), at most 32 levels of nesting. Canonical form
    is **not** required;
  - the document is a JSON object, `id` a string that parses as a UUID and `state` a
    string in the API's public states (`agentguard.domain.actions.PUBLIC_STATES`, the
    states a stored request can be in; never RECEIVED or an unknown name).
  A 200/201 that fails any check is treated like a lost answer: `INVALID_RESPONSE`, the
  same key and the same body bytes again, and `NotConfirmed` once the attempts are
  exhausted. It never becomes a known state. Other fields are not validated.
- **Unknown exceptions propagate.** Only httpx's own errors are caught; anything else
  (a bug, an unexpected library error) escapes `submit` so it is never mistaken for an
  answer. The orchestrator (Phase 4, acceptance criterion P4-A2) owns recovery from that
  case: it recovers with the same persisted key and body, never with a new intent.

Phase 4 condition: the orchestrator persists the intent, its key and its body outside the
model before the first `submit`, and never creates a new intent (a new key) after
`NotConfirmed`, `OperatorNeeded` or an exception: it replays the same key later or hands
over to an operator. The model never decides retries. Across calls the client keeps no
state: an orchestrator that resends an intent whose earlier outcome was unknown must not
treat a `Rejected` or `Conflict` of the resend as final either (TASK-035; the demo
agent's journal records NEEDS_RECONCILIATION, ADR-003 Amendment 6).

TASK-029 (ADR-003 Amendment 1):
- `submit_bytes(key, content)` sends `content` **as is** (the bytes the orchestrator's
  journal stores), with the same headers, retries and classification; every retry sends
  the identical object. `submit(key, body)` serializes with `serialize_body`, the one
  serialization, and delegates to it.
- `Recorded` and `OperatorNeeded` carry `reason_code`: the answer's
  `decision.reason_code` when it is a `str` matching `REASON_CODE`, else `None`. It is
  read only **after** the answer was classified as above, so it can never turn an answer
  that fails a check into `Recorded`. It is left out of equality (`compare=False`).

Only httpx; the transport is injectable, so the client is testable offline. Nothing is
logged; the API key never leaves the Authorization header. The helpers below
(`http_client`, `request_headers`, `parse_answer`, `answer_envelope`, `valid_code`) are
shared with the read helper `agentguard.client.read`.
"""

import json
import re
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

import httpx
from pydantic import SecretStr

from agentguard.domain.actions import PUBLIC_STATES
from agentguard.domain.canonical import JsonValue
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json

ACTIONS_PATH: Final = "/v1/actions"
IDEMPOTENCY_KEY_HEADER: Final = "Idempotency-Key"
INTENT_KEY: Final = re.compile(r"[A-Za-z0-9_-]{1,128}")  # the gateway's key format
# A decision reason code or a state as the client passes it on (ASCII only, fullmatch).
REASON_CODE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}")

# The only `state` values a 2xx may carry (the API's own enum, not a copied list).
ANSWER_STATES: Final = frozenset(state.value for state in PUBLIC_STATES)
# Decided, but the effect is not known (yet): never resolved by a new key.
OPERATOR_STATES: Final = frozenset({"UNKNOWN", "EXECUTING", "AUTHORIZED"})
# Answers worth replaying with the same key (the outcome may exist).
RETRYABLE_STATUSES: Final = frozenset({502, 503, 504})
# `NotConfirmed.cause` when a 409 or another 4xx followed an attempt without a trusted
# answer in the same call (TASK-035, PR-01).
PRIOR_ATTEMPT_UNCERTAIN: Final = "PRIOR_ATTEMPT_UNCERTAIN"

DEFAULT_MAX_ATTEMPTS: Final = 3
DEFAULT_BACKOFF_SECONDS: Final = 1.0
DEFAULT_TIMEOUT_SECONDS: Final = 10.0
# Largest answer body parsed; a gateway answer is a few hundred bytes. Larger: unverifiable.
MAX_RESPONSE_BYTES: Final = 64 * 1024


def new_intent_key() -> str:
    """A fresh idempotency key for a **new** intent; store it with the intent."""
    return f"intent-{uuid.uuid4().hex}"


def serialize_body(body: Mapping[str, JsonValue]) -> bytes:
    """The request body bytes `submit` sends: compact JSON, keys in the given order,
    ASCII escapes. The one serialization (the Phase 4 journal stores these bytes)."""
    return json.dumps(dict(body), separators=(",", ":")).encode("utf-8")


def validate_intent_key(intent_key: str) -> None:
    if not isinstance(intent_key, str) or INTENT_KEY.fullmatch(intent_key) is None:
        raise ValueError("intent_key must be 1-128 characters of [A-Za-z0-9_-]")


def valid_code(value: object) -> str | None:
    """`value` if it is a `str` matching `REASON_CODE`, else None (never raises)."""
    return value if isinstance(value, str) and REASON_CODE.fullmatch(value) else None


def rejection_code(http_status: int, code: str | None) -> str:
    """The fixed code of a 4xx answer: its problem `code` if valid, else
    `HTTP_<status>` (TASK-035: the code of a rejection that could not settle an
    uncertain intent)."""
    return valid_code(code) or f"HTTP_{int(http_status)}"


@dataclass(frozen=True, slots=True)
class Recorded:
    """The request exists and its state is known (final, or awaiting a reviewer)."""

    request_id: uuid.UUID
    state: str
    http_status: int
    attempts: int
    reason_code: str | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class OperatorNeeded:
    """Decided, outcome not known: do not retry with a new key; an operator reconciles."""

    request_id: uuid.UUID
    state: str
    reason_code: str | None = field(default=None, compare=False)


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
    """Every attempt failed (503, timeout, transport error, unreadable answer), or a
    rejection or conflict followed such a failure (`PRIOR_ATTEMPT_UNCERTAIN`). The
    request may exist: replay the same key later; never create a new intent for it.
    `answer_code`: for `PRIOR_ATTEMPT_UNCERTAIN` only, the later answer's
    `rejection_code`; else None. Not part of equality."""

    attempts: int
    cause: str
    answer_code: str | None = field(default=None, compare=False)


IntentResult = Recorded | OperatorNeeded | Conflict | Rejected | NotConfirmed


class _RetryableError(Exception):
    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


def parse_answer(response: httpx.Response) -> JsonValue:
    """The strictly parsed body, or None when it is not strict JSON (not UTF-8, a
    duplicate key, a non-standard constant, a fraction, too deep or too large)."""
    try:
        return parse_strict_json(response.content, MAX_RESPONSE_BYTES)
    except StrictJsonError:
        return None


def _code(response: httpx.Response) -> str | None:
    document = parse_answer(response)
    code = document.get("code") if isinstance(document, dict) else None
    return code if isinstance(code, str) else None


def answer_envelope(document: JsonValue) -> tuple[uuid.UUID, str] | None:
    """`(id, state)` of a parsed action body, or None for anything else: not a JSON
    object, an `id` that is not a UUID string, a `state` outside the public states.
    Types are checked before use, so nothing is raised."""
    if not isinstance(document, dict):
        return None
    raw_id = document.get("id")
    state = document.get("state")
    if not isinstance(raw_id, str) or not isinstance(state, str) or state not in ANSWER_STATES:
        return None
    try:
        return uuid.UUID(raw_id), state
    except ValueError:
        return None


def decision_reason_code(document: JsonValue) -> str | None:
    """The answer's `decision.reason_code` if valid (`valid_code`), else None."""
    decision = document.get("decision") if isinstance(document, dict) else None
    return valid_code(decision.get("reason_code")) if isinstance(decision, dict) else None


def request_headers(api_key: SecretStr, intent_key: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {api_key.get_secret_value()}",
        "Content-Type": "application/json",
        IDEMPOTENCY_KEY_HEADER: intent_key,
    }


def http_client(
    base_url: str, transport: httpx.BaseTransport | None, timeout_seconds: float
) -> httpx.Client:
    # trust_env=False: no proxy or netrc from the environment sees the API key.
    return httpx.Client(
        base_url=base_url,
        timeout=timeout_seconds,
        transport=transport,
        follow_redirects=False,
        trust_env=False,
    )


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
        self._client = http_client(base_url, transport, timeout_seconds)

    def close(self) -> None:
        self._client.close()

    def submit(self, intent_key: str, body: Mapping[str, JsonValue]) -> IntentResult:
        """Submit the intent identified by `intent_key` (see the module docstring)."""
        validate_intent_key(intent_key)
        return self.submit_bytes(intent_key, serialize_body(body))

    def submit_bytes(self, intent_key: str, content: bytes) -> IntentResult:
        """Submit the intent identified by `intent_key` with `content` as the body,
        exactly as given: never parsed or re-serialized. Every attempt sends this same
        object. Otherwise as `submit` (see the module docstring)."""
        validate_intent_key(intent_key)
        if type(content) is not bytes:  # immutable bytes only: the journal's exact body
            raise TypeError("content must be bytes")
        headers = request_headers(self._api_key, intent_key)
        cause = "NOT_ATTEMPTED"
        for attempt in range(1, self._max_attempts + 1):
            if attempt > 1:
                self._sleep(self._backoff_seconds)
            try:
                result = self._attempt(content, headers, attempt)
            except _RetryableError as retry:
                cause = retry.cause
                continue
            if attempt > 1 and isinstance(result, Conflict | Rejected):
                # An earlier attempt of this call may have committed (TASK-035, PR-01).
                status = 409 if isinstance(result, Conflict) else result.http_status
                return NotConfirmed(
                    attempts=attempt,
                    cause=PRIOR_ATTEMPT_UNCERTAIN,
                    answer_code=rejection_code(status, result.code),
                )
            return result
        return NotConfirmed(attempts=self._max_attempts, cause=cause)

    def _attempt(self, content: bytes, headers: Mapping[str, str], attempt: int) -> IntentResult:
        try:
            response = self._client.post(ACTIONS_PATH, content=content, headers=dict(headers))
        except httpx.TimeoutException:
            raise _RetryableError("TIMEOUT") from None
        except httpx.TransportError:
            raise _RetryableError("CONNECTION_ERROR") from None
        except httpx.HTTPError:
            # httpx.DecodingError (the body does not match its Content-Encoding) or any
            # other httpx error while the answer is read: there is no answer to trust.
            # Only httpx's errors: an unknown exception propagates (module docstring).
            raise _RetryableError("INVALID_RESPONSE") from None
        status = response.status_code
        if status in (200, 201):
            document = parse_answer(response)
            envelope = answer_envelope(document)
            if envelope is None:
                raise _RetryableError("INVALID_RESPONSE")
            request_id, state = envelope
            # Classified above; the reason code is read only now and never changes that.
            reason_code = decision_reason_code(document)
            if state in OPERATOR_STATES:
                return OperatorNeeded(request_id=request_id, state=state, reason_code=reason_code)
            return Recorded(
                request_id=request_id,
                state=state,
                http_status=status,
                attempts=attempt,
                reason_code=reason_code,
            )
        if status == 409:
            return Conflict(code=_code(response))
        if status in RETRYABLE_STATUSES:
            raise _RetryableError(f"HTTP_{status}")
        if 400 <= status < 500:
            return Rejected(http_status=status, code=_code(response))
        raise _RetryableError(f"HTTP_{status}")  # any other answer: the outcome is not confirmed
