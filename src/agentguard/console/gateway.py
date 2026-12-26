"""The console's calls to the gateway (ADR-004 §2 "P2", §5; TASK-042, TASK-043).

Each call carries the service token, the browser's session token and the request's
correlation id, and nothing about who the reviewer is: the gateway finds that out. All of
them are reads: who is signed in, the overview's counts, one page of the queue, one approval;
and one is not: `decide` (TASK-044), whose answers are `Decision`s and never an exception.

Few answers are possible, and no other is guessed:

- the expected body, if it has exactly the expected shape;
- `SessionEnded`: 401 `SESSION_INVALID`. The gateway is the only one that can tell that the
  reviewer was disabled, so the console ends the session on its word;
- `Refused`: 404 `NOT_FOUND` for one approval, 400 `INVALID_CURSOR` for the queue;
- `GatewayUnavailableError`: everything else, a refused service token included. The page is
  the fixed 503: nothing is kept from an earlier answer, so nothing old can be shown.
"""

import asyncio
import json
import uuid
from enum import Enum
from typing import Annotated, Final, Protocol

import httpx
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, SecretStr, ValidationError

from agentguard.console.confirmation import Verb
from agentguard.correlation import CORRELATION_ID_HEADER, current_correlation, get_logger
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.review_facts import DecisionRefusal

logger = get_logger(__name__)

GATEWAY_TIMEOUT_SECONDS: Final = 5.0
# A decision runs T2 and, for an approval, the executor's call (ADR-004 §8: 20 s).
DECISION_TIMEOUT_SECONDS: Final = 20.0
MAX_ANSWER_BYTES: Final = 65536
QUEUE_PAGE_SIZE: Final = 20
_PREFIX: Final = "/internal/v1/console"
_SESSION_INVALID: Final = "SESSION_INVALID"

_Text = Annotated[str, Field(min_length=1, max_length=200)]
# A customer's name is any text, an empty one included. The gateway cuts it at 200.
_AnyName = Annotated[str, Field(max_length=200)]
_Minor = Annotated[int, Field(ge=0)]
_Count = Annotated[int, Field(ge=0)]
_Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
_Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
_Cursor = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,200}$")]


class _Exact(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# --- who is signed in ---------------------------------------------------------------------


class GatewayTenant(_Exact):
    slug: _Text
    name: _Text


class GatewayReviewer(_Exact):
    name: _Text


class GatewaySession(_Exact):
    tenant: GatewayTenant
    reviewer: GatewayReviewer
    tools: list[_Text]


# --- what is waiting ----------------------------------------------------------------------


class GatewayOverview(_Exact):
    pending: _Count
    decided_last_24h: dict[ActionState, _Count]
    needs_operator: _Count
    observed_at: AwareDatetime


class GatewayAction(_Exact):
    """From the immutable arguments of the request."""

    order_id: uuid.UUID
    order_label: _Text
    amount_minor: _Minor
    currency: _Currency


class GatewayName(_Exact):
    name: _AnyName


class GatewayQueueItem(_Exact):
    approval_id: uuid.UUID
    request_id: uuid.UUID
    action: GatewayAction | None
    customer: GatewayName | None
    expires_at: AwareDatetime


class GatewayQueue(_Exact):
    items: list[GatewayQueueItem]
    next_cursor: _Cursor | None
    observed_at: AwareDatetime


# --- one approval -------------------------------------------------------------------------


class GatewayAgent(_Exact):
    name: _Text


class GatewayTool(_Exact):
    id: _Text
    version: int


class GatewayCustomer(_Exact):
    name: _AnyName
    in_agent_scope: bool


class GatewayOrder(_Exact):
    total_minor: _Minor
    refunded_minor: _Minor
    currency: _Currency


class GatewayPolicy(_Exact):
    version: int
    rule_id: _Text | None
    status: _Text
    sha256: _Digest


class GatewayScale(_Exact):
    """The two limits, only when the policy has the demo policy's shape."""

    currency: _Currency
    automatic_limit_minor: Annotated[int, Field(gt=0)]
    approval_limit_minor: Annotated[int, Field(gt=0)]


class GatewayAtRequest(_Exact):
    amount_minor: _Minor
    observed_at: AwareDatetime


class GatewayNow(_Exact):
    refunded_before_minor: _Minor
    in_flight_before_minor: _Minor
    own_minor: _Minor
    total_minor: _Minor
    observed_at: AwareDatetime


class GatewayCumulative(_Exact):
    at_request: GatewayAtRequest | None
    now: GatewayNow | None


class GatewayDecided(_Exact):
    reviewer_name: _Text
    is_me: bool
    channel: _Text | None
    decided_at: AwareDatetime


class GatewayEvent(_Exact):
    event: _Text
    at: AwareDatetime
    reason_code: _Text | None


class GatewayApproval(_Exact):
    approval_id: uuid.UUID
    request_id: uuid.UUID
    args_fingerprint: _Digest
    agent: GatewayAgent
    tool: GatewayTool
    action: GatewayAction | None
    customer: GatewayCustomer | None
    order: GatewayOrder | None
    policy: GatewayPolicy | None
    scale: GatewayScale | None
    reason_code: _Text
    approval_status: ApprovalStatus
    request_state: ActionState
    requested_at: AwareDatetime
    expires_at: AwareDatetime
    observed_at: AwareDatetime
    approval_window_seconds: _Count
    cumulative: GatewayCumulative
    decided: GatewayDecided | None
    outcome_reason_code: _Text | None
    events: list[GatewayEvent]
    missing: dict[str, str]


# --- answers ------------------------------------------------------------------------------


class _Problem(BaseModel):
    """The one field of a problem document that is read."""

    code: str


class SessionEnded(Enum):
    SESSION_ENDED = "session ended"


SESSION_ENDED: Final = SessionEnded.SESSION_ENDED


class Refused(Enum):
    """The gateway understood the question and the answer is no."""

    NOT_FOUND = "NOT_FOUND"
    INVALID_CURSOR = "INVALID_CURSOR"


_REFUSALS: Final = {Refused.NOT_FOUND: 404, Refused.INVALID_CURSOR: 400}


class GatewayUnavailableError(Exception):
    """No usable answer. Fixed text."""

    def __init__(self) -> None:
        super().__init__("the gateway gave no usable answer")


class Decision(Enum):
    """What the console may conclude from the answer to a decision. Never what was decided:
    that is read back with `approval`.

    - `SENT`: a 2xx; T2 committed something;
    - `NOT_PENDING`: 409 with T2's code (`APPROVAL_NOT_PENDING`, `APPROVAL_EXPIRED`,
      `POLICY_REVOKED`): this decision was not recorded;
    - `REVIEW_MISMATCH`: 409 `REVIEW_MISMATCH`: nothing was done;
    - `UNCONFIRMED`: anything else, a timeout and a lost connection included. Nobody knows
      whether T2 ran, so nothing is inferred and nothing is sent again."""

    SENT = "SENT"
    NOT_PENDING = "NOT_PENDING"
    REVIEW_MISMATCH = "REVIEW_MISMATCH"
    UNCONFIRMED = "UNCONFIRMED"


_NOT_PENDING_CODES: Final = frozenset(
    {"APPROVAL_NOT_PENDING", "APPROVAL_EXPIRED", "POLICY_REVOKED"}
)


class Gateway(Protocol):
    async def session(self, session_token: str) -> GatewaySession | SessionEnded: ...

    async def overview(self, session_token: str) -> GatewayOverview | SessionEnded: ...

    async def queue(
        self, session_token: str, after: str | None
    ) -> GatewayQueue | SessionEnded | Refused: ...

    async def approval(
        self, session_token: str, approval_id: uuid.UUID
    ) -> GatewayApproval | SessionEnded | Refused: ...

    async def decide(
        self,
        session_token: str,
        approval_id: uuid.UUID,
        verb: Verb,
        request_id: uuid.UUID,
        args_fingerprint: str,
    ) -> Decision | SessionEnded | Refused: ...


class HttpGateway:
    """A new connection per call, no redirect, no proxy from the environment."""

    def __init__(
        self,
        gateway_url: str,
        service_token: SecretStr,
        timeout_seconds: float = GATEWAY_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
        decision_timeout_seconds: float = DECISION_TIMEOUT_SECONDS,
    ) -> None:
        self._base_url = f"{gateway_url}{_PREFIX}"
        self._service_token = service_token
        self._timeout = timeout_seconds
        self._decision_timeout = decision_timeout_seconds
        self._transport = transport  # tests only

    async def session(self, session_token: str) -> GatewaySession | SessionEnded:
        return _usable(_answer(GatewaySession, *await self._get("/session", session_token)))

    async def overview(self, session_token: str) -> GatewayOverview | SessionEnded:
        return _usable(_answer(GatewayOverview, *await self._get("/overview", session_token)))

    async def queue(
        self, session_token: str, after: str | None
    ) -> GatewayQueue | SessionEnded | Refused:
        query = {"status": "pending", "limit": str(QUEUE_PAGE_SIZE)}
        if after is not None:
            query["after"] = after
        answer = await self._get("/approvals", session_token, query)
        return _answer(GatewayQueue, *answer, Refused.INVALID_CURSOR)

    async def approval(
        self, session_token: str, approval_id: uuid.UUID
    ) -> GatewayApproval | SessionEnded | Refused:
        answer = await self._get(f"/approvals/{approval_id}", session_token)
        return _answer(GatewayApproval, *answer, Refused.NOT_FOUND)

    async def decide(
        self,
        session_token: str,
        approval_id: uuid.UUID,
        verb: Verb,
        request_id: uuid.UUID,
        args_fingerprint: str,
    ) -> Decision | SessionEnded | Refused:
        """One `POST`, never repeated (ADR-004 §8): the body is exactly the two values the
        reviewer confirmed. Nothing of the answer's body is used but a problem's code."""
        body = json.dumps(
            {"request_id": str(request_id), "args_fingerprint": args_fingerprint},
            separators=(",", ":"),
        ).encode("ascii")
        try:
            status, answer = await self._call(
                "POST",
                f"/approvals/{approval_id}/{verb.value}",
                session_token,
                content=body,
                timeout=self._decision_timeout,
            )
        except GatewayUnavailableError:
            return Decision.UNCONFIRMED
        return _decision(status, answer)

    async def _get(
        self, path: str, session_token: str, query: dict[str, str] | None = None
    ) -> tuple[int, bytes]:
        return await self._call("GET", path, session_token, query=query, timeout=self._timeout)

    async def _call(
        self,
        method: str,
        path: str,
        session_token: str,
        *,
        timeout: float,
        query: dict[str, str] | None = None,
        content: bytes | None = None,
    ) -> tuple[int, bytes]:
        headers = {
            "Authorization": f"Bearer {self._service_token.get_secret_value()}",
            "X-Console-Session": session_token,
        }
        if content is not None:
            headers["Content-Type"] = "application/json"
        correlation_id = current_correlation()
        if correlation_id is not None:
            headers[CORRELATION_ID_HEADER] = str(correlation_id)
        try:
            async with (
                asyncio.timeout(timeout),
                httpx.AsyncClient(
                    timeout=timeout,
                    follow_redirects=False,
                    trust_env=False,
                    transport=self._transport,
                ) as client,
                client.stream(
                    method,
                    f"{self._base_url}{path}",
                    headers=headers,
                    params=query,
                    content=content,
                ) as response,
            ):
                status = response.status_code
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_ANSWER_BYTES:
                        logger.error("gateway answer refused: too long")
                        raise GatewayUnavailableError
        except (httpx.HTTPError, TimeoutError) as exc:
            logger.warning("gateway call failed: %s", type(exc).__name__)
            raise GatewayUnavailableError from None
        return status, bytes(body)


def _answer[Body: BaseModel](
    model: type[Body], status: int, body: bytes, possible: Refused | None = None
) -> Body | SessionEnded | Refused:
    """The body as a `model`, the end of the session, or the one refusal that this route can
    give (`possible`)."""
    try:
        if status == 200:
            return model.model_validate_json(body)
        if status == 401 and _Problem.model_validate_json(body).code == _SESSION_INVALID:
            return SESSION_ENDED
        if (
            possible is not None
            and status == _REFUSALS[possible]
            and _Problem.model_validate_json(body).code == possible.value
        ):
            return possible
    except ValidationError as exc:
        # Its text quotes the input: the type name only.
        logger.error("gateway answer refused: %s", type(exc).__name__)
        raise GatewayUnavailableError from None
    logger.error("gateway answer refused: status %d", status)
    raise GatewayUnavailableError


def _decision(status: int, body: bytes) -> Decision | SessionEnded | Refused:
    """The answer to a decision. A body that is not the expected problem is `UNCONFIRMED`."""
    if 200 <= status < 300:
        return Decision.SENT
    if status in (401, 404, 409):
        try:
            code = _Problem.model_validate_json(body).code
        except ValidationError as exc:
            logger.error("gateway answer refused: %s", type(exc).__name__)
            return Decision.UNCONFIRMED
        if status == 401 and code == _SESSION_INVALID:
            return SESSION_ENDED
        if status == 404 and code == Refused.NOT_FOUND.value:
            return Refused.NOT_FOUND
        if status == 409 and code in _NOT_PENDING_CODES:
            return Decision.NOT_PENDING
        if status == 409 and code == DecisionRefusal.REVIEW_MISMATCH.value:
            return Decision.REVIEW_MISMATCH
    logger.error("gateway decision answer: status %d", status)
    return Decision.UNCONFIRMED


def _usable[Body: BaseModel](answer: Body | SessionEnded | Refused) -> Body | SessionEnded:
    """For the routes that have no refusal: `_answer` gives none without `possible`."""
    if isinstance(answer, Refused):
        raise GatewayUnavailableError
    return answer
