"""The console's calls to the gateway (ADR-004 §2 "P2", §5; TASK-042).

Each call carries the service token, the browser's session token and the request's
correlation id, and nothing about who the reviewer is: the gateway finds that out. There is
one route yet, `GET /internal/v1/console/session`.

Three answers are possible, and no other is guessed:

- the fields of a live session, if the body has exactly the expected shape;
- `SessionEnded`: 401 `SESSION_INVALID`. The gateway is the only one that can tell that the
  reviewer was disabled, so the console ends the session on its word;
- `GatewayUnavailableError`: everything else, a refused service token included. The page is
  the fixed 503.
"""

import asyncio
from enum import Enum
from typing import Annotated, Final, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError

from agentguard.correlation import CORRELATION_ID_HEADER, current_correlation, get_logger

logger = get_logger(__name__)

GATEWAY_TIMEOUT_SECONDS: Final = 5.0
MAX_ANSWER_BYTES: Final = 65536
_SESSION_PATH: Final = "/internal/v1/console/session"
_SESSION_INVALID: Final = "SESSION_INVALID"

_Text = Annotated[str, Field(min_length=1, max_length=200)]


class _Exact(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class GatewayTenant(_Exact):
    slug: _Text
    name: _Text


class GatewayReviewer(_Exact):
    name: _Text


class GatewaySession(_Exact):
    tenant: GatewayTenant
    reviewer: GatewayReviewer
    tools: list[_Text]


class _Problem(BaseModel):
    """The one field of a problem document that is read."""

    code: str


class SessionEnded(Enum):
    SESSION_ENDED = "session ended"


SESSION_ENDED: Final = SessionEnded.SESSION_ENDED


class GatewayUnavailableError(Exception):
    """No usable answer. Fixed text."""

    def __init__(self) -> None:
        super().__init__("the gateway gave no usable answer")


class Gateway(Protocol):
    async def session(self, session_token: str) -> GatewaySession | SessionEnded: ...


class HttpGateway:
    """A new connection per call, no redirect, no proxy from the environment."""

    def __init__(
        self,
        gateway_url: str,
        service_token: SecretStr,
        timeout_seconds: float = GATEWAY_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = f"{gateway_url}{_SESSION_PATH}"
        self._service_token = service_token
        self._timeout = timeout_seconds
        self._transport = transport  # tests only

    async def session(self, session_token: str) -> GatewaySession | SessionEnded:
        headers = {
            "Authorization": f"Bearer {self._service_token.get_secret_value()}",
            "X-Console-Session": session_token,
        }
        correlation_id = current_correlation()
        if correlation_id is not None:
            headers[CORRELATION_ID_HEADER] = str(correlation_id)
        try:
            async with (
                asyncio.timeout(self._timeout),
                httpx.AsyncClient(
                    timeout=self._timeout,
                    follow_redirects=False,
                    trust_env=False,
                    transport=self._transport,
                ) as client,
                client.stream("GET", self._url, headers=headers) as response,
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
        return _session_answer(status, bytes(body))


def _session_answer(status: int, body: bytes) -> GatewaySession | SessionEnded:
    try:
        if status == 200:
            return GatewaySession.model_validate_json(body)
        if status == 401 and _Problem.model_validate_json(body).code == _SESSION_INVALID:
            return SESSION_ENDED
    except ValidationError as exc:
        # Its text quotes the input: the type name only.
        logger.error("gateway answer refused: %s", type(exc).__name__)
        raise GatewayUnavailableError from None
    logger.error("gateway answer refused: status %d", status)
    raise GatewayUnavailableError
