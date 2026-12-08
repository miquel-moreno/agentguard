"""Gateway -> executor call and the wire format of its result.

The gateway sends only `{"grant_id": "<uuid>"}` with `Authorization: Bearer <service
token>` and `X-Correlation-Id: <the request's correlation id>`. It never sends arguments:
the executor reads them from the database. The correlation id only goes into the
executor's logs; the executor decides from the grant alone.

Anything but a well-formed 200 result (timeout, connection error, any other status, a
malformed body) raises ExecutorUnavailableError. The gateway then records `UNKNOWN`
with a conditional update, because it cannot tell whether T4 committed. It never
retries: a retry is a new client request (ADR-002).
"""

import re
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import httpx
from pydantic import SecretStr

from agentguard.correlation import CORRELATION_ID_HEADER
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json

EXECUTIONS_PATH = "/internal/v1/executions"
MAX_RESULT_BYTES = 4 * 1024

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")
_REASON_CODE = re.compile(r"[A-Z][A-Z_]{0,63}")
_RESULT_FIELDS = frozenset({"grant_id", "request_id", "state", "reason_code"})


class UnavailableCode(StrEnum):
    TIMEOUT = "TIMEOUT"
    CONNECTION_ERROR = "CONNECTION_ERROR"
    HTTP_STATUS = "HTTP_STATUS"
    INVALID_RESPONSE = "INVALID_RESPONSE"


class ExecutorUnavailableError(Exception):
    """The executor's outcome is unknown to the caller. `code` is safe to log."""

    def __init__(self, code: UnavailableCode) -> None:
        super().__init__(code.value)
        self.code = code


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    grant_id: uuid.UUID
    request_id: uuid.UUID
    state: ActionState
    reason_code: str


def result_body(result: ExecutionResult) -> dict[str, JsonValue]:
    return {
        "grant_id": str(result.grant_id),
        "request_id": str(result.request_id),
        "state": result.state.value,
        "reason_code": result.reason_code,
    }


def parse_result(raw: bytes) -> ExecutionResult:
    """Parse a 200 body strictly, or raise ExecutorUnavailableError(INVALID_RESPONSE)."""
    invalid = ExecutorUnavailableError(UnavailableCode.INVALID_RESPONSE)
    try:
        document = parse_strict_json(raw, MAX_RESULT_BYTES)
    except StrictJsonError:
        raise invalid from None
    if not isinstance(document, dict) or document.keys() != _RESULT_FIELDS:
        raise invalid
    grant_id = document["grant_id"]
    request_id = document["request_id"]
    state = document["state"]
    reason_code = document["reason_code"]
    if not (
        isinstance(grant_id, str)
        and isinstance(request_id, str)
        and isinstance(state, str)
        and isinstance(reason_code, str)
        and _UUID_TEXT.fullmatch(grant_id)
        and _UUID_TEXT.fullmatch(request_id)
        and state in ActionState.__members__
        and _REASON_CODE.fullmatch(reason_code)
    ):
        raise invalid
    return ExecutionResult(
        uuid.UUID(grant_id), uuid.UUID(request_id), ActionState(state), reason_code
    )


class ExecutorClient(Protocol):
    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        """Ask the executor to run T4; raise ExecutorUnavailableError if the outcome is
        not known. `correlation_id` (the request's) is for the executor's logs only."""

    def close(self) -> None:
        """Release connections."""


class HttpExecutorClient:
    def __init__(
        self,
        base_url: str,
        token: SecretStr,
        timeout_seconds: float,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._token = token
        # trust_env=False: no proxy or netrc from the environment may see the token.
        self._client = httpx.Client(
            base_url=base_url,
            timeout=timeout_seconds,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        try:
            response = self._client.post(
                EXECUTIONS_PATH,
                json={"grant_id": str(grant_id)},
                headers={
                    "Authorization": f"Bearer {self._token.get_secret_value()}",
                    CORRELATION_ID_HEADER: str(correlation_id),
                },
            )
        except httpx.TimeoutException:
            raise ExecutorUnavailableError(UnavailableCode.TIMEOUT) from None
        except httpx.HTTPError:
            raise ExecutorUnavailableError(UnavailableCode.CONNECTION_ERROR) from None
        if response.status_code != 200:
            raise ExecutorUnavailableError(UnavailableCode.HTTP_STATUS)
        result = parse_result(response.content)
        if result.grant_id != grant_id:
            raise ExecutorUnavailableError(UnavailableCode.INVALID_RESPONSE)
        return result

    def close(self) -> None:
        self._client.close()
