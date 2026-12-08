"""DB-free tests of the gateway -> executor HTTP client (httpx MockTransport).

Everything but a well-formed 200 result must raise ExecutorUnavailableError, which the
gateway turns into a conditional UNKNOWN.
"""

import json
import uuid
from collections.abc import Callable

import httpx
import pytest
from pydantic import SecretStr

from agentguard.domain.actions import ActionState
from agentguard.executor.client import (
    EXECUTIONS_PATH,
    ExecutionResult,
    ExecutorUnavailableError,
    HttpExecutorClient,
    UnavailableCode,
    parse_result,
    result_body,
)

TOKEN = "unit-test-executor-token-" + "fedcba9876543210"
GRANT = uuid.UUID("00000000-0000-4000-8000-0000000000e1")
REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
RESULT = ExecutionResult(GRANT, REQUEST, ActionState.SUCCEEDED, "EXECUTED")

Handler = Callable[[httpx.Request], httpx.Response]


def _client(handler: Handler) -> HttpExecutorClient:
    return HttpExecutorClient(
        "http://executor:8001", SecretStr(TOKEN), 5.0, transport=httpx.MockTransport(handler)
    )


def _ok(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=result_body(RESULT))


def test_success_sends_only_the_grant_id_with_the_token_and_correlation_id() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _ok(request)

    assert _client(handler).execute(GRANT, CORRELATION) == RESULT
    [request] = seen
    assert request.method == "POST"
    assert str(request.url) == f"http://executor:8001{EXECUTIONS_PATH}"
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    assert request.headers.get_list("x-correlation-id") == [str(CORRELATION)]
    assert json.loads(request.content) == {"grant_id": str(GRANT)}


def _raise(exc: Exception) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc

    return handler


def _respond(status: int, content: bytes = b"") -> Handler:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=content)

    return handler


def _json(document: object) -> bytes:
    return json.dumps(document).encode()


GOOD = result_body(RESULT)


@pytest.mark.parametrize(
    ("handler", "code"),
    [
        (_raise(httpx.ReadTimeout("slow")), UnavailableCode.TIMEOUT),
        (_raise(httpx.ConnectTimeout("slow")), UnavailableCode.TIMEOUT),
        (_raise(httpx.ConnectError("refused")), UnavailableCode.CONNECTION_ERROR),
        (_raise(httpx.RemoteProtocolError("dropped")), UnavailableCode.CONNECTION_ERROR),
        (_respond(500), UnavailableCode.HTTP_STATUS),
        (_respond(503), UnavailableCode.HTTP_STATUS),
        (_respond(401), UnavailableCode.HTTP_STATUS),
        (_respond(409), UnavailableCode.HTTP_STATUS),
        (_respond(201, _json(GOOD)), UnavailableCode.HTTP_STATUS),
        (_respond(307), UnavailableCode.HTTP_STATUS),
        (_respond(200, b"not json"), UnavailableCode.INVALID_RESPONSE),
        (_respond(200, _json({**GOOD, "extra": 1})), UnavailableCode.INVALID_RESPONSE),
        (_respond(200, _json({**GOOD, "state": "DONE"})), UnavailableCode.INVALID_RESPONSE),
        (_respond(200, _json({**GOOD, "grant_id": "x"})), UnavailableCode.INVALID_RESPONSE),
        (
            _respond(200, _json({**GOOD, "grant_id": str(uuid.uuid4())})),
            UnavailableCode.INVALID_RESPONSE,
        ),
        (_respond(200, _json({**GOOD, "reason_code": "x y"})), UnavailableCode.INVALID_RESPONSE),
    ],
    ids=[
        "read-timeout",
        "connect-timeout",
        "connect-error",
        "dropped",
        "500",
        "503",
        "401",
        "409",
        "201",
        "redirect",
        "not-json",
        "extra-field",
        "bad-state",
        "bad-grant",
        "other-grant",
        "bad-reason",
    ],
)
def test_anything_but_a_valid_200_is_unavailable(handler: Handler, code: UnavailableCode) -> None:
    with pytest.raises(ExecutorUnavailableError) as excinfo:
        _client(handler).execute(GRANT, CORRELATION)
    assert excinfo.value.code is code
    assert TOKEN not in str(excinfo.value)


def test_parse_result_round_trips() -> None:
    assert parse_result(_json(result_body(RESULT))) == RESULT


def test_environment_proxies_are_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    # The token must never be sent through a proxy configured in the environment.
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:3128")
    assert _client(_ok).execute(GRANT, CORRELATION) == RESULT
