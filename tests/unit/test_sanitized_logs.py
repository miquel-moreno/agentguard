"""U2-U6 (TASK-018, external audit M02): no exception text or request data in logs or
error bodies, in both processes. DB-free.

Every test captures every record of every logger (`tests.support.capture_all_logs`) and
looks for synthetic `AGSENTINEL_*` markers; none is a real secret.

- U2 readiness: a probe raising `SQLAlchemyError` (audit §9.5) is a 503 with the marker
  in neither the body nor any record;
- U3 an unexpected exception in either app is a fixed 500 problem `INTERNAL_ERROR`,
  logged as one fixed line (type name + correlation id) and never propagated out of the
  ASGI app; the catch-all is the outermost layer and Starlette's ServerErrorMiddleware
  is not in the stack;
- U4 path, query, header, credential, correlation id, argument and body markers are never
  echoed in a body or header, nor logged; 404/405/422 from the framework are fixed
  problem+json (405 keeps `Allow`);
- U5 one access record per request: method, route template, status, duration and
  correlation id, never the raw path or query;
- U6 debug is refused outside an explicit `AGENTGUARD_ENV=dev|test`.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.errors import ServerErrorMiddleware
from starlette.types import Message, Receive, Scope, Send

from agentguard.api.actions import get_action_store, get_dispatcher
from agentguard.api.correlation import CorrelationIdMiddleware
from agentguard.api.dispatch import ActionDispatcher
from agentguard.api.health import readyz
from agentguard.auth.dependencies import get_credential_store
from agentguard.auth.keys import ApiKey
from agentguard.config import ConfigurationError, Settings
from agentguard.db import DatabaseProbe, get_database_probe
from agentguard.executor.client import EXECUTIONS_PATH
from agentguard.executor.main import create_app as create_executor_app
from agentguard.executor.main import get_execution_store
from agentguard.executor.service import ExecutionStore
from agentguard.main import create_app
from agentguard.persistence.actions import ActionStore
from agentguard.persistence.credentials import CredentialStore
from tests.support import RecordCapture, UnusedExecutor, capture_all_logs
from tests.unit.test_actions_api import AGENT, ORDER, FakeActions, FakeCredentials, FakeDispatcher
from tests.unit.test_executor_app import GRANT, TOKEN, FakeExecutions

READY = "AGSENTINEL_READY"
BOOM = "AGSENTINEL_BOOM"
PATH = "AGSENTINEL_PATH"
QUERY = "AGSENTINEL_QUERY"
HEADER = "AGSENTINEL_HEADER"
AUTH = "AGSENTINEL_AUTH"
CID = "AGSENTINEL_CID"
ARG = "AGSENTINEL_ARG"
BODY = "AGSENTINEL_BODY"
MARKERS = (READY, BOOM, PATH, QUERY, HEADER, AUTH, CID, ARG, BODY)

CORRELATION = "X-Correlation-Id"
PROBLEM_JSON = "application/problem+json"
ACCESS_LOGGER = "agentguard.access"
INTERNAL_ERROR_BODY = {
    "type": "about:blank",
    "title": "Internal Server Error",
    "status": 500,
    "detail": "The request could not be completed.",
    "code": "INTERNAL_ERROR",
}
NOT_FOUND_BODY = {
    "type": "about:blank",
    "title": "Not Found",
    "status": 404,
    "detail": "No such resource.",
    "code": "NOT_FOUND",
}
METHOD_NOT_ALLOWED_BODY = {
    "type": "about:blank",
    "title": "Method Not Allowed",
    "status": 405,
    "detail": "The method is not allowed for this resource.",
    "code": "METHOD_NOT_ALLOWED",
}
INVALID_REQUEST_BODY = {
    "type": "about:blank",
    "title": "Unprocessable Content",
    "status": 422,
    "detail": "The request is not valid.",
    "code": "INVALID_REQUEST",
}


# --- apps ---------------------------------------------------------------------------------


@dataclass
class Gateway:
    app: FastAPI
    key: ApiKey


def _gateway() -> Gateway:
    credentials, actions = FakeCredentials(), FakeActions()
    dispatcher = FakeDispatcher(actions)
    application = create_app(Settings(), executor_client=UnusedExecutor())

    def credential_store() -> CredentialStore:
        return credentials

    def action_store() -> ActionStore:
        return actions

    def fake_dispatcher() -> ActionDispatcher:
        return dispatcher

    application.dependency_overrides[get_credential_store] = credential_store
    application.dependency_overrides[get_action_store] = action_store
    application.dependency_overrides[get_dispatcher] = fake_dispatcher
    return Gateway(application, credentials.add(AGENT))


def _executor() -> FastAPI:
    application = create_executor_app(Settings(executor_token=SecretStr(TOKEN)))
    executions = FakeExecutions()

    def store() -> ExecutionStore:
        return executions

    application.dependency_overrides[get_execution_store] = store
    return application


@pytest.fixture
def gateway() -> Gateway:
    return _gateway()


@pytest.fixture
def executor() -> FastAPI:
    return _executor()


@pytest.fixture
def logs() -> Iterator[RecordCapture]:
    with capture_all_logs() as capture:
        yield capture


def _assert_clean(response: httpx.Response, logs: RecordCapture) -> None:
    for marker in MARKERS:
        assert marker not in response.text, marker
        for name, value in response.headers.multi_items():
            assert marker not in name and marker not in value, marker
    assert logs.containing(*MARKERS) == []


def _correlation(response: httpx.Response) -> uuid.UUID:
    [value] = response.headers.get_list(CORRELATION)
    return uuid.UUID(value)


# --- U2 readiness -------------------------------------------------------------------------


class _RaisingProbe:
    def __init__(self, error: Exception) -> None:
        self.error = error

    def ping(self) -> None:
        raise self.error


def test_u2_readiness_exception_text_reaches_no_log(logs: RecordCapture) -> None:
    # Audit §9.5, verbatim in substance: the route called directly.
    response = readyz(_RaisingProbe(SQLAlchemyError(READY)))
    assert response.status_code == 503
    assert READY.encode() not in bytes(response.body)
    assert logs.containing(READY) == []
    [record] = [r for r in logs.records if r.name == "agentguard.api.health"]
    assert record.levelno == logging.WARNING
    assert record.exc_info is None and record.stack_info is None
    assert record.getMessage().endswith("readiness check failed: SQLAlchemyError")


def test_u2_readiness_over_http(gateway: Gateway, logs: RecordCapture) -> None:
    def probe() -> DatabaseProbe:
        return _RaisingProbe(SQLAlchemyError(READY))

    gateway.app.dependency_overrides[get_database_probe] = probe
    with TestClient(gateway.app) as client:
        response = client.get("/readyz")
    assert response.status_code == 503
    assert response.headers["content-type"] == PROBLEM_JSON
    _assert_clean(response, logs)


# --- U3 unexpected exceptions --------------------------------------------------------------


def _raise_boom() -> Any:
    raise RuntimeError(BOOM)


def _boom_gateway() -> tuple[FastAPI, Callable[[TestClient], httpx.Response]]:
    application = _gateway().app
    application.dependency_overrides[get_database_probe] = _raise_boom
    return application, lambda client: client.get("/readyz")


def _boom_executor() -> tuple[FastAPI, Callable[[TestClient], httpx.Response]]:
    application = _executor()
    application.dependency_overrides[get_execution_store] = _raise_boom
    return application, lambda client: client.post(
        EXECUTIONS_PATH,
        content=json.dumps({"grant_id": str(GRANT)}).encode(),
        headers={"Authorization": f"Bearer {TOKEN}"},
    )


BOOM_APPS = {"gateway": _boom_gateway, "executor": _boom_executor}


@pytest.mark.parametrize("which", sorted(BOOM_APPS))
def test_u3_unexpected_exception_is_a_fixed_500_and_never_propagates(
    which: str, logs: RecordCapture
) -> None:
    application, call = BOOM_APPS[which]()
    # raise_server_exceptions=True: the client re-raises anything that escapes the app.
    with TestClient(application, raise_server_exceptions=True) as client:
        response = call(client)

    assert response.status_code == 500
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json() == INTERNAL_ERROR_BODY
    correlation = _correlation(response)
    _assert_clean(response, logs)
    errors = [r for r in logs.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    [error] = errors
    assert error.exc_info is None and error.stack_info is None
    assert "RuntimeError" in error.getMessage()
    assert str(correlation) in error.getMessage()


def _http_scope(method: str, path: str) -> Scope:
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver"), (b"authorization", f"Bearer {TOKEN}".encode())],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }


def _drive(app: Callable[[Scope, Receive, Send], Any], scope: Scope, body: bytes) -> list[Message]:
    """Call the ASGI app directly; any exception escaping it fails the test."""
    sent: list[Message] = []
    delivered = False

    async def receive() -> Message:
        nonlocal delivered
        if delivered:
            return {"type": "http.disconnect"}
        delivered = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: Message) -> None:
        sent.append(message)

    asyncio.run(app(scope, receive, send))
    return sent


@pytest.mark.parametrize("which", sorted(BOOM_APPS))
def test_u3_minimal_asgi_harness_sees_no_exception(which: str, logs: RecordCapture) -> None:
    application, _call = BOOM_APPS[which]()
    if which == "gateway":
        scope, body = _http_scope("GET", "/readyz"), b""
    else:
        scope = _http_scope("POST", EXECUTIONS_PATH)
        body = json.dumps({"grant_id": str(GRANT)}).encode()
    sent = _drive(application, scope, body)
    start = sent[0]
    assert start["type"] == "http.response.start" and start["status"] == 500
    assert (
        b"".join(m.get("body", b"") for m in sent[1:])
        == json.dumps(INTERNAL_ERROR_BODY, separators=(",", ":")).encode()
    )
    assert logs.containing(BOOM) == []


def test_u3_exception_after_the_response_started_closes_it_without_a_body(
    logs: RecordCapture,
) -> None:
    async def streams_then_fails(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"partial", "more_body": True})
        raise RuntimeError(BOOM)

    sent = _drive(CorrelationIdMiddleware(streams_then_fails), _http_scope("GET", "/x"), b"")
    assert [m["type"] for m in sent] == [
        "http.response.start",
        "http.response.body",
        "http.response.body",
    ]
    assert sent[-1].get("body", b"") == b"" and not sent[-1].get("more_body", False)
    assert logs.containing(BOOM) == []
    assert len([r for r in logs.records if r.levelno >= logging.ERROR]) == 1


def _stack(application: FastAPI) -> list[type[Any]]:
    layers: list[type[Any]] = []
    layer: Any = application.middleware_stack
    while layer is not None and not isinstance(layer, FastAPI) and len(layers) < 50:
        layers.append(type(layer))
        layer = getattr(layer, "app", None)
    return layers


@pytest.mark.parametrize("which", sorted(BOOM_APPS))
def test_u3_the_catch_all_is_the_outermost_layer(which: str) -> None:
    application, call = BOOM_APPS[which]()
    with TestClient(application) as client:
        call(client)
    layers = _stack(application)
    assert layers[0] is CorrelationIdMiddleware
    assert ServerErrorMiddleware not in layers
    assert layers.count(CorrelationIdMiddleware) == 1


# --- U4 request data is never echoed or logged ---------------------------------------------


@dataclass(frozen=True)
class Probe:
    name: str
    method: str
    path: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes | None = None
    authenticated: bool = True


_MARKED = {"X-Probe": HEADER}
_INVALID_CID = {"X-Probe": HEADER, CORRELATION: CID}
_JSON = {"Content-Type": "application/json", "Idempotency-Key": "u4-key"}
_BAD_ARGUMENTS = json.dumps(
    {
        "tool": "refund.create",
        "version": 1,
        "arguments": {"order_id": ORDER, "amount_minor": ARG, "currency": "EUR"},
    }
).encode()

GATEWAY_PROBES = (
    Probe("path_in_route", "GET", f"/v1/actions/{PATH}?q={QUERY}", 404, _INVALID_CID),
    Probe("path_no_route", "GET", f"/{PATH}?q={QUERY}", 404, _INVALID_CID),
    Probe("query", "GET", f"/v1/whoami?q={QUERY}", 200, _INVALID_CID),
    Probe(
        "authorization",
        "GET",
        f"/v1/whoami?q={QUERY}",
        401,
        {**_INVALID_CID, "Authorization": f"Bearer {AUTH}"},
        authenticated=False,
    ),
    Probe("correlation_on_post", "POST", f"/v1/actions?q={QUERY}", 400, {**_JSON, **_INVALID_CID}),
    Probe("argument", "POST", f"/v1/actions?q={QUERY}", 422, {**_JSON, **_MARKED}, _BAD_ARGUMENTS),
    Probe("body", "POST", f"/v1/actions?q={QUERY}", 400, {**_JSON, **_MARKED}, BODY.encode()),
    Probe("method", "DELETE", f"/v1/actions?q={QUERY}", 405, _INVALID_CID),
)

_EXECUTOR_JSON = {"Content-Type": "application/json", "X-Probe": HEADER}
EXECUTOR_PROBES = (
    Probe("path", "POST", f"{EXECUTIONS_PATH}/{PATH}?q={QUERY}", 404, _INVALID_CID),
    Probe(
        "authorization",
        "POST",
        f"{EXECUTIONS_PATH}?q={QUERY}",
        401,
        {**_INVALID_CID, "Authorization": f"Bearer {AUTH}"},
        json.dumps({"grant_id": str(GRANT)}).encode(),
        authenticated=False,
    ),
    Probe(
        "argument",
        "POST",
        f"{EXECUTIONS_PATH}?q={QUERY}",
        400,
        {**_EXECUTOR_JSON, CORRELATION: CID},
        json.dumps({"grant_id": ARG}).encode(),
    ),
    Probe(
        "body",
        "POST",
        f"{EXECUTIONS_PATH}?q={QUERY}",
        400,
        {**_EXECUTOR_JSON, CORRELATION: CID},
        BODY.encode(),
    ),
    Probe(
        "ok_with_markers",
        "POST",
        f"{EXECUTIONS_PATH}?q={QUERY}",
        200,
        {**_EXECUTOR_JSON, CORRELATION: CID},
        json.dumps({"grant_id": str(GRANT)}).encode(),
    ),
    Probe("method", "DELETE", f"{EXECUTIONS_PATH}?q={QUERY}", 405, _INVALID_CID),
)


def _send(client: TestClient, probe: Probe, authorization: str | None) -> httpx.Response:
    headers = dict(probe.headers)
    if probe.authenticated and authorization is not None:
        headers.setdefault("Authorization", authorization)
    return client.request(probe.method, probe.path, headers=headers, content=probe.content)


def _check_probe(response: httpx.Response, probe: Probe, logs: RecordCapture) -> None:
    assert response.status_code == probe.status, probe.name
    _assert_clean(response, logs)
    # An invalid inbound correlation id is replaced by a fresh one, never echoed.
    assert _correlation(response).version == 4
    if probe.status >= 400:
        assert response.headers["content-type"] == PROBLEM_JSON, probe.name
    if probe.status == 404:
        assert response.json()["code"] == "NOT_FOUND"
    if probe.status == 405:
        assert response.json() == METHOD_NOT_ALLOWED_BODY
        assert response.headers["allow"] == "POST"


@pytest.mark.parametrize("probe", GATEWAY_PROBES, ids=lambda p: p.name)
def test_u4_gateway_never_echoes_or_logs_request_data(
    gateway: Gateway, probe: Probe, logs: RecordCapture
) -> None:
    with TestClient(gateway.app, raise_server_exceptions=True) as client:
        response = _send(client, probe, f"Bearer {gateway.key.value}")
    _check_probe(response, probe, logs)


@pytest.mark.parametrize("probe", EXECUTOR_PROBES, ids=lambda p: p.name)
def test_u4_executor_never_echoes_or_logs_request_data(
    executor: FastAPI, probe: Probe, logs: RecordCapture
) -> None:
    with TestClient(executor, raise_server_exceptions=True) as client:
        response = _send(client, probe, f"Bearer {TOKEN}")
    _check_probe(response, probe, logs)


def test_u4_unrouted_404_is_the_fixed_problem(gateway: Gateway, executor: FastAPI) -> None:
    for application in (gateway.app, executor):
        with TestClient(application) as client:
            response = client.get(f"/{PATH}")
        assert response.status_code == 404
        assert response.headers["content-type"] == PROBLEM_JSON
        assert response.json() == NOT_FOUND_BODY


def _with_validated_route(application: FastAPI) -> FastAPI:
    # A route with a typed query parameter: FastAPI's own RequestValidationError, whose
    # default body echoes the offending input.
    def validated(n: int) -> dict[str, int]:
        return {"n": n}

    application.add_api_route("/probe/validated", validated, methods=["GET"])
    return application


@pytest.mark.parametrize("which", ["gateway", "executor"])
def test_u4_framework_validation_error_is_the_fixed_problem(
    which: str, logs: RecordCapture
) -> None:
    application = _with_validated_route(_gateway().app if which == "gateway" else _executor())
    with TestClient(application) as client:
        response = client.get(f"/probe/validated?n={QUERY}", headers=_MARKED)
    assert response.status_code == 422
    assert response.headers["content-type"] == PROBLEM_JSON
    assert response.json() == INVALID_REQUEST_BODY
    _assert_clean(response, logs)


# --- U5 the access line ---------------------------------------------------------------------


def _access(logs: RecordCapture) -> list[logging.LogRecord]:
    return logs.named(ACCESS_LOGGER)


def _assert_access(
    record: logging.LogRecord, method: str, route: str, status: int, correlation: uuid.UUID
) -> None:
    fields = record.__dict__
    assert fields["http_method"] == method
    assert fields["route"] == route
    assert fields["status_code"] == status
    assert isinstance(fields["duration_ms"], int) and fields["duration_ms"] >= 0
    assert fields["correlation_id"] == str(correlation)
    assert record.levelno == logging.INFO
    assert record.exc_info is None
    message = record.getMessage()
    assert message == (
        f"[correlation_id={correlation}] access method={method} route={route} "
        f"status={status} duration_ms={fields['duration_ms']}"
    )


def test_u5_one_access_line_per_request_with_the_route_template(
    gateway: Gateway, logs: RecordCapture
) -> None:
    unknown = uuid.uuid4()
    with TestClient(gateway.app) as client:
        found = client.get(
            f"/v1/actions/{unknown}?q={QUERY}",
            headers={"Authorization": f"Bearer {gateway.key.value}"},
        )
        assert len(_access(logs)) == 1
        healthy = client.get("/healthz")
        assert len(_access(logs)) == 2
        unrouted = client.get(f"/{PATH}")
        not_allowed = client.delete("/v1/actions")
    first, second, third, fourth = _access(logs)
    _assert_access(first, "GET", "/v1/actions/{action_id}", 404, _correlation(found))
    _assert_access(second, "GET", "/healthz", 200, _correlation(healthy))
    _assert_access(third, "GET", "-", 404, _correlation(unrouted))
    _assert_access(fourth, "DELETE", "/v1/actions", 405, _correlation(not_allowed))
    for record in (first, second, third, fourth):
        rendered = logs.render(record)
        assert str(unknown) not in rendered
        assert QUERY not in rendered and "?q=" not in rendered and PATH not in rendered
        assert "testclient" not in rendered and "testserver" not in rendered


def test_u5_access_line_names_the_rebound_correlation_id(logs: RecordCapture) -> None:
    gateway = _gateway()
    inbound = uuid.uuid4()
    with TestClient(gateway.app) as client:
        response = client.post(
            "/v1/actions",
            content=json.dumps(
                {
                    "tool": "refund.create",
                    "version": 1,
                    "arguments": {"order_id": ORDER, "amount_minor": 100, "currency": "EUR"},
                }
            ).encode(),
            headers={
                "Authorization": f"Bearer {gateway.key.value}",
                "Content-Type": "application/json",
                "Idempotency-Key": "u5-key",
                CORRELATION: str(inbound),
            },
        )
    assert response.status_code == 201
    [record] = _access(logs)
    _assert_access(record, "POST", "/v1/actions", 201, _correlation(response))


def test_u5_executor_access_line(executor: FastAPI, logs: RecordCapture) -> None:
    with TestClient(executor) as client:
        response = client.post(
            EXECUTIONS_PATH,
            content=json.dumps({"grant_id": str(GRANT)}).encode(),
            headers={"Authorization": f"Bearer {TOKEN}"},
        )
    assert response.status_code == 200
    [record] = _access(logs)
    _assert_access(record, "POST", EXECUTIONS_PATH, 200, _correlation(response))


def test_u5_unknown_method_token_is_not_logged(gateway: Gateway, logs: RecordCapture) -> None:
    with TestClient(gateway.app) as client:
        response = client.request("AGSENTINELMETHOD", "/healthz")
    assert response.status_code == 405
    [record] = _access(logs)
    assert record.__dict__["http_method"] == "OTHER"
    assert "AGSENTINELMETHOD" not in logs.render(record)


# --- U6 debug outside dev/test ------------------------------------------------------------


def _start_gateway(settings: Settings) -> FastAPI:
    return create_app(settings, executor_client=UnusedExecutor())


def _start_executor(settings: Settings) -> FastAPI:
    return create_executor_app(settings.model_copy(update={"executor_token": SecretStr(TOKEN)}))


STARTERS = {"gateway": _start_gateway, "executor": _start_executor}


@pytest.mark.parametrize("which", sorted(STARTERS))
def test_u6_debug_is_refused_in_prod(which: str) -> None:
    with pytest.raises(ConfigurationError) as raised:
        STARTERS[which](Settings(debug=True, env="prod"))
    assert str(raised.value) == (
        "AGENTGUARD_DEBUG=true is only allowed with AGENTGUARD_ENV=dev or AGENTGUARD_ENV=test"
    )


@pytest.mark.parametrize("which", sorted(STARTERS))
def test_u6_debug_is_refused_when_the_env_is_unset(
    which: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENTGUARD_ENV", raising=False)
    monkeypatch.setenv("AGENTGUARD_DEBUG", "true")
    with pytest.raises(ConfigurationError):
        STARTERS[which](Settings())


@pytest.mark.parametrize("env", ["dev", "test"])
@pytest.mark.parametrize("which", sorted(STARTERS))
def test_u6_debug_starts_in_dev_and_test(which: str, env: str) -> None:
    application = STARTERS[which](Settings.model_validate({"debug": True, "env": env}))
    assert application.debug is True


@pytest.mark.parametrize("env", ["dev", "test", "prod"])
@pytest.mark.parametrize("which", sorted(STARTERS))
def test_u6_debug_off_starts_everywhere(which: str, env: str) -> None:
    values: dict[str, object] = {"debug": False, "env": env}
    if env == "prod":
        # TASK-020 (M08): prod refuses the placeholder URL's development password, so the
        # prod case starts with a URL whose password is not one (fake, for this test only).
        values["database_url"] = _PROD_URL
    application = STARTERS[which](Settings.model_validate(values))
    assert application.debug is False


_PROD_URL = (
    "postgresql+psycopg://gateway_app:unit-test-login-password-0123@localhost:5432/agentguard"
)
