"""I1 (TASK-018, external audit M02, gate C5): both apps on real Uvicorn servers, with the
production log configuration, log no request data and no exception text. Owner-run.

The gateway (as `gateway_app`) and the executor (as `executor_app`) each run on
`uvicorn.Server` on 127.0.0.1 and an ephemeral port, built by `agentguard.serve.
server_config` (the shared dict config, Uvicorn's access log off: exactly the runtime
command); the gateway reaches the executor over real HTTP with the service token.
Every log record and the text the production handler writes (stderr, redirected to a
buffer) are captured, and the test's own fd-level stdout/stderr too (`capfd`).

Probes: the U4 markers (path, query, header, invalid bearer, invalid correlation id,
invalid argument, non-JSON body, wrong method) over real HTTP, an invalid request line,
an allowed refund end to end, one unexpected exception and database errors in both apps
(`unreachable_engine`: the service login with a wrong password, the fault style of the
matrix). Expected: no marker and no driver text anywhere, no traceback text
(`Traceback`, `File "`), and one access line per request with the route template.
"""

import json
import uuid
from collections.abc import Iterator

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import Engine

from agentguard.config import Settings
from agentguard.db import get_database_probe
from agentguard.executor.main import create_app as create_executor_app
from agentguard.logging_config import ACCESS_LOGGER
from agentguard.main import create_app
from tests.integration.faults import TOKEN, api_key, bearer, refund_body, unreachable_engine
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import ALLOW_AMOUNT
from tests.integration.services import Tenant, make_tenant
from tests.realserver import ServerLogs, listen, raw_request, serving
from tests.unit.test_sanitized_logs import BOOM, GATEWAY_PROBES, MARKERS, Probe, _raise_boom

pytestmark = pytest.mark.integration

TRACEBACK_TEXT = ("Traceback", 'File "')
# Text a psycopg/SQLAlchemy error message would carry for the injected database faults.
DRIVER_TEXT = ("password authentication failed", "connection failed", "psycopg", "SELECT ")


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=12_000)


@pytest.fixture
def agent_key(module_engine: Engine, tenant: Tenant) -> str:
    return api_key(module_engine, tenant.agent)


def _url(engine: Engine) -> str:
    return engine.url.render_as_string(hide_password=False)


@pytest.fixture
def unreachable(module_database_url: str) -> Iterator[Engine]:
    with unreachable_engine(module_database_url) as engine:
        yield engine


def _send(client: httpx.Client, probe: Probe, authorization: str) -> httpx.Response:
    headers = dict(probe.headers)
    if probe.authenticated:
        headers.setdefault("Authorization", authorization)
    return client.request(probe.method, probe.path, headers=headers, content=probe.content)


def _assert_nothing_leaked(logs: ServerLogs, capfd: pytest.CaptureFixture[str]) -> None:
    captured = capfd.readouterr()
    for text in (logs.everything(), captured.out, captured.err):
        for needle in (*MARKERS, *TRACEBACK_TEXT, *DRIVER_TEXT):
            assert needle not in text, needle


def _access(logs: ServerLogs) -> list[tuple[str, str, int]]:
    return [
        (r.__dict__["http_method"], r.__dict__["route"], r.__dict__["status_code"])
        for r in logs.records.named(ACCESS_LOGGER)
    ]


def test_i1_both_apps_on_real_uvicorn_log_no_request_data(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    unreachable: Engine,
    tenant: Tenant,
    agent_key: str,
    capfd: pytest.CaptureFixture[str],
) -> None:
    executor_listener, gateway_listener = listen(), listen()
    broken_gateway_listener, broken_executor_listener = listen(), listen()
    executor = create_executor_app(
        Settings(database_url=_url(executor_engine), executor_token=SecretStr(TOKEN))
    )
    gateway = create_app(
        Settings(
            database_url=_url(gateway_engine),
            executor_url=executor_listener.base_url,
            executor_token=SecretStr(TOKEN),
        )
    )
    # The same apps on a database they cannot log in to.
    broken_gateway = create_app(
        Settings(database_url=_url(unreachable), executor_token=SecretStr(TOKEN))
    )
    broken_executor = create_executor_app(
        Settings(database_url=_url(unreachable), executor_token=SecretStr(TOKEN))
    )
    authorization = f"Bearer {agent_key}"
    with serving(
        (executor_listener, executor),
        (gateway_listener, gateway),
        (broken_gateway_listener, broken_gateway),
        (broken_executor_listener, broken_executor),
    ) as logs:
        with httpx.Client(base_url=gateway_listener.base_url, timeout=30) as client:
            for probe in GATEWAY_PROBES:
                response = _send(client, probe, authorization)
                assert response.status_code == probe.status, probe.name
                assert not any(m in response.text for m in MARKERS), probe.name
            # An allowed refund, end to end over TCP, carrying markers in header and query.
            allowed = client.post(
                "/v1/actions?q=AGSENTINEL_QUERY",
                json=refund_body(tenant.order_id, ALLOW_AMOUNT),
                headers=bearer(
                    agent_key,
                    **{"Idempotency-Key": f"i1-{uuid.uuid4().hex}", "X-Probe": "AGSENTINEL_HEADER"},
                ),
            )
            assert allowed.status_code == 201, allowed.text
            assert allowed.json()["state"] == "SUCCEEDED"
            # One unexpected exception.
            gateway.dependency_overrides[get_database_probe] = _raise_boom
            boom = client.get("/readyz?q=AGSENTINEL_QUERY")
            assert boom.status_code == 500 and boom.json()["code"] == "INTERNAL_ERROR"
        invalid = raw_request(gateway_listener, b"GET /AGSENTINEL_PATH HTTP/1.1 x\r\n\r\n")
        assert invalid.startswith(b"HTTP/1.1 400")
        # Database errors in both apps.
        with httpx.Client(base_url=broken_gateway_listener.base_url, timeout=30) as client:
            ready = client.get("/readyz")
            assert ready.status_code == 503
            failed = client.post(
                "/v1/actions",
                json=refund_body(tenant.order_id, ALLOW_AMOUNT),
                headers=bearer(agent_key, **{"Idempotency-Key": "i1-db"}),
            )
            assert failed.status_code == 503
            assert failed.json()["code"] == "DATABASE_UNAVAILABLE"
        with httpx.Client(base_url=broken_executor_listener.base_url, timeout=30) as client:
            refused = client.post(
                "/internal/v1/executions",
                content=json.dumps({"grant_id": str(uuid.uuid4())}).encode(),
                headers={"Authorization": f"Bearer {TOKEN}"},
            )
            assert refused.status_code == 503
            assert refused.json()["code"] == "DATABASE_UNAVAILABLE"

    _assert_nothing_leaked(logs, capfd)
    assert BOOM not in logs.everything()
    access = _access(logs)
    # Gateway probes + allowed refund + boom; the executor call; 2 + 1 on the broken apps.
    assert len(access) == len(GATEWAY_PROBES) + 2 + 1 + 3
    assert ("POST", "/v1/actions", 201) in access
    assert ("POST", "/internal/v1/executions", 200) in access
    assert ("GET", "/readyz", 500) in access
    assert ("GET", "/readyz", 503) in access
    assert ("POST", "/v1/actions", 503) in access
    assert ("POST", "/internal/v1/executions", 503) in access
    assert ("GET", "-", 404) in access
    for record in logs.records.named(ACCESS_LOGGER):
        assert uuid.UUID(record.__dict__["correlation_id"])
    # Database errors are logged by type name only (gateway route, readiness, executor).
    messages = [r.getMessage() for r in logs.records.records]
    assert sum(m.endswith("] database error: OperationalError") for m in messages) == 2
    assert sum(m.endswith("] readiness check failed: OperationalError") for m in messages) == 1
    uvicorn_lines = [r.getMessage() for r in logs.records.named("uvicorn.error")]
    assert uvicorn_lines == ["Invalid HTTP request received."]
    assert_global_invariants(module_engine, tenant.slug, tenant.tenant_id)
