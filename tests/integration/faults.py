"""Fault-injection helpers for the TASK-013 matrix (docs/FAULT_MATRIX.md). Owner-run.

Every fault is injected into the real code path, never by replacing it:

- crashes at named pause points (`agentguard.testing.hooks.Crash`, an injected
  `SQLAlchemyError` raised inside the open transaction at that exact step);
- the real executor app (`agentguard.executor.main`, as `executor_app`) behind the
  gateway's real `HttpExecutorClient`: `ExecutorBridge` is an httpx transport that hands
  each request to the executor app in-process, optionally without its Authorization
  header; `FailingTransport` stands for an executor that is unreachable, times out,
  answers 5xx or a malformed body, and never reaches T4;
- `HoldingRequestLock` wraps an executor client and holds the request row (as the
  superuser) for exactly the duration of the executor call, so T4 waits past its
  `lock_timeout` (5 s on `executor_app`);
- `audit_insert_fails` installs a test-only trigger on `audit_events` that raises for
  one event type, created and dropped by the superuser inside the test;
- `unreachable_engine` connects as `gateway_app` with a wrong password: a database that
  is unavailable to the code under test while authentication still works.

Waits are bounded; no sleeps.
"""

import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from enum import StrEnum
from typing import Any

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, create_engine, text

from agentguard.auth.principal import Principal
from agentguard.cli.db import GATEWAY_LOGIN
from agentguard.cli.keys import issue_key
from agentguard.config import Settings
from agentguard.domain.audit import CATALOGUE
from agentguard.executor.client import ExecutionResult, ExecutorClient, HttpExecutorClient
from agentguard.executor.main import create_app as create_executor_app
from agentguard.main import create_app
from tests.integration.services import login_url

TOKEN = "fault-matrix-token-" + "0" * 32
WRONG_TOKEN = "wrong-token-" + "1" * 32
EXECUTOR_BASE_URL = "http://executor.invalid"
_HOP_HEADERS = frozenset({"host", "content-length", "connection", "accept-encoding"})


# --- the executor over HTTP -----------------------------------------------------------------


@contextmanager
def executor_app(executor_engine: Engine) -> Iterator[TestClient]:
    """The real executor app (one route, service token, T4) on `executor_app`."""
    settings = Settings(
        database_url=executor_engine.url.render_as_string(hide_password=False),
        executor_token=SecretStr(TOKEN),
    )
    with TestClient(create_executor_app(settings)) as client:
        yield client


class ExecutorBridge(httpx.BaseTransport):
    """Hands each gateway -> executor HTTP request to the executor app in-process."""

    def __init__(self, executor: TestClient, *, drop_authorization: bool = False) -> None:
        self._executor = executor
        self._drop_authorization = drop_authorization
        self.statuses: list[int] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        headers = {
            name: value
            for name, value in request.headers.items()
            if name.lower() not in _HOP_HEADERS
            and not (self._drop_authorization and name.lower() == "authorization")
        }
        response = self._executor.request(
            request.method, request.url.path, content=request.read(), headers=headers
        )
        self.statuses.append(response.status_code)
        return httpx.Response(
            response.status_code,
            headers={"content-type": response.headers.get("content-type", "")},
            content=response.content,
        )


class Failure(StrEnum):
    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    SERVER_ERROR = "5xx"
    MALFORMED = "malformed"


class FailingTransport(httpx.BaseTransport):
    """An executor that never runs T4: connection refused, timeout, 5xx, bad body."""

    def __init__(self, failure: Failure) -> None:
        self.failure = failure
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        if self.failure is Failure.UNREACHABLE:
            raise httpx.ConnectError("refused", request=request)
        if self.failure is Failure.TIMEOUT:
            raise httpx.ReadTimeout("timed out", request=request)
        if self.failure is Failure.SERVER_ERROR:
            return httpx.Response(502, content=b"bad gateway")
        return httpx.Response(
            200, headers={"content-type": "application/json"}, content=b'{"grant_id": 1}'
        )


def http_executor(transport: httpx.BaseTransport, token: str = TOKEN) -> HttpExecutorClient:
    """The gateway's real executor client; a generous timeout so the executor's own
    answer (never a client-side timeout) decides each test."""
    return HttpExecutorClient(EXECUTOR_BASE_URL, SecretStr(token), 60.0, transport=transport)


class HoldingRequestLock:
    """Holds the grant's request row `FOR UPDATE` (as the superuser) for the whole
    executor call, so T4 waits on it until its lock_timeout; released afterwards."""

    def __init__(self, inner: ExecutorClient, admin: Engine) -> None:
        self._inner = inner
        self._admin = admin

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        with self._admin.connect() as connection, connection.begin():
            connection.execute(
                text(
                    "SELECT r.id FROM action_requests r JOIN execution_grants g "
                    "ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
                    "WHERE g.id = :g FOR UPDATE OF r"
                ),
                {"g": grant_id},
            ).one()
            return self._inner.execute(grant_id, correlation_id)

    def close(self) -> None:
        self._inner.close()


# --- the gateway ----------------------------------------------------------------------------


@contextmanager
def gateway(
    gateway_engine: Engine,
    executor: ExecutorClient,
    overrides: Mapping[Callable[..., Any], Callable[..., Any]] | None = None,
) -> Iterator[TestClient]:
    """The real gateway app on `gateway_app` with the given executor client and, for a
    fault that must reach one dependency only, FastAPI dependency overrides."""
    settings = Settings(database_url=gateway_engine.url.render_as_string(hide_password=False))
    application = create_app(settings, executor_client=executor)
    application.dependency_overrides.update(overrides or {})
    with TestClient(application) as client:
        yield client


def api_key(admin: Engine, principal: Principal) -> str:
    with admin.begin() as connection:
        return issue_key(
            connection, principal.tenant_slug, principal.principal_type, principal.name
        ).key.value


def bearer(key: str, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}", **extra}


def refund_body(order_id: uuid.UUID, amount: int, currency: str = "EUR") -> dict[str, Any]:
    return {
        "tool": "refund.create",
        "version": 1,
        "arguments": {"order_id": str(order_id), "amount_minor": amount, "currency": currency},
    }


def read_body(order_id: uuid.UUID) -> dict[str, Any]:
    return {"tool": "orders.read", "version": 1, "arguments": {"order_id": str(order_id)}}


# --- the database ---------------------------------------------------------------------------


@contextmanager
def unreachable_engine(module_database_url: str) -> Iterator[Engine]:
    """`gateway_app` with a wrong password: every connection attempt fails."""
    url = login_url(module_database_url, GATEWAY_LOGIN.name, SecretStr("not-the-password"))
    engine = create_engine(url, connect_args={"connect_timeout": 2})
    try:
        yield engine
    finally:
        engine.dispose()


_FAULT_FUNCTION = "agentguard_test_fail_audit_insert"
_FAULT_TRIGGER = "trg_test_fail_audit_insert"


@contextmanager
def audit_insert_fails(admin: Engine, event_type: str) -> Iterator[None]:
    """While active, inserting an `audit_events` row of `event_type` raises (P0001).

    Test-only: created and dropped by the superuser. The event type must be catalogued
    (it is the only value interpolated into the DDL)."""
    assert event_type in CATALOGUE
    create_function = (
        f"CREATE FUNCTION {_FAULT_FUNCTION}() RETURNS trigger LANGUAGE plpgsql AS $$ "
        f"BEGIN IF NEW.event_type = '{event_type}' THEN "
        "RAISE EXCEPTION 'injected audit failure'; END IF; RETURN NEW; END $$"
    )
    with admin.begin() as connection:
        connection.execute(text(create_function))
        connection.execute(
            text(
                f"CREATE TRIGGER {_FAULT_TRIGGER} BEFORE INSERT ON audit_events "
                f"FOR EACH ROW EXECUTE FUNCTION {_FAULT_FUNCTION}()"
            )
        )
    try:
        yield
    finally:
        with admin.begin() as connection:
            connection.execute(text(f"DROP TRIGGER IF EXISTS {_FAULT_TRIGGER} ON audit_events"))
            connection.execute(text(f"DROP FUNCTION IF EXISTS {_FAULT_FUNCTION}()"))
