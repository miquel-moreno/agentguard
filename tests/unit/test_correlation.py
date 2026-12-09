"""Correlation id: middleware, response header, log context (TASK-010). DB-free.

Route-specific header values (the stored action's id, the decided request's id) are
pinned in test_actions_api.py and test_approvals_api.py; the executor's in
test_executor_app.py; the gateway -> executor header in test_executor_client.py.
"""

import logging
import uuid
from collections.abc import Iterator

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from agentguard.api.correlation import CorrelationIdMiddleware
from agentguard.api.dispatch import Dispatcher
from agentguard.api.problems import install_problem_handlers
from agentguard.correlation import (
    bind_correlation,
    current_correlation,
    get_logger,
    parse_header,
    reset,
    start,
)
from tests.unit.test_dispatch import ACTION, TENANT, FakeExecutor, FakeGrants

INBOUND = uuid.UUID("00000000-0000-4000-8000-00000000aaaa")
BOUND = uuid.UUID("00000000-0000-4000-8000-00000000bbbb")
MARKER = "MARKER-77ab"
HEADER = "X-Correlation-Id"

logger = get_logger("agentguard.tests.correlation")


def _app() -> FastAPI:
    app = FastAPI()
    install_problem_handlers(app)
    app.add_middleware(CorrelationIdMiddleware)

    @app.get("/plain")
    def plain() -> dict[str, str | None]:
        logger.info("plain route")
        value = current_correlation()
        return {"seen": None if value is None else str(value)}

    @app.get("/bound")
    def bound() -> dict[str, str]:  # sync: runs in a worker thread with a copied context
        bind_correlation(BOUND)
        logger.warning("bound route")
        return {}

    @app.get("/boom")
    def boom() -> dict[str, str]:
        raise RuntimeError(MARKER)

    @app.get("/database")
    def database() -> dict[str, str]:
        raise OperationalError("SELECT", {}, ConnectionRefusedError(MARKER))

    return app


@pytest.fixture
def client() -> Iterator[TestClient]:
    with TestClient(_app(), raise_server_exceptions=False) as test_client:
        yield test_client


def _header(response: httpx.Response) -> uuid.UUID:
    values = response.headers.get_list(HEADER)
    assert len(values) == 1, values
    return uuid.UUID(values[0])


# --- parsing ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        ([str(INBOUND)], INBOUND),
        ([str(INBOUND).upper()], INBOUND),
        ([], None),
        ([str(INBOUND), str(BOUND)], None),
        ([INBOUND.hex], None),
        ([f"{{{INBOUND}}}"], None),
        ([MARKER], None),
        ([f"{INBOUND} "], None),
    ],
)
def test_parse_header(values: list[str], expected: uuid.UUID | None) -> None:
    assert parse_header(values) == expected


# --- middleware ---------------------------------------------------------------------------


def test_inbound_id_is_used_for_the_header_and_the_route(client: TestClient) -> None:
    response = client.get("/plain", headers={HEADER: str(INBOUND)})
    assert _header(response) == INBOUND
    assert response.json() == {"seen": str(INBOUND)}


def test_absent_id_is_generated(client: TestClient) -> None:
    response = client.get("/plain")
    generated = _header(response)
    assert generated.version == 4
    assert response.json() == {"seen": str(generated)}
    assert _header(client.get("/plain")) != generated


@pytest.mark.parametrize("value", [MARKER, INBOUND.hex, "", f"{INBOUND},{BOUND}"])
def test_invalid_inbound_id_is_replaced_never_echoed(client: TestClient, value: str) -> None:
    response = client.get("/plain", headers={HEADER: value})
    assert _header(response).version == 4
    assert MARKER not in response.headers.get(HEADER, "")
    assert value not in response.text or value == ""


def test_a_route_can_rebind_the_id_from_a_worker_thread(client: TestClient) -> None:
    response = client.get("/bound", headers={HEADER: str(INBOUND)})
    assert _header(response) == BOUND


def test_errors_carry_the_header(client: TestClient) -> None:
    missing = client.get("/no-such-route", headers={HEADER: str(INBOUND)})
    assert (missing.status_code, _header(missing)) == (404, INBOUND)
    database = client.get("/database", headers={HEADER: str(INBOUND)})
    assert (database.status_code, _header(database)) == (503, INBOUND)


def test_unhandled_exception_is_a_fixed_500_with_the_header(client: TestClient) -> None:
    response = client.get("/boom", headers={HEADER: str(INBOUND)})
    assert response.status_code == 500
    assert response.headers["content-type"] == "application/problem+json"
    assert _header(response) == INBOUND
    assert response.json() == {
        "type": "about:blank",
        "title": "Internal Server Error",
        "status": 500,
        "detail": "The request could not be completed.",
        "code": "INTERNAL_ERROR",  # TASK-018 contract §2
    }
    assert MARKER not in response.text


# --- logs ---------------------------------------------------------------------------------


def test_route_logs_carry_the_correlation_id(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="agentguard")
    client.get("/plain", headers={HEADER: str(INBOUND)})
    client.get("/bound", headers={HEADER: str(INBOUND)})

    plain, bound = (r for r in caplog.records if r.name == "agentguard.tests.correlation")
    assert plain.__dict__["correlation_id"] == str(INBOUND)
    assert plain.getMessage() == f"[correlation_id={INBOUND}] plain route"
    assert bound.__dict__["correlation_id"] == str(BOUND)
    assert bound.getMessage() == f"[correlation_id={BOUND}] bound route"


def test_logs_outside_a_request_say_so(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="agentguard")
    logger.info("no request %s", "here")
    [record] = caplog.records
    assert record.getMessage() == "[correlation_id=-] no request here"
    assert record.__dict__["correlation_id"] == "-"


def test_dispatch_logs_carry_the_bound_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="agentguard")
    grants = FakeGrants()
    grants.fail_issue = True
    _cell, token = start(INBOUND)
    try:
        bind_correlation(ACTION.correlation_id)
        Dispatcher(grants, FakeExecutor(grants)).dispatch(TENANT, ACTION)
    finally:
        reset(token)

    [record] = [r for r in caplog.records if r.name == "agentguard.api.dispatch"]
    assert record.getMessage() == (
        f"[correlation_id={ACTION.correlation_id}] grant issuance failed: OperationalError"
    )
