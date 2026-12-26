"""The console's calls to the gateway (TASK-042, TASK-043; ADR-004 §2 "P2", §5): what they send,
and which answers they take."""

import asyncio
import json
import secrets
import uuid
from collections.abc import Callable

import httpx
import pytest
from pydantic import SecretStr

from agentguard import correlation
from agentguard.console.confirmation import Verb
from agentguard.console.gateway import (
    DECISION_TIMEOUT_SECONDS,
    GATEWAY_TIMEOUT_SECONDS,
    MAX_ANSWER_BYTES,
    SESSION_ENDED,
    Decision,
    GatewayUnavailableError,
    HttpGateway,
    Refused,
)
from tests.support import capture_all_logs
from tests.unit.console.fakes import (
    APPROVAL_ID,
    gateway_approval,
    gateway_overview,
    gateway_queue,
)

SENTINEL = "AGSENTINEL"
BODY = {
    "tenant": {"slug": "acme", "name": "Acme"},
    "reviewer": {"name": "reviewer-alice"},
    "tools": ["payments.refund"],
}
type Handler = Callable[[httpx.Request], httpx.Response]


def _ask(handler: Handler, token: str = "x" * 43, service: str = "s" * 43) -> object:
    transport = httpx.MockTransport(handler)
    gateway = HttpGateway("http://app:8000", SecretStr(service), 0.2, transport)
    return asyncio.run(gateway.session(token))


def _answers(status: int, body: object) -> Handler:
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return lambda _request: httpx.Response(status, content=content)


def test_what_is_sent() -> None:
    token, service = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=BODY)

    given = uuid.uuid4()
    _, reset = correlation.start(given)
    try:
        session = _ask(answer, token, service)
    finally:
        correlation.reset(reset)
    assert getattr(session, "model_dump")() == BODY  # noqa: B009 - typed as object here
    [request] = requests
    assert (request.method, str(request.url)) == (
        "GET",
        "http://app:8000/internal/v1/console/session",
    )
    assert request.headers.get_list("authorization") == [f"Bearer {service}"]
    assert request.headers.get_list("x-console-session") == [token]
    assert request.headers["x-correlation-id"] == str(given)
    assert "cookie" not in request.headers and request.content == b""


def test_a_refused_session_is_the_end_of_it() -> None:
    body = {"title": "Unauthorized", "status": 401, "code": "SESSION_INVALID"}
    assert _ask(_answers(401, body)) is SESSION_ENDED


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (401, {"code": "UNAUTHORIZED"}),  # our own service token: not the person's fault
        (401, {"title": "Unauthorized"}),
        (401, b"not json"),
        (403, {"code": "SESSION_INVALID"}),
        (404, {}),
        (204, b""),
        (302, b""),
        (500, {}),
        (503, {"code": "SESSION_INVALID"}),
        (200, b""),
        (200, b"not json"),
        (200, []),
        (200, {}),
        (200, {**BODY, "extra": SENTINEL}),
        (200, {**BODY, "reviewer": {"name": ""}}),
        (200, {**BODY, "reviewer": {"name": 7}}),
        (200, {**BODY, "reviewer": {"name": "x" * 201}}),
        (200, {**BODY, "reviewer": {"name": "a", "id": SENTINEL}}),
        (200, {**BODY, "tenant": {"slug": "acme"}}),
        (200, {**BODY, "tools": "payments.refund"}),
        (200, {**BODY, "tools": [1]}),
        (200, {"tenant": BODY["tenant"], "reviewer": BODY["reviewer"]}),
        (200, b'"' + b"x" * MAX_ANSWER_BYTES + b'"'),
    ],
)
def test_any_other_answer_is_no_answer(status: int, body: object) -> None:
    with capture_all_logs() as logs, pytest.raises(GatewayUnavailableError) as raised:
        _ask(_answers(status, body))
    assert str(raised.value) == "the gateway gave no usable answer"
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("gateway answer refused")) == 1


# --- the reads of TASK-043 ----------------------------------------------------------------

CURSOR = "Ab-_" * 18 + "xyz"


def _client(handler: Handler) -> HttpGateway:
    transport = httpx.MockTransport(handler)
    return HttpGateway("http://app:8000", SecretStr("s" * 43), 0.2, transport)


def test_the_reads_ask_for_what_they_say() -> None:
    urls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url).removeprefix("http://app:8000/internal/v1/console"))
        assert request.method == "GET" and request.headers["x-console-session"] == "x"
        found = {"/overview": gateway_overview(), "/approvals": gateway_queue()}
        body = found.get(urls[-1].split("?")[0], gateway_approval())
        return httpx.Response(200, content=body.model_dump_json().encode())

    gateway = _client(answer)
    assert asyncio.run(gateway.overview("x")) == gateway_overview()
    assert asyncio.run(gateway.queue("x", None)) == gateway_queue()
    assert asyncio.run(gateway.queue("x", CURSOR)) == gateway_queue()
    assert asyncio.run(gateway.approval("x", APPROVAL_ID)) == gateway_approval()
    assert urls == [
        "/overview",
        "/approvals?status=pending&limit=20",
        f"/approvals?status=pending&limit=20&after={CURSOR}",
        f"/approvals/{APPROVAL_ID}",
    ]


def test_each_read_has_its_own_refusal_and_no_other() -> None:
    not_found, invalid_cursor = (404, {"code": "NOT_FOUND"}), (400, {"code": "INVALID_CURSOR"})

    def asked(status: int, body: object) -> list[object]:
        gateway = _client(_answers(status, body))
        found: list[object] = []
        for ask in (
            lambda: gateway.session("x"),
            lambda: gateway.overview("x"),
            lambda: gateway.queue("x", None),
            lambda: gateway.approval("x", APPROVAL_ID),
        ):
            try:
                found.append(asyncio.run(ask()))  # type: ignore[arg-type]
            except GatewayUnavailableError:
                found.append(None)
        return found

    assert asked(*not_found) == [None, None, None, Refused.NOT_FOUND]
    assert asked(*invalid_cursor) == [None, None, Refused.INVALID_CURSOR, None]
    assert asked(401, {"code": "SESSION_INVALID"}) == [SESSION_ENDED] * 4
    # A 404 without its code is not "no such approval": the route itself may be missing.
    assert asked(404, {"detail": "Not Found"}) == [None] * 4
    assert asked(400, {"code": "INVALID_QUERY"}) == [None] * 4


@pytest.mark.parametrize(
    "changes",
    [
        {"extra": SENTINEL},
        {"args_fingerprint": SENTINEL},
        {"request_state": SENTINEL},
        {"approval_status": "pending"},
        {"request_id": SENTINEL},
        {"observed_at": "2026-12-13T09:00:00"},  # no zone
        {"action": {"order_id": str(APPROVAL_ID), "order_label": "x", "amount_minor": "6000"}},
        {"order": {"total_minor": -1, "refunded_minor": 0, "currency": "EUR"}},
        {"order": {"total_minor": 1.0, "refunded_minor": 0, "currency": "EUR"}},
        {"order": {"total_minor": 1, "refunded_minor": 0, "currency": SENTINEL}},
        {"customer": {"name": "x" * 201, "in_agent_scope": True}},
    ],
)
def test_an_approval_of_another_shape_is_no_answer(changes: dict[str, object]) -> None:
    body = {**json.loads(gateway_approval().model_dump_json()), **changes}
    gateway = _client(_answers(200, body))
    with capture_all_logs() as logs, pytest.raises(GatewayUnavailableError):
        asyncio.run(gateway.approval("x", APPROVAL_ID))
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("gateway answer refused: ValidationError")) == 1


def test_an_unreachable_or_slow_gateway() -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(SENTINEL)

    async def slow() -> None:
        async def hang(_request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(30)
            raise AssertionError("not reached")

        transport = httpx.MockTransport(hang)
        await HttpGateway("http://app:8000", SecretStr("s" * 43), 0.05, transport).session("x")

    with capture_all_logs() as logs:
        with pytest.raises(GatewayUnavailableError):
            _ask(refuse)
        with pytest.raises(GatewayUnavailableError):
            asyncio.run(slow())
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("gateway call failed: ConnectError")) == 1
    assert len(logs.containing("gateway call failed: TimeoutError")) == 1


def test_the_client_follows_nothing_and_reads_no_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real, seen = httpx.AsyncClient, []

    def client(**options: object) -> httpx.AsyncClient:
        seen.append(options)
        return real(transport=httpx.MockTransport(_answers(200, BODY)))

    monkeypatch.setattr("agentguard.console.gateway.httpx.AsyncClient", client)
    asyncio.run(HttpGateway("http://app:8000", SecretStr("s" * 43)).session("x"))
    assert seen == [
        {
            "timeout": GATEWAY_TIMEOUT_SECONDS,
            "follow_redirects": False,
            "trust_env": False,
            "transport": None,
        }
    ]
    assert GATEWAY_TIMEOUT_SECONDS == 5.0


# --- the decisions of TASK-044 --------------------------------------------------------------

REQUEST_ID = uuid.UUID("22222222-0000-4000-8000-000000000002")
FINGERPRINT = "ab" * 32


def _decide(handler: Handler, verb: Verb = Verb.APPROVE, timeout: float = 1.0) -> object:
    transport = httpx.MockTransport(handler)
    gateway = HttpGateway(
        "http://app:8000",
        SecretStr("s" * 43),
        0.2,
        transport,
        decision_timeout_seconds=timeout,
    )
    return asyncio.run(gateway.decide("x", APPROVAL_ID, verb, REQUEST_ID, FINGERPRINT))


@pytest.mark.parametrize("verb", list(Verb))
def test_a_decision_is_one_post_with_exactly_the_two_confirmed_values(verb: Verb) -> None:
    token, service = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json={"id": str(REQUEST_ID), "state": "SUCCEEDED"})

    transport = httpx.MockTransport(answer)
    gateway = HttpGateway("http://app:8000", SecretStr(service), 0.2, transport)
    found = asyncio.run(gateway.decide(token, APPROVAL_ID, verb, REQUEST_ID, FINGERPRINT))
    assert found is Decision.SENT
    [request] = requests
    assert (request.method, str(request.url)) == (
        "POST",
        f"http://app:8000/internal/v1/console/approvals/{APPROVAL_ID}/{verb.value}",
    )
    assert request.headers.get_list("authorization") == [f"Bearer {service}"]
    assert request.headers.get_list("x-console-session") == [token]
    assert request.headers["content-type"] == "application/json"
    assert json.loads(request.content) == {
        "request_id": str(REQUEST_ID),
        "args_fingerprint": FINGERPRINT,
    }
    assert request.content == (
        f'{{"request_id":"{REQUEST_ID}","args_fingerprint":"{FINGERPRINT}"}}'.encode()
    )
    assert "cookie" not in request.headers
    assert DECISION_TIMEOUT_SECONDS == 20.0


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (200, b"{}", Decision.SENT),
        (201, b"", Decision.SENT),
        (409, {"code": "APPROVAL_NOT_PENDING"}, Decision.NOT_PENDING),
        (409, {"code": "APPROVAL_EXPIRED"}, Decision.NOT_PENDING),
        (409, {"code": "POLICY_REVOKED"}, Decision.NOT_PENDING),
        (409, {"code": "REVIEW_MISMATCH"}, Decision.REVIEW_MISMATCH),
        (401, {"code": "SESSION_INVALID"}, SESSION_ENDED),
        (404, {"code": "NOT_FOUND"}, Refused.NOT_FOUND),
        # Anything else: nobody knows whether T2 ran.
        (401, {"code": "UNAUTHORIZED"}, Decision.UNCONFIRMED),
        (404, {"detail": "Not Found"}, Decision.UNCONFIRMED),
        (409, {"code": SENTINEL}, Decision.UNCONFIRMED),
        (409, b"not json", Decision.UNCONFIRMED),
        (400, {"code": "INVALID_REQUEST"}, Decision.UNCONFIRMED),
        (422, {"code": "INVALID_REQUEST"}, Decision.UNCONFIRMED),
        (302, b"", Decision.UNCONFIRMED),
        (500, {}, Decision.UNCONFIRMED),
        (502, b"", Decision.UNCONFIRMED),
        (503, {"code": "REVIEW_MISMATCH"}, Decision.UNCONFIRMED),
    ],
)
def test_each_answer_to_a_decision_and_exactly_one_post(
    status: int, body: object, expected: object
) -> None:
    calls: list[httpx.Request] = []
    content = body if isinstance(body, bytes) else json.dumps(body).encode()

    def answer(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(status, content=content)

    with capture_all_logs() as logs:
        assert _decide(answer) is expected
    assert [request.method for request in calls] == ["POST"]
    assert logs.containing(SENTINEL) == []
    assert logs.containing(FINGERPRINT) == []


def test_a_lost_or_slow_answer_is_unconfirmed_and_never_sent_again() -> None:
    calls: list[str] = []

    def refuse(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        raise httpx.ConnectError(SENTINEL)

    def cut(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        raise httpx.ReadError(SENTINEL)

    async def hang(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        await asyncio.sleep(30)
        raise AssertionError("not reached")

    def too_long(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return httpx.Response(409, content=b"x" * (MAX_ANSWER_BYTES + 1))

    with capture_all_logs() as logs:
        for handler in (refuse, cut, hang, too_long):
            assert _decide(handler, timeout=0.05) is Decision.UNCONFIRMED  # type: ignore[arg-type]
    assert calls == ["POST"] * 4
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("gateway call failed: TimeoutError")) == 1
