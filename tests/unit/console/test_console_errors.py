"""The error pages, the readiness probe and the console's logs (TASK-039; ADR-004 §9, §10)."""

import asyncio
import uuid

import httpx
import pytest

from agentguard.console import readiness
from agentguard.console.app import ConsoleApp
from agentguard.console.catalogue import CATALOGUE
from agentguard.console.readiness import HttpGatewayProbe
from agentguard.logging_config import ACCESS_LOGGER
from tests.realserver import real_server
from tests.support import capture_all_logs
from tests.unit.console.support import (
    FORM,
    LANGUAGES,
    ORIGIN,
    FakeGatewayProbe,
    call,
    console,
    post_form,
)

SENTINEL = "AGSENTINEL"


@pytest.fixture
def app() -> ConsoleApp:
    return console()


def _broken(error: Exception) -> ConsoleApp:
    return console(probe=FakeGatewayProbe(error=error))


# --- the pages ----------------------------------------------------------------------------


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("status", sorted(CATALOGUE["es"].errors))
def test_each_error_page(language: str, status: int, app: ConsoleApp) -> None:
    html = app.pages.error({"type": "http", "path": f"/{language}/x", "headers": []}, status)
    assert html.status_code == status
    text = bytes(html.body).decode()
    error = CATALOGUE[language].errors[status]
    assert f"<h1>{error.title}</h1>" in text
    assert error.message.replace("'", "&#39;") in text
    assert CATALOGUE[language].reference in text


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_page_carries_the_correlation_id_as_the_reference(
    app: ConsoleApp, language: str
) -> None:
    given = str(uuid.uuid4())
    for sent, expected in ((given, given), (SENTINEL, None)):
        answer = call(app, "GET", f"/{language}/nope", [("x-correlation-id", sent)])
        reference = answer.one("x-correlation-id")
        assert f'reference">{reference}</span>' in answer.text
        assert expected is None or reference == expected
        assert SENTINEL not in answer.text


def test_a_path_without_a_language_gets_spanish(app: ConsoleApp) -> None:
    for target in ("/nope", "/fr/nope"):
        assert '<html lang="es">' in call(app, "GET", target, [("accept-language", "en")]).text


def test_an_unlisted_status_gets_a_listed_page(app: ConsoleApp) -> None:
    scope = {"type": "http", "path": "/es", "headers": []}
    assert app.pages.error(scope, 418).status_code == 400
    assert app.pages.error(scope, 502).status_code == 500


def test_an_unexpected_exception_is_the_fixed_500() -> None:
    with capture_all_logs() as logs:
        answer = call(_broken(RuntimeError(f"{SENTINEL} secret")), "GET", "/readyz")
    assert answer.status == 500
    assert CATALOGUE["es"].errors[500].title in answer.text
    assert answer.one("content-security-policy").startswith("default-src 'none'")
    assert answer.one("cache-control") == "no-store"
    for leaked in (SENTINEL, "RuntimeError", "Traceback"):
        assert leaked not in answer.text
    assert logs.containing(SENTINEL) == []
    assert len(logs.containing("unhandled exception: RuntimeError")) == 1


def test_a_500_still_clears_a_duplicated_cookie() -> None:
    cookies = [("cookie", "ag_console=a; ag_console=b")]
    answer = call(_broken(RuntimeError("x")), "GET", "/readyz", cookies)
    assert answer.status == 500
    assert answer.one("set-cookie").startswith("ag_console=; Max-Age=0")


def test_if_the_error_page_fails_the_answer_is_plain_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = _broken(RuntimeError("x"))

    def fail(*_args: object, **_kwargs: object) -> None:
        raise ValueError(SENTINEL)

    monkeypatch.setattr(app.pages, "error", fail)
    with capture_all_logs() as logs:
        answer = call(app, "GET", "/readyz")
    assert (answer.status, answer.text) == (500, "Error interno. / Internal error.\n")
    assert answer.one("content-security-policy").startswith("default-src 'none'")
    assert logs.containing(SENTINEL) == []


# --- nothing of the request in an answer or a log -----------------------------------------


def test_no_request_data_in_answers_or_logs(app: ConsoleApp) -> None:
    form = f"theme={SENTINEL}&next=%2F{SENTINEL}&{SENTINEL}=1".encode()
    credentials = [("login", SENTINEL), ("password", SENTINEL)]
    with capture_all_logs() as logs:
        answers = [
            call(app, "GET", f"/es/{SENTINEL}?q={SENTINEL}"),
            call(app, "GET", f"/static/{SENTINEL}/{SENTINEL}"),
            call(app, "GET", "/es/sign-in", [("cookie", f"ag_theme={SENTINEL}")]),
            call(app, "GET", "/es/sign-in", [("cookie", f"ag_console={SENTINEL}")]),
            call(app, "GET", "/es/sign-in", [("user-agent", SENTINEL), ("referer", SENTINEL)]),
            call(app, "GET", "/es/sign-in", host=SENTINEL),
            call(app, SENTINEL, "/es/sign-in"),
            post_form(app, "/es/theme", [("theme", SENTINEL), ("next", SENTINEL)]),
            call(app, "POST", "/es/theme", [("origin", ORIGIN), ("content-type", FORM)], form),
            post_form(app, "/es/theme", [("theme", "dark"), ("next", f"/{SENTINEL}")]),
            post_form(app, "/es/sign-in", credentials),
            post_form(app, "/es/sign-in", credentials, [("origin", SENTINEL)]),
        ]
    for answer in answers:
        assert SENTINEL not in answer.text
        assert SENTINEL not in repr(answer.headers)
    assert logs.containing(SENTINEL) == []
    access = [r.__dict__ for r in logs.named(ACCESS_LOGGER)]
    assert len(access) == len(answers)
    seen = {(r["http_method"], r["route"], r["status_code"]) for r in access}
    assert ("GET", "-", 404) in seen
    assert ("OTHER", "/{lang}/sign-in", 405) in seen
    assert ("POST", "/{lang}/theme", 303) in seen


def test_the_console_on_a_real_server() -> None:
    """The production log configuration, and Uvicorn's own headers."""
    with real_server(console()) as server, httpx.Client(base_url=server.base_url) as client:
        # The listener's port is ephemeral, the configured origin is not: send its host.
        page = client.get("/es/sign-in", headers={"Host": "127.0.0.1:8002"})
        refused = client.get(f"/{SENTINEL}?q={SENTINEL}")
        forwarded = client.get(
            "/es/sign-in", headers={"X-Forwarded-Host": "127.0.0.1:8002", "X-Forwarded-Proto": "x"}
        )
    assert page.status_code == 200
    assert (refused.status_code, forwarded.status_code) == (400, 400)
    assert SENTINEL not in server.everything()
    assert "access method=GET route=/{lang}/sign-in status=200" in server.everything()


# --- readiness ----------------------------------------------------------------------------


def _reachable(monkeypatch: pytest.MonkeyPatch, transport: httpx.AsyncBaseTransport) -> bool:
    real_client = httpx.AsyncClient
    seen: list[dict[str, object]] = []

    def client(**options: object) -> httpx.AsyncClient:
        seen.append(options)
        return real_client(transport=transport)

    monkeypatch.setattr(readiness.httpx, "AsyncClient", client)
    result = asyncio.run(HttpGatewayProbe("http://app:8000", 0.05).reachable())
    assert seen == [{"timeout": 0.05, "follow_redirects": False, "trust_env": False}]
    return result


def test_the_probe_asks_the_gateways_healthz(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200)

    assert _reachable(monkeypatch, httpx.MockTransport(answer)) is True
    [request] = requests
    assert str(request.url) == "http://app:8000/healthz"
    assert "authorization" not in request.headers and "cookie" not in request.headers


@pytest.mark.parametrize("status", [204, 302, 404, 500, 503])
def test_only_a_200_is_ready(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    transport = httpx.MockTransport(lambda _request: httpx.Response(status))
    assert _reachable(monkeypatch, transport) is False


def test_an_unreachable_or_slow_gateway_is_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(SENTINEL)

    async def hang(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(30)
        raise AssertionError("not reached")

    for handler in (refuse, hang):
        with capture_all_logs() as logs, monkeypatch.context() as patch:
            assert _reachable(patch, httpx.MockTransport(handler)) is False
        assert logs.containing(SENTINEL) == []
        assert len(logs.containing("readiness check failed")) == 1


def test_the_readiness_time_limit_is_2_seconds() -> None:
    assert readiness.READINESS_TIMEOUT_SECONDS == 2.0
    assert HttpGatewayProbe("http://app:8000")._timeout == 2.0
