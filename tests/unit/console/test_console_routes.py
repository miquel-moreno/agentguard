"""The route matrix is the executable allowlist (TASK-039; ADR-004 §7, Amendment 1 DR-06).

- the data equals the table of ADR-004 §7 (method, path, authentication, CSRF);
- every mounted route is an implemented row and every implemented row is mounted;
- a planned row answers the fixed 404 (405 for a `POST` on a path with a `GET`);
- every route, refusal and error leaves with the headers of §9, without any CORS header,
  and no `GET` sets a cookie.
"""

import re
import uuid
from pathlib import Path

import pytest
from starlette.routing import Route

from agentguard.console import headers as security
from agentguard.console.app import ConsoleApp
from agentguard.console.gateway import Refused
from agentguard.console.routes_matrix import ROUTE_MATRIX, Auth, Csrf, Row, implemented_rows
from tests.unit.console.fakes import FakeGateway, MemoryDatabase, made_up_password
from tests.unit.console.support import (
    LANGUAGES,
    ORIGIN,
    FakeGatewayProbe,
    call,
    console,
    post_form,
)

ROOT = Path(__file__).resolve().parents[3]
IMPLEMENTED = [row for row in ROUTE_MATRIX if row.implemented]
PLANNED = [row for row in ROUTE_MATRIX if not row.implemented]
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE")
EXPECTED_PAGE_HEADERS = {
    "content-security-policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "font-src 'self'; connect-src 'none'; form-action 'self'; base-uri 'none'; "
        "frame-ancestors 'none'; require-trusted-types-for 'script'"
    ),
    "referrer-policy": "same-origin",
    "x-content-type-options": "nosniff",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "camera=(), geolocation=(), microphone=()",
    "cache-control": "no-store",
}
EXPECTED_STATIC_HEADERS = {
    "cache-control": "public, max-age=31536000, immutable",
    "x-content-type-options": "nosniff",
    "cross-origin-resource-policy": "same-origin",
}


def _id(row: Row) -> str:
    return f"{row.method} {row.path}"


@pytest.fixture(scope="module")
def app() -> ConsoleApp:
    return console()


def _target(app: ConsoleApp, row: Row, language: str = "es") -> str:
    asset = app.static_files.url("tokens.css")
    _, _, digest, name = asset.split("/")
    return (
        row.path.replace("{lang}", language)
        .replace("{id}", str(uuid.uuid4()))
        .replace("{digest}", digest)
        .replace("{name}", name)
    )


# --- the data -----------------------------------------------------------------------------

_CSRF = {
    "—": Csrf.NOT_APPLICABLE,
    "Origin": Csrf.ORIGIN,
    "yes": Csrf.ORIGIN_AND_TOKEN,
    "Origin; with a session, also the token": Csrf.ORIGIN_AND_SESSION_TOKEN,
    "yes, and the confirmation token": Csrf.CONFIRMATION,
}


def _adr_rows() -> set[tuple[str, str, Auth, Csrf]]:
    adr = (ROOT / "docs/adr/ADR-004-reviewer-console.md").read_text(encoding="utf-8")
    section = adr.split("\n## 7. Route and role matrix", 1)[1].split("\n### ", 1)[0]
    rows = set()
    for line in section.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        method = path = ""
        for item in re.findall(r"`([^`]+)`", cells[0]):
            if item.startswith("…"):  # "…/reject": the previous path's sibling
                path = path.rsplit("/", 1)[0] + item[1:]
            else:
                method, path = item.split(" ")
            rows.add((method, path, Auth(cells[2]), _CSRF[cells[3]]))
    return rows


def test_the_matrix_is_the_adrs_table() -> None:
    assert len(_adr_rows()) == len(ROUTE_MATRIX)
    assert {(r.method, r.path, r.auth, r.csrf) for r in ROUTE_MATRIX} == _adr_rows()


def test_what_this_task_implements() -> None:
    assert [_id(row) for row in IMPLEMENTED] == [
        "GET /",
        "GET /{lang}/sign-in",
        "POST /{lang}/sign-in",
        "POST /{lang}/sign-out",
        "GET /{lang}/password",
        "POST /{lang}/password",
        "POST /{lang}/session/extend",
        "POST /{lang}/theme",
        "GET /{lang}/",
        "GET /{lang}/approvals",
        "GET /{lang}/approvals/{id}",
        "GET /{lang}/approvals/{id}/approve",  # TASK-044
        "GET /{lang}/approvals/{id}/reject",
        "POST /{lang}/approvals/{id}/approve",
        "POST /{lang}/approvals/{id}/reject",
        "GET /static/{digest}/{name}",
        "GET /healthz",
        "GET /readyz",
    ]
    assert all(row.status == "implemented" for row in IMPLEMENTED)
    assert all(re.fullmatch(r"planned \(TASK-04[5-8]\)", row.status) for row in PLANNED)


def test_every_post_has_a_csrf_rule_and_no_get_has_one() -> None:
    for row in ROUTE_MATRIX:
        assert (row.csrf is Csrf.NOT_APPLICABLE) == (row.method == "GET"), _id(row)


# --- mounted = implemented ----------------------------------------------------------------


def test_the_mounted_routes_are_exactly_the_implemented_rows(app: ConsoleApp) -> None:
    mounted = []
    for route in app.routes:
        assert isinstance(route, Route)  # no Mount, no APIRoute, no docs route
        methods = set(route.methods or ()) - {"HEAD"}
        assert len(methods) == 1
        mounted.append((methods.pop(), route.path))
    assert sorted(mounted) == sorted((row.method, row.path) for row in IMPLEMENTED)


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("row", PLANNED, ids=_id)
def test_a_planned_row_is_not_there_yet(app: ConsoleApp, row: Row, language: str) -> None:
    target = _target(app, row, language)
    answer = call(app, row.method, target, [("origin", ORIGIN)])
    assert answer.status == (405 if implemented_rows(target) else 404)
    _assert_page_headers(answer.headers)


# --- methods ------------------------------------------------------------------------------


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("path", dict.fromkeys(row.path for row in IMPLEMENTED))
def test_the_methods_of_every_route(app: ConsoleApp, path: str, method: str) -> None:
    rows = [row for row in IMPLEMENTED if row.path == path]
    allowed = {row.method for row in rows}
    allowed |= {"HEAD"} if "GET" in allowed else set()
    answer = call(app, method, _target(app, rows[0]), [("origin", ORIGIN)])
    if method in allowed:
        # 303: the sign-in page, without a session. 415: a form without a content type.
        assert answer.status in (200, 302, 303, 415)
    else:
        assert answer.status == 405
        assert answer.one("allow") == ", ".join(sorted(allowed))
    assert (answer.body == b"") == (method == "HEAD" or answer.status in (302, 303))


@pytest.mark.parametrize("row", [r for r in IMPLEMENTED if r.method == "GET"], ids=_id)
def test_head_has_the_headers_of_get_and_no_body(app: ConsoleApp, row: Row) -> None:
    get, head = (call(app, method, _target(app, row)) for method in ("GET", "HEAD"))
    ignored = "x-correlation-id"
    assert head.status == get.status and head.body == b""
    assert [h for h in head.headers if h[0] != ignored] == [
        h for h in get.headers if h[0] != ignored
    ]


# --- headers ------------------------------------------------------------------------------


def _assert_no_cors(headers: list[tuple[str, str]]) -> None:
    assert not [name for name, _ in headers if name.startswith("access-control-")]
    assert "vary" not in dict(headers)


def _assert_page_headers(headers: list[tuple[str, str]]) -> None:
    names = [name for name, _ in headers]
    for name, value in EXPECTED_PAGE_HEADERS.items():
        assert names.count(name) == 1, name
        assert dict(headers)[name] == value
    assert names.count("x-correlation-id") == 1
    _assert_no_cors(headers)


def test_the_constants_are_the_adrs() -> None:
    assert {n.lower(): v for n, v in security.PAGE_HEADERS.items()} == EXPECTED_PAGE_HEADERS
    assert {n.lower(): v for n, v in security.STATIC_HEADERS.items()} == EXPECTED_STATIC_HEADERS


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("target", [*[r.path for r in ROUTE_MATRIX], "/no-such-page", "/es"])
def test_the_headers_of_every_route_and_error(app: ConsoleApp, target: str, method: str) -> None:
    preflight = [
        ("origin", ORIGIN),
        ("access-control-request-method", "POST"),
        ("access-control-request-headers", "x-anything"),
    ]
    row = next((r for r in ROUTE_MATRIX if r.path == target), None)
    answer = call(app, method, target if row is None else _target(app, row), preflight)
    if target.startswith("/static/") and answer.status == 200:
        headers = dict(answer.headers)
        for name, value in EXPECTED_STATIC_HEADERS.items():
            assert headers[name] == value
        _assert_no_cors(answer.headers)
    else:
        _assert_page_headers(answer.headers)


def test_the_headers_of_every_refusal(app: ConsoleApp) -> None:
    long = [("theme", "x" * 5000), ("next", "/")]
    refusals = {
        400: call(app, "GET", "/es/sign-in", host="evil.example"),
        403: post_form(app, "/es/theme", [], [("origin", "null")]),
        404: call(app, "GET", "/static/0000000000000000/tokens.css"),
        405: call(app, "DELETE", "/healthz"),
        413: post_form(app, "/es/theme", long),
        415: call(app, "POST", "/es/theme", [("origin", ORIGIN)]),
    }
    for status, answer in refusals.items():
        assert answer.status == status
        assert answer.one("content-type") == "text/html; charset=utf-8"
        _assert_page_headers(answer.headers)


def test_no_get_sets_a_cookie(app: ConsoleApp) -> None:
    cookie = [("cookie", "ag_theme=dark")]
    for row in ROUTE_MATRIX:
        if row.method == "GET":
            assert call(app, "GET", _target(app, row), cookie).all("set-cookie") == [], _id(row)


# --- unknown and malformed paths ----------------------------------------------------------


@pytest.mark.parametrize(
    "target",
    [
        "/es",
        "/fr/sign-in",
        "/ES/sign-in",
        "/es/sign-in/",  # no redirect to the form without a slash
        "//es/sign-in",
        "/es//sign-in",
        "/es/../es/sign-in",
        "/es/sign-in%0A",
        "/es%2Fsign-in%00",
        "/docs",
        "/redoc",
        "/openapi.json",
        "/favicon.ico",
        "/robots.txt",
        "/static/",
        "/internal/v1/console/session",
        "/v1/approvals",
    ],
)
def test_any_other_path_is_the_fixed_404(app: ConsoleApp, target: str) -> None:
    answer = call(app, "GET", target)
    assert answer.status == 404
    assert answer.all("location") == []


def test_a_malformed_id_is_the_404_of_an_unknown_one() -> None:
    database, gateway = MemoryDatabase(), FakeGateway()
    token, _ = database.open_session(database.add("alice.console", made_up_password()))
    gateway.approval_answer = Refused.NOT_FOUND
    app = console(database=database, gateway=gateway)
    known = str(uuid.uuid4())
    ids = (known, "1", "x" * 500, "%27%20OR%201=1", known.upper(), f"{{{known}}}", f"{known}%0A")
    bodies = set()
    for value in ids:
        answer = call(app, "GET", f"/en/approvals/{value}", [("cookie", f"ag_console={token}")])
        assert answer.status == 404
        bodies.add(answer.text.replace(answer.one("x-correlation-id"), ""))
    assert len(bodies) == 1
    # The first one only.
    assert [name for name, _ in gateway.calls] == ["session", "queue", "approval"]


# --- health -------------------------------------------------------------------------------


def test_healthz_and_readyz(app: ConsoleApp) -> None:
    assert call(app, "GET", "/healthz").text == '{"status":"ok"}'
    assert call(app, "GET", "/readyz").text == '{"status":"ready"}'
    bodies = set()
    for gateway, database in ((False, True), (True, False), (False, False)):
        store = MemoryDatabase()
        store.up = database
        down = console(probe=FakeGatewayProbe(up=gateway), database=store)
        answer = call(down, "GET", "/readyz")
        assert answer.status == 503
        assert answer.one("content-type") == "application/problem+json"
        assert call(down, "GET", "/healthz").status == 200  # liveness does no I/O
        bodies.add(answer.text)
    assert len(bodies) == 1  # it never says which one failed
