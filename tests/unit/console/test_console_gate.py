"""Host, Origin, forwarded headers and the cookie contract (TASK-039; ADR-004 §6, §7,
Amendment 1 DR-01)."""

import secrets

import pytest
from starlette.datastructures import Headers

from agentguard.console import cookies
from agentguard.console.app import ConsoleApp
from tests.unit.console.support import HOST, ORIGIN, call, console, post_form

SIGN_IN = "/es/sign-in"
THEME = [("theme", "dark"), ("next", SIGN_IN)]
CLEARED = "ag_console=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"


@pytest.fixture(scope="module")
def app() -> ConsoleApp:
    return console()


# --- Host ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "host",
    [
        None,
        "",
        "127.0.0.1",
        "127.0.0.1:8000",
        "localhost:8002",  # the other loopback name is not the configured one
        "LOCALHOST:8002",
        "evil.example",
        "evil.example:8002",
        "127.0.0.1:8002.evil.example",
        "127.0.0.1:8002,evil.example",
        "user@127.0.0.1:8002",
    ],
)
@pytest.mark.parametrize("target", [SIGN_IN, "/healthz", "/", "/no-such-page"])
def test_any_other_host_is_a_fixed_400(app: ConsoleApp, host: str | None, target: str) -> None:
    answer = call(app, "GET", target, host=host)
    assert answer.status == 400
    assert "evil" not in answer.text


def test_two_host_headers_are_refused(app: ConsoleApp) -> None:
    assert call(app, "GET", SIGN_IN, [("host", HOST)]).status == 400


FORWARDED = [
    ("x-forwarded-host", HOST),
    ("x-forwarded-proto", "https"),
    ("x-forwarded-for", "198.51.100.9"),
    ("forwarded", f"host={HOST};proto=https"),
    ("x-original-host", HOST),
]


def test_forwarded_headers_are_ignored(app: ConsoleApp) -> None:
    plain = call(app, "GET", SIGN_IN)
    evil = [(name, value.replace(HOST, "evil.example")) for name, value in FORWARDED]
    assert call(app, "GET", SIGN_IN, evil).text == plain.text
    # A correct forwarded host does not repair a wrong Host.
    assert call(app, "GET", SIGN_IN, FORWARDED, host="evil.example").status == 400
    assert call(app, "GET", "/", evil).one("location") == SIGN_IN  # relative, no host


# --- Origin -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "origin",
    [
        "null",
        "",
        "http://127.0.0.1",
        "http://127.0.0.1:8000",  # another local port
        "http://127.0.0.1:8002/",
        "https://127.0.0.1:8002",
        "http://localhost:8002",
        "http://evil.example",
        f"{ORIGIN} http://evil.example",
        f"{ORIGIN}.evil.example",
    ],
)
def test_a_post_with_any_other_origin_is_a_fixed_403(app: ConsoleApp, origin: str) -> None:
    answer = post_form(app, "/es/theme", THEME, [("origin", origin)])
    assert answer.status == 403
    assert answer.all("set-cookie") == []
    assert "evil" not in answer.text


def test_a_post_without_an_origin_or_with_two_is_refused(app: ConsoleApp) -> None:
    assert post_form(app, "/es/theme", THEME, []).status == 403
    # `Referer` does not stand in for it.
    assert post_form(app, "/es/theme", THEME, [("referer", f"{ORIGIN}/es")]).status == 403
    assert post_form(app, "/es/theme", THEME, [("origin", ORIGIN)] * 2).status == 403


def test_every_post_needs_the_origin_before_anything_else(app: ConsoleApp) -> None:
    posts = ("sign-in", "sign-out", "password", "session/extend", "theme")
    for target in (*(f"/es/{path}" for path in posts), "/no-such-page", "/healthz"):
        assert call(app, "POST", target).status == 403
        assert call(app, "POST", target, [("origin", ORIGIN)]).status in (303, 404, 405, 415)


def test_a_get_needs_no_origin(app: ConsoleApp) -> None:
    assert call(app, "GET", SIGN_IN).status == 200
    assert call(app, "GET", SIGN_IN, [("origin", "http://evil.example")]).status == 200


# --- the session cookie's contract --------------------------------------------------------


def _attributes(value: str) -> tuple[str, set[str]]:
    pair, *attributes = value.split("; ")
    return pair, set(attributes)


def test_the_session_cookies_attributes() -> None:
    token = secrets.token_urlsafe(32)
    pair, attributes = _attributes(cookies.session_cookie(token))
    assert pair == f"ag_console={token}"
    # Host-only (no Domain) and no Secure: plain HTTP on loopback.
    assert attributes == {"Path=/", "HttpOnly", "SameSite=Strict"}


def test_clearing_uses_the_same_attributes() -> None:
    pair, attributes = _attributes(cookies.cleared_session_cookie())
    assert pair == "ag_console="
    assert attributes - {"Max-Age=0"} == {"Path=/", "HttpOnly", "SameSite=Strict"}
    assert "Max-Age=0" in attributes


@pytest.mark.parametrize("token", ["", "short", "a" * 42 + ";", "a" * 44, "a" * 42 + "\n"])
def test_only_a_token_can_be_stored(token: str) -> None:
    with pytest.raises(ValueError, match="not a session token"):
        cookies.session_cookie(token)


def _read(*values: str) -> cookies.SessionCookie:
    raw = [(b"cookie", value.encode("latin-1")) for value in values]
    return cookies.read_session_cookie(Headers(raw=raw))


def test_one_cookie_is_read() -> None:
    token = secrets.token_urlsafe(32)
    for header in (f"ag_console={token}", f"a=1; ag_console={token}; ag_theme=dark"):
        assert _read(header) == cookies.SessionCookie(token, duplicated=False)


def test_no_cookie_or_a_malformed_one_is_no_session() -> None:
    nothing = cookies.SessionCookie(None, duplicated=False)
    assert _read() == nothing
    for header in ("a=1", "ag_console=", "ag_console=short", "AG_CONSOLE=x", "xag_console=x"):
        assert _read(header) == nothing, header


def test_two_cookies_are_no_session_wherever_they_come() -> None:
    first, second = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    duplicated = cookies.SessionCookie(None, duplicated=True)
    assert _read(f"ag_console={first}; ag_console={second}") == duplicated
    assert _read(f"ag_console={first}; ag_console={first}") == duplicated  # the same value
    assert _read(f"ag_console={first}", f"ag_console={second}") == duplicated  # two headers
    assert _read(f"ag_console={first}; ag_console") == duplicated  # no "="
    assert _read(f"ag_console={first};\tag_console =x") == duplicated


TWO = [("cookie", "ag_console=planted; ag_console=real")]


@pytest.mark.parametrize("target", ["/", SIGN_IN, "/en/no-such-page", "/healthz"])
def test_a_duplicated_cookie_is_cleared_by_the_response(app: ConsoleApp, target: str) -> None:
    answer = call(app, "GET", target, TWO)
    assert answer.all("set-cookie") == [CLEARED]
    assert "planted" not in answer.text


def test_a_refused_request_clears_it_too_and_the_theme_is_kept(app: ConsoleApp) -> None:
    assert call(app, "GET", SIGN_IN, TWO, host="evil.example").all("set-cookie") == [CLEARED]
    answer = post_form(app, "/es/theme", THEME, [("origin", ORIGIN), *TWO])
    assert answer.status == 303
    assert len(answer.all("set-cookie")) == 2 and CLEARED in answer.all("set-cookie")


def test_an_immutable_static_file_never_carries_a_cookie(app: ConsoleApp) -> None:
    assert call(app, "GET", app.static_files.url("tokens.css"), TWO).all("set-cookie") == []


def test_the_sign_in_page_neither_uses_nor_clears_a_cookie(app: ConsoleApp) -> None:
    one = [("cookie", f"ag_console={secrets.token_urlsafe(32)}")]
    assert call(app, "GET", SIGN_IN, one).all("set-cookie") == []


def test_the_first_page_depends_on_the_cookies_form_only(app: ConsoleApp) -> None:
    """`/` reads no session: with a token it leads to the page that checks it."""
    one = [("cookie", f"ag_console={secrets.token_urlsafe(32)}")]
    assert call(app, "GET", "/", one).one("location") == "/es/"
    for other in ([], [("cookie", "ag_console=short")], TWO):
        assert call(app, "GET", "/", other).one("location") == SIGN_IN


def test_every_token_a_request_carries_is_presented() -> None:
    first, second = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    raw = [
        (b"cookie", f"ag_console={first}; ag_console={second}; ag_console=short".encode()),
        (b"cookie", f"ag_console={first}; ag_theme=dark".encode()),
    ]
    assert cookies.presented_tokens(Headers(raw=raw)) == [first, second]
    assert cookies.presented_tokens(Headers(raw=[])) == []
