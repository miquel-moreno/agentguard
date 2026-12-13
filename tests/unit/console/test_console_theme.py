"""`POST /{lang}/theme` and the rules every form follows (TASK-039; ADR-004 §7, §9,
Amendment 1 DR-06)."""

import secrets
from urllib.parse import quote

import pytest

from agentguard.console.app import ConsoleApp
from agentguard.console.forms import MAX_FORM_BYTES
from agentguard.console.session import csrf_token
from tests.unit.console.fakes import MemoryDatabase
from tests.unit.console.support import (
    FORM,
    LANGUAGES,
    ORIGIN,
    call,
    console,
    post_form,
    session_headers,
)

ORIGIN_HEADER = ("origin", ORIGIN)


@pytest.fixture(scope="module")
def app() -> ConsoleApp:
    return console()


def _theme(theme: str = "dark", target: str = "/en/sign-in") -> list[tuple[str, str]]:
    return [("theme", theme), ("next", target)]


# --- the cookie and what the server renders -----------------------------------------------


@pytest.mark.parametrize("theme", ["system", "light", "dark"])
def test_each_theme_is_stored_in_a_cookie(app: ConsoleApp, theme: str) -> None:
    answer = post_form(app, "/es/theme", _theme(theme))
    assert (answer.status, answer.one("location")) == (303, "/en/sign-in")
    assert answer.one("set-cookie") == (
        f"ag_theme={theme}; Max-Age=31536000; Path=/; HttpOnly; SameSite=Strict"
    )


def test_an_unknown_theme_is_a_400_and_stores_nothing(app: ConsoleApp) -> None:
    for theme in ("", "blue", "Dark", "dark; Domain=evil.example", "dark\r\nX: y"):
        answer = post_form(app, "/es/theme", _theme(theme))
        assert answer.status == 400, theme
        assert answer.all("set-cookie") == []


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize(
    ("cookie", "attribute", "pressed"),
    [
        (None, None, "system"),
        ("ag_theme=system", None, "system"),
        ("ag_theme=light", "light", "light"),
        ("ag_theme=dark", "dark", "dark"),
        ("ag_theme=blue", None, "system"),
        ('ag_theme="><script>', None, "system"),
        ("ag_theme=dark; ag_theme=light", None, "system"),  # ambiguous
    ],
)
def test_the_server_renders_the_theme_from_the_cookie(
    app: ConsoleApp, language: str, cookie: str | None, attribute: str | None, pressed: str
) -> None:
    headers = [] if cookie is None else [("cookie", cookie)]
    for path in ("sign-in", "no-such-page"):
        html = call(app, "GET", f"/{language}/{path}", headers).text
        expected = "" if attribute is None else f' data-theme="{attribute}"'
        assert f'<html lang="{language}"{expected}>' in html
        assert html.count('aria-pressed="true"') == 1
        button = html.split('aria-pressed="true"')[0].rsplit("<button", 1)[1]
        assert f'value="{pressed}"' in button


# --- next ---------------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["/", "/es/sign-in", "/en/sign-in"])
def test_a_local_path_of_the_matrix_is_followed(app: ConsoleApp, target: str) -> None:
    assert post_form(app, "/es/theme", _theme(target=target)).one("location") == target


UNSAFE_NEXT = [
    "",
    "es/sign-in",
    "http://evil.example/",
    "https://evil.example/es/sign-in",
    f"{ORIGIN}/es/sign-in",  # absolute, even to ourselves
    "javascript:alert(1)",
    "data:text/html,x",
    "//evil.example",
    "//evil.example/es/sign-in",
    "///evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "/%5Cevil.example",
    "/%5cevil.example",
    "/%255Cevil.example",
    "/%2Fevil.example",
    "%2F%2Fevil.example",
    "/es/sign-in%0d%0aSet-Cookie:x",
    "/es/sign-in\r\nSet-Cookie: x=y",
    "/es/sign-in\n",
    "/\t/evil.example",
    " /es/sign-in",
    "/es/sign-in?next=//evil.example",
    "/es/sign-in#x",
    "/es/../en/sign-in",
    "/es/sign-in/",
    "/es/no-such-page",
    "/es/theme",  # a POST row
    "/es/requests",  # planned: following it would show a 404
    "/es/approvals?after=x",  # the inbox without its cursor only
    "/fr/sign-in",
    "/" + "a" * 5000,
]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("target", UNSAFE_NEXT[:-1])
def test_any_other_next_goes_to_the_sign_in_page(
    app: ConsoleApp, language: str, target: str
) -> None:
    answer = post_form(app, f"/{language}/theme", _theme(target=target))
    assert (answer.status, answer.one("location")) == (303, f"/{language}/sign-in")


def test_an_extra_layer_of_encoding_changes_nothing(app: ConsoleApp) -> None:
    for target in UNSAFE_NEXT[1:-1]:
        for encoded in (quote(target, safe=""), quote(quote(target, safe=""), safe="")):
            answer = post_form(app, "/es/theme", _theme(target=encoded))
            assert answer.one("location") == "/es/sign-in", encoded


# --- the form rules -----------------------------------------------------------------------

GOOD_BODY = b"theme=dark&next=%2Fes%2Fsign-in"


def _send(app: ConsoleApp, body: bytes, *content_types: str, chunk: int = 65536) -> int:
    headers = [ORIGIN_HEADER, *(("content-type", t) for t in content_types)]
    return call(app, "POST", "/es/theme", headers, body, chunk=chunk).status


def test_the_content_type(app: ConsoleApp) -> None:
    for good in (FORM, FORM.upper(), f"{FORM}; charset=UTF-8", f"{FORM};charset=utf-8"):
        assert _send(app, GOOD_BODY, good) == 303, good
    for bad in (
        "",
        "text/plain",
        "multipart/form-data; boundary=x",
        "application/json",
        f"{FORM}; charset=utf-7",
        f"{FORM}, text/plain",
        f"x{FORM}",
    ):
        assert _send(app, GOOD_BODY, bad) == 415, bad
    assert _send(app, GOOD_BODY) == 415
    assert _send(app, GOOD_BODY, FORM, FORM) == 415


def _body_of(size: int) -> bytes:
    return b"theme=dark&next=" + b"a" * (size - len(b"theme=dark&next="))


@pytest.mark.parametrize("chunk", [65536, 100])
def test_the_body_limit_is_4_kib(app: ConsoleApp, chunk: int) -> None:
    assert MAX_FORM_BYTES == 4096
    assert _send(app, _body_of(4096), FORM, chunk=chunk) == 303
    assert _send(app, _body_of(4097), FORM, chunk=chunk) == 413


def test_the_declared_length_is_checked_before_reading(app: ConsoleApp) -> None:
    def status(length: str) -> int:
        headers = [ORIGIN_HEADER, ("content-type", FORM), ("content-length", length)]
        return call(app, "POST", "/es/theme", headers, GOOD_BODY).status

    assert status(str(len(GOOD_BODY))) == 303
    assert status("4097") == 413
    assert status("9" * 18) == 413
    for malformed in ("-1", "+31", "0x10", "", "9" * 5000):
        assert status(malformed) == 400, malformed[:10]


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"theme=dark",  # a field missing
        b"next=%2F",
        b"theme=dark&next=%2F&extra=1",  # an undeclared field
        b"theme=dark&theme=light&next=%2F",  # twice
        b"theme=dark&theme=dark&next=%2F",
        b"theme=dark&next=%2F&",  # an empty pair
        b"theme=dark&&next=%2F",
        b"theme&next=%2F",  # no "="
        b"theme=dark&next=%2",  # a broken escape
        b"theme=dark&next=%zz",
        b"theme=dark&next=%ff",  # not UTF-8
        b"theme=dark&next=\xc3\xb1",  # not ASCII on the wire
        b"Theme=dark&next=%2F",
        b"theme=dark;next=%2F",
    ],
)
def test_only_the_declared_fields_each_exactly_once(app: ConsoleApp, body: bytes) -> None:
    assert _send(app, body, FORM) == 400


# --- the form token -----------------------------------------------------------------------


def test_with_a_session_cookie_the_form_also_needs_its_token() -> None:
    database = MemoryDatabase()
    app = console(database=database)
    cookie, other = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    good = csrf_token(cookie)

    def status(*extra: tuple[str, str]) -> int:
        answer = post_form(app, "/es/theme", [*_theme(), *extra], session_headers(cookie))
        assert (answer.all("set-cookie") != []) == (answer.status == 303)
        return answer.status

    assert status(("csrf_token", good)) == 303
    for wrong in (csrf_token(other), "", "ñ", cookie, good.upper(), good[:-1]):
        assert status(("csrf_token", wrong)) == 403
    assert status() == 403  # a missing one is the same answer
    assert status(("csrf_token", good), ("csrf_token", good)) == 400
    # The Origin is still needed: the token does not replace it.
    without_origin = session_headers(cookie)[1:]
    answer = post_form(app, "/es/theme", [*_theme(), ("csrf_token", good)], without_origin)
    assert answer.status == 403
    # The theme never reads the session, so it never extends it either.
    assert database.calls == []


def test_without_a_session_cookie_a_token_is_ignored() -> None:
    """A page rendered before the session ended in another tab."""
    form = [*_theme(), ("csrf_token", csrf_token(secrets.token_urlsafe(32)))]
    assert post_form(console(), "/es/theme", form).status == 303
