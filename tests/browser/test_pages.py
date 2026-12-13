"""The sign-in shell, the error pages, the selectors and the headers, as a browser sees them
(TASK-040 §5.1). The `visit` fixture also fails any of these tests on a CSP violation."""

import secrets

import pytest

from agentguard.console.catalogue import LANGUAGE_LABELS
from agentguard.console.cookies import THEME_COOKIE
from agentguard.console.headers import PAGE_HEADERS, STATIC_HEADERS
from tests.browser.support import (
    CONSOLE,
    THEMES,
    OpenView,
    View,
    Visit,
    assert_error_page,
    assert_logo,
    assert_no_horizontal_scroll,
    both_languages,
    every_view,
)

UNKNOWN_PAGE = "no-such-page"


@pytest.mark.parametrize(
    ("locale", "language"),
    [("es-ES", "es"), ("en-GB", "en"), ("fr-FR", "es")],  # Spanish is the fallback
)
def test_the_root_opens_the_sign_in_page_in_the_browsers_language(
    visit: Visit, locale: str, language: str
) -> None:
    visitor = visit(language, locale=locale)
    assert visitor.open("/").status == 200
    assert visitor.page.url == f"{CONSOLE}/{language}/sign-in"
    assert visitor.page.locator("html").get_attribute("lang") == language


@both_languages
@pytest.mark.parametrize("path", ["sign-in", UNKNOWN_PAGE])
def test_the_security_headers_reach_the_browser(visit: Visit, language: str, path: str) -> None:
    visitor = visit(language)
    static = []
    visitor.page.on("response", lambda r: static.append(r) if "/static/" in r.url else None)
    response = visitor.open(f"/{language}/{path}")
    assert {name: response.header_value(name) for name in PAGE_HEADERS} == PAGE_HEADERS
    assert {response.url.rsplit("/", 1)[1] for response in static} >= {"tokens.css", "console.css"}
    for file in static:
        assert file.status == 200, file.url
        assert {name: file.header_value(name) for name in STATIC_HEADERS} == STATIC_HEADERS


@every_view
def test_the_sign_in_shell(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    page, strings = visitor.page, visitor.strings
    assert page.title() == f"{strings.sign_in_title} · {strings.brand}"
    assert page.locator("html").get_attribute("lang") == view.language
    assert visitor.active_color_scheme() == view.theme
    assert_logo(visitor, ".lockup", view.theme)
    assert page.locator("form.auth-card").is_visible()
    heading = page.get_by_role("heading", level=1)
    assert heading.inner_text() == strings.sign_in_title
    username = page.get_by_label(strings.username, exact=True)
    password = page.get_by_label(strings.password, exact=True)
    assert username.is_visible() and username.get_attribute("type") == "text"
    assert password.is_visible() and password.get_attribute("type") == "password"
    assert page.get_by_role("button", name=strings.sign_in, exact=True).is_visible()
    assert page.get_by_text(strings.demo_pill, exact=True).is_visible()
    assert_no_horizontal_scroll(visitor)


@every_view
def test_the_language_links(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    other = "en" if view.language == "es" else "es"
    for language in (other, view.language):
        name = " · ".join(LANGUAGE_LABELS[language])  # its visible text, then the full name
        visitor.page.get_by_role("link", name=name, exact=True).click()
        visitor.page.wait_for_url(f"{CONSOLE}/{language}/sign-in")
        assert visitor.page.locator("html").get_attribute("lang") == language
        current = visitor.page.get_by_role("link", name=name, exact=True)
        assert current.get_attribute("aria-current") == "true"
        assert visitor.chosen_theme() == view.theme  # the choice follows the visitor


@every_view
def test_the_theme_survives_a_reload(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    cookie = visitor.cookie(THEME_COOKIE)
    assert cookie is not None
    assert (cookie["value"], cookie["path"]) == (view.theme, "/")
    assert (cookie["httpOnly"], cookie["sameSite"], cookie["secure"]) == (True, "Strict", False)
    visitor.page.reload()
    assert visitor.chosen_theme() == view.theme
    assert visitor.active_color_scheme() == view.theme
    label = getattr(visitor.strings, f"theme_{view.theme}")
    button = visitor.page.get_by_role("button", name=label, exact=True)
    assert button.get_attribute("aria-pressed") == "true"


@both_languages
@pytest.mark.parametrize("scheme", THEMES)
def test_the_system_theme_follows_the_system(visit: Visit, language: str, scheme: str) -> None:
    visitor = visit(language, color_scheme=scheme)
    visitor.open_sign_in()
    assert (visitor.chosen_theme(), visitor.active_color_scheme()) == (None, scheme)
    for theme in THEMES:
        visitor.choose_theme(theme)
        assert visitor.active_color_scheme() == theme
    visitor.choose_theme("system")
    assert visitor.active_color_scheme() == scheme
    assert_logo(visitor, ".lockup", scheme)
    assert visitor.open(f"/{language}/{UNKNOWN_PAGE}").status == 404
    assert_logo(visitor, ".brand", scheme)  # the header has its own rules


@every_view
def test_an_unknown_page_is_the_fixed_404(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    response = visitor.open(f"/{view.language}/{UNKNOWN_PAGE}")
    assert_error_page(visitor, response, 404)
    assert visitor.chosen_theme() == view.theme
    assert_logo(visitor, ".brand", view.theme)


@every_view
def test_the_sign_in_form_is_a_405_until_accounts_exist(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    page, strings = visitor.page, visitor.strings
    page.get_by_label(strings.username, exact=True).fill("synthetic-reviewer")
    page.get_by_label(strings.password, exact=True).fill(secrets.token_urlsafe(16))
    with page.expect_navigation() as navigation:
        page.get_by_role("button", name=strings.sign_in, exact=True).click()
    response = navigation.value
    assert response is not None
    assert response.request.method == "POST"
    assert response.header_value("allow") == "GET, HEAD"
    assert_error_page(visitor, response, 405)
    assert visitor.chosen_theme() == view.theme
