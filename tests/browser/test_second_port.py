"""Another listener on the console's host name, framing, and the CSP listener's positive
control (TASK-040 §5.2 to §5.4; ADR-004 Amendment 1, DR-01; THREAT_MODEL T29, T30, T32).

Two different things are kept apart:
- **disclosure**: does the second port receive a cookie with `ag_console`'s attributes? This
  is recorded in summary.json and not asserted. Cookies ignore ports, so `true` is expected:
  the documented residual;
- **writes**: a form that the second port posts to the console is refused. This is asserted.

The first is asked twice: with a made-up cookie (TASK-040), and with the one that the console
sets when a person signs in (TASK-042). The second listener compares digests in memory.
"""

import secrets
from pathlib import Path

from agentguard.console.cookies import SESSION_COOKIE, THEME_COOKIE
from tests.browser.second_port import CONTROL_TEXT, SecondPort, names_session_cookie
from tests.browser.summary import Summary
from tests.browser.support import (
    CONSOLE,
    OPPOSITE,
    OpenView,
    Person,
    View,
    Visit,
    assert_error_page,
    both_languages,
    every_view,
    synthetic_session_cookie,
)


@both_languages
def test_whether_a_second_port_receives_the_session_cookie(
    visit: Visit, second_port: SecondPort, summary: Summary, out_dir: Path, language: str
) -> None:
    visitor = visit(language)
    # Made now, for this context only. It opens nothing, and no assertion below compares or
    # prints it: each one looks at a name or a boolean.
    visitor.context.add_cookies([synthetic_session_cookie(secrets.token_urlsafe(32))])
    stored = visitor.cookie(SESSION_COOKIE)
    assert stored is not None
    attributes = {name: stored[name] for name in ("domain", "path", "httpOnly", "sameSite")}
    assert attributes == {  # no leading dot: host-only
        "domain": "127.0.0.1",
        "path": "/",
        "httpOnly": True,
        "sameSite": "Strict",
    }
    assert stored["secure"] is False

    # Positive control: the browser does send it to the console.
    sent = visitor.open_sign_in().request.all_headers().get("cookie", "")
    console_receives_it = names_session_cookie(sent)
    assert console_receives_it

    visitor.page.goto(f"{second_port.origin}/")
    [request] = second_port.seen("/")
    summary.record_second_port(request.session_cookie)  # a fact, not an assertion
    name = f"second-port-{language}.png"
    visitor.page.screenshot(path=out_dir / name, full_page=True, caret="initial")
    summary.screenshots.append(name)

    # DR-01: never to a different host name, even of the same machine.
    second_port.clear()
    visitor.page.goto(f"http://localhost:{second_port.port}/")
    [request] = second_port.seen("/")
    assert request.host == f"localhost:{second_port.port}"
    assert not request.session_cookie


@both_languages
def test_whether_a_second_port_receives_the_cookie_of_a_real_session(
    visit: Visit,
    second_port: SecondPort,
    summary: Summary,
    people: dict[str, Person],
    language: str,
) -> None:
    visitor = visit(language)
    visitor.sign_in(people[language])
    stored = visitor.cookie(SESSION_COOKIE)
    assert stored is not None
    attributes = {name: stored[name] for name in ("domain", "path", "httpOnly", "sameSite")}
    assert attributes == {
        "domain": "127.0.0.1",
        "path": "/",
        "httpOnly": True,
        "sameSite": "Strict",
    }
    assert (stored["secure"], stored["expires"]) == (False, -1)  # gone with the browser

    second_port.watch(visitor.session_digest())
    visitor.page.goto(f"{second_port.origin}/")
    [request] = second_port.seen("/")
    summary.record_second_port_real(request.watched_cookie)  # a fact, not an assertion

    second_port.clear()
    visitor.page.goto(f"http://localhost:{second_port.port}/")
    [request] = second_port.seen("/")
    assert not request.session_cookie and not request.watched_cookie
    # The visit changed nothing: the session is still good.
    assert visitor.open_home().status == 200 and visitor.at("")


@every_view
def test_a_form_from_a_second_port_is_refused(
    open_view: OpenView, second_port: SecondPort, view: View
) -> None:
    visitor = open_view(view)
    visitor.page.goto(f"{second_port.origin}/form/{view.language}/{OPPOSITE[view.theme]}")
    with visitor.page.expect_navigation() as navigation:
        visitor.page.get_by_role("button", name="send", exact=True).click()
    response = navigation.value
    assert response is not None
    assert response.url == f"{CONSOLE}/{view.language}/theme"
    assert response.request.all_headers().get("origin") == second_port.origin
    assert_error_page(visitor, response, 403)
    assert "set-cookie" not in response.all_headers()
    theme = visitor.cookie(THEME_COOKIE)
    assert theme is not None and theme["value"] == view.theme  # unchanged


@both_languages
def test_a_form_with_a_null_origin_is_refused(
    visit: Visit, second_port: SecondPort, language: str
) -> None:
    visitor = visit(language)
    visitor.page.goto(f"{second_port.origin}/sandbox/{language}/dark")
    button = visitor.page.frame_locator("#sandbox").get_by_role("button", name="send", exact=True)
    with visitor.page.expect_response(lambda r: r.request.method == "POST") as posted:
        button.click()
    response = posted.value
    assert response.url == f"{CONSOLE}/{language}/theme"
    assert response.request.all_headers().get("origin") == "null"
    assert response.status == 403
    assert "set-cookie" not in response.all_headers()
    assert visitor.cookie(THEME_COOKIE) is None


@both_languages
def test_the_console_does_not_render_in_a_frame(
    visit: Visit, second_port: SecondPort, language: str
) -> None:
    visitor = visit(language)
    page = visitor.page
    page.goto(f"{second_port.origin}/frames/{language}")  # waits for both frames to load
    # Positive control: the same check sees the content of a frame that may render.
    control = page.frame_locator("#control").locator("#control-text")
    assert control.inner_text() == CONTROL_TEXT
    framed = page.frame_locator("#console")
    for selector in ("form.auth-card", "#login", "#password", ".lockup", ".app"):
        assert framed.locator(selector).count() == 0, selector
    assert framed.get_by_text(visitor.strings.sign_in_title, exact=True).count() == 0
    assert page.evaluate("() => document.querySelector('#console').contentDocument === null")


@both_languages
def test_positive_control_the_csp_listener_reports_a_violation(
    visit: Visit, second_port: SecondPort, language: str
) -> None:
    """The test breaks the policy itself, with an image from another origin: the listener
    must report it, and the browser must not fetch the image."""
    visitor = visit(language)
    visitor.open_sign_in()
    assert visitor.take_violations() == []
    image = f"{second_port.origin}/pixel.png"
    visitor.page.evaluate(
        "(source) => { const image = document.createElement('img'); image.src = source;"
        " document.body.append(image); }",
        image,
    )
    assert visitor.wait_for_violations() == [
        {"directive": "img-src", "blocked": image, "page": f"{CONSOLE}/{language}/sign-in"}
    ]
    assert second_port.seen() == []
