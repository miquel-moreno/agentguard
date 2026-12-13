"""Signing in, as a browser sees it (TASK-042 §8; ADR-004 §5 to §7; THREAT_MODEL T28, T30).

No assertion here compares or prints a password or a token: each one looks at a page, a name
or a boolean.
"""

import json
import secrets
from pathlib import Path

from agentguard.console.cookies import SESSION_COOKIE, THEME_COOKIE
from tests.browser.summary import Counts, Summary
from tests.browser.support import (
    IDLE_SECONDS,
    Person,
    Visit,
    assert_error_page,
    assert_fits_wide_and_narrow,
    both_languages,
    digest,
    new_password,
    synthetic_session_cookie,
)

CSRF_OF_THE_THEME_FORM = ".account form.seg input[name=csrf_token]"


@both_languages
def test_the_first_sign_in(visit: Visit, people: dict[str, Person], language: str) -> None:
    """The temporary password, a password of one's own, the home page, and out. Runs first
    (conftest.py): the temporary password works once. Each page at 1440 and 390."""
    visitor, person = visit(language), people[language]
    page, strings = visitor.page, visitor.strings
    assert person.temporary
    visitor.open_sign_in()
    assert visitor.attempt(person.login, person.password).status == 200
    assert visitor.at("password")
    assert page.get_by_role("heading", level=1).inner_text() == strings.password_title
    assert page.get_by_text(strings.password_lead_temporary, exact=True).is_visible()
    assert_fits_wide_and_narrow(visitor)
    visitor.open_home()  # nothing else opens until the password is changed
    assert visitor.at("password")

    home = visitor.choose_password(person)
    assert home.status == 200 and home.header_value("cache-control") == "no-store"
    greeting = strings.greeting.format(name=person.reviewer)
    assert page.get_by_role("heading", level=1).inner_text() == greeting
    assert_fits_wide_and_narrow(visitor)
    visitor.resize(390)
    visitor.open_account_panel()
    assert page.locator(".account .panel").get_by_text(person.reviewer, exact=True).is_visible()
    assert_fits_wide_and_narrow(visitor)

    assert visitor.press(strings.sign_out).status == 200
    assert visitor.at("sign-in")
    assert visitor.cookie(SESSION_COOKIE) is None
    visitor.open_home()
    assert visitor.at("sign-in")  # a visitor without a session, not one whose session ended


@both_languages
def test_the_back_button_after_signing_out_shows_nothing(
    visit: Visit, people: dict[str, Person], language: str
) -> None:
    visitor, person = visit(language), people[language]
    visitor.sign_in(person)
    assert person.reviewer in visitor.page.content()  # it was there to be shown again
    visitor.open_account_panel()
    visitor.press(visitor.strings.sign_out)
    for _ in range(2):
        visitor.page.go_back()
        assert person.reviewer not in visitor.page.content()
        assert visitor.page.locator(".account").count() == 0


@both_languages
def test_a_cookie_planted_before_signing_in_is_not_the_one_after(
    visit: Visit, people: dict[str, Person], language: str
) -> None:
    visitor = visit(language)
    planted = secrets.token_urlsafe(32)
    visitor.context.add_cookies([synthetic_session_cookie(planted)])
    stored = visitor.session_digest() == digest(planted)
    assert stored
    visitor.sign_in(people[language])
    assert visitor.cookie(SESSION_COOKIE) is not None  # one cookie, not two
    replaced = visitor.session_digest() != digest(planted)
    assert replaced


@both_languages
def test_an_expired_session_ends_on_the_sign_in_page(
    visit: Visit, people: dict[str, Person], language: str
) -> None:
    visitor = visit(language)
    visitor.sign_in(people[language])
    visitor.page.wait_for_timeout((IDLE_SECONDS + 2) * 1000)
    visitor.page.reload()
    assert visitor.at("sign-in?ended=1")
    notice = visitor.page.get_by_role("alert")
    assert notice.inner_text() == visitor.strings.session_ended
    assert visitor.cookie(SESSION_COOKIE) is None
    assert people[language].reviewer not in visitor.page.content()
    assert_fits_wide_and_narrow(visitor)


@both_languages
def test_a_wrong_password_and_an_unknown_name_look_the_same(
    visit: Visit, people: dict[str, Person], language: str
) -> None:
    visitor = visit(language)
    shown = []
    for login in (people[language].login, f"nobody-{secrets.token_hex(4)}"):
        visitor.open_sign_in()
        response = visitor.attempt(login, new_password())
        assert visitor.page.get_by_role("alert").inner_text() == visitor.strings.sign_in_failed
        assert_fits_wide_and_narrow(visitor)
        ignored = ("date", "x-correlation-id")
        headers = {n: v for n, v in response.all_headers().items() if n not in ignored}
        shown.append((response.status, headers, visitor.page.content()))
    assert shown[0] == shown[1]
    assert shown[0][0] == 403


@both_languages
def test_a_theme_without_the_form_token_is_refused_in_a_session(
    visit: Visit, people: dict[str, Person], language: str
) -> None:
    visitor = visit(language)
    visitor.sign_in(people[language])
    visitor.open_account_panel()
    visitor.page.locator(CSRF_OF_THE_THEME_FORM).evaluate("(field) => field.remove()")
    response = visitor.press(visitor.strings.theme_dark)
    assert_error_page(visitor, response, 403, signed_in=True)
    assert visitor.cookie(THEME_COOKIE) is None
    # Positive control: the same form with its token, in the same session.
    visitor.open_home()
    visitor.open_account_panel()
    visitor.choose_theme("dark")
    assert visitor.at("")


@both_languages
def test_no_password_is_in_the_results(
    people: dict[str, Person], out_dir: Path, summary: Summary, language: str
) -> None:
    """Runs last (conftest.py). scripts/console-browser looks again, for the temporary ones, in
    the results and in the services' logs."""
    person = people[language]
    written = [path.read_bytes() for path in sorted(out_dir.iterdir()) if path.is_file()]
    written.append(json.dumps(summary.document(Counts(0, 0, 0, 0))).encode("utf-8"))
    clean = not any(
        hidden.encode("utf-8") in content
        for hidden in (person.login, *person.used)
        for content in written
    )
    assert clean
