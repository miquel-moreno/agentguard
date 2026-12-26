"""Approving and rejecting in a browser (TASK-044 §5; ADR-004 §5, §8; Amendment 6).

The requests are scripts/console-browser-requests' `FOR_THE_CONSOLE`: each one is decided once,
by one test, in both languages. They wait 15 minutes, so every test here has `_review_` in its
name and runs early (conftest.py). The confirmation pages themselves are looked at on
`waiting_too`, which is never decided: opening a confirmation page changes nothing.

With JavaScript and without it: the keyboard alone opens the confirmation page and sends the
form. With it, the button is disabled and says "Sending…" once pressed, and a second submit
sends nothing. For that look, the test answers the first `POST` itself with 204, so the browser
stays on the page and the console receives nothing; then it opens the confirmation page again
and sends it for real (`UnsentPost`). The CSP listener of `visit` fails any test whose pages
broke the policy.

Not here (they need a second account of the same tenant, a deadline that passes, or a gateway
that does not answer; the owner-run integration tests and the unit page tests cover them):
"someone else decided first", "expired" and "we could not confirm the result".
"""

import re
from pathlib import Path
from typing import Any

import pytest

from agentguard.console.formatting import money
from tests.browser.summary import Summary
from tests.browser.support import (
    CONSOLE,
    CONSOLE_AMOUNT,
    NARROW,
    THEMES,
    WAITING_TOO_AMOUNT,
    OpenView,
    Person,
    View,
    Visit,
    Visitor,
    assert_no_horizontal_scroll,
    both_languages,
    take_screenshot,
)
from tests.browser.test_accessibility import _axe

# The confirmation pages in the widths and themes of the brief: 1440, 768 and 390.
CONFIRM_VIEWS = [
    View(language, width, theme)
    for language in ("es", "en")
    for width in (1440, 768, NARROW)
    for theme in THEMES
]
ACTIVE_TAG = "() => document.activeElement === null ? null : document.activeElement.tagName"


def _amount(minor: int, language: str) -> str:
    return money(minor, "EUR", language).text


def _signed_in(visit: Visit, people: dict[str, Person], language: str, **options: Any) -> Visitor:
    visitor = visit(language, **options)
    visitor.sign_in(people[language])
    return visitor


def _open_confirmation(visitor: Visitor, approval_id: str, verb: str) -> None:
    """From the decision screen, with the keyboard only: the link is focused and Enter
    follows it."""
    text, language = visitor.strings.review, visitor.language
    assert visitor.open(f"/{language}/approvals/{approval_id}").status == 200
    name = (
        text.approve.format(amount=_amount(CONSOLE_AMOUNT, language))
        if verb == "approve"
        else text.reject
    )
    link = visitor.page.get_by_role("link", name=name, exact=True)
    link.focus()
    with visitor.page.expect_navigation():
        visitor.page.keyboard.press("Enter")
    assert visitor.at(f"approvals/{approval_id}/{verb}")


def _submit_button(visitor: Visitor, verb: str) -> Any:
    """By its name, so only until it is pressed: the script then changes the name."""
    text = visitor.strings.review
    submit = text.confirm_approve if verb == "approve" else text.confirm_reject
    name = submit.format(amount=_amount(CONSOLE_AMOUNT, visitor.language))
    return visitor.page.get_by_role("button", name=name, exact=True)


def _send_with_the_keyboard(visitor: Visitor, verb: str) -> Any:
    button = _submit_button(visitor, verb)
    button.focus()
    with visitor.page.expect_navigation() as navigation:
        visitor.page.keyboard.press("Enter")
    return navigation.value


class UnsentPost:
    """Until `stop`, answers the decision's `POST` with 204 in the browser, so the console never
    receives it. Counts every `POST` of the page, to any address, also after `stop`.

    204 and not a `POST` held back: while a navigation is pending, Playwright evaluates nothing
    in the page, so its button could not be looked at. After a 204 the browser stays on the
    page as the script left it. Only a `POST` to this exact address is answered here: the page's
    other requests go to the console."""

    def __init__(self, visitor: Visitor, path: str) -> None:
        self.page = visitor.page
        self.url = CONSOLE + path
        self.posts: list[str] = []
        self.page.on("request", self._seen)
        self.page.route(self.url, self._answer)

    def _seen(self, request: Any) -> None:
        if request.method == "POST":
            self.posts.append(request.url)

    def _answer(self, route: Any) -> None:
        if route.request.method == "POST":
            route.fulfill(status=204)
        else:
            route.continue_()

    def stop(self) -> None:
        self.page.unroute(self.url)


def _assert_sent_once(visitor: Visitor, unsent: UnsentPost) -> None:
    """After the button was pressed: one `POST`, the button is disabled and says "Sending…", and
    a second submit of the same page sends nothing. That last part is the script's doing: a
    browser without it sends a second `POST`."""
    from playwright.sync_api import expect

    # Not by its name any more: the script has changed it.
    pressed = visitor.page.locator("form[data-decision] button[type=submit]")
    expect(pressed).to_be_disabled()
    expect(pressed).to_have_text(visitor.strings.review.sending)
    visitor.page.wait_for_timeout(300)
    assert unsent.posts == [unsent.url]
    visitor.page.evaluate("() => document.querySelector('form[data-decision]').requestSubmit()")
    visitor.page.wait_for_timeout(300)
    assert unsent.posts == [unsent.url]


# --- the confirmation pages ---------------------------------------------------------------


@pytest.mark.parametrize("view", CONFIRM_VIEWS, ids=str)
def test_the_review_confirmation_pages(
    open_signed_in: OpenView,
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    view: View,
) -> None:
    """Both pages: what will be decided, the consequence, one button with the verb and the
    amount, the way back; nothing preselected and the focus not on the button."""
    visitor = open_signed_in(view)  # the theme is chosen before signing in
    approval_id = approvals[view.language]["waiting_too"]
    text = visitor.strings.review
    amount = _amount(WAITING_TOO_AMOUNT, view.language)
    for verb, title, consequence, submit in (
        ("approve", text.confirm_approve_title, text.approve_consequence, text.confirm_approve),
        ("reject", text.confirm_reject_title, text.reject_consequence, text.confirm_reject),
    ):
        path = f"/{view.language}/approvals/{approval_id}/{verb}"
        assert visitor.open(path).status == 200
        page = visitor.page
        assert page.get_by_role("heading", level=1).inner_text() == title
        assert page.get_by_text(consequence, exact=True).is_visible()
        buttons = page.locator("main button")
        assert buttons.count() == 1
        assert buttons.inner_text() == submit.format(amount=amount)
        assert page.evaluate(ACTIVE_TAG) != "BUTTON"  # no autofocus on the verb
        back = page.get_by_role("link", name=text.go_back, exact=True)
        assert back.get_attribute("href") == f"/{view.language}/approvals/{approval_id}"
        assert page.locator("main input:not([type=hidden]), main textarea").count() == 0
        assert_no_horizontal_scroll(visitor)
        _axe(visitor, summary, view, f"confirmation, {verb}")
        take_screenshot(visitor, summary, out_dir, f"confirm-{verb}-{view}")


# --- deciding, with the keyboard, with and without JavaScript -----------------------------


@both_languages
def test_a_review_approved_with_the_keyboard(
    visit: Visit,
    people: dict[str, Person],
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    language: str,
) -> None:
    """First what the page does once the button is pressed, with a `POST` that never reaches the
    console. Then the real one."""
    visitor = _signed_in(visit, people, language)
    approval_id = approvals[language]["approve_js"]
    _open_confirmation(visitor, approval_id, "approve")
    unsent = UnsentPost(visitor, f"/{language}/approvals/{approval_id}/approve")
    _submit_button(visitor, "approve").focus()
    visitor.page.keyboard.press("Enter")
    _assert_sent_once(visitor, unsent)
    unsent.stop()

    _open_confirmation(visitor, approval_id, "approve")
    response = _send_with_the_keyboard(visitor, "approve")
    assert response is not None and response.status == 200
    assert unsent.posts == [unsent.url] * 2  # the real one is the only one since
    assert visitor.at(f"approvals/{approval_id}")  # after the 303: read back, never assumed
    text = visitor.strings.review
    assert visitor.page.locator(".chip").first.inner_text() == text.situations["refunded"].chip
    by_me = re.compile(re.escape(text.approved_by_me.split("{")[0]))
    assert visitor.page.locator("main").get_by_text(by_me).first.is_visible()
    take_screenshot(visitor, summary, out_dir, f"decided-approved-{language}")


@both_languages
def test_a_review_approved_without_javascript(
    visit: Visit,
    people: dict[str, Person],
    approvals: dict[str, dict[str, str]],
    language: str,
) -> None:
    visitor = _signed_in(visit, people, language, javascript=False)
    approval_id = approvals[language]["approve_nojs"]
    _open_confirmation(visitor, approval_id, "approve")
    response = _send_with_the_keyboard(visitor, "approve")
    assert response is not None and response.status == 200
    assert visitor.at(f"approvals/{approval_id}")
    chip = visitor.page.locator(".chip").first.inner_text()
    assert chip == visitor.strings.review.situations["refunded"].chip


@both_languages
def test_a_review_rejected_with_the_keyboard(
    visit: Visit,
    people: dict[str, Person],
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    language: str,
) -> None:
    """First a form changed in the page: nothing is sent, the message takes the focus. Then
    the real one."""
    visitor = _signed_in(visit, people, language)
    approval_id = approvals[language]["reject_js"]
    text = visitor.strings.review
    _open_confirmation(visitor, approval_id, "reject")
    visitor.page.locator("input[name=action]").evaluate("(input) => { input.value = 'approve'; }")
    refused = _send_with_the_keyboard(visitor, "reject")
    assert refused is not None and refused.status == 400
    assert visitor.page.get_by_text(text.nothing_sent, exact=True).is_visible()
    assert visitor.page.evaluate("() => document.activeElement.id") == "message"
    assert_no_horizontal_scroll(visitor)
    view = View(language, 1440, "light")
    _axe(visitor, summary, view, "nothing sent")
    take_screenshot(visitor, summary, out_dir, f"nothing-sent-{language}")

    _open_confirmation(visitor, approval_id, "reject")
    response = _send_with_the_keyboard(visitor, "reject")
    assert response is not None and response.status == 200
    assert visitor.at(f"approvals/{approval_id}")
    assert visitor.page.locator(".chip").first.inner_text() == text.situations["rejected"].chip
    take_screenshot(visitor, summary, out_dir, f"decided-rejected-{language}")


@both_languages
def test_a_review_rejected_without_javascript(
    visit: Visit,
    people: dict[str, Person],
    approvals: dict[str, dict[str, str]],
    language: str,
) -> None:
    visitor = _signed_in(visit, people, language, javascript=False, width=NARROW)
    approval_id = approvals[language]["reject_nojs"]
    _open_confirmation(visitor, approval_id, "reject")
    response = _send_with_the_keyboard(visitor, "reject")
    assert response is not None and response.status == 200
    chip = visitor.page.locator(".chip").first.inner_text()
    assert chip == visitor.strings.review.situations["rejected"].chip


@both_languages
def test_a_review_sent_twice_is_one_decision(
    visit: Visit,
    people: dict[str, Person],
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    language: str,
) -> None:
    """A double click sends one `POST`, and so does a later submit of the same page. That `POST`
    never reaches the console; the real one follows. The same reviewer's second tab, opened
    before, then sends its own: the gateway records nothing new, and the page says it was
    theirs."""
    visitor = _signed_in(visit, people, language)
    second_tab = _signed_in(visit, people, language)
    approval_id = approvals[language]["double"]
    for each in (visitor, second_tab):
        _open_confirmation(each, approval_id, "approve")
    unsent = UnsentPost(visitor, f"/{language}/approvals/{approval_id}/approve")
    _submit_button(visitor, "approve").dblclick(no_wait_after=True)
    _assert_sent_once(visitor, unsent)
    unsent.stop()

    _open_confirmation(visitor, approval_id, "approve")
    response = _send_with_the_keyboard(visitor, "approve")
    assert response is not None and response.status == 200
    assert unsent.posts == [unsent.url] * 2  # the real one is the only one since
    assert visitor.at(f"approvals/{approval_id}")

    text = visitor.strings.review
    answer = _send_with_the_keyboard(second_tab, "approve")
    assert answer is not None and answer.status == 409
    note = second_tab.page.locator("main [role=status]").first
    assert note.inner_text().startswith(text.recorded)
    assert text.you_approved.split("{when}")[0] in note.inner_text()
    assert text.not_recorded not in second_tab.page.locator("main").inner_text()
    focused = "() => document.activeElement.getAttribute('role')"
    assert second_tab.page.evaluate(focused) == "status"
    assert_no_horizontal_scroll(second_tab)
    take_screenshot(second_tab, summary, out_dir, f"you-approved-{language}")
