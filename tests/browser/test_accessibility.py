"""First accessibility checks (TASK-040 §5.5, TASK-042 §8; V2-P2, part): axe and the keyboard
order.

A clean run is not WCAG conformance: automated rules find only some of the problems, and
nobody has used the page with a screen reader here.
"""

import pytest

from tests.browser.summary import Summary, axe_findings, describe
from tests.browser.support import OpenView, View, Visitor, wide_and_narrow

PAGES = {"sign-in": 200, "no-such-page": 404}

PREFERENCES = (
    "nav a:nth-of-type(1)",
    "nav a:nth-of-type(2)",
    "form.seg button:nth-of-type(1)",
    "form.seg button:nth-of-type(2)",
    "form.seg button:nth-of-type(3)",
)
# Every stop of the Tab key, in order.
TAB_ORDER = (
    "a.skip",
    *(f".preferences {stop}" for stop in PREFERENCES),
    "#login",
    "#password",
    "form.auth-card button[type=submit]",
)
PASSWORD_TAB_ORDER = (
    "a.skip",
    *(f".preferences {stop}" for stop in PREFERENCES),
    "#current",
    "#new",
    "#confirm",
    "form.auth-card button[type=submit]",
    ".auth-foot a",
    ".auth-foot button",
)
HOME_TAB_ORDER = ("a.skip", "a.brand", ".account summary")
PANEL_TAB_ORDER = (
    *(f".account .panel {stop}" for stop in PREFERENCES),
    ".account form[action$='/session/extend'] button",
    ".account form[action$='/sign-out'] button",
)
RING = """(element) => {
  const style = getComputedStyle(element);
  return {
    style: style.outlineStyle,
    width: parseFloat(style.outlineWidth),
    color: style.outlineColor,
    shadow: style.boxShadow,
  };
}"""


def _axe(visitor: Visitor, summary: Summary, view: View, page: str) -> None:
    from axe_playwright_python.sync_playwright import Axe

    assert visitor.take_violations() == []  # the page's own, before axe's script runs in it
    result = Axe().run(visitor.page).response
    visitor.take_violations()  # whatever axe's script tried is not the console's doing
    summary.axe_core = result["testEngine"]["version"]
    blocking, advisory = axe_findings(result["violations"], page, str(view))
    summary.accessibility_advisory.extend(advisory)
    summary.accessibility_blocking.extend(blocking)
    assert not blocking, describe(blocking)


@wide_and_narrow
@pytest.mark.parametrize("path", PAGES)
def test_axe_finds_nothing_serious(
    open_view: OpenView, summary: Summary, view: View, path: str
) -> None:
    visitor = open_view(view)
    assert visitor.open(f"/{view.language}/{path}").status == PAGES[path]
    _axe(visitor, summary, view, path)


@wide_and_narrow
def test_axe_finds_nothing_serious_signed_in(
    open_signed_in: OpenView, summary: Summary, view: View
) -> None:
    visitor = open_signed_in(view)
    _axe(visitor, summary, view, "home")
    visitor.open_account_panel()
    _axe(visitor, summary, view, "home, account panel")
    visitor.open(f"/{view.language}/password")
    _axe(visitor, summary, view, "password")
    # A refusal: the field at fault has its message.
    for field in ("#current", "#new", "#confirm"):
        visitor.page.locator(field).fill("not the password")
    assert visitor.press(visitor.strings.save_password).status == 422
    _axe(visitor, summary, view, "password, refused")


def _assert_tab_order(visitor: Visitor, order: tuple[str, ...]) -> None:
    """Each press of Tab goes to the next element of `order`, and it can be seen there."""
    stops = [visitor.page.locator(selector) for selector in order]
    unfocused = [stop.evaluate(RING) for stop in stops]
    for selector, stop, before in zip(order, stops, unfocused, strict=True):
        visitor.page.keyboard.press("Tab")
        assert stop.evaluate("(element) => element === document.activeElement"), selector
        after = stop.evaluate(RING)
        outlined = after["style"] != "none" and after["width"] > 0
        assert after != before, selector
        assert outlined or after["shadow"] != before["shadow"], selector
        box = stop.bounding_box()
        assert box is not None and box["y"] >= 0, selector  # the skip link comes into view


@wide_and_narrow
def test_the_keyboard_order_and_a_visible_focus(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    visitor.open_sign_in()  # a fresh document: nothing has the focus
    _assert_tab_order(visitor, TAB_ORDER)


@wide_and_narrow
def test_the_keyboard_order_signed_in(open_signed_in: OpenView, view: View) -> None:
    visitor = open_signed_in(view)
    visitor.open(f"/{view.language}/password")
    _assert_tab_order(visitor, PASSWORD_TAB_ORDER)
    visitor.open_home()
    _assert_tab_order(visitor, HOME_TAB_ORDER)
    visitor.page.keyboard.press("Enter")  # the panel opens without a mouse
    assert visitor.page.locator(".account .panel").is_visible()
    _assert_tab_order(visitor, PANEL_TAB_ORDER)
