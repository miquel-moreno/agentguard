"""First accessibility checks (TASK-040 §5.5, TASK-042 §8; V2-P2, part): axe and the keyboard
order.

A clean run is not WCAG conformance: automated rules find only some of the problems, and
nobody has used the page with a screen reader here.
"""

import pytest

from tests.browser.summary import Summary, axe_findings, describe
from tests.browser.support import FINISHED, NARROW, OpenView, View, Visitor, wide_and_narrow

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
# The navigation is in the header, and at 880 px and below in the account panel instead.
WIDE_HEADER = ("a.skip", "a.brand", ".hdr > .nav a", ".account summary")
NARROW_HEADER = ("a.skip", "a.brand", ".account summary")
NARROW_NAVIGATION = ".account .panel .only-narrow nav a"
PANEL_TAB_ORDER = (
    *(f".account .panel .prow {stop}" for stop in PREFERENCES),
    ".account .panel a.signout",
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


@wide_and_narrow
def test_axe_finds_nothing_serious_in_the_review_pages(
    open_signed_in: OpenView,
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    view: View,
) -> None:
    visitor, mine = open_signed_in(view), approvals[view.language]
    visitor.open(f"/{view.language}/approvals")
    _axe(visitor, summary, view, "inbox")
    for name in ("waiting", *FINISHED):
        assert visitor.open(f"/{view.language}/approvals/{mine[name]}").status == 200
        visitor.page.locator("details.tech summary").click()
        _axe(visitor, summary, view, f"decision, {name}")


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
    narrow = view.width == NARROW
    visitor.open_home()
    _assert_tab_order(visitor, NARROW_HEADER if narrow else WIDE_HEADER)
    visitor.page.keyboard.press("Enter")  # the panel opens without a mouse
    assert visitor.page.locator(".account .panel").is_visible()
    panel = (NARROW_NAVIGATION, *PANEL_TAB_ORDER) if narrow else PANEL_TAB_ORDER
    _assert_tab_order(visitor, (*panel, "main a.btn-primary"))


@wide_and_narrow
def test_the_keyboard_order_of_the_review_pages(
    open_signed_in: OpenView, approvals: dict[str, dict[str, str]], view: View
) -> None:
    """The list first, then the request beside it: its two links to the confirmation pages
    (TASK-044), reject before approve, then the technical details."""
    visitor = open_signed_in(view)
    header = NARROW_HEADER if view.width == NARROW else WIDE_HEADER
    visitor.open(f"/{view.language}/approvals")
    # The rows that TASK-044's decision tests have not decided yet come after the two.
    rows = visitor.page.locator(".inbox a.row").count()
    order = (
        *header,
        *(f".inbox li:nth-child({n}) a.row" for n in range(1, rows + 1)),
        ".decide .choices a.btn-danger",
        ".decide .choices a.btn-primary",
        "details.tech summary",
    )
    _assert_tab_order(visitor, order)
    visitor.page.locator(".inbox li:nth-child(2) a.row").focus()
    with visitor.page.expect_navigation():
        visitor.page.keyboard.press("Enter")
    assert visitor.at(f"approvals/{approvals[view.language]['waiting_too']}")
    _assert_tab_order(visitor, order)
    visitor.page.keyboard.press("Enter")
    assert visitor.page.locator("details.tech dl").is_visible()
