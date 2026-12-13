"""First accessibility checks (TASK-040 §5.5; V2-P2, part): axe and the keyboard order.

A clean run is not WCAG conformance: automated rules find only some of the problems, and
nobody has used the page with a screen reader here.
"""

import pytest

from tests.browser.summary import Summary, axe_findings, describe
from tests.browser.support import OpenView, View, wide_and_narrow

PAGES = {"sign-in": 200, "no-such-page": 404}

# Every stop of the Tab key on the sign-in page, in order.
TAB_ORDER = (
    "a.skip",
    ".preferences nav a:nth-of-type(1)",
    ".preferences nav a:nth-of-type(2)",
    ".preferences form button:nth-of-type(1)",
    ".preferences form button:nth-of-type(2)",
    ".preferences form button:nth-of-type(3)",
    "#login",
    "#password",
    "form.auth-card button[type=submit]",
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


@wide_and_narrow
@pytest.mark.parametrize("path", PAGES)
def test_axe_finds_nothing_serious(
    open_view: OpenView, summary: Summary, view: View, path: str
) -> None:
    from axe_playwright_python.sync_playwright import Axe

    visitor = open_view(view)
    assert visitor.open(f"/{view.language}/{path}").status == PAGES[path]
    assert visitor.take_violations() == []  # the page's own, before axe's script runs in it
    result = Axe().run(visitor.page).response
    visitor.take_violations()  # whatever axe's script tried is not the console's doing
    summary.axe_core = result["testEngine"]["version"]
    blocking, advisory = axe_findings(result["violations"], path, str(view))
    summary.accessibility_advisory.extend(advisory)
    summary.accessibility_blocking.extend(blocking)
    assert not blocking, describe(blocking)


@wide_and_narrow
def test_the_keyboard_order_and_a_visible_focus(open_view: OpenView, view: View) -> None:
    visitor = open_view(view)
    visitor.open_sign_in()  # a fresh document: nothing has the focus
    stops = [visitor.page.locator(selector) for selector in TAB_ORDER]
    unfocused = [stop.evaluate(RING) for stop in stops]
    for selector, stop, before in zip(TAB_ORDER, stops, unfocused, strict=True):
        visitor.page.keyboard.press("Tab")
        assert stop.evaluate("(element) => element === document.activeElement"), selector
        after = stop.evaluate(RING)
        outlined = after["style"] != "none" and after["width"] > 0
        assert after != before, selector
        assert outlined or after["shadow"] != before["shadow"], selector
        box = stop.bounding_box()
        assert box is not None and box["y"] >= 0, selector  # the skip link comes into view
