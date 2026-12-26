"""The inbox and the decision, one screen, as a browser shows it (TASK-043 §5; ADR-004 §8;
DESIGN_REFERENCE §4, §5).

The requests are those of scripts/console-browser-requests: two that wait for each tenant, and
one in each state that the stack can be brought to without SQL. These tests run early: an
approval lasts 15 minutes (conftest.py). axe and the keyboard are in `test_accessibility.py`.
"""

from pathlib import Path
from typing import Any

from agentguard.console.formatting import money
from tests.browser.summary import Summary
from tests.browser.support import (
    FINISHED,
    FOR_THE_CONSOLE,
    WAITING_AMOUNT,
    WAITING_TOO_AMOUNT,
    OpenView,
    Person,
    View,
    Visit,
    Visitor,
    assert_error_page,
    assert_no_horizontal_scroll,
    both_languages,
    every_view,
    take_screenshot,
    wide_and_narrow,
)

STACKED = 880  # at this width and below, the list is above the request, not beside it
LIST_WIDTH = 372
DETAIL_WIDTH = 920  # at most
SCALE = 20_000  # the end of the ruler: the demo policy's approval limit
WHOLE = "(element) => element.scrollWidth <= element.clientWidth"
# How a row looks: its fill, and the bar at its right edge.
ROW_STYLE = """(element) => {
  const bar = getComputedStyle(element, "::after");
  return {
    fill: getComputedStyle(element).backgroundColor,
    bar: bar.content === "none" ? null : [bar.width, bar.right, bar.backgroundColor],
    weight: getComputedStyle(element.querySelector(".rname")).fontWeight,
  };
}"""
# The colours of the theme's tokens `--sunken` and `--accent`, from two elements that have them.
SUNKEN_AND_ACCENT = """() => [
  getComputedStyle(document.querySelector(".scale-drawing .track")).fill,
  getComputedStyle(document.querySelector(".choices .btn-primary")).backgroundColor,
]"""
BACKGROUND = "(element) => getComputedStyle(element).backgroundImage"


def _plain(text: str) -> str:
    return text.replace(chr(0xA0), " ")


def _amount(minor: int, language: str) -> str:
    return _plain(money(minor, "EUR", language).text)


def _box(locator: Any) -> dict[str, float]:
    box = locator.bounding_box()
    assert box is not None
    return dict(box)


def _assert_one_screen(visitor: Visitor, width: int) -> None:
    """DESIGN_REFERENCE §4: the list beside the request, or above it on a narrow screen."""
    listed, shown = (_box(visitor.page.locator(part)) for part in (".list", ".detail"))
    if width <= STACKED:
        assert shown["y"] >= listed["y"] + listed["height"] - 1
        assert (listed["x"], listed["width"], shown["width"]) == (0, width, width)
    else:
        assert (listed["x"], listed["width"], shown["x"]) == (0, LIST_WIDTH, LIST_WIDTH)
        assert shown["y"] == listed["y"] and shown["width"] <= DETAIL_WIDTH
        assert listed["height"] >= shown["height"]  # the line between them goes all the way
    assert_no_horizontal_scroll(visitor)


@every_view
def test_the_review_inbox(
    open_signed_in: OpenView,
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    view: View,
) -> None:
    """The list, with its first request open beside it."""
    visitor, mine = open_signed_in(view), approvals[view.language]
    page, text = visitor.page, visitor.strings.review
    with page.expect_navigation():
        page.get_by_role("link", name=text.go_to_inbox, exact=True).click()
    assert visitor.at("approvals") and visitor.active_color_scheme() == view.theme
    shown = _amount(WAITING_AMOUNT, view.language)
    assert shown in _plain(page.get_by_role("heading", level=1).inner_text())

    # The two `waiting` ones first, by expiry; after them those that the decision tests of
    # TASK-044 have not decided yet (test_decisions.py), which were made later.
    rows = page.locator(".inbox a.row")
    links = [row.get_attribute("href") for row in rows.all()]
    prefix = f"/{view.language}/approvals/"
    assert links[:2] == [prefix + mine["waiting"], prefix + mine["waiting_too"]]
    assert set(links[2:]) <= {prefix + mine[name] for name in FOR_THE_CONSOLE}
    current = [row.get_attribute("aria-current") for row in rows.all()]
    assert current == ["true"] + [None] * (len(links) - 1)
    for row, minor in zip(rows.all()[:2], (WAITING_AMOUNT, WAITING_TOO_AMOUNT), strict=True):
        amount = row.locator(".ramt")
        assert _amount(minor, view.language) in _plain(amount.inner_text())
        assert amount.evaluate(WHOLE)  # never cut
        above, below = _box(row.locator(".rname")), _box(row.locator(".rsub"))
        assert below["y"] >= above["y"] + above["height"] - 1
    _assert_one_screen(visitor, view.width)
    take_screenshot(visitor, summary, out_dir, f"inbox-{view}")


@every_view
def test_a_review_that_waits(
    open_signed_in: OpenView,
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    view: View,
) -> None:
    """The second request of the list, chosen there. Everything is there, its row is marked,
    and approve and reject are two links to their confirmation pages (TASK-044): nothing on
    this screen sends a decision."""
    visitor, mine = open_signed_in(view), approvals[view.language]
    page, text = visitor.page, visitor.strings.review
    path = f"approvals/{mine['waiting_too']}"
    visitor.open(f"/{view.language}/approvals")
    with page.expect_navigation():
        page.locator(".inbox a.row").nth(1).click()
    assert visitor.at(path)
    shown = _amount(WAITING_TOO_AMOUNT, view.language)
    assert shown in _plain(page.get_by_role("heading", level=1).inner_text())
    assert page.locator(".chip").first.inner_text() == text.situations["waiting"].chip
    assert page.locator("main form, main script, main button").count() == 0
    _assert_one_screen(visitor, view.width)

    # The marked row: sunken, with the accent bar at its right edge.
    page.mouse.move(0, 0)  # a row under the pointer is sunken too
    # The first two rows, as in the inbox test above: TASK-044's requests may follow them.
    other, chosen = page.locator(".inbox a.row").all()[:2]
    sunken, accent = page.evaluate(SUNKEN_AND_ACCENT)
    assert (other.get_attribute("aria-current"), chosen.get_attribute("aria-current")) == (
        None,
        "true",
    )
    assert chosen.evaluate(ROW_STYLE) == {
        "fill": sunken,
        "bar": ["3px", "0px", accent],
        "weight": "600",
    }
    plain = other.evaluate(ROW_STYLE)
    assert plain["fill"] != sunken and plain["bar"] is None and plain["weight"] == "400"

    # The ruler of the demo policy's scale: this request is hatched, after the earlier ones.
    hatch = page.locator(".scale-drawing .bar-own")
    assert "repeating-linear-gradient" in hatch.evaluate(BACKGROUND)
    track, own = _box(page.locator(".scale-drawing .track")), _box(hatch)
    share = WAITING_TOO_AMOUNT / SCALE
    assert abs(own["width"] / track["width"] - share) < 0.02 and own["height"] == 10

    approve = text.approve.format(amount=money(WAITING_TOO_AMOUNT, "EUR", view.language).text)
    for name, verb in ((text.reject, "reject"), (approve, "approve")):
        link = page.get_by_role("link", name=name, exact=True)
        assert link.is_visible()
        assert link.get_attribute("href") == f"/{view.language}/{path}/{verb}"
    assert page.get_by_text(text.no_shortcuts, exact=True).is_visible()
    take_screenshot(visitor, summary, out_dir, f"decision-waiting-{view}")


@wide_and_narrow
def test_a_review_that_is_over(
    open_signed_in: OpenView,
    approvals: dict[str, dict[str, str]],
    summary: Summary,
    out_dir: Path,
    view: View,
) -> None:
    """One request for each state: its own words, nothing to press, and no row of the list is
    marked, because a request that is over is not in it."""
    visitor, mine = open_signed_in(view), approvals[view.language]
    page, text = visitor.page, visitor.strings.review
    for name in FINISHED:
        assert visitor.open(f"/{view.language}/approvals/{mine[name]}").status == 200
        expected = text.situations[name]
        assert page.locator(".chip").first.inner_text() == expected.chip, name
        assert page.get_by_text(expected.message, exact=True).is_visible(), name
        assert page.locator("main button, main form").count() == 0, name
        assert page.locator(".inbox a.row").count() >= 2, name  # TASK-044's may still wait
        assert page.locator(".inbox a.row[aria-current]").count() == 0, name
        _assert_one_screen(visitor, view.width)
        take_screenshot(visitor, summary, out_dir, f"decision-{name}-{view}")


@both_languages
def test_a_review_of_another_tenant_is_not_found(
    visit: Visit, people: dict[str, Person], approvals: dict[str, dict[str, str]], language: str
) -> None:
    visitor = visit(language)
    visitor.sign_in(people[language])
    [other] = set(approvals) - {language}
    response = visitor.open(f"/{language}/approvals/{approvals[other]['waiting']}")
    assert_error_page(visitor, response, 404, signed_in=True)
