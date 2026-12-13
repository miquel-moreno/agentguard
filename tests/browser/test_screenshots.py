"""The screenshots a person looks at (TASK-040 §5.6, TASK-042 §8): five pages in 16 views,
synthetic data only. They go to the run's output folder, never into the repository.

The page of a failed sign-in is the test of that page too: each failure counts for the address
they all come from, so the suite makes few of them.
"""

from pathlib import Path

import pytest

from tests.browser.summary import Summary
from tests.browser.support import (
    OpenView,
    View,
    Visitor,
    assert_logo,
    assert_no_horizontal_scroll,
    every_view,
)


def _take(visitor: Visitor, summary: Summary, out_dir: Path, name: str) -> None:
    visitor.page.evaluate("() => document.fonts.ready.then(() => true)")
    file = out_dir / f"{name}.png"
    visitor.page.screenshot(path=file, full_page=True, caret="initial")
    assert file.stat().st_size > 0
    summary.screenshots.append(file.name)


@every_view
@pytest.mark.parametrize(("name", "path"), [("sign-in", "sign-in"), ("404", "no-such-page")])
def test_screenshot(
    open_view: OpenView, summary: Summary, out_dir: Path, view: View, name: str, path: str
) -> None:
    visitor = open_view(view)
    visitor.open(f"/{view.language}/{path}")
    _take(visitor, summary, out_dir, f"{name}-{view}")


@every_view
@pytest.mark.parametrize(("name", "path"), [("home", ""), ("password", "password")])
def test_screenshot_signed_in(
    open_signed_in: OpenView, summary: Summary, out_dir: Path, view: View, name: str, path: str
) -> None:
    visitor = open_signed_in(view)
    assert visitor.open(f"/{view.language}/{path}").status == 200
    assert visitor.at(path) and visitor.active_color_scheme() == view.theme
    assert_logo(visitor, ".brand" if name == "home" else ".lockup", view.theme)
    assert_no_horizontal_scroll(visitor)
    if name == "home":
        visitor.open_account_panel()
        assert_no_horizontal_scroll(visitor)
    _take(visitor, summary, out_dir, f"{name}-{view}")


@every_view
def test_a_failed_sign_in(open_view: OpenView, summary: Summary, out_dir: Path, view: View) -> None:
    visitor = open_view(view)
    assert visitor.attempt_as_nobody().status == 403
    assert visitor.at("sign-in") and visitor.chosen_theme() == view.theme
    assert visitor.page.get_by_role("alert").inner_text() == visitor.strings.sign_in_failed
    for field in ("#login", "#password"):  # what was typed never comes back
        assert visitor.page.locator(field).get_attribute("value") is None
    assert_no_horizontal_scroll(visitor)
    _take(visitor, summary, out_dir, f"failure-{view}")
