"""The screenshots a person looks at (TASK-040 §5.6): 32 images, synthetic pages only. They go
to the run's output folder, never into the repository."""

from pathlib import Path

import pytest

from tests.browser.summary import Summary
from tests.browser.support import OpenView, View, every_view


@every_view
@pytest.mark.parametrize(("name", "path"), [("sign-in", "sign-in"), ("404", "no-such-page")])
def test_screenshot(
    open_view: OpenView, summary: Summary, out_dir: Path, view: View, name: str, path: str
) -> None:
    visitor = open_view(view)
    visitor.open(f"/{view.language}/{path}")
    visitor.page.evaluate("() => document.fonts.ready.then(() => true)")
    file = out_dir / f"{name}-{view}.png"
    visitor.page.screenshot(path=file, full_page=True, caret="initial")
    assert file.stat().st_size > 0
    summary.screenshots.append(file.name)
