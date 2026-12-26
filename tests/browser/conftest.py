"""Fixtures of the browser tests. Playwright is imported inside the fixture that starts it."""

import os
from collections.abc import Generator, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

import pytest

from tests.browser.second_port import SecondPort
from tests.browser.summary import Summary, count
from tests.browser.support import (
    CONSOLE,
    CSP_LISTENER,
    HEIGHT,
    LOCALES,
    OPPOSITE,
    PEOPLE,
    REQUESTS_VARIABLE,
    OpenView,
    Person,
    View,
    Visit,
    Visitor,
    read_requests,
)

if TYPE_CHECKING:
    from playwright.sync_api import Browser

OUT_VARIABLE: Final = "AGENTGUARD_BROWSER_OUT"
_SUMMARY: Final = pytest.StashKey[Summary]()
_PEOPLE: Final = pytest.StashKey[dict[str, Person]]()
FIRST: Final = "test_the_first_sign_in"
LAST: Final = "test_no_password_is_in_the_results"
REVIEW: Final = "_review_"  # in the name of every test about the inbox or a decision


def pytest_configure(config: pytest.Config) -> None:
    config.stash[_SUMMARY] = Summary()


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """A temporary password works once, so the test about it comes first. Then everything that
    needs a request that still waits: an approval lasts 15 minutes. The one that reads what
    the others left comes last."""

    def place(item: pytest.Item) -> int:
        name = item.name.partition("[")[0]
        return {FIRST: 0, LAST: 3}.get(name, 1 if REVIEW in name else 2)

    items.sort(key=place)  # stable: the others keep their order


def _record_failure(config: pytest.Config, report: Any) -> None:
    """Into `failures`, without what the people of this run type."""
    crash = getattr(report.longrepr, "reprcrash", None)
    error = str(report.longrepr) if crash is None else crash.message
    people = config.stash.get(_PEOPLE, {}).values()
    secrets = [hidden for person in people for hidden in (person.login, *person.used)]
    config.stash[_SUMMARY].record_failure(report.nodeid, error, secrets)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    """Recorded as they happen, the setup and the teardown included, so that the test that
    looks for passwords in the results (LAST) looks at them too."""
    report = yield
    if report.failed:
        _record_failure(item.config, report)
    return report


def pytest_terminal_summary(terminalreporter: Any, config: pytest.Config) -> None:
    folder = os.environ.get(OUT_VARIABLE)
    if folder is None or config.option.collectonly:
        return
    for outcome in ("failed", "error"):  # a file that could not be collected has no item
        for report in terminalreporter.stats.get(outcome, []):
            _record_failure(config, report)
    ids = {
        outcome: [report.nodeid for report in terminalreporter.stats.get(outcome, [])]
        for outcome in ("passed", "failed", "error", "skipped")
    }
    counts = count(ids["passed"], ids["failed"], ids["error"], ids["skipped"])
    summary = config.stash[_SUMMARY]
    summary.write(Path(folder), counts)
    terminalreporter.write_line(
        f"browser: {summary.browser}; "
        f"second_port_receives_session_cookie: {summary.second_port_receives_session_cookie}; "
        "second_port_receives_real_session_cookie: "
        f"{summary.second_port_receives_real_session_cookie}"
    )


@pytest.fixture(scope="session")
def summary(pytestconfig: pytest.Config) -> Summary:
    return pytestconfig.stash[_SUMMARY]


@pytest.fixture(scope="session")
def people(pytestconfig: pytest.Config) -> dict[str, Person]:
    """Who signs in, by language. scripts/console-browser gives the temporary passwords as
    variables of this process; they are taken out of it here."""
    made = {
        language: Person(named.login, named.reviewer, os.environ.pop(named.password_variable))
        for language, named in PEOPLE.items()
    }
    pytestconfig.stash[_PEOPLE] = made  # what _record_failure hides
    return made


@pytest.fixture(scope="session")
def approvals() -> dict[str, dict[str, str]]:
    """The ids of the approvals in this stack, by language and name (support.FINISHED)."""
    return read_requests(os.environ[REQUESTS_VARIABLE])


@pytest.fixture(scope="session")
def out_dir() -> Path:
    """Where screenshots go: the folder mounted by scripts/console-browser."""
    return Path(os.environ[OUT_VARIABLE])


@pytest.fixture(scope="session")
def browser(summary: Summary) -> Iterator["Browser"]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        # Explicitly without Chromium's own sandbox (`--no-sandbox`): it needs a user
        # namespace, which Docker's default seccomp profile refuses to a container without
        # capabilities. Accepted by the Tech Lead for this test container only
        # (docs/BROWSER_TESTS.md): it opens nothing but the synthetic console and the
        # listener of second_port.py.
        chromium = playwright.chromium.launch(chromium_sandbox=False)
        summary.browser = f"{chromium.browser_type.name} {chromium.version}"
        yield chromium
        chromium.close()


@pytest.fixture
def visit(browser: "Browser") -> Iterator[Visit]:
    """Opens visitors. Every page has the CSP listener, and the test fails at the end if any
    violation was reported that the test did not take itself."""
    opened: list[Visitor] = []

    def open_visitor(
        language: str,
        *,
        width: int = 1440,
        color_scheme: str = "light",
        locale: str | None = None,
        javascript: bool = True,
    ) -> Visitor:
        # Without JavaScript (TASK-044) the CSP listener cannot run either: such a page has
        # no script of its own to break the policy.
        options: dict[str, Any] = {"color_scheme": color_scheme, "java_script_enabled": javascript}
        context = browser.new_context(
            locale=locale or LOCALES[language],
            viewport={"width": width, "height": HEIGHT},
            **options,
        )
        context.set_default_timeout(10_000)
        violations: list[dict[str, str]] = []
        context.expose_binding(
            "reportCspViolation", lambda _source, violation: violations.append(violation)
        )
        context.add_init_script(CSP_LISTENER)
        visitor = Visitor(context, context.new_page(), language, violations)
        opened.append(visitor)
        return visitor

    yield open_visitor
    try:
        left = [violation for visitor in opened for violation in visitor.take_violations()]
    finally:
        for visitor in opened:
            visitor.context.close()
    assert left == []


@pytest.fixture
def open_view(visit: Visit) -> OpenView:
    """The sign-in page in a view. The theme is chosen with the page's form, and the system
    setting is the opposite one, so what is seen is the choice and not the default."""

    def open_one(view: View) -> Visitor:
        visitor = visit(view.language, width=view.width, color_scheme=OPPOSITE[view.theme])
        assert visitor.open_sign_in().status == 200
        visitor.choose_theme(view.theme)
        return visitor

    return open_one


@pytest.fixture
def open_signed_in(open_view: OpenView, people: dict[str, Person]) -> OpenView:
    """The home page of a new session, in a view whose theme was chosen before signing in."""

    def open_one(view: View) -> Visitor:
        visitor = open_view(view)
        visitor.sign_in(people[view.language])
        assert visitor.chosen_theme() == view.theme
        return visitor

    return open_one


@pytest.fixture(scope="session")
def _second_port() -> Iterator[SecondPort]:
    with SecondPort(CONSOLE) as listener:
        yield listener


@pytest.fixture
def second_port(_second_port: SecondPort) -> SecondPort:
    _second_port.clear()
    _second_port.watch(None)
    return _second_port
