"""U (TASK-040): the browser suite's own parts, without a browser.

- `make verify` does not collect tests/browser, and every other test folder is collected;
- the suite can be collected where Playwright and axe are not installed, and every test runs
  in both languages; the page tests run in every width and theme;
- Chromium is launched in one place, explicitly without its sandbox;
- the second-port listener notes whether `ag_console` arrived, and never its value;
- the synthetic cookie has exactly the attributes of the console's own;
- summary.json: counts, the failed tests without any secret, the recorded fact, and which axe
  findings fail the run.
"""

import ast
import collections
import http.client
import json
import os
import re
import secrets
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

import pytest

from agentguard.console.cookies import SESSION_COOKIE, theme_cookie
from agentguard.console.passwords import check_new_password
from agentguard.console.routes_matrix import LANGUAGES
from agentguard.console.states import Situation
from agentguard.domain.accounts import SOURCE_FAILURE_LIMIT
from agentguard.seed import TENANTS
from tests.browser.second_port import SecondPort, names_session_cookie
from tests.browser.summary import Counts, Summary, axe_findings, count, describe, error_line
from tests.browser.support import (
    CONSOLE,
    FINISHED,
    PEOPLE,
    Person,
    browser_cookie,
    digest,
    new_password,
    read_requests,
    synthetic_session_cookie,
    views,
)

ROOT = Path(__file__).resolve().parents[2]
SUITE = ROOT / "tests" / "browser"

# --- what is collected, and where ---------------------------------------------------------


def test_every_test_folder_but_the_browser_one_is_in_testpaths() -> None:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    testpaths = document["tool"]["pytest"]["ini_options"]["testpaths"]
    tests = ROOT / "tests"
    folders = {
        f"tests/{path.relative_to(tests).parts[0]}"
        for path in tests.rglob("test_*.py")
        if len(path.relative_to(tests).parts) > 1
    }
    assert list(tests.glob("test_*.py")) == []  # one directly in tests/ would be missed
    assert set(testpaths) == folders - {"tests/browser"}
    assert "tests/browser" in folders


def _collected() -> list[str]:
    """The suite's test ids, collected with Playwright and axe made impossible to import."""
    program = (
        "import sys\n"
        "sys.modules['playwright'] = sys.modules['axe_playwright_python'] = None\n"
        "import pytest\n"
        "sys.exit(pytest.main(['-p', 'no:cacheprovider', '--collect-only', '-q', "
        "'tests/browser']))"
    )
    result = subprocess.run(  # noqa: S603 - fixed program, this interpreter
        [sys.executable, "-c", program],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return [line for line in result.stdout.splitlines() if "::" in line]


def test_the_suite_runs_everything_in_both_languages() -> None:
    cases: dict[str, set[str]] = collections.defaultdict(set)
    for test_id in _collected():
        name, _, case = test_id.partition("[")
        cases[name.rpartition("::")[2]].add(case.removesuffix("]"))
    for name, found in cases.items():
        assert {"es", "en"} <= {part for case in found for part in case.split("-")}, name
    every = {str(view) for view in views()}
    assert len(every) == 16  # two languages, four widths, two themes
    for name in (
        "test_the_sign_in_shell",
        "test_the_language_links",
        "test_the_theme_survives_a_reload",
        "test_an_unknown_page_is_the_fixed_404",
        "test_a_failed_sign_in",
        "test_a_form_from_a_second_port_is_refused",
        "test_the_review_inbox",
        "test_a_review_that_waits",
    ):
        assert cases[name] == every, name
    for name in ("test_screenshot", "test_screenshot_signed_in"):
        assert len(cases[name]) == 32  # 2 pages each
    assert len(cases["test_axe_finds_nothing_serious"]) == 16  # 2 pages, 1440 and 390 only
    for name in (
        "test_axe_finds_nothing_serious_signed_in",
        "test_the_keyboard_order_signed_in",
        "test_axe_finds_nothing_serious_in_the_review_pages",
        "test_the_keyboard_order_of_the_review_pages",
        "test_a_review_that_is_over",
    ):
        assert len(cases[name]) == 8, name


def test_the_order_of_the_tests() -> None:
    names = [test_id.partition("[")[0].rpartition("::")[2] for test_id in _collected()]
    assert names[:2] == ["test_the_first_sign_in"] * 2
    assert names[-2:] == ["test_no_password_is_in_the_results"] * 2
    assert len(names) > 100
    # An approval lasts 15 minutes: every test that needs one runs before the others.
    using = {
        node.name
        for path in SUITE.glob("test_*.py")
        for node in ast.parse(path.read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef) and "approvals" in {a.arg for a in node.args.args}
    }
    assert len(using) == 12  # six since TASK-043, six more for the decisions of TASK-044
    early = names[2 : 2 + sum(name in using for name in names)]
    assert set(early) == using


def test_the_requests_of_the_stack() -> None:
    ids = [str(uuid.uuid4()) for _ in range(4)]
    lines = f"es waiting {ids[0]} {ids[1]}\nen unknown {ids[2]} {ids[3]}"
    assert read_requests(lines) == {"es": {"waiting": ids[0]}, "en": {"unknown": ids[2]}}
    assert {"waiting", *FINISHED} <= {situation.value for situation in Situation}


def test_the_suite_makes_fewer_failures_than_one_address_may() -> None:
    """Everything comes from 127.0.0.1, and a good sign-in does not clear that counter."""
    counts = collections.Counter(
        test_id.partition("[")[0].rpartition("::")[2] for test_id in _collected()
    )
    failures = (
        counts["test_a_failed_sign_in"]
        + 2 * counts["test_a_wrong_password_and_an_unknown_name_look_the_same"]
    )
    assert failures == 20 < SOURCE_FAILURE_LIMIT
    calls = [
        (path.name, ast.unparse(node.func))
        for path in sorted(SUITE.glob("test_*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
    ]
    assert calls.count(("test_screenshots.py", "visitor.attempt_as_nobody")) == 1
    assert sum(name.endswith(".attempt_as_nobody") for _, name in calls) == 1
    # The first sign-in, which is a good one, and the test of the two failures.
    assert [file for file, name in calls if name.endswith(".attempt")] == ["test_sessions.py"] * 2


# --- the people ---------------------------------------------------------------------------


def test_a_password_is_never_in_a_repr() -> None:
    person = Person("browser-es", "reviewer-alice", new_password())
    person.used.append(new_password())
    assert len(person.used) == 2
    shown = any(password in repr(person) for password in person.used)
    assert not shown


def test_the_people_are_reviewers_of_the_seed() -> None:
    reviewers = {name for tenant in TENANTS for name in tenant.reviewer_names}
    assert {person.reviewer for person in PEOPLE.values()} <= reviewers
    assert set(PEOPLE) == set(LANGUAGES)
    for _ in range(50):  # every password the suite makes is one the console takes
        for person in PEOPLE.values():
            assert check_new_password(new_password(), person.login) is None


def test_chromium_is_launched_once_and_explicitly_without_its_sandbox() -> None:
    """The accepted residual is visible in the code, not left to Playwright's default."""
    launches = [
        node
        for path in sorted(SUITE.glob("*.py"))
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr.startswith("launch")
    ]
    assert len(launches) == 1
    assert ast.unparse(launches[0]) == "playwright.chromium.launch(chromium_sandbox=False)"


def test_no_module_imports_the_browser_at_import_time() -> None:
    for path in sorted(SUITE.glob("*.py")):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Import | ast.ImportFrom):
                assert "playwright" not in ast.unparse(node), path.name


# --- the second port ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("ag_console=x", True),
        ("ag_theme=dark; ag_console=x", True),
        ("ag_console=x;ag_theme=dark", True),
        ("", False),
        ("ag_theme=dark", False),
        ("xag_console=x", False),
        ("ag_console2=x", False),
        ("ag_theme=ag_console", False),
    ],
)
def test_only_the_session_cookies_name_counts(header: str, expected: bool) -> None:
    assert names_session_cookie(header) is expected


def _get(listener: SecondPort, path: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    connection = http.client.HTTPConnection("127.0.0.1", listener.port, timeout=5)
    try:
        connection.request("GET", path, headers=headers or {})
        answer = connection.getresponse()
        return answer.status, answer.read().decode("utf-8")
    finally:
        connection.close()


def test_the_listener_notes_the_cookie_and_never_its_value(
    capfd: pytest.CaptureFixture[str],
) -> None:
    token = secrets.token_urlsafe(32)
    with SecondPort(CONSOLE, port=0) as listener:
        assert _get(listener, "/")[0] == 200
        assert _get(listener, "/", {"Cookie": f"{SESSION_COOKIE}={token}"})[0] == 200
        assert _get(listener, "/nothing")[0] == 404
        assert [request.session_cookie for request in listener.seen("/")] == [False, True]
        assert listener.seen("/")[0].host == f"127.0.0.1:{listener.port}"
        kept = token in repr(listener.seen())
        assert not kept
        listener.clear()
        assert listener.seen() == []
        # A watched token is recognised by its digest, beside any other cookie.
        other = secrets.token_urlsafe(32)
        listener.watch(digest(token))
        for header in (f"a=b; {SESSION_COOKIE}={token}", f"{SESSION_COOKIE}={other}", f"x={token}"):
            _get(listener, "/", {"Cookie": header})
        _get(listener, "/")
        assert [request.watched_cookie for request in listener.seen("/")] == [
            *(True, False, False, False),
        ]
        listener.watch(None)
        _get(listener, "/")
        assert listener.seen("/")[-1].watched_cookie is False
        kept = token in repr(listener.seen()) or token in repr(vars(listener))
        assert not kept
    output = capfd.readouterr()
    assert output.out + output.err == ""


@pytest.mark.parametrize("language", ["es", "en"])
def test_the_listeners_pages(language: str) -> None:
    with SecondPort(CONSOLE, port=0) as listener:
        _, form = _get(listener, f"/form/{language}/dark")
        _, sandbox = _get(listener, f"/sandbox/{language}/dark")
        _, frames = _get(listener, f"/frames/{language}")
    # The form is one the console accepts from itself; only the Origin differs.
    assert f'action="{CONSOLE}/{language}/theme"' in form
    assert 'name="theme" value="dark"' in form
    assert f'name="next" value="/{language}/sign-in"' in form
    assert 'sandbox="allow-forms allow-scripts"' in sandbox
    assert "allow-same-origin" not in sandbox
    assert f'src="{CONSOLE}/{language}/sign-in"' in frames


# --- the synthetic cookie -----------------------------------------------------------------


def test_the_synthetic_cookie_has_the_consoles_attributes() -> None:
    cookie = synthetic_session_cookie(secrets.token_urlsafe(32))
    value = cookie.pop("value")
    well_formed = re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is not None
    assert well_formed
    assert cookie == {  # no `domain`: host-only
        "name": "ag_console",
        "url": "http://127.0.0.1:8002/",
        "httpOnly": True,
        "secure": False,
        "sameSite": "Strict",
    }


def test_a_cookie_that_is_not_host_only_is_refused() -> None:
    assert browser_cookie(theme_cookie("dark"))["name"] == "ag_theme"
    for wrong in ("Path=/; Domain=example.invalid", "Path=/es"):
        with pytest.raises(ValueError, match="host-only"):
            browser_cookie(f"ag_theme=dark; {wrong}")


# --- summary.json -------------------------------------------------------------------------


def test_a_test_that_passed_but_failed_in_its_teardown_is_failed() -> None:
    # The CSP listener reports in the teardown: a pass there would hide a violation.
    assert count(["a", "b"], ["c"], ["b"], ["d"]) == Counts(run=4, passed=1, failed=2, skipped=1)
    assert count([], [], [], []) == Counts(0, 0, 0, 0)


def test_a_failure_is_its_id_and_the_first_line_of_its_error() -> None:
    summary = Summary()
    summary.record_failure("t.py::a[es]", "\n  TimeoutError: 10000ms exceeded.\nCall log:\n - x")
    summary.record_failure("t.py::a[es]", "assert [1] == []")  # its teardown: still one test
    summary.record_failure("t.py::b[en]", "x " * 400)
    summary.record_failure("t.py::c[en]", "")
    assert summary.document(Counts(3, 0, 3, 0))["failures"] == [
        {"test": "t.py::a[es]", "error": "TimeoutError: 10000ms exceeded."},
        {"test": "t.py::b[en]", "error": ("x " * 150)},
        {"test": "t.py::c[en]", "error": ""},
    ]


def test_an_error_line_hides_secrets_before_it_is_cut() -> None:
    short = f"{secrets.token_hex(3)}-pw"  # nothing but the list says that it is one
    known = [short, f"{short}-longer", "browser-es", ""]
    assert error_line(f"typed {short}-longer, {short} as browser-es", known) == (
        "typed [hidden], [hidden] as [hidden]"
    )
    for token in (
        secrets.token_urlsafe(32),  # a session
        secrets.token_hex(32),  # a form token, a confirmation token
        new_password(),
        f"ag_{secrets.token_urlsafe(32)}",
    ):
        random = re.search(r"[A-Z0-9]", token) is not None
        assert random  # else it would be one in millions that looks like a long name
        line = error_line(f"assert 'ag_console={token}; Path=/' == ''")
        same = line == "assert 'ag_console=[hidden]; Path=/' == ''"
        assert same
        # Across the cut: no part of it is left.
        line = error_line("x " * 145 + token)
        same = line == ("x " * 145 + "[hidden]")[:300]
        assert same


def test_an_error_line_keeps_what_is_no_secret() -> None:
    for line in (
        f"assert '{CONSOLE}/es/approvals/{uuid.uuid4()}/approve' == ''",
        "playwright._impl._errors.TimeoutError: Locator.click: Timeout 10000ms exceeded.",
        "ValueError: too many values to unpack (expected 2, got 7)",
        "NameError: name 'test_the_review_confirmation_pages' is not defined",
    ):
        assert error_line(line) == line


FAILING_FILE = """
import pytest


@pytest.fixture
def broken():
    raise ValueError("in the setup")


@pytest.fixture
def leaves_something():
    yield
    assert [1] == []


def test_passes(people):
    pass


def test_fails(people):
    raise RuntimeError("typed " + people["es"].password + " as " + people["es"].login)


def test_setup(broken):
    pass


def test_teardown(leaves_something):
    pass


def test_what_the_last_test_sees(summary):
    assert [failure["test"].rpartition("::")[2] for failure in summary.failures] == [
        "test_fails",
        "test_setup",
        "test_teardown",
    ]
"""


def test_the_failures_of_a_run_reach_the_summary(tmp_path: Path) -> None:
    """A real run of pytest with the suite's conftest.py, on a file that fails in the three
    phases. The last test of the suite reads them as they are, before the file is written."""
    file, results = tmp_path / "test_failing.py", tmp_path / "out"
    file.write_text(FAILING_FILE, encoding="utf-8")
    results.mkdir()
    passwords = {named.password_variable: new_password() for named in PEOPLE.values()}
    result = subprocess.run(  # noqa: S603 - fixed program, this interpreter
        [
            *(sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"),
            *("-p", "tests.browser.conftest", str(file)),
        ],
        cwd=ROOT,
        env={**os.environ, **passwords, "AGENTGUARD_BROWSER_OUT": str(results)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 1
    written = (results / "summary.json").read_text(encoding="utf-8")
    shown = any(password in written for password in passwords.values())
    assert not shown
    document = json.loads(written)
    assert document["tests"] == {"run": 5, "passed": 2, "failed": 3, "skipped": 0}
    failures = [(each["test"].rpartition("::")[2], each["error"]) for each in document["failures"]]
    assert failures == [
        ("test_fails", "RuntimeError: typed [hidden] as [hidden]"),
        ("test_setup", "ValueError: in the setup"),
        ("test_teardown", failures[2][1]),
    ]
    assert failures[2][1].startswith("assert [1] == []")


def test_serious_and_critical_findings_fail_and_the_others_are_listed() -> None:
    violations = [
        {"id": impact or "none", "impact": impact, "help": "h", "nodes": [{"target": ["#x"]}]}
        for impact in ("critical", "serious", "moderate", "minor", None)
    ]
    blocking, advisory = axe_findings(violations, "sign-in", "es-light-390")
    assert [finding["rule"] for finding in blocking] == ["critical", "serious"]
    assert [finding["rule"] for finding in advisory] == ["moderate", "minor", "none"]
    assert blocking[0] == {
        "page": "sign-in",
        "view": "es-light-390",
        "rule": "critical",
        "impact": "critical",
        "help": "h",
        "targets": ["['#x']"],
    }
    assert describe(blocking).splitlines()[1:] == [
        "critical (critical) on sign-in [es-light-390]: h: [\"['#x']\"]",
        "serious (serious) on sign-in [es-light-390]: h: [\"['#x']\"]",
    ]


def test_the_findings_reach_the_summary_before_the_assertion() -> None:
    """The first real run failed on findings that were in no file."""
    source = (SUITE / "test_accessibility.py").read_text(encoding="utf-8")
    recorded = source.index("summary.accessibility_blocking.extend(blocking)")
    assert recorded < source.index("assert not blocking, describe(blocking)")
    summary = Summary(accessibility_blocking=[{"rule": "r"}])
    assert summary.document(Counts(1, 0, 1, 0))["accessibility_blocking"] == [{"rule": "r"}]


@pytest.mark.parametrize(
    ("recorded", "expected"), [([], None), ([False, False], False), ([False, True], True)]
)
def test_the_second_port_fact(tmp_path: Path, recorded: list[bool], expected: bool | None) -> None:
    summary = Summary(browser="chromium 1.2.3", screenshots=["b.png", "a.png"])
    for received in recorded:
        summary.record_second_port(received)
    if expected is not None:  # its own field: one fact never stands for the other
        summary.record_second_port_real(not expected)
    summary.write(tmp_path, Counts(3, 2, 1, 0))
    document = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    assert document == {
        "tests": {"run": 3, "passed": 2, "failed": 1, "skipped": 0},
        "failures": [],
        "browser": "chromium 1.2.3",
        "chromium_sandbox": False,
        "second_port_receives_session_cookie": expected,
        "second_port_receives_real_session_cookie": None if expected is None else not expected,
        "axe_core": None,
        "accessibility_blocking": [],
        "accessibility_advisory": [],
        "screenshots": ["a.png", "b.png"],
    }
