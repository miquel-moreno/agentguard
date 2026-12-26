"""What the browser tests share: the views, the people who sign in, one visitor's browser, and
common assertions."""

import hashlib
import itertools
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Protocol

import pytest

from agentguard.console.catalogue import CATALOGUE, Strings
from agentguard.console.cookies import SESSION_COOKIE, session_cookie
from agentguard.console.routes_matrix import LANGUAGES
from tests.browser.summary import Summary

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Page, Response

CONSOLE: Final = "http://127.0.0.1:8002"  # the configured origin (compose.yaml)
IDLE_SECONDS: Final = 60  # of this stack's sessions (scripts/console-browser)
WIDTHS: Final = (1440, 1024, 768, 390)
NARROW: Final = 390
HEIGHT: Final = 900
THEMES: Final = ("light", "dark")
OPPOSITE: Final = {"light": "dark", "dark": "light"}
LOCALES: Final = {"es": "es-ES", "en": "en-GB"}
_UUID: Final = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")

# Installed by the test before any page script. It is the test's code, not the console's.
CSP_LISTENER: Final = """
window.addEventListener("securitypolicyviolation", (event) => {
  window.reportCspViolation({
    directive: event.effectiveDirective,
    blocked: event.blockedURI,
    page: event.documentURI,
  });
}, true);
"""


@dataclass(frozen=True)
class View:
    language: str
    width: int
    theme: str

    def __str__(self) -> str:
        return f"{self.language}-{self.theme}-{self.width}"


def views(widths: tuple[int, ...] = WIDTHS) -> list[View]:
    return [View(*parts) for parts in itertools.product(LANGUAGES, widths, THEMES)]


every_view = pytest.mark.parametrize("view", views(), ids=str)
wide_and_narrow = pytest.mark.parametrize("view", views((1440, NARROW)), ids=str)
both_languages = pytest.mark.parametrize("language", LANGUAGES)


@dataclass(frozen=True)
class Named:
    """An account that scripts/console-browser makes, and the seed's reviewer behind it."""

    login: str
    reviewer: str
    password_variable: str


# One account for each language's tests.
PEOPLE: Final = {
    "es": Named("browser-es", "reviewer-alice", "AGENTGUARD_BROWSER_PASSWORD_ES"),
    "en": Named("browser-en", "reviewer-carol", "AGENTGUARD_BROWSER_PASSWORD_EN"),
}


# The refund requests that scripts/console-browser-requests made, for each language's tenant:
# `waiting` (the first to expire) and `waiting_too`, on the same order, and one in each state
# that the stack can be brought to without SQL. The other names are those of
# `agentguard.console.states.Situation`.
REQUESTS_VARIABLE: Final = "AGENTGUARD_BROWSER_REQUESTS"
WAITING_AMOUNT: Final = 8_000
WAITING_TOO_AMOUNT: Final = 6_500
FINISHED: Final = ("refunded", "not_carried_out", "rejected", "revoked", "unknown")
# TASK-044: requests left waiting for the console's decision tests, one decision each
# (scripts/console-browser-requests, `FOR_THE_CONSOLE`), and their amount.
FOR_THE_CONSOLE: Final = ("approve_js", "approve_nojs", "reject_js", "reject_nojs", "double")
CONSOLE_AMOUNT: Final = 6_000


def read_requests(lines: str) -> dict[str, dict[str, str]]:
    """Approval ids by language and name."""
    found: dict[str, dict[str, str]] = {language: {} for language in LANGUAGES}
    for line in lines.splitlines():
        language, name, approval_id, _request_id = line.split()
        found[language][name] = approval_id
    return found


@dataclass
class Person:
    """Who signs in. The passwords are in this process's memory only, and never in a `repr`:
    a failure message may show one."""

    login: str
    reviewer: str
    password: str = field(repr=False)
    temporary: bool = True
    used: list[str] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.used.append(self.password)


def new_password() -> str:
    return secrets.token_urlsafe(18)


def digest(token: str) -> bytes:
    """What is compared instead of a session token."""
    return hashlib.sha256(token.encode("utf-8")).digest()


class Visitor:
    """One browser context (its own cookies) with one page, reading one language."""

    def __init__(
        self,
        context: "BrowserContext",
        page: "Page",
        language: str,
        violations: list[dict[str, str]],
    ) -> None:
        self.context = context
        self.page = page
        self.language = language
        self._violations = violations

    @property
    def strings(self) -> Strings:
        return CATALOGUE[self.language]

    def open(self, path: str) -> "Response":
        response = self.page.goto(CONSOLE + path)
        assert response is not None
        return response

    def open_sign_in(self) -> "Response":
        return self.open(f"/{self.language}/sign-in")

    def open_home(self) -> "Response":
        return self.open(f"/{self.language}/")

    def at(self, page: str) -> bool:
        return self.page.url == f"{CONSOLE}/{self.language}/{page}"

    # --- signing in -----------------------------------------------------------------------

    def _type(self, selector: str, value: str) -> None:
        """As a paste. Not `fill`, whose error message repeats what it was given."""
        self.page.locator(selector).focus()
        self.page.keyboard.insert_text(value)

    def press(self, name: str) -> "Response":
        """Presses a button that sends a form. Returns the answer of the page it ends on."""
        with self.page.expect_navigation() as navigation:
            self.page.get_by_role("button", name=name, exact=True).click()
        response = navigation.value
        assert response is not None
        return response

    def attempt(self, login: str, password: str) -> "Response":
        """Fills in the sign-in page, which is open, and sends it."""
        self._type("#login", login)
        self._type("#password", password)
        return self.press(self.strings.sign_in)

    def attempt_as_nobody(self) -> "Response":
        """A sign-in that fails. The name is new each time: one name alone would have to wait
        after five. All the failures of a run count for one address, which waits after 30."""
        return self.attempt(f"nobody-{secrets.token_hex(4)}", new_password())

    def choose_password(self, person: Person) -> "Response":
        """On the password page, which is open."""
        chosen = new_password()
        person.used.append(chosen)  # before it is typed: a failure from here on hides it
        self._type("#current", person.password)
        self._type("#new", chosen)
        self._type("#confirm", chosen)
        response = self.press(self.strings.save_password)
        assert self.at("")
        person.password, person.temporary = chosen, False
        return response

    def sign_in(self, person: Person) -> None:
        """Ends on the home page, whichever test comes first."""
        self.open_sign_in()
        self.attempt(person.login, person.password)
        if person.temporary:
            self.choose_password(person)
        assert self.at("")

    def open_account_panel(self) -> None:
        self.page.locator(".account summary").click()
        assert self.page.locator(".account .panel").is_visible()

    def session_digest(self) -> bytes | None:
        """The digest of the stored session token; its value never leaves this method."""
        for cookie in self.context.cookies(CONSOLE):
            if cookie.get("name") == SESSION_COOKIE:
                return digest(str(cookie.get("value")))
        return None

    # --- the page -------------------------------------------------------------------------

    def resize(self, width: int) -> None:
        self.page.set_viewport_size({"width": width, "height": HEIGHT})

    def choose_theme(self, theme: str) -> None:
        """Presses the theme button of the page: the real form `POST`, never a script."""
        label = getattr(self.strings, f"theme_{theme}")
        with (
            self.page.expect_response(lambda r: r.request.method == "POST") as posted,
            self.page.expect_navigation(),
        ):
            self.page.get_by_role("button", name=label, exact=True).click()
        assert posted.value.status == 303
        assert self.chosen_theme() == (None if theme == "system" else theme)

    def chosen_theme(self) -> str | None:
        return self.page.locator("html").get_attribute("data-theme")

    def active_color_scheme(self) -> str:
        """The scheme the CSS ended up with, whoever decided it."""
        scheme = self.page.evaluate("() => getComputedStyle(document.documentElement).colorScheme")
        return str(scheme)

    def cookie(self, name: str) -> dict[str, Any] | None:
        """The stored cookie. A session cookie comes without its value, so that no failure
        message can show it."""
        found = [dict(c) for c in self.context.cookies(CONSOLE) if c.get("name") == name]
        if len(found) > 1:
            raise AssertionError(f"more than one {name} cookie")
        if not found:
            return None
        if name == SESSION_COOKIE:
            del found[0]["value"]
        return found[0]

    def take_violations(self) -> list[dict[str, str]]:
        """The CSP violations since the last call. The wait lets a queued event arrive."""
        self.page.wait_for_timeout(50)
        found = list(self._violations)
        self._violations.clear()
        return found

    def wait_for_violations(self) -> list[dict[str, str]]:
        """The same, waiting up to five seconds for the first one."""
        for _ in range(100):
            if found := self.take_violations():
                return found
        return []


class Visit(Protocol):
    def __call__(
        self,
        language: str,
        *,
        width: int = ...,
        color_scheme: str = ...,
        locale: str | None = ...,
        javascript: bool = ...,
    ) -> Visitor: ...


OpenView = Callable[[View], Visitor]


def take_screenshot(visitor: Visitor, summary: Summary, out_dir: Path, name: str) -> None:
    visitor.page.evaluate("() => document.fonts.ready.then(() => true)")
    file = out_dir / f"{name}.png"
    visitor.page.screenshot(path=file, full_page=True, caret="initial")
    assert file.stat().st_size > 0
    summary.screenshots.append(file.name)


def assert_no_horizontal_scroll(visitor: Visitor) -> None:
    content, window = visitor.page.evaluate(
        "() => [document.documentElement.scrollWidth, window.innerWidth]"
    )
    assert content <= window, f"the page is {content}px wide in a {window}px window"


def assert_fits_wide_and_narrow(visitor: Visitor) -> None:
    """The open page, at the widest and the narrowest of the widths."""
    for width in (NARROW, WIDTHS[0]):
        visitor.resize(width)
        assert_no_horizontal_scroll(visitor)


def assert_logo(visitor: Visitor, container: str, theme: str) -> None:
    """The theme's logo file is shown and loaded, and the other one is hidden."""
    shown = visitor.page.locator(f"{container} img.logo-{theme}")
    assert shown.is_visible()
    assert shown.evaluate("(image) => image.complete && image.naturalWidth > 0")
    assert not visitor.page.locator(f"{container} img.logo-{OPPOSITE[theme]}").is_visible()


def assert_error_page(
    visitor: Visitor, response: "Response", status: int, *, signed_in: bool = False
) -> None:
    """The console's fixed page of `status`, in the visitor's language."""
    assert response.status == status
    text = visitor.strings.errors[status]
    page = visitor.page
    assert page.locator("html").get_attribute("lang") == visitor.language
    assert page.get_by_role("heading", level=1).inner_text() == text.title
    assert page.get_by_text(text.message, exact=True).is_visible()
    assert _UUID.fullmatch(page.locator(".reference").inner_text())
    name = visitor.strings.go_home if signed_in else visitor.strings.go_to_sign_in
    link = page.get_by_role("link", name=name, exact=True)
    target = f"/{visitor.language}/" + ("" if signed_in else "sign-in")
    assert link.get_attribute("href") == target
    assert_no_horizontal_scroll(visitor)


def browser_cookie(set_cookie: str) -> Any:
    """A `Set-Cookie` value of the console as Playwright's `SetCookieParam`, with the same
    attributes. `url` without `domain` is what makes it host-only."""
    [morsel] = SimpleCookie(set_cookie).values()
    if morsel["domain"] or morsel["path"] != "/":
        raise ValueError("the console's cookies are host-only, with Path=/")
    return {
        "name": morsel.key,
        "value": morsel.value,
        "url": f"{CONSOLE}/",
        "httpOnly": bool(morsel["httponly"]),
        "secure": bool(morsel["secure"]),
        "sameSite": morsel["samesite"],
    }


def synthetic_session_cookie(token: str) -> Any:
    """`ag_console` exactly as the console sets it, with a token that opens nothing."""
    return browser_cookie(session_cookie(token))
