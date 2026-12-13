"""What the browser tests share: the views, one visitor's browser, and common assertions."""

import itertools
import re
from collections.abc import Callable
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import TYPE_CHECKING, Any, Final, Protocol

import pytest

from agentguard.console.catalogue import CATALOGUE, Strings
from agentguard.console.cookies import SESSION_COOKIE, session_cookie
from agentguard.console.routes_matrix import LANGUAGES

if TYPE_CHECKING:
    from playwright.sync_api import BrowserContext, Page, Response

CONSOLE: Final = "http://127.0.0.1:8002"  # the configured origin (compose.yaml)
WIDTHS: Final = (1440, 1024, 768, 390)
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
wide_and_narrow = pytest.mark.parametrize("view", views((1440, 390)), ids=str)
both_languages = pytest.mark.parametrize("language", LANGUAGES)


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
        self, language: str, *, width: int = ..., color_scheme: str = ..., locale: str | None = ...
    ) -> Visitor: ...


OpenView = Callable[[View], Visitor]


def assert_no_horizontal_scroll(visitor: Visitor) -> None:
    content, window = visitor.page.evaluate(
        "() => [document.documentElement.scrollWidth, window.innerWidth]"
    )
    assert content <= window, f"the page is {content}px wide in a {window}px window"


def assert_logo(visitor: Visitor, container: str, theme: str) -> None:
    """The theme's logo file is shown and loaded, and the other one is hidden."""
    shown = visitor.page.locator(f"{container} img.logo-{theme}")
    assert shown.is_visible()
    assert shown.evaluate("(image) => image.complete && image.naturalWidth > 0")
    assert not visitor.page.locator(f"{container} img.logo-{OPPOSITE[theme]}").is_visible()


def assert_error_page(visitor: Visitor, response: "Response", status: int) -> None:
    """The console's fixed page of `status`, in the visitor's language."""
    assert response.status == status
    text = visitor.strings.errors[status]
    page = visitor.page
    assert page.locator("html").get_attribute("lang") == visitor.language
    assert page.get_by_role("heading", level=1).inner_text() == text.title
    assert page.get_by_text(text.message, exact=True).is_visible()
    assert _UUID.fullmatch(page.locator(".reference").inner_text())
    link = page.get_by_role("link", name=visitor.strings.go_to_sign_in, exact=True)
    assert link.get_attribute("href") == f"/{visitor.language}/sign-in"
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
    """`ag_console` exactly as the console will set it (TASK-042), with a made-up token."""
    return browser_cookie(session_cookie(token))
