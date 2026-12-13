"""Rendering: the pages and the fixed error pages (ADR-004 §8, §9, §11).

Jinja2 with autoescape always on and `StrictUndefined`. Every visible text comes from
`catalogue`, every static URL from `StaticFiles`. An error page says nothing about the
request but its correlation id (the "Reference"): no path, no input, no exception. No page
repeats anything that was typed.

Every form of a page rendered for a request with a session cookie carries that session's
form token (`session.csrf_token`). It is computed from the cookie, so an error page needs no
database; if the session is over, the token is worth nothing.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Final
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.datastructures import Headers
from starlette.responses import HTMLResponse
from starlette.types import Scope

from agentguard.console.catalogue import CATALOGUE, LANGUAGE_LABELS, Strings, path_language
from agentguard.console.cookies import DEFAULT_THEME, read_session_cookie, read_theme
from agentguard.console.credentials import ChangeRefusal
from agentguard.console.formatting import Clock
from agentguard.console.gateway import (
    GatewayApproval,
    GatewayOverview,
    GatewayQueue,
    GatewaySession,
)
from agentguard.console.headers import PAGE_HEADERS
from agentguard.console.passwords import MAX_CHARACTERS, MIN_CHARACTERS, Refusal
from agentguard.console.review import decision_view, inbox_view, overview_view
from agentguard.console.routes_matrix import LANGUAGES
from agentguard.console.session import csrf_token
from agentguard.console.static_files import StaticFiles
from agentguard.correlation import current_correlation
from agentguard.domain.accounts import SessionKind

TEMPLATES_ROOT: Final = Path(__file__).resolve().parent / "templates"
# Pages of a language, as the rest of their path.
_HOME: Final = ""
_SIGN_IN: Final = "sign-in"
_PASSWORD: Final = "password"  # noqa: S105 - a path
_INBOX: Final = "approvals"
AFTER: Final = "after"  # the inbox's one query parameter: a cursor of the gateway's
_NAME_SEPARATORS: Final = re.compile(r"[._-]+")


class Notice(Enum):
    """What the sign-in page says above its form."""

    FAILED = "failed"
    WAIT = "wait"
    ENDED = "ended"


@dataclass(frozen=True)
class LanguageLink:
    code: str
    label: str
    name: str
    href: str
    current: bool


@dataclass(frozen=True)
class ThemeChoice:
    value: str
    label: str
    current: bool


@dataclass(frozen=True)
class NoticeText:
    text: str
    is_error: bool


@dataclass(frozen=True)
class PasswordField:
    name: str
    label: str
    autocomplete: str
    has_rules: bool
    error: str | None


@dataclass(frozen=True)
class Account:
    """The header's account panel. Every value is the gateway's."""

    name: str
    initials: str
    role: str
    tenant: str
    label: str


def home_path(language: str) -> str:
    return f"/{language}/"


def sign_in_path(language: str) -> str:
    return f"/{language}/{_SIGN_IN}"


def password_path(language: str) -> str:
    return f"/{language}/{_PASSWORD}"


def inbox_path(language: str) -> str:
    return f"/{language}/{_INBOX}"


def _language_links(current: str, page: str) -> list[LanguageLink]:
    """The same page in each language."""
    return [
        LanguageLink(code, *LANGUAGE_LABELS[code], f"/{code}/{page}", code == current)
        for code in LANGUAGES
    ]


def _account(strings: Strings, session: GatewaySession) -> Account:
    name = session.reviewer.name
    return Account(
        name=name,
        initials=_initials(name),
        role=strings.reviewer_role.format(tenant=session.tenant.name),
        tenant=session.tenant.name,
        label=strings.account_and_preferences.format(name=name),
    )


def _theme_choices(strings: Strings, current: str) -> list[ThemeChoice]:
    labels = {
        "system": strings.theme_system,
        "light": strings.theme_light,
        "dark": strings.theme_dark,
    }
    return [ThemeChoice(value, label, value == current) for value, label in labels.items()]


def _initials(name: str) -> str:
    """`reviewer-alice` → `RA`."""
    parts = [part for part in _NAME_SEPARATORS.split(name) if part]
    return "".join(part[0] for part in parts[:2]).upper()


def _password_fields(
    strings: Strings, refusal: Refusal | ChangeRefusal | None
) -> list[PasswordField]:
    at_fault = "new"
    if refusal is ChangeRefusal.CURRENT_IS_WRONG:
        at_fault = "current"
    elif refusal is ChangeRefusal.CONFIRMATION_DIFFERS:
        at_fault = "confirm"
    message = None if refusal is None else strings.password_refusals[refusal.value]
    return [
        PasswordField(name, label, kind, name == "new", message if name == at_fault else None)
        for name, label, kind in (
            ("current", strings.current_password, "current-password"),
            ("new", strings.new_password, "new-password"),
            ("confirm", strings.confirm_password, "new-password"),
        )
    ]


class Pages:
    def __init__(self, static: StaticFiles, timezone: ZoneInfo) -> None:
        self._timezone = timezone
        self._environment = Environment(
            loader=FileSystemLoader(TEMPLATES_ROOT),
            autoescape=True,
            undefined=StrictUndefined,
            auto_reload=False,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self._environment.globals["static"] = static.url

    def _render(
        self,
        template: str,
        scope: Scope,
        language: str,
        page: str,
        *,
        query: str = "",
        status: int = 200,
        headers: Mapping[str, str] | None = None,
        **context: object,
    ) -> HTMLResponse:
        """`query` is kept by the language links only: `next` never has one (`safe_next`)."""
        strings = CATALOGUE[language]
        request_headers = Headers(scope=scope)
        theme = read_theme(request_headers)
        token = read_session_cookie(request_headers).token
        content = self._environment.get_template(template).render(
            {
                "t": strings,
                "lang": language,
                "theme": None if theme == DEFAULT_THEME else theme,
                "r": strings.review,
                "languages": _language_links(language, f"{page}{query}"),
                "themes": _theme_choices(strings, theme),
                "theme_action": f"/{language}/theme",
                "csrf": None if token is None else csrf_token(token),
                "next_path": f"/{language}/{page}",
                "start_path": sign_in_path(language) if token is None else home_path(language),
                "home_path": home_path(language),
                "inbox_path": inbox_path(language),
                "inbox_current": None,
                "layout": "main",  # the class of <main>: one column, or the list and a panel
                "sign_in_path": sign_in_path(language),
                "password_path": password_path(language),
                "sign_out_action": f"/{language}/sign-out",
                "extend_action": f"/{language}/session/extend",
                "account": None,
                **context,
            }
        )
        # Set here as well as in GateMiddleware: the 500 of the outermost layer never
        # passes through it.
        return HTMLResponse(content, status, {**PAGE_HEADERS, **(headers or {})})

    def sign_in(
        self, scope: Scope, language: str, notice: Notice | None = None, status: int = 200
    ) -> HTMLResponse:
        """The form. It is always empty: what was typed is never sent back."""
        strings = CATALOGUE[language]
        texts = {
            Notice.FAILED: NoticeText(strings.sign_in_failed, is_error=True),
            Notice.WAIT: NoticeText(strings.sign_in_wait, is_error=True),
            Notice.ENDED: NoticeText(strings.session_ended, is_error=False),
        }
        shown = None if notice is None else texts[notice]
        return self._render("sign_in.html", scope, language, _SIGN_IN, status=status, notice=shown)

    def password(
        self,
        scope: Scope,
        language: str,
        kind: SessionKind,
        refusal: Refusal | ChangeRefusal | None = None,
        status: int = 200,
    ) -> HTMLResponse:
        strings = CATALOGUE[language]
        temporary = kind is SessionKind.PASSWORD_CHANGE
        limits = {"minimum": MIN_CHARACTERS, "maximum": MAX_CHARACTERS}
        wait = refusal is ChangeRefusal.WAIT
        at_fault = None if wait else refusal
        return self._render(
            "password.html",
            scope,
            language,
            _PASSWORD,
            status=status,
            lead=strings.password_lead_temporary if temporary else strings.password_lead,
            rules=[rule.format(**limits) for rule in strings.password_rules],
            fields=_password_fields(strings, at_fault),
            # The sign-in page's words: they say neither what is counted nor for how long.
            notice=NoticeText(strings.sign_in_wait, is_error=True) if wait else None,
            can_go_home=not temporary,
        )

    def home(
        self,
        scope: Scope,
        language: str,
        session: GatewaySession,
        ends_at: datetime,
        overview: GatewayOverview,
    ) -> HTMLResponse:
        strings = CATALOGUE[language]
        clock = Clock(self._timezone, overview.observed_at)
        return self._render(
            "home.html",
            scope,
            language,
            _HOME,
            account=_account(strings, session),
            greeting=strings.greeting.format(name=session.reviewer.name),
            session_ends=strings.session_ends.format(
                time=ends_at.astimezone(self._timezone).strftime("%H:%M")
            ),
            overview=overview_view(overview, strings.review, clock),
        )

    def inbox(
        self,
        scope: Scope,
        language: str,
        session: GatewaySession,
        queue: GatewayQueue,
        after: str | None,
        approval: GatewayApproval | None,
        *,
        chosen: bool,
    ) -> HTMLResponse:
        """One screen (DESIGN_REFERENCE §4): a page of the queue and, beside it, one request.
        `after` is the cursor the queue was asked with: the rows and the language links keep
        it. `chosen` if the request is the path's own, and not the first of the list. The
        queue and the request are two reads, each with its own time."""
        strings = CATALOGUE[language]
        text = strings.review
        query = "" if after is None else f"?{AFTER}={after}"
        following = queue.next_cursor
        selected = detail = None
        if approval is not None:
            selected = approval.approval_id
            clock = Clock(self._timezone, approval.observed_at)
            detail = decision_view(approval, session.tenant.slug, text, language, clock)
        listed = Clock(self._timezone, queue.observed_at)
        return self._render(
            "inbox.html" if detail is None else "decision.html",
            scope,
            language,
            f"{_INBOX}/{selected}" if chosen else _INBOX,
            query=query,
            account=_account(strings, session),
            inbox_current="true" if chosen else "page",
            layout="split",
            inbox=inbox_view(queue.items, text, language, listed, selected),
            row_query=query,
            next_page=(
                None if following is None else f"{inbox_path(language)}?{AFTER}={following}"
            ),
            is_first_page=after is None,
            this_path=f"{inbox_path(language)}/{selected}{query}",  # only a request's page
            d=detail,
        )

    def error(
        self, scope: Scope, status: int, headers: Mapping[str, str] | None = None
    ) -> HTMLResponse:
        """The fixed page of `status`; a status without one becomes 400 or 500. It leads to
        the home page if the browser has a session cookie, else to the sign-in page."""
        language = path_language(scope["path"])
        strings = CATALOGUE[language]
        if status not in strings.errors:
            status = 400 if status < 500 else 500
        signed_in = read_session_cookie(Headers(scope=scope)).token is not None
        return self._render(
            "error.html",
            scope,
            language,
            _HOME if signed_in else _SIGN_IN,
            status=status,
            headers=headers,
            error=strings.errors[status],
            way_back_label=strings.go_home if signed_in else strings.go_to_sign_in,
            correlation_id=str(current_correlation() or ""),
        )
