"""Rendering: the sign-in page and the fixed error pages (ADR-004 §8, §9, §11).

Jinja2 with autoescape always on and `StrictUndefined`. Every visible text comes from
`catalogue`, every static URL from `StaticFiles`. An error page says nothing about the
request but its correlation id (the "Reference"): no path, no input, no exception.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from starlette.datastructures import Headers
from starlette.responses import HTMLResponse
from starlette.types import Scope

from agentguard.console.catalogue import CATALOGUE, LANGUAGE_LABELS, Strings, path_language
from agentguard.console.cookies import DEFAULT_THEME, read_theme
from agentguard.console.headers import PAGE_HEADERS
from agentguard.console.routes_matrix import LANGUAGES
from agentguard.console.static_files import StaticFiles
from agentguard.correlation import current_correlation

TEMPLATES_ROOT: Final = Path(__file__).resolve().parent / "templates"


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


def sign_in_path(language: str) -> str:
    return f"/{language}/sign-in"


def _language_links(current: str) -> list[LanguageLink]:
    """The same page in each language. Every page of this task is the sign-in page or an
    error page, whose own address is not repeated: both link to the sign-in page."""
    return [
        LanguageLink(code, *LANGUAGE_LABELS[code], sign_in_path(code), code == current)
        for code in LANGUAGES
    ]


def _theme_choices(strings: Strings, current: str) -> list[ThemeChoice]:
    labels = {
        "system": strings.theme_system,
        "light": strings.theme_light,
        "dark": strings.theme_dark,
    }
    return [ThemeChoice(value, label, value == current) for value, label in labels.items()]


class Pages:
    def __init__(self, static: StaticFiles) -> None:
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
        *,
        status: int = 200,
        headers: Mapping[str, str] | None = None,
        **context: object,
    ) -> HTMLResponse:
        strings = CATALOGUE[language]
        theme = read_theme(Headers(scope=scope))
        content = self._environment.get_template(template).render(
            t=strings,
            lang=language,
            theme=None if theme == DEFAULT_THEME else theme,
            languages=_language_links(language),
            themes=_theme_choices(strings, theme),
            theme_action=f"/{language}/theme",
            next_path=sign_in_path(language),
            sign_in_path=sign_in_path(language),
            **context,
        )
        # Set here as well as in GateMiddleware: the 500 of the outermost layer never
        # passes through it.
        return HTMLResponse(content, status, {**PAGE_HEADERS, **(headers or {})})

    def sign_in(self, scope: Scope, language: str) -> HTMLResponse:
        return self._render("sign_in.html", scope, language)

    def error(
        self, scope: Scope, status: int, headers: Mapping[str, str] | None = None
    ) -> HTMLResponse:
        """The fixed page of `status`; a status without one becomes 400 or 500."""
        language = path_language(scope["path"])
        errors = CATALOGUE[language].errors
        if status not in errors:
            status = 400 if status < 500 else 500
        return self._render(
            "error.html",
            scope,
            language,
            status=status,
            headers=headers,
            error=errors[status],
            correlation_id=str(current_correlation() or ""),
        )
