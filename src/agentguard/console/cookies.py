"""The console's two cookies (ADR-004 §6 "Cookie and transport", §7; Amendment 1, DR-01, DR-06).

`ag_console`, the session token (set by a sign-in or a password change): host-only (no
`Domain`), `Path=/`, `HttpOnly`, `SameSite=Strict`, and no `Secure`, because the local
profile is plain HTTP. It is cleared with the same attributes. Two or more in one request
mean **no session** (fail closed), and the response clears it (`GateMiddleware`).

`ag_theme`, the theme choice: same attributes, one year. It is not a secret; it is
`HttpOnly` because no script reads it.
"""

import re
from dataclasses import dataclass
from typing import Final

from starlette.datastructures import Headers

SESSION_COOKIE: Final = "ag_console"
THEME_COOKIE: Final = "ag_theme"
THEME_MAX_AGE_SECONDS: Final = 365 * 24 * 60 * 60
THEMES: Final = ("system", "light", "dark")
DEFAULT_THEME: Final = "system"

_ATTRIBUTES: Final = "Path=/; HttpOnly; SameSite=Strict"
_SESSION_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]{43}")  # secrets.token_urlsafe(32)


@dataclass(frozen=True)
class SessionCookie:
    """The session token a request presents. `token` is None if there is no cookie, if its
    value is not a token, or if there is more than one (`duplicated`)."""

    token: str | None
    duplicated: bool


def cookie_values(headers: Headers, name: str) -> list[str]:
    """Every value the request gives for `name`, over all `Cookie` headers, in order."""
    values = []
    for header in headers.getlist("cookie"):
        for pair in header.split(";"):
            found, _, value = pair.partition("=")
            if found.strip(" \t") == name:
                values.append(value.strip(" \t"))
    return values


def read_session_cookie(headers: Headers) -> SessionCookie:
    values = cookie_values(headers, SESSION_COOKIE)
    if len(values) > 1:
        return SessionCookie(None, duplicated=True)
    token = values[0] if values and _SESSION_TOKEN.fullmatch(values[0]) else None
    return SessionCookie(token, duplicated=False)


def presented_tokens(headers: Headers) -> list[str]:
    """Every different, well-formed session token the request carries, duplicates of the
    cookie included: a sign-in ends the sessions behind all of them."""
    values = cookie_values(headers, SESSION_COOKIE)
    return list(dict.fromkeys(value for value in values if _SESSION_TOKEN.fullmatch(value)))


def session_cookie(token: str) -> str:
    """The `Set-Cookie` value that stores a session token."""
    if _SESSION_TOKEN.fullmatch(token) is None:
        raise ValueError("not a session token")
    return f"{SESSION_COOKIE}={token}; {_ATTRIBUTES}"


def cleared_session_cookie() -> str:
    """The `Set-Cookie` value that removes the session cookie: the same attributes."""
    return f"{SESSION_COOKIE}=; Max-Age=0; {_ATTRIBUTES}"


def sets_session_cookie(set_cookie_values: list[str]) -> bool:
    """True if a response with these `Set-Cookie` values already decides the cookie."""
    return any(value.startswith(f"{SESSION_COOKIE}=") for value in set_cookie_values)


def read_theme(headers: Headers) -> str:
    """The chosen theme; `system` if there is none, an unknown one or more than one."""
    values = cookie_values(headers, THEME_COOKIE)
    return values[0] if len(values) == 1 and values[0] in THEMES else DEFAULT_THEME


def theme_cookie(theme: str) -> str:
    if theme not in THEMES:
        raise ValueError("not a theme")
    return f"{THEME_COOKIE}={theme}; Max-Age={THEME_MAX_AGE_SECONDS}; {_ATTRIBUTES}"
