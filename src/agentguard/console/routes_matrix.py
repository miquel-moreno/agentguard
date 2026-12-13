"""The route and role matrix of ADR-004 §7 as data: the console's executable allowlist
(Amendment 1, DR-06).

`GateMiddleware` answers from it before routing: a path that matches no implemented row is
the fixed 404, and a method that no implemented row of the path has is the fixed 405. The
tests compare it with the mounted routes in both directions. A task that adds a route sets
its row to implemented (`planned_in=None`) and adds the row's tests.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

LANGUAGES: Final = ("es", "en")


class Auth(StrEnum):
    """Who may call the route (ADR-004 §7, "The Auth column")."""

    NONE = "none"
    SESSION = "session"  # a live full session
    ANY_SESSION = "any session"  # full or password-change
    ANY = "any"  # with or without a session


class Csrf(StrEnum):
    """What a `POST` must carry. Every `POST` needs the exact `Origin`."""

    NOT_APPLICABLE = "-"  # GET
    ORIGIN = "origin"
    ORIGIN_AND_TOKEN = "origin and form token"  # noqa: S105 - a rule's name, not a secret
    ORIGIN_AND_SESSION_TOKEN = "origin; form token if signed in"  # noqa: S105 - as above
    CONFIRMATION = "origin, form token and confirmation token"


# Path parameters: the only forms that match.
_PARAMETERS: Final = {
    "lang": "|".join(LANGUAGES),
    "id": "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    "digest": "[0-9a-f]{16}",
    "name": "[A-Za-z0-9][A-Za-z0-9._-]{0,99}",
}
_PARAMETER: Final = re.compile(r"\{([a-z]+)\}")


def _compile(path: str) -> re.Pattern[str]:
    parts = _PARAMETER.split(path)  # literal, name, literal, name, …, literal
    pattern = "".join(
        f"(?:{_PARAMETERS[part]})" if index % 2 else re.escape(part)
        for index, part in enumerate(parts)
    )
    return re.compile(pattern)


@dataclass(frozen=True)
class Row:
    method: str
    path: str
    auth: Auth
    csrf: Csrf = Csrf.NOT_APPLICABLE
    planned_in: str | None = None  # the task that will implement it; None = implemented

    @property
    def implemented(self) -> bool:
        return self.planned_in is None

    @property
    def status(self) -> str:
        return "implemented" if self.planned_in is None else f"planned ({self.planned_in})"

    def matches(self, path: str) -> bool:
        return _PATTERNS[self.path].fullmatch(path) is not None


ROUTE_MATRIX: Final[tuple[Row, ...]] = (
    Row("GET", "/", Auth.NONE),
    Row("GET", "/{lang}/sign-in", Auth.NONE),
    Row("POST", "/{lang}/sign-in", Auth.NONE, Csrf.ORIGIN),
    Row("POST", "/{lang}/sign-out", Auth.ANY_SESSION, Csrf.ORIGIN_AND_TOKEN),
    Row("GET", "/{lang}/password", Auth.ANY_SESSION),
    Row("POST", "/{lang}/password", Auth.ANY_SESSION, Csrf.ORIGIN_AND_TOKEN),
    Row("POST", "/{lang}/session/extend", Auth.SESSION, Csrf.ORIGIN_AND_TOKEN),
    Row("POST", "/{lang}/theme", Auth.ANY, Csrf.ORIGIN_AND_SESSION_TOKEN),
    Row("GET", "/{lang}/", Auth.SESSION),  # the shell (TASK-042); its counts: TASK-045
    Row("GET", "/{lang}/approvals", Auth.SESSION, planned_in="TASK-043"),
    Row("GET", "/{lang}/approvals/{id}", Auth.SESSION, planned_in="TASK-043"),
    Row("GET", "/{lang}/approvals/{id}/approve", Auth.SESSION, planned_in="TASK-044"),
    Row("GET", "/{lang}/approvals/{id}/reject", Auth.SESSION, planned_in="TASK-044"),
    Row("POST", "/{lang}/approvals/{id}/approve", Auth.SESSION, Csrf.CONFIRMATION, "TASK-044"),
    Row("POST", "/{lang}/approvals/{id}/reject", Auth.SESSION, Csrf.CONFIRMATION, "TASK-044"),
    Row("GET", "/{lang}/requests", Auth.SESSION, planned_in="TASK-045"),
    Row("GET", "/{lang}/requests/{id}", Auth.SESSION, planned_in="TASK-045"),
    Row("GET", "/{lang}/audit", Auth.SESSION, planned_in="TASK-047"),
    Row("GET", "/{lang}/policy-lab", Auth.SESSION, planned_in="TASK-048"),
    Row("POST", "/{lang}/policy-lab", Auth.SESSION, Csrf.ORIGIN_AND_TOKEN, "TASK-048"),
    Row("GET", "/static/{digest}/{name}", Auth.NONE),
    Row("GET", "/healthz", Auth.NONE),
    Row("GET", "/readyz", Auth.NONE),
)
_PATTERNS: Final = {row.path: _compile(row.path) for row in ROUTE_MATRIX}


def implemented_rows(path: str) -> tuple[Row, ...]:
    """The implemented rows whose pattern is exactly `path` (none: the path is a 404)."""
    return tuple(row for row in ROUTE_MATRIX if row.implemented and row.matches(path))


def allowed_methods(rows: tuple[Row, ...]) -> tuple[str, ...]:
    """The methods the rows answer, HEAD with every GET (the 405's `Allow`)."""
    methods = {row.method for row in rows}
    if "GET" in methods:
        methods.add("HEAD")
    return tuple(sorted(methods))


# No path of the matrix needs an escape, a query or a dot segment, so a `next` that has any
# other character is refused as a whole: a scheme or host (`:`), a backslash, `%5C`, `%2F`,
# a control character. `//host` is refused because no pattern of the matrix matches it.
_NEXT: Final = re.compile(r"/[A-Za-z0-9/_.-]{0,199}")


def safe_next(value: str) -> str | None:
    """`value` if it is a local path that an implemented `GET` row matches, else None."""
    if _NEXT.fullmatch(value) is None:
        return None
    return value if any(row.method == "GET" for row in implemented_rows(value)) else None


def safe_next_after_sign_in(value: str) -> str | None:
    """As `safe_next`, and a page that needs a session: after a sign-in, the sign-in page,
    `/healthz` or a static file is no place to go."""
    if safe_next(value) is None:
        return None
    signed_in = (Auth.SESSION, Auth.ANY_SESSION)
    return value if any(row.auth in signed_in for row in implemented_rows(value)) else None


def auth_of(method: str, path: str) -> Auth:
    """The "Auth" of one row. The routes take their session check from here, so that the
    matrix is what is enforced and not a copy of it."""
    [auth] = [row.auth for row in ROUTE_MATRIX if (row.method, row.path) == (method, path)]
    return auth
