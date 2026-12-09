"""RFC 9457 problem+json errors raised from routes and dependencies.

Problem bodies never contain request input: titles and details are fixed strings, and
extension members (`code`, `errors`) carry machine codes and field locations only.

Any SQLAlchemyError that escapes a route or dependency becomes a fixed 503
`DATABASE_UNAVAILABLE`. The failing transaction is rolled back, but an earlier one of
the same call may have committed (T1 before R fails, F15), and a commit may succeed
with its answer lost. So the detail never claims that nothing was recorded (TASK-017,
external audit finding M05): it says the outcome could not be completed or confirmed
and tells the client to replay the same Idempotency-Key, never to create a new request.
Only the exception type is logged, never its message, which can quote SQL or values.
"""

import json
from collections.abc import Mapping

from fastapi import FastAPI, Request
from fastapi.responses import Response
from sqlalchemy.exc import SQLAlchemyError

from agentguard.correlation import get_logger
from agentguard.domain.canonical import JsonValue

logger = get_logger(__name__)

PROBLEM_JSON = "application/problem+json"
_STANDARD_MEMBERS = frozenset({"type", "title", "status", "detail", "instance"})

# Fixed text (M05): makes no claim about what was or was not written.
DATABASE_UNAVAILABLE_DETAIL = (
    "The request could not be completed or confirmed. Retry with the same "
    "Idempotency-Key to read its outcome; do not create a new request."
)


class ProblemError(Exception):
    """Rendered as an application/problem+json response by the installed handler."""

    def __init__(
        self,
        status: int,
        title: str,
        detail: str,
        headers: dict[str, str] | None = None,
        extensions: Mapping[str, JsonValue] | None = None,
    ) -> None:
        super().__init__(title)
        self.status = status
        self.title = title
        self.detail = detail
        self.headers = dict(headers) if headers else {}
        self.extensions = dict(extensions) if extensions else {}
        if _STANDARD_MEMBERS & self.extensions.keys():
            raise ValueError("extensions may not override standard problem members")

    def body(self) -> bytes:
        document: dict[str, JsonValue] = {
            "type": "about:blank",
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
        }
        document.update(self.extensions)
        return json.dumps(document, separators=(",", ":")).encode("utf-8")


def problem_response(error: ProblemError) -> Response:
    return Response(
        content=error.body(),
        status_code=error.status,
        media_type=PROBLEM_JSON,
        headers=error.headers,
    )


def database_unavailable() -> ProblemError:
    return ProblemError(
        503,
        "Service Unavailable",
        DATABASE_UNAVAILABLE_DETAIL,
        extensions={"code": "DATABASE_UNAVAILABLE"},
    )


async def _handle_problem(_request: Request, exc: Exception) -> Response:
    # Registered for ProblemError only; the check narrows the type for mypy.
    if not isinstance(exc, ProblemError):
        raise exc
    return problem_response(exc)


async def _handle_database_error(_request: Request, exc: Exception) -> Response:
    logger.error("database error: %s", type(exc).__name__)
    return problem_response(database_unavailable())


def install_problem_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ProblemError, _handle_problem)
    app.add_exception_handler(SQLAlchemyError, _handle_database_error)
