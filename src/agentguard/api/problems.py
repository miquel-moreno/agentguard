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

Framework errors are fixed problems too (TASK-018, external audit M02): an unrouted path
is 404 `NOT_FOUND`, a method the route does not serve is 405 `METHOD_NOT_ALLOWED` (the
`Allow` header kept), any other Starlette HTTPException is its status with a fixed text,
and FastAPI's RequestValidationError (whose default body echoes the input) is 422
`INVALID_REQUEST` without the error list. An exception nothing handles is answered by
`agentguard.api.correlation.CorrelationIdMiddleware` with `internal_error()`.
"""

import http
import json
from collections.abc import Mapping

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import Response
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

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


def internal_error() -> ProblemError:
    """The fixed 500 for an exception nothing handled. Echoes nothing."""
    return ProblemError(
        500,
        "Internal Server Error",
        "The request could not be completed.",
        extensions={"code": "INTERNAL_ERROR"},
    )


def invalid_request() -> ProblemError:
    """The fixed 422 for FastAPI's RequestValidationError: no input, no error list."""
    return ProblemError(
        422,
        "Unprocessable Content",
        "The request is not valid.",
        extensions={"code": "INVALID_REQUEST"},
    )


# Fixed (detail, code) of framework HTTP errors; other statuses use _OTHER_HTTP_ERROR.
_HTTP_ERRORS: Mapping[int, tuple[str, str]] = {
    404: ("No such resource.", "NOT_FOUND"),
    405: ("The method is not allowed for this resource.", "METHOD_NOT_ALLOWED"),
}
_OTHER_HTTP_ERROR = ("The request could not be processed.", "HTTP_ERROR")


def http_error(status: int, headers: Mapping[str, str] | None) -> ProblemError:
    """A framework HTTPException as a fixed problem; its `detail` is never used. Its
    headers are set by the framework (e.g. `Allow` on 405), never from input."""
    detail, code = _HTTP_ERRORS.get(status, _OTHER_HTTP_ERROR)
    try:
        title = http.HTTPStatus(status).phrase
    except ValueError:
        title = "Error"
    return ProblemError(
        status, title, detail, headers=dict(headers or {}), extensions={"code": code}
    )


async def _handle_problem(_request: Request, exc: Exception) -> Response:
    # Registered for ProblemError only; the check narrows the type for mypy.
    if not isinstance(exc, ProblemError):
        raise exc
    return problem_response(exc)


async def _handle_database_error(_request: Request, exc: Exception) -> Response:
    logger.error("database error: %s", type(exc).__name__)
    return problem_response(database_unavailable())


async def _handle_http_error(_request: Request, exc: Exception) -> Response:
    # Registered for Starlette's HTTPException only; the check narrows the type.
    if not isinstance(exc, StarletteHTTPException):
        raise exc
    return problem_response(http_error(exc.status_code, exc.headers))


async def _handle_validation_error(_request: Request, _exc: Exception) -> Response:
    return problem_response(invalid_request())


def install_problem_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ProblemError, _handle_problem)
    app.add_exception_handler(SQLAlchemyError, _handle_database_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
