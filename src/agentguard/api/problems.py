"""RFC 9457 problem+json errors raised from routes and dependencies."""

import json

from fastapi import FastAPI, Request
from fastapi.responses import Response

PROBLEM_JSON = "application/problem+json"


class ProblemError(Exception):
    """Rendered as an application/problem+json response by the installed handler."""

    def __init__(
        self, status: int, title: str, detail: str, headers: dict[str, str] | None = None
    ) -> None:
        super().__init__(title)
        self.status = status
        self.title = title
        self.detail = detail
        self.headers = dict(headers) if headers else {}

    def body(self) -> bytes:
        document = {
            "type": "about:blank",
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
        }
        return json.dumps(document, separators=(",", ":")).encode("utf-8")


def problem_response(error: ProblemError) -> Response:
    return Response(
        content=error.body(),
        status_code=error.status,
        media_type=PROBLEM_JSON,
        headers=error.headers,
    )


async def _handle_problem(_request: Request, exc: Exception) -> Response:
    # Registered for ProblemError only; the check narrows the type for mypy.
    if not isinstance(exc, ProblemError):
        raise exc
    return problem_response(exc)


def install_problem_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ProblemError, _handle_problem)
