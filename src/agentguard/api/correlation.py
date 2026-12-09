"""The outermost ASGI layer of both apps: correlation id, catch-all, access line.

Correlation (TASK-010). For each request it starts the correlation scope
(`agentguard.correlation`) with the inbound `X-Correlation-Id` if that is exactly one
hyphenated UUID, else a fresh UUID4, and on `http.response.start` sets the response
header to the scope's current value:

- action routes rebind it to the action request's stored correlation id, approval
  decisions to the decided request's, so the header names the audit chain;
- everything else (errors included) answers with the inbound or generated id.

An invalid inbound value is never echoed: it is replaced by a generated id (routes that
require a valid header still answer 400).

Catch-all (TASK-018, external audit M02). An exception that escapes the app is logged
as one fixed line (its type name; the correlation id is in the prefix) and answered
with the fixed 500 problem `INTERNAL_ERROR`, or, if the response had already started,
the response is ended without more body. It is never re-raised, so neither Starlette
nor Uvicorn ever sees it or prints a traceback. `GuardedFastAPI` makes this the
outermost layer and drops Starlette's ServerErrorMiddleware (its plain-text or debug
500 page would otherwise come first). `asyncio.CancelledError` and other
BaseExceptions that are not Exceptions still propagate: they are cancellation, not
errors, and carry no request data.

Access line (TASK-018). Uvicorn's access log is off (`agentguard.serve`); this layer
writes one INFO record per request on `agentguard.access`:

    [correlation_id=<uuid>] access method=<M> route=<template> status=<n> duration_ms=<n>

with the same values as record attributes `http_method`, `route`, `status_code`,
`duration_ms` and `correlation_id`. The route is the matched route's template (e.g.
`/v1/actions/{action_id}`) or `-`; the method is a standard method name or `OTHER`;
the status is 0 when no response could be sent. Never the raw path, query string,
headers, client address or body.

Used by the gateway and the executor; the executor puts the id in its logs only and
still decides from the grant alone.
"""

import contextlib
import time
import uuid
from typing import Final

from fastapi import FastAPI
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.errors import ServerErrorMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentguard import correlation
from agentguard.api.problems import internal_error, problem_response
from agentguard.correlation import get_logger
from agentguard.logging_config import ACCESS_LOGGER

logger = get_logger(__name__)
access_logger = get_logger(ACCESS_LOGGER)

KNOWN_METHODS: Final = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}
)
NO_ROUTE: Final = "-"
OTHER_METHOD: Final = "OTHER"


def route_template(scope: Scope) -> str:
    """The matched route's path template, set in the scope by the router, else `-`."""
    path = getattr(scope.get("route"), "path", None)
    return path if isinstance(path, str) and path else NO_ROUTE


def method_name(scope: Scope) -> str:
    method = scope.get("method")
    return method if method in KNOWN_METHODS else OTHER_METHOD


class CorrelationIdMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        inbound = correlation.parse_header(
            Headers(scope=scope).getlist(correlation.CORRELATION_ID_HEADER)
        )
        cell, token = correlation.start(inbound if inbound is not None else uuid.uuid4())
        began = time.perf_counter()
        status = 0  # 0 until a response starts

        async def send_with_header(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
                headers = MutableHeaders(scope=message)
                headers[correlation.CORRELATION_ID_HEADER] = str(cell.value)
            await send(message)

        try:
            try:
                await self.app(scope, receive, send_with_header)
            except Exception as exc:
                logger.error("unhandled exception: %s", type(exc).__name__)
                started = status != 0
                # The client may be gone; there is nothing left to tell anyone then.
                with contextlib.suppress(Exception):
                    if started:
                        await send({"type": "http.response.body", "body": b"", "more_body": False})
                    else:
                        response = problem_response(internal_error())
                        await response(scope, receive, send_with_header)
        finally:
            elapsed_ms = round((time.perf_counter() - began) * 1000)
            method, route = method_name(scope), route_template(scope)
            access_logger.info(
                "access method=%s route=%s status=%d duration_ms=%d",
                method,
                route,
                status,
                elapsed_ms,
                extra={
                    "http_method": method,
                    "route": route,
                    "status_code": status,
                    "duration_ms": elapsed_ms,
                },
            )
            correlation.reset(token)


class GuardedFastAPI(FastAPI):
    """FastAPI whose outermost layer is `CorrelationIdMiddleware`, in place of
    Starlette's ServerErrorMiddleware (which would answer an exception with a plain-text
    or, in debug, a traceback page, then re-raise it to the server)."""

    def build_middleware_stack(self) -> ASGIApp:
        stack = super().build_middleware_stack()
        if not isinstance(stack, ServerErrorMiddleware):  # the pinned framework's layout
            raise TypeError("unexpected outermost middleware")
        return CorrelationIdMiddleware(stack.app)
