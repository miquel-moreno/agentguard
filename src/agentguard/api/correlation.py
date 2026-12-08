"""ASGI middleware: every HTTP response carries `X-Correlation-Id` (TASK-010).

For each request it starts the correlation scope (`agentguard.correlation`) with the
inbound `X-Correlation-Id` if that is exactly one hyphenated UUID, else a fresh UUID4,
and on `http.response.start` sets the response header to the scope's current value:

- action routes rebind it to the action request's stored correlation id, approval
  decisions to the decided request's, so the header names the audit chain;
- everything else (errors included) answers with the inbound or generated id.

An invalid inbound value is never echoed: it is replaced by a generated id (routes that
require a valid header still answer 400). An exception that escapes the app before a
response started is answered here with a fixed 500 problem+json carrying the header,
then re-raised so the server still logs it.

Used by the gateway and the executor; the executor puts the id in its logs only and
still decides from the grant alone.
"""

import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentguard import correlation
from agentguard.api.problems import ProblemError, problem_response


def _internal_error() -> ProblemError:
    return ProblemError(
        500, "Internal Server Error", "The request could not be completed.", extensions={}
    )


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
        started = False

        async def send_with_header(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                headers[correlation.CORRELATION_ID_HEADER] = str(cell.value)
            await send(message)

        try:
            await self.app(scope, receive, send_with_header)
        except Exception:
            if not started:
                await problem_response(_internal_error())(scope, receive, send_with_header)
            raise
        finally:
            correlation.reset(token)
