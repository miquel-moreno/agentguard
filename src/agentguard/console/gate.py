"""The checks every console request passes before routing (ADR-004 §6, §7, §9;
Amendment 1, DR-01, DR-06), and the headers every response leaves with.

In order, each refusal being a fixed page:
1. `Host`: exactly one, equal to the configured host and port, else 400 (DNS rebinding).
   Forwarded headers are never read, here or anywhere else in the console;
2. `Origin` of every `POST`: exactly one, equal to the configured origin, port included,
   else 403. A missing one and `null` are refused;
3. the route matrix: a path with no implemented row is 404; a method that its rows do not
   have is 405 with `Allow`. `OPTIONS` has no row, so there is no CORS preflight answer.

On the way out: the security headers, no body for `HEAD`, and, if the request carried two or
more `ag_console` cookies, the header that clears it (not on an immutable static file, which
caches may keep, and not if the response already sets or clears that cookie: a sign-in with
two planted cookies must keep its own).
"""

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentguard.console.cookies import (
    cleared_session_cookie,
    read_session_cookie,
    sets_session_cookie,
)
from agentguard.console.headers import is_static, secure
from agentguard.console.pages import Pages
from agentguard.console.routes_matrix import allowed_methods, implemented_rows
from agentguard.console.settings import ConsoleConfig


class GateMiddleware:
    def __init__(self, app: ASGIApp, config: ConsoleConfig, pages: Pages) -> None:
        self.app = app
        self.config = config
        self.pages = pages

    def _refusal(self, scope: Scope, headers: Headers) -> Response | None:
        if headers.getlist("host") != [self.config.host]:
            return self.pages.error(scope, 400)
        if scope["method"] == "POST" and headers.getlist("origin") != [self.config.origin]:
            return self.pages.error(scope, 403)
        rows = implemented_rows(scope["path"])
        if not rows:
            return self.pages.error(scope, 404)
        scope["route"] = rows[0]  # the access line's template, also for a 405
        methods = allowed_methods(rows)
        if scope["method"] not in methods:
            return self.pages.error(scope, 405, {"Allow": ", ".join(methods)})
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        duplicated = read_session_cookie(headers).duplicated
        head = scope["method"] == "HEAD"

        async def guarded_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                response_headers = MutableHeaders(scope=message)
                secure(response_headers)
                if (
                    duplicated
                    and not is_static(response_headers)
                    and not sets_session_cookie(response_headers.getlist("set-cookie"))
                ):
                    response_headers.append("Set-Cookie", cleared_session_cookie())
            elif message["type"] == "http.response.body" and head:
                message = {**message, "body": b""}
            await send(message)

        refusal = self._refusal(scope, headers)
        await (self.app if refusal is None else refusal)(scope, receive, guarded_send)
