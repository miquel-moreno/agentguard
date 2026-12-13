"""The reviewer console's application. Run with:

    python -m agentguard.serve console --host 0.0.0.0 --port 8002

Layers, outermost first: `RequestGuardMiddleware` (correlation id, catch-all, access line;
shared with the other services), `GateMiddleware` (Host, Origin, route matrix, headers),
the fixed error pages, the routes. The routes are exactly the implemented rows of
`routes_matrix.ROUTE_MATRIX`. There is no API documentation route and debug is never on.
"""

import asyncio
from typing import Final

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Scope

from agentguard.asgi import GuardedFastAPIBase, RequestGuardMiddleware
from agentguard.config import Settings
from agentguard.console.cookies import (
    THEMES,
    cleared_session_cookie,
    read_session_cookie,
    theme_cookie,
)
from agentguard.console.forms import read_post_form
from agentguard.console.gate import GateMiddleware
from agentguard.console.headers import PAGE_HEADERS, STATIC_HEADERS
from agentguard.console.language import choose_language
from agentguard.console.pages import Pages, sign_in_path
from agentguard.console.readiness import GatewayProbe, HttpGatewayProbe
from agentguard.console.routes_matrix import safe_next
from agentguard.console.session import SessionLookup, no_session
from agentguard.console.settings import ConsoleConfig, console_config
from agentguard.console.static_files import StaticFiles
from agentguard.console.store import ConsoleDatabase, console_store
from agentguard.correlation import get_logger

logger = get_logger(__name__)

THEME_FIELDS: Final = frozenset({"theme", "next"})
# If the error page itself cannot be rendered. No markup, both languages.
_PLAIN_INTERNAL_ERROR: Final = "Error interno. / Internal error.\n"
_NOT_READY: Final = {
    "type": "about:blank",
    "title": "Service Unavailable",
    "status": 503,
    "detail": "The gateway or the database is not reachable.",
}


class ConsoleApp(GuardedFastAPIBase):
    def __init__(
        self,
        config: ConsoleConfig,
        *,
        gateway_probe: GatewayProbe,
        database: ConsoleDatabase,
        session_lookup: SessionLookup,
    ) -> None:
        self.static_files = StaticFiles.load()
        self.pages = Pages(self.static_files)
        self.gateway_probe = gateway_probe
        self.database = database
        self.session_lookup = session_lookup
        super().__init__(
            title="Actarven console",
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
            redirect_slashes=False,
            routes=[
                Route("/", self.root, methods=["GET"]),
                Route("/{lang}/sign-in", self.sign_in, methods=["GET"]),
                Route("/{lang}/theme", self.set_theme, methods=["POST"]),
                Route("/static/{digest}/{name}", self.static_file, methods=["GET"]),
                Route("/healthz", self.healthz, methods=["GET"]),
                Route("/readyz", self.readyz, methods=["GET"]),
            ],
        )
        self.add_exception_handler(HTTPException, self._http_error)
        self.add_middleware(GateMiddleware, config=config, pages=self.pages)

    # --- layers ---------------------------------------------------------------------------

    def guard(self, app: ASGIApp) -> ASGIApp:
        return RequestGuardMiddleware(app, self._internal_error)

    def _internal_error(self, scope: Scope) -> Response:
        """The fixed 500. It leaves outside `GateMiddleware`, so it brings its headers."""
        response: Response
        try:
            response = self.pages.error(scope, 500)
        except Exception as exc:
            logger.error("error page failed: %s", type(exc).__name__)
            response = Response(
                _PLAIN_INTERNAL_ERROR, 500, dict(PAGE_HEADERS), "text/plain; charset=utf-8"
            )
        if read_session_cookie(Request(scope).headers).duplicated:
            response.headers.append("Set-Cookie", cleared_session_cookie())
        return response

    async def _http_error(self, request: Request, exc: Exception) -> Response:
        # Registered for HTTPException only; its detail is never shown.
        if not isinstance(exc, HTTPException):
            raise exc
        return self.pages.error(request.scope, exc.status_code)

    # --- routes ---------------------------------------------------------------------------

    async def root(self, request: Request) -> Response:
        """No session exists yet, so every visitor goes to the sign-in page."""
        language = choose_language(request.headers.getlist("accept-language"))
        return RedirectResponse(sign_in_path(language), status_code=302)

    async def sign_in(self, request: Request) -> Response:
        return self.pages.sign_in(request.scope, request.path_params["lang"])

    async def set_theme(self, request: Request) -> Response:
        """Stores the theme and goes back. `next` is followed only if it is a local path of
        the route matrix (`safe_next`); otherwise the sign-in page."""
        form = await read_post_form(request, THEME_FIELDS, self.session_lookup(request))
        if form["theme"] not in THEMES:
            raise HTTPException(400)
        target = safe_next(form["next"]) or sign_in_path(request.path_params["lang"])
        response = RedirectResponse(target, status_code=303)
        response.headers["Set-Cookie"] = theme_cookie(form["theme"])
        return response

    async def static_file(self, request: Request) -> Response:
        asset = self.static_files.get(request.path_params["digest"], request.path_params["name"])
        if asset is None:
            raise HTTPException(404)
        return Response(asset.content, 200, dict(STATIC_HEADERS), asset.media_type)

    async def healthz(self, _request: Request) -> Response:
        """Liveness: the process serves. No I/O."""
        return JSONResponse({"status": "ok"})

    async def readyz(self, _request: Request) -> Response:
        """The gateway and the console's database login both answer (2 s each, at once). The
        answer does not say which one failed; the log does."""
        if all(await asyncio.gather(self.gateway_probe.reachable(), self.database.reachable())):
            return JSONResponse({"status": "ready"})
        return JSONResponse(_NOT_READY, 503, media_type="application/problem+json")


def create_app(
    settings: Settings | None = None,
    *,
    gateway_probe: GatewayProbe | None = None,
    database: ConsoleDatabase | None = None,
    session_lookup: SessionLookup = no_session,
) -> ConsoleApp:
    """The console. Refuses a bad configuration with ConfigurationError (exit 2)."""
    resolved = settings if settings is not None else Settings()
    config = console_config(resolved)
    probe = gateway_probe if gateway_probe is not None else HttpGatewayProbe(config.gateway_url)
    return ConsoleApp(
        config,
        gateway_probe=probe,
        database=database if database is not None else console_store(resolved),
        session_lookup=session_lookup,
    )
