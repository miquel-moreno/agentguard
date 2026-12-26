"""The reviewer console's application. Run with:

    python -m agentguard.serve console --host 0.0.0.0 --port 8002

Layers, outermost first: `RequestGuardMiddleware` (correlation id, catch-all, access line;
shared with the other services), `GateMiddleware` (Host, Origin, route matrix, headers),
the fixed error pages, the routes. The routes are exactly the implemented rows of
`routes_matrix.ROUTE_MATRIX`. There is no API documentation route and debug is never on.

**Decisions** (ADR-004 §5, §8; TASK-044). The confirmation page reads the approval and binds
its form to what it shows (`confirmation`); the `POST` checks that form in the order of §5,
sends one decision to the gateway and never repeats it, and the page after it reads the
stored state again. The console decides nothing: the gateway's T2 does.

**Sessions** (ADR-004 §6, TASK-042). A route whose matrix row needs a session is mounted
through `_route`, which admits the session first (`_admit`) and only then calls the route.
In a `POST` the form token is checked before anything else is done with the request.

- no usable session: 303 to the sign-in page; a session cookie is cleared, and if it held
  a token the page says that the session ended (`?ended=1`, never why);
- a temporary password's session on a page for full sessions: 303 to the password page;
- the idle expiry moves (at most once a minute) on the `GET`s and `POST`s that the admitted
  person makes. Not on `HEAD`, which no person sends; not on a sign-out, which ends the
  session; and not on static files, health or the theme, which never read the session.
"""

import asyncio
import re
import uuid
from collections.abc import Awaitable, Callable, Set
from datetime import datetime
from typing import Final

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Scope

from agentguard.asgi import GuardedFastAPIBase, RequestGuardMiddleware
from agentguard.config import Settings
from agentguard.console.confirmation import (
    DECISION_FIELDS,
    Confirmation,
    Verb,
    confirmation_token,
    confirmed,
    issued_at_text,
)
from agentguard.console.cookies import (
    SESSION_COOKIE,
    THEMES,
    cleared_session_cookie,
    cookie_values,
    presented_tokens,
    read_session_cookie,
    session_cookie,
    theme_cookie,
)
from agentguard.console.credentials import Attempt, ChangeRefusal, Credentials, NewSession
from agentguard.console.formatting import Clock
from agentguard.console.forms import read_post_form
from agentguard.console.gate import GateMiddleware
from agentguard.console.gateway import (
    SESSION_ENDED,
    Decision,
    Gateway,
    GatewayUnavailableError,
    HttpGateway,
    Refused,
)
from agentguard.console.headers import PAGE_HEADERS, STATIC_HEADERS
from agentguard.console.language import choose_language
from agentguard.console.pages import (
    AFTER,
    ConfirmForm,
    Notice,
    Pages,
    Undecided,
    approval_path,
    decision_path,
    home_path,
    password_path,
    sign_in_path,
)
from agentguard.console.passwords import Passwords, new_password_gate
from agentguard.console.readiness import GatewayProbe, HttpGatewayProbe
from agentguard.console.review import decidable
from agentguard.console.routes_matrix import Auth, auth_of, safe_next, safe_next_after_sign_in
from agentguard.console.session import SessionView, csrf_token, token_hash
from agentguard.console.settings import ConsoleConfig, console_config
from agentguard.console.static_files import StaticFiles
from agentguard.console.store import (
    ConsoleDatabase,
    Lifetime,
    StoreUnavailableError,
    console_store,
)
from agentguard.console.work_gate import Busy
from agentguard.correlation import current_correlation, get_logger
from agentguard.domain.accounts import SessionKind
from agentguard.domain.sessions import ANY_KIND, FULL_ONLY, SessionRefusal, session_refusal

logger = get_logger(__name__)

THEME_FIELDS: Final = frozenset({"theme", "next"})
SIGN_IN_FIELDS: Final = frozenset({"login", "password", "next"})
PASSWORD_FIELDS: Final = frozenset({"current", "new", "confirm"})
EXTEND_FIELDS: Final = frozenset({"next"})
NO_FIELDS: Final[frozenset[str]] = frozenset()
ENDED_QUERY: Final = "ended=1"
NOTHING_SENT: Final = Undecided.NOTHING_SENT
_CURSOR: Final = re.compile(r"[A-Za-z0-9_-]{1,200}")
# If the error page itself cannot be rendered. No markup, both languages.
_PLAIN_INTERNAL_ERROR: Final = "Error interno. / Internal error.\n"
_NOT_READY: Final = {
    "type": "about:blank",
    "title": "Service Unavailable",
    "status": 503,
    "detail": "The gateway or the database is not reachable.",
}

type _SessionRoute = Callable[[Request, SessionView], Awaitable[Response]]


def _see_other(target: str, set_cookie: str | None = None) -> Response:
    response = RedirectResponse(target, status_code=303)
    if set_cookie is not None:
        response.headers["Set-Cookie"] = set_cookie
    return response


def _cursor(query: list[tuple[str, str]]) -> str | None:
    """The review screen's query is empty or one cursor; anything else is a 400."""
    if not query:
        return None
    [(name, value), *more] = query
    if more or name != AFTER or _CURSOR.fullmatch(value) is None:
        raise HTTPException(400)
    return value


def _correlation_id() -> uuid.UUID:
    """The request's id; `RequestGuardMiddleware` always started one."""
    return current_correlation() or uuid.uuid4()


class ConsoleApp(GuardedFastAPIBase):
    def __init__(
        self,
        config: ConsoleConfig,
        *,
        gateway_probe: GatewayProbe,
        gateway: Gateway,
        database: ConsoleDatabase,
        passwords: Passwords,
    ) -> None:
        self.static_files = StaticFiles.load()
        self.pages = Pages(self.static_files, config.timezone)
        self.gateway_probe = gateway_probe
        self.gateway = gateway
        self.database = database
        self.idle_seconds = config.session_idle_seconds
        self.credentials = Credentials(
            database,
            passwords,
            new_password_gate(),
            config.token,
            Lifetime(config.session_idle_seconds, config.session_absolute_seconds),
        )
        super().__init__(
            title="Actarven console",
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
            redirect_slashes=False,
            routes=[
                Route("/", self.root, methods=["GET"]),
                Route("/{lang}/sign-in", self.sign_in_page, methods=["GET"]),
                Route("/{lang}/sign-in", self.sign_in, methods=["POST"]),
                Route("/{lang}/sign-out", self.sign_out, methods=["POST"]),
                self._route("GET", "/{lang}/password", self.password_page),
                self._route("POST", "/{lang}/password", self.change_password),
                self._route("POST", "/{lang}/session/extend", self.extend_session),
                Route("/{lang}/theme", self.set_theme, methods=["POST"]),
                self._route("GET", "/{lang}/", self.home),
                self._route("GET", "/{lang}/approvals", self.inbox),
                self._route("GET", "/{lang}/approvals/{id}", self.decision_page),
                self._route(
                    "GET", "/{lang}/approvals/{id}/approve", self._confirmation_page(Verb.APPROVE)
                ),
                self._route(
                    "GET", "/{lang}/approvals/{id}/reject", self._confirmation_page(Verb.REJECT)
                ),
                self._route("POST", "/{lang}/approvals/{id}/approve", self._decision(Verb.APPROVE)),
                self._route("POST", "/{lang}/approvals/{id}/reject", self._decision(Verb.REJECT)),
                Route("/static/{digest}/{name}", self.static_file, methods=["GET"]),
                Route("/healthz", self.healthz, methods=["GET"]),
                Route("/readyz", self.readyz, methods=["GET"]),
            ],
        )
        self.add_exception_handler(HTTPException, self._http_error)
        self.add_exception_handler(StoreUnavailableError, self._unavailable)
        self.add_exception_handler(GatewayUnavailableError, self._unavailable)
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

    async def _unavailable(self, request: Request, _exc: Exception) -> Response:
        """The database or the gateway did not answer. The module that called it logged it."""
        return self.pages.error(request.scope, 503)

    # --- sessions -------------------------------------------------------------------------

    def _route(self, method: str, path: str, route: _SessionRoute) -> Route:
        """A route that needs a session, of the kind its row of the matrix says."""
        kinds = {Auth.SESSION: FULL_ONLY, Auth.ANY_SESSION: ANY_KIND}[auth_of(method, path)]

        async def endpoint(request: Request) -> Response:
            admitted = await self._admit(request, kinds)
            if admitted is None:
                return self._to_sign_in(request)
            session, refusal = admitted
            if refusal is SessionRefusal.KIND:
                return _see_other(password_path(request.path_params["lang"]))
            if refusal is not None:
                logger.info("session refused: %s", refusal.value)
                return self._to_sign_in(request)
            return await route(request, session)

        return Route(path, endpoint, methods=[method])

    async def _admit(
        self, request: Request, kinds: Set[SessionKind]
    ) -> tuple[SessionView, SessionRefusal | None] | None:
        """The request's session and what is wrong with it; None if there is none."""
        token = read_session_cookie(request.headers).token
        if token is None:
            return None
        stored = await self.database.session(token_hash(token))
        if stored is None:
            return None
        view = SessionView(
            token=token,
            session_id=stored.session_id,
            account_id=stored.account_id,
            login_name=stored.login_name,
            generation=stored.snapshot.generation,
            kind=stored.snapshot.kind,
            ends_at=stored.snapshot.idle_expires_at,
            now=stored.snapshot.now,
        )
        return view, session_refusal(stored.snapshot, kinds)

    def _to_sign_in(self, request: Request) -> Response:
        """For a request without a usable session. `ended=1` only if it had a token, so that
        a first visit is not told that something ended."""
        target = sign_in_path(request.path_params["lang"])
        if read_session_cookie(request.headers).token is not None:
            return _see_other(f"{target}?{ENDED_QUERY}", cleared_session_cookie())
        stale = bool(cookie_values(request.headers, SESSION_COOKIE))
        return _see_other(target, cleared_session_cookie() if stale else None)

    def _ended_by_gateway(self, request: Request) -> Response:
        logger.info("session refused by the gateway")
        return self._to_sign_in(request)

    async def _form(
        self, request: Request, session: SessionView, fields: frozenset[str]
    ) -> dict[str, str]:
        return await read_post_form(request, fields, session.csrf_token)

    async def _still_here(self, session: SessionView) -> datetime:
        """The person did something: move the idle expiry. Returns when the session ends."""
        moved = await self.database.extend(session.session_id, self.idle_seconds)
        return session.ends_at if moved is None else moved

    # --- routes ---------------------------------------------------------------------------

    async def root(self, request: Request) -> Response:
        """The home page with a session cookie (which checks it), else the sign-in page."""
        language = choose_language(request.headers.getlist("accept-language"))
        has_token = read_session_cookie(request.headers).token is not None
        target = home_path(language) if has_token else sign_in_path(language)
        return RedirectResponse(target, status_code=302)

    async def sign_in_page(self, request: Request) -> Response:
        ended = request.scope["query_string"] == ENDED_QUERY.encode("ascii")
        notice = Notice.ENDED if ended else None
        return self.pages.sign_in(request.scope, request.path_params["lang"], notice)

    async def sign_in(self, request: Request) -> Response:
        """No form token: there is no session to bind it to. The exact `Origin` is the
        defence (ADR-004 §7), and a token that came with the request is never adopted."""
        language = request.path_params["lang"]
        form = await read_post_form(request, SIGN_IN_FIELDS, None)
        result = await self.credentials.sign_in(
            login=form["login"],
            password=form["password"],
            # The peer of the connection. Uvicorn reads no forwarded header (`serve`).
            peer_address="unknown" if request.client is None else request.client.host,
            presented_tokens=presented_tokens(request.headers),
            correlation_id=_correlation_id(),
        )
        if isinstance(result, Busy):
            raise HTTPException(503)
        if result is Attempt.FAILED:
            return self.pages.sign_in(request.scope, language, Notice.FAILED, 403)
        if result is Attempt.WAIT:
            return self.pages.sign_in(request.scope, language, Notice.WAIT, 429)
        if result.kind is SessionKind.PASSWORD_CHANGE:
            target = password_path(language)
        else:
            target = safe_next_after_sign_in(form["next"]) or home_path(language)
        return _see_other(target, session_cookie(result.token))

    async def sign_out(self, request: Request) -> Response:
        """Mounted without `_route`: a person whose session is over wanted to leave anyway,
        so there is nothing to tell them. Then the form is not read: it changes nothing."""
        admitted = await self._admit(request, ANY_KIND)
        if admitted is not None and admitted[1] is None:
            session = admitted[0]
            await self._form(request, session, NO_FIELDS)
            await self.database.sign_out(session.session_id, _correlation_id())
        return _see_other(sign_in_path(request.path_params["lang"]), cleared_session_cookie())

    async def password_page(self, request: Request, session: SessionView) -> Response:
        if request.method == "GET":
            await self._still_here(session)
        return self.pages.password(request.scope, request.path_params["lang"], session.kind)

    async def change_password(self, request: Request, session: SessionView) -> Response:
        language = request.path_params["lang"]
        form = await self._form(request, session, PASSWORD_FIELDS)
        await self._still_here(session)
        result = await self.credentials.change_password(
            session,
            current=form["current"],
            new=form["new"],
            confirmation=form["confirm"],
            correlation_id=_correlation_id(),
        )
        if isinstance(result, NewSession):
            return _see_other(home_path(language), session_cookie(result.token))
        if isinstance(result, Busy):
            raise HTTPException(503)
        if result is ChangeRefusal.SESSION_ENDED:
            return self._to_sign_in(request)
        status = 429 if result is ChangeRefusal.WAIT else 422
        return self.pages.password(request.scope, language, session.kind, result, status)

    async def extend_session(self, request: Request, session: SessionView) -> Response:
        """ "Stay signed in". The page it returns to shows the session's end."""
        form = await self._form(request, session, EXTEND_FIELDS)
        await self._still_here(session)
        language = request.path_params["lang"]
        return _see_other(safe_next_after_sign_in(form["next"]) or home_path(language))

    async def home(self, request: Request, session: SessionView) -> Response:
        """Who is signed in is what the gateway says. It also judges what the console cannot
        read: whether the reviewer is still active."""
        ends_at = session.ends_at
        if request.method == "GET":
            ends_at = await self._still_here(session)
        who = await self.gateway.session(session.token)
        if who is SESSION_ENDED:
            return self._ended_by_gateway(request)
        overview = await self.gateway.overview(session.token)
        if overview is SESSION_ENDED:
            return self._ended_by_gateway(request)
        language = request.path_params["lang"]
        notice = self.pages.session_notice(language, ends_at, session.now, self.idle_seconds)
        return self.pages.home(request.scope, language, who, ends_at, overview, notice)

    async def inbox(self, request: Request, session: SessionView) -> Response:
        """The queue, with its first request beside it."""
        return await self._review_screen(request, session, None)

    async def decision_page(self, request: Request, session: SessionView) -> Response:
        """The queue, with this request beside it."""
        # `GateMiddleware` let only the canonical form of a UUID through.
        return await self._review_screen(request, session, uuid.UUID(request.path_params["id"]))

    async def _review_screen(
        self,
        request: Request,
        session: SessionView,
        chosen: uuid.UUID | None,
        attempted: Verb | None = None,
    ) -> Response:
        """The queue as the gateway orders it, and one approval as it is stored now. It shows
        and does not decide. The cursor is the gateway's: the console only refuses what cannot
        be one. `attempted`: the verb of a decision the gateway did not record (a 409 page)."""
        after = _cursor(request.query_params.multi_items())
        ends_at = session.ends_at
        if request.method == "GET":
            ends_at = await self._still_here(session)
        who = await self.gateway.session(session.token)
        if who is SESSION_ENDED:
            return self._ended_by_gateway(request)
        queue = await self.gateway.queue(session.token, after)
        if queue is SESSION_ENDED:
            return self._ended_by_gateway(request)
        if isinstance(queue, Refused):
            raise HTTPException(400)
        shown = chosen
        if shown is None and queue.items:
            shown = queue.items[0].approval_id
        approval = None
        if shown is not None:
            answer = await self.gateway.approval(session.token, shown)
            if answer is SESSION_ENDED:
                return self._ended_by_gateway(request)
            if isinstance(answer, Refused):
                # The first of the list went away between the two reads: nobody asked for it
                # by its id, so this is not a 404. The page is right again when it is reloaded.
                raise HTTPException(503 if chosen is None else 404)
            approval = answer
        language = request.path_params["lang"]
        return self.pages.inbox(
            request.scope,
            language,
            who,
            queue,
            after,
            approval,
            chosen=chosen is not None,
            notice=self.pages.session_notice(language, ends_at, session.now, self.idle_seconds),
            attempted=attempted,
        )

    # --- deciding (TASK-044) --------------------------------------------------------------

    def _confirmation_page(self, verb: Verb) -> _SessionRoute:
        async def route(request: Request, session: SessionView) -> Response:
            return await self._confirm(request, session, verb)

        return route

    def _decision(self, verb: Verb) -> _SessionRoute:
        async def route(request: Request, session: SessionView) -> Response:
            return await self._decide(request, session, verb)

        return route

    async def _confirm(self, request: Request, session: SessionView, verb: Verb) -> Response:
        """The confirmation page. It decides nothing: it reads the approval and, only if it
        still waits and is in time, gives a form bound to what it shows (ADR-004 §5)."""
        if request.scope["query_string"]:
            raise HTTPException(400)
        language = request.path_params["lang"]
        approval_id = uuid.UUID(request.path_params["id"])
        ends_at = session.ends_at
        if request.method == "GET":
            ends_at = await self._still_here(session)
        who = await self.gateway.session(session.token)
        if who is SESSION_ENDED:
            return self._ended_by_gateway(request)
        approval = await self.gateway.approval(session.token, approval_id)
        if approval is SESSION_ENDED:
            return self._ended_by_gateway(request)
        if isinstance(approval, Refused):
            raise HTTPException(404)
        if not decidable(approval, Clock(self.pages.timezone, approval.observed_at)):
            return _see_other(approval_path(language, approval_id))
        confirmation = Confirmation(
            account_id=session.account_id,
            approval_id=approval_id,
            request_id=approval.request_id,
            args_fingerprint=approval.args_fingerprint,
            action=verb,
            issued_at=issued_at_text(session.now),
        )
        form = ConfirmForm(
            action_path=decision_path(language, approval_id, verb),
            token=confirmation_token(session.token, confirmation),
            issued_at=confirmation.issued_at,
            request_id=str(confirmation.request_id),
            args_fingerprint=confirmation.args_fingerprint,
            verb=verb.value,
        )
        notice = self.pages.session_notice(language, ends_at, session.now, self.idle_seconds)
        return self.pages.confirm(request.scope, language, who, approval, verb, form, notice)

    async def _decide(self, request: Request, session: SessionView, verb: Verb) -> Response:
        """The checks of ADR-004 §5 in order, then one `POST` to the gateway, never repeated.
        Any check that fails is the same 400 page, and nothing is sent. What happened is read
        back from the gateway: never taken from this answer."""
        language = request.path_params["lang"]
        approval_id = uuid.UUID(request.path_params["id"])
        if request.scope["query_string"]:
            return self.pages.undecided(request.scope, language, approval_id, NOTHING_SENT)
        try:
            form = await self._form(request, session, DECISION_FIELDS)
        except HTTPException:
            return self.pages.undecided(request.scope, language, approval_id, NOTHING_SENT)
        confirmation = confirmed(
            form,
            session_token=session.token,
            account_id=session.account_id,
            approval_id=approval_id,
            verb=verb,
            now=session.now,
        )
        if confirmation is None:
            return self.pages.undecided(request.scope, language, approval_id, NOTHING_SENT)
        await self._still_here(session)
        answer = await self.gateway.decide(
            session.token,
            approval_id,
            verb,
            confirmation.request_id,
            confirmation.args_fingerprint,
        )
        if answer is SESSION_ENDED:
            return self._ended_by_gateway(request)
        if answer is Refused.NOT_FOUND:
            raise HTTPException(404)
        if answer is Decision.SENT:
            return _see_other(approval_path(language, approval_id))
        if answer is Decision.REVIEW_MISMATCH:
            return self.pages.undecided(request.scope, language, approval_id, Undecided.MISMATCH)
        if answer is Decision.NOT_PENDING:
            return await self._review_screen(request, session, approval_id, attempted=verb)
        return self.pages.undecided(request.scope, language, approval_id, Undecided.UNCONFIRMED)

    async def set_theme(self, request: Request) -> Response:
        """Stores the theme and goes back. `next` is followed only if it is a local path of
        the route matrix (`safe_next`); otherwise the first page.

        With a session cookie the form token is required. It comes from the cookie alone, so
        this route never reads the session and never extends it."""
        token = read_session_cookie(request.headers).token
        form = await read_post_form(
            request,
            THEME_FIELDS,
            None if token is None else csrf_token(token),
            ignore_token=token is None,
        )
        if form["theme"] not in THEMES:
            raise HTTPException(400)
        language = request.path_params["lang"]
        first_page = sign_in_path(language) if token is None else home_path(language)
        return _see_other(safe_next(form["next"]) or first_page, theme_cookie(form["theme"]))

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
    gateway: Gateway | None = None,
    database: ConsoleDatabase | None = None,
    passwords: Passwords | None = None,
) -> ConsoleApp:
    """The console. Refuses a bad configuration with ConfigurationError (exit 2). The
    optional parts are for the tests."""
    resolved = settings if settings is not None else Settings()
    config = console_config(resolved)
    return ConsoleApp(
        config,
        gateway_probe=(
            gateway_probe if gateway_probe is not None else HttpGatewayProbe(config.gateway_url)
        ),
        gateway=(gateway if gateway is not None else HttpGateway(config.gateway_url, config.token)),
        database=database if database is not None else console_store(resolved),
        passwords=passwords if passwords is not None else Passwords(),
    )
