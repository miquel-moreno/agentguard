"""The gateway's routes for the reviewer console, `/internal/v1/console` (ADR-004 §2 "P2", §5).

Every route added to `router` inherits both checks, in this order (TASK-042):

1. the console's service token, in exactly one `Authorization: Bearer` header, compared in
   constant time (TASK-039, Amendment 1 DR-10). Otherwise 401 `UNAUTHORIZED`. An agent's or
   a reviewer's API key is not that token, so it gets this answer;
2. the browser's session token, in exactly one `X-Console-Session` header with the form of a
   token. Otherwise 401 `SESSION_INVALID`;
3. only then the database: the token's hash finds the session, its account, reviewer and
   tenant in one query, and `session_refusal` decides. Only a `full` session is admitted. A
   refusal is the same 401 `SESSION_INVALID`, whatever the reason.

So the reviewer and the tenant come from the session row, never from the caller: a request
has no field for them. `require_console_caller` gives the routes the same `Principal` that
an API key gives.

Without AGENTGUARD_CONSOLE_TOKEN nothing is mounted: the v0.1 stack runs as it did.
"""

import hashlib
import re
from dataclasses import dataclass
from typing import Annotated, Final, NoReturn

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, SecretStr
from sqlalchemy import Engine

from agentguard.api.console_bodies import (
    PENDING,
    detail_body,
    invalid_cursor,
    overview_body,
    parse_id,
    parse_queue_query,
    queue_body,
    refuse_query,
)
from agentguard.api.console_cursor import decode_cursor, encode_cursor
from agentguard.api.problems import ProblemError
from agentguard.auth.principal import Principal
from agentguard.auth.service_token import token_matches
from agentguard.config import Settings
from agentguard.correlation import get_logger
from agentguard.domain.sessions import FULL_ONLY, session_refusal
from agentguard.persistence.console_reads import ConsoleReadStore, EngineConsoleReadStore
from agentguard.persistence.console_sessions import (
    ConsoleSessionStore,
    EngineConsoleSessionStore,
)

logger = get_logger(__name__)

CONSOLE_PREFIX: Final = "/internal/v1/console"
SESSION_HEADER: Final = "X-Console-Session"
UNAUTHORIZED_DETAIL: Final = "Missing or invalid service credentials."
SESSION_INVALID_DETAIL: Final = "The console session is not valid."
# "Bearer " and the 43 characters of the token need 50.
MAX_AUTHORIZATION_LENGTH: Final = 256
_SESSION_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]{43}")  # secrets.token_urlsafe(32)


def require_console_service_token(request: Request) -> None:
    expected: bytes = request.app.state.console_token
    values = request.headers.getlist("authorization")
    bounded = [value for value in values if len(value) <= MAX_AUTHORIZATION_LENGTH]
    if not token_matches(bounded, expected) or len(bounded) != len(values):
        logger.info("console service authentication failed")
        raise ProblemError(
            401,
            "Unauthorized",
            UNAUTHORIZED_DETAIL,
            {"WWW-Authenticate": "Bearer"},
            extensions={"code": "UNAUTHORIZED"},
        )


def get_console_session_store(request: Request) -> ConsoleSessionStore:
    engine: Engine = request.app.state.engine
    return EngineConsoleSessionStore(engine)


@dataclass(frozen=True, slots=True)
class ConsoleCaller:
    """The reviewer of a live console session."""

    principal: Principal
    tenant_name: str


def _refuse_session(reason: str) -> NoReturn:
    # `reason` is a fixed code (here or a SessionRefusal), never caller-supplied data.
    logger.info("console session refused: %s", reason)
    raise ProblemError(
        401,
        "Unauthorized",
        SESSION_INVALID_DETAIL,
        {"WWW-Authenticate": "Bearer"},
        extensions={"code": "SESSION_INVALID"},
    )


def require_console_caller(
    request: Request,
    # First: FastAPI resolves dependencies in order, and stops at the first that raises.
    _service: Annotated[None, Depends(require_console_service_token)],
    store: Annotated[ConsoleSessionStore, Depends(get_console_session_store)],
) -> ConsoleCaller:
    values = request.headers.getlist(SESSION_HEADER)
    if len(values) != 1 or _SESSION_TOKEN.fullmatch(values[0]) is None:
        _refuse_session("MISSING_OR_MALFORMED")
    record = store.find(hashlib.sha256(values[0].encode("ascii")).hexdigest())
    if record is None:
        _refuse_session("UNKNOWN")
    refusal = session_refusal(record.snapshot, FULL_ONLY)
    if refusal is not None:
        _refuse_session(refusal.value)
    if record.principal is None:  # REVIEWER_NOT_ACTIVE above; for the type checker
        _refuse_session("REVIEWER_NOT_ACTIVE")
    return ConsoleCaller(record.principal, record.tenant_name)


router = APIRouter(
    prefix=CONSOLE_PREFIX,
    tags=["console"],
    dependencies=[Depends(require_console_service_token), Depends(require_console_caller)],
)


class SessionTenant(BaseModel):
    slug: str
    name: str


class SessionReviewer(BaseModel):
    name: str


class ConsoleSession(BaseModel):
    tenant: SessionTenant
    reviewer: SessionReviewer
    tools: list[str]


@router.get("/session")
def get_session(
    caller: Annotated[ConsoleCaller, Depends(require_console_caller)],
    store: Annotated[ConsoleSessionStore, Depends(get_console_session_store)],
) -> ConsoleSession:
    """Who is signed in, and the tools they may decide on. Nothing else: no id, no expiry."""
    return ConsoleSession(
        tenant=SessionTenant(slug=caller.principal.tenant_slug, name=caller.tenant_name),
        reviewer=SessionReviewer(name=caller.principal.name),
        tools=store.permitted_tools(caller.principal),
    )


# --- reads (TASK-043) ---------------------------------------------------------------------

# `caller` comes first in each: FastAPI resolves dependencies in order, so nothing of the
# request is parsed before the session is admitted. Only reads: each is one read-only
# transaction (`persistence.console_reads`).


def get_console_read_store(request: Request) -> ConsoleReadStore:
    engine: Engine = request.app.state.engine
    return EngineConsoleReadStore(engine)


def _not_found() -> ProblemError:
    """One answer for an unknown or malformed id, another tenant's approval and a tool the
    reviewer may not decide on."""
    return ProblemError(404, "Not Found", "No such approval.", extensions={"code": "NOT_FOUND"})


@router.get("/overview", response_model=None)
def get_overview(
    caller: Annotated[ConsoleCaller, Depends(require_console_caller)],
    request: Request,
    store: Annotated[ConsoleReadStore, Depends(get_console_read_store)],
) -> Response:
    """Counts, never rows."""
    refuse_query(request.query_params.multi_items())
    settings: Settings = request.app.state.settings
    overview = store.overview(caller.principal, settings.reconcile_grace_seconds)
    return JSONResponse(overview_body(overview))


@router.get("/approvals", response_model=None)
def list_pending_approvals(
    caller: Annotated[ConsoleCaller, Depends(require_console_caller)],
    request: Request,
    store: Annotated[ConsoleReadStore, Depends(get_console_read_store)],
) -> Response:
    """The queue: what can still be decided, the first to expire first."""
    query = parse_queue_query(request.query_params.multi_items())
    key: bytes = request.app.state.console_token
    tenant_id = caller.principal.tenant_id
    after = None
    if query.cursor is not None:
        after = decode_cursor(key, tenant_id, PENDING, query.cursor)
        if after is None:
            raise invalid_cursor()
    page = store.queue(caller.principal, query.limit, after)
    following = page.next_after
    cursor = None if following is None else encode_cursor(key, tenant_id, PENDING, following)
    return JSONResponse(queue_body(page, cursor))


@router.get("/approvals/{approval_id}", response_model=None)
def get_approval(
    approval_id: str,
    caller: Annotated[ConsoleCaller, Depends(require_console_caller)],
    request: Request,
    store: Annotated[ConsoleReadStore, Depends(get_console_read_store)],
) -> Response:
    """Everything the decision screen shows, from one snapshot. Also when the approval can no
    longer be decided."""
    refuse_query(request.query_params.multi_items())
    parsed = parse_id(approval_id)
    detail = None if parsed is None else store.detail(caller.principal, parsed)
    if detail is None:
        raise _not_found()
    settings: Settings = request.app.state.settings
    return JSONResponse(detail_body(detail, settings.approval_ttl_seconds))


def mount_console_routes(app: FastAPI, token: SecretStr | None) -> None:
    """Mount `router` on the gateway iff the console token is configured."""
    if token is None:
        return
    app.state.console_token = token.get_secret_value().encode("utf-8")
    app.include_router(router)
