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
from pydantic import BaseModel, SecretStr
from sqlalchemy import Engine

from agentguard.api.problems import ProblemError
from agentguard.auth.principal import Principal
from agentguard.auth.service_token import token_matches
from agentguard.correlation import get_logger
from agentguard.domain.sessions import FULL_ONLY, session_refusal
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


def mount_console_routes(app: FastAPI, token: SecretStr | None) -> None:
    """Mount `router` on the gateway iff the console token is configured."""
    if token is None:
        return
    app.state.console_token = token.get_secret_value().encode("utf-8")
    app.include_router(router)
