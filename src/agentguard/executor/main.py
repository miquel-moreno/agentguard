"""Executor application. Run with:

    python -m agentguard.serve executor --host 0.0.0.0 --port 8001

(the shared log configuration, Uvicorn's access log off; TASK-018)

One route, `POST /internal/v1/executions` with body `{"grant_id": "<uuid>"}`, and
nothing else (no docs, no OpenAPI schema, no health route). It connects with its own
login (`executor_app`, member of `agentguard_executor`).

Checks, in order:
1. service token (`Authorization: Bearer <AGENTGUARD_EXECUTOR_TOKEN>`), compared with
   `hmac.compare_digest`; every failure is the same 401 body. The app refuses to start
   without a token of at least 32 characters;
2. body: strict JSON, at most 1 KiB, exactly `{"grant_id": <hyphenated UUID>}` (400);
3. transaction T4 (`agentguard.executor.service`): 200 with
   `{grant_id, request_id, state, reason_code}` when it decided an outcome; 409 when it
   refused (unknown, used or expired grant; request not executing), nothing changed;
   503 on database errors (T4 rolled back) and on `InvariantViolationError` (a
   conditional update under held locks, e.g. the grant's conditional consumption, did
   not hit exactly one row: T4 rolled back; TASK-017, audit finding M05). Both are
   fixed bodies; the gateway turns any non-200 answer into UNKNOWN.

The token protects the executor; the internal network is defence in depth only.
Problem bodies never contain request input; unrouted paths, other methods and any
unexpected exception get the same fixed problems as the gateway (`GuardedFastAPI`,
`install_problem_handlers`; TASK-018). Debug is refused outside AGENTGUARD_ENV=dev|test.
The gateway's `X-Correlation-Id` (the
request's correlation id) is put in the executor's logs by CorrelationIdMiddleware and
nowhere else: T4 decides from the grant alone and audits with the request's stored id.
"""

import hmac
import re
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import Engine

from agentguard.api.correlation import GuardedFastAPI
from agentguard.api.problems import ProblemError, install_problem_handlers, problem_response
from agentguard.config import (
    SERVICE_SECRETS,
    Settings,
    refuse_debug_outside_dev_or_test,
    refuse_development_secrets,
    refuse_test_hooks_outside_test,
    require_executor_token,
)
from agentguard.correlation import get_logger
from agentguard.db import build_engine
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.executor.client import EXECUTIONS_PATH, ExecutionResult, result_body
from agentguard.executor.service import (
    EngineExecutionStore,
    ExecutionStore,
    InvariantViolationError,
)

logger = get_logger(__name__)

MAX_EXECUTION_BODY_BYTES = 1024
UNAUTHORIZED_DETAIL = "Missing or invalid service credentials."
EXECUTION_NOT_CONFIRMED_DETAIL = "The execution could not be completed or confirmed."

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")

router = APIRouter(tags=["executor"])


def unauthorized() -> ProblemError:
    return ProblemError(401, "Unauthorized", UNAUTHORIZED_DETAIL, {"WWW-Authenticate": "Bearer"})


def _bad_request() -> ProblemError:
    return ProblemError(
        400,
        "Bad Request",
        'The body must be exactly {"grant_id": "<uuid>"}.',
        extensions={"code": "INVALID_REQUEST"},
    )


def execution_not_confirmed() -> ProblemError:
    """The fixed 503 for an InvariantViolationError (T4 rolled back). Echoes nothing."""
    return ProblemError(
        503,
        "Service Unavailable",
        EXECUTION_NOT_CONFIRMED_DETAIL,
        extensions={"code": "EXECUTION_NOT_CONFIRMED"},
    )


async def _handle_invariant_violation(_request: Request, exc: Exception) -> Response:
    # Only the type is logged: the message may name ids.
    logger.error("execution invariant violated: %s", type(exc).__name__)
    return problem_response(execution_not_confirmed())


def token_matches(header_values: list[str], expected: bytes) -> bool:
    """True iff there is exactly one `Bearer <token>` header and the token equals
    `expected`. Always runs one constant-time comparison."""
    provided = b""
    if len(header_values) == 1:
        scheme, separator, token = header_values[0].partition(" ")
        if separator and scheme.lower() == "bearer":
            provided = token.encode("utf-8", errors="replace")
    # An empty provided token never matches: `expected` has at least 32 characters.
    return hmac.compare_digest(provided, expected) and bool(provided)


def require_service_token(request: Request) -> None:
    expected: bytes = request.app.state.service_token
    if not token_matches(request.headers.getlist("authorization"), expected):
        logger.info("executor authentication failed")
        raise unauthorized()


async def grant_id_from_body(request: Request) -> uuid.UUID:
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_EXECUTION_BODY_BYTES:
            raise _bad_request()
        chunks.append(chunk)
    try:
        document = parse_strict_json(b"".join(chunks), MAX_EXECUTION_BODY_BYTES)
    except StrictJsonError:
        raise _bad_request() from None
    if not isinstance(document, dict) or document.keys() != {"grant_id"}:
        raise _bad_request()
    value = document["grant_id"]
    if not isinstance(value, str) or _UUID_TEXT.fullmatch(value) is None:
        raise _bad_request()
    return uuid.UUID(value)


def get_execution_store(request: Request) -> ExecutionStore:
    engine: Engine = request.app.state.engine
    return EngineExecutionStore(engine)


# Dependencies resolve in parameter order: the token before the body is read.
@router.post(EXECUTIONS_PATH, response_model=None)
def execute(
    _token: Annotated[None, Depends(require_service_token)],
    grant_id: Annotated[uuid.UUID, Depends(grant_id_from_body)],
    store: Annotated[ExecutionStore, Depends(get_execution_store)],
) -> Response:
    outcome = store.execute(grant_id)
    if not outcome.decided or outcome.request_id is None or outcome.state is None:
        raise ProblemError(
            409,
            "Conflict",
            "The grant cannot be used.",
            extensions={"code": "GRANT_NOT_USABLE"},
        )
    result = ExecutionResult(grant_id, outcome.request_id, outcome.state, outcome.reason_code)
    return JSONResponse(status_code=200, content=result_body(result))


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings if settings is not None else Settings()
    refuse_test_hooks_outside_test(resolved)  # pause points only ever in AGENTGUARD_ENV=test
    refuse_debug_outside_dev_or_test(resolved)  # debug only with AGENTGUARD_ENV=dev|test
    refuse_development_secrets(resolved, SERVICE_SECRETS)  # prod: no development secret
    token = require_executor_token(resolved)  # refuse to start without a usable token
    engine = build_engine(resolved)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = GuardedFastAPI(
        title="AgentGuard executor",
        debug=resolved.debug,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = resolved
    app.state.engine = engine
    app.state.service_token = token.get_secret_value().encode("utf-8")
    install_problem_handlers(app)
    app.add_exception_handler(InvariantViolationError, _handle_invariant_violation)
    app.include_router(router)
    return app
