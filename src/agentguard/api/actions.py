"""POST /v1/actions and GET /v1/actions/{id}: agents submit tool calls and read them back.

A new `allow` request is executed before the response (TASK-008, see api.dispatch): T3
issues a single-use grant, the executor runs T4, and the response reports the resulting
state (SUCCEEDED, FAILED, EXPIRED, REVOKED or UNKNOWN). Replays never re-dispatch: they
return the stored request as it is now. PENDING_APPROVAL and DENIED are never dispatched.

Checks run in this order, each failing with a problem+json body that never contains
request input (only fixed text, machine codes and field locations):

1. agent API key (401 / 403, see auth.dependencies);
2. `Idempotency-Key` header: exactly one, `[A-Za-z0-9_-]{1,128}` (400);
   `X-Correlation-Id` header: optional, a hyphenated UUID (400), generated if absent;
3. body at most 16 KiB (413), strict JSON (400 with the StrictJsonError code);
4. body shape `{"tool": str, "version": int, "arguments": object}`, nothing else (422
   INVALID_REQUEST);
5. registered tool (422 UNKNOWN_TOOL) and strictly valid arguments (422 INVALID_ARGS);
6. transaction T1 in the store: replay (200) / conflict (409) / decide + insert (201);
   a `require_approval` decision also inserts its PENDING approval in the same
   transaction (TASK-009; reviewers decide it through api.approvals);
   database errors become 503 through the global handler; the 503 makes no claim about
   what was written and tells the client to replay the same key (TASK-017, M05);
7. new AUTHORIZED request only: dispatch (T3 + executor call), never failing the
   response once T1 has committed.

Read-only tools (TASK-013, `agentguard.domain.tools.is_read_only`) never reach step 7:
a new AUTHORIZED request is served by transaction R (`agentguard.persistence.reads`),
without a grant or the executor, and the body gains `result` (the order fields
`orders.read` defines; null when nothing was served). A database error in R is a 503
(the request stays AUTHORIZED; the reconciler expires it). The result is never
persisted and never logged.

Replays of a read-only tool (TASK-014, finding H01 of the external audit 2026-12-08):
a replay returns the stored state only, status 200 (the replay indicator: a new request
is 201) and `result` always null, whatever the stored state; it reads nothing from
`orders` and writes nothing. Re-reading on replay would serve fresh data without the
current policy, its lock or an audit event. Fresh data needs a new idempotency key,
which goes through T1 and R.
"""

import dataclasses
import re
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import Engine

from agentguard.api.dispatch import ActionDispatcher, Dispatcher
from agentguard.api.problems import ProblemError
from agentguard.auth.dependencies import require_agent
from agentguard.auth.principal import Principal
from agentguard.config import Settings
from agentguard.correlation import CORRELATION_ID_HEADER, bind_correlation, current_correlation
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue
from agentguard.domain.reads import OrderView, order_result
from agentguard.domain.strict_json import StrictJsonError, StrictJsonErrorCode, parse_strict_json
from agentguard.domain.tools import (
    ArgError,
    ToolArgsError,
    UnknownToolError,
    is_read_only,
    validate_tool_call,
)
from agentguard.executor.client import ExecutorClient
from agentguard.persistence.actions import (
    ActionStore,
    EngineActionStore,
    IdempotencyConflictError,
    StoredAction,
)
from agentguard.persistence.grants import EngineGrantStore
from agentguard.persistence.reads import EngineReadStore, ReadStore

router = APIRouter(prefix="/v1", tags=["actions"])

MAX_ACTION_BODY_BYTES = 16 * 1024
IDEMPOTENCY_KEY_HEADER = "Idempotency-Key"

_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9_-]{1,128}")
_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")
_BODY_FIELDS = ("tool", "version", "arguments")


# --- body parsing (pure) ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Submission:
    tool: str
    version: int
    arguments: dict[str, JsonValue]


class SubmissionError(ValueError):
    """The body is valid JSON of the wrong shape. Carries locations and codes only."""

    def __init__(self, errors: tuple[ArgError, ...]) -> None:
        listed = ", ".join(f"{e.path or '$'}:{e.code}" for e in errors)
        super().__init__(f"INVALID_REQUEST: {listed}")
        self.errors = errors


def parse_submission(raw: bytes) -> Submission:
    """Parse a POST /v1/actions body; raise StrictJsonError or SubmissionError."""
    document = parse_strict_json(raw, MAX_ACTION_BODY_BYTES)
    if not isinstance(document, dict):
        raise SubmissionError((ArgError("", "model_type"),))
    errors: list[ArgError] = []
    if any(key not in _BODY_FIELDS for key in document):
        errors.append(ArgError("", "extra_forbidden"))  # the unknown name is not echoed
    for name in _BODY_FIELDS:
        if name not in document:
            errors.append(ArgError(name, "missing"))
    tool = document.get("tool")
    version = document.get("version")
    arguments = document.get("arguments")
    if "tool" in document and not isinstance(tool, str):
        errors.append(ArgError("tool", "string_type"))
    if "version" in document and type(version) is not int:  # bool is not a version
        errors.append(ArgError("version", "int_type"))
    if "arguments" in document and not isinstance(arguments, dict):
        errors.append(ArgError("arguments", "dict_type"))
    # The type tests repeat the checks above (errors is non-empty whenever one fails);
    # they narrow the types for mypy.
    if (
        errors
        or not isinstance(tool, str)
        or type(version) is not int
        or not isinstance(arguments, dict)
    ):
        raise SubmissionError(tuple(errors))
    return Submission(tool, version, arguments)


def action_body(action: StoredAction) -> dict[str, JsonValue]:
    """The response body of POST (201/200) and GET for a stored request."""
    return {
        "id": str(action.id),
        "state": action.state.value,
        "decision": {
            "effect": action.effect,
            "reason_code": action.reason_code,
            "rule_id": action.rule_id,
            "policy_version_id": (
                None if action.policy_version_id is None else str(action.policy_version_id)
            ),
        },
        "correlation_id": str(action.correlation_id),
    }


def read_body(action: StoredAction, result: OrderView | None) -> dict[str, JsonValue]:
    """The body for a read-only tool's request: `action_body` plus `result`, the order
    as the agent may see it (null unless the read was served). Never stored or logged."""
    body = action_body(action)
    body["result"] = None if result is None else order_result(result)
    return body


def _errors_member(errors: tuple[ArgError, ...]) -> list[JsonValue]:
    return [{"path": e.path, "code": e.code} for e in errors]


# --- problems -----------------------------------------------------------------------------


def _problem(status: int, title: str, detail: str, code: str, **extra: JsonValue) -> ProblemError:
    return ProblemError(status, title, detail, extensions={"code": code, **extra})


def malformed_body(code: StrictJsonErrorCode) -> ProblemError:
    if code is StrictJsonErrorCode.TOO_LARGE:
        return _problem(
            413,
            "Content Too Large",
            f"The request body exceeds {MAX_ACTION_BODY_BYTES} bytes.",
            code.value,
        )
    return _problem(400, "Bad Request", "The request body is not acceptable JSON.", code.value)


def not_found() -> ProblemError:
    return _problem(404, "Not Found", "No such action request.", "NOT_FOUND")


# --- dependencies -------------------------------------------------------------------------


def get_action_store(request: Request) -> ActionStore:
    engine: Engine = request.app.state.engine
    settings: Settings = request.app.state.settings
    return EngineActionStore(engine, settings.approval_ttl_seconds)


def get_dispatcher(request: Request) -> ActionDispatcher:
    engine: Engine = request.app.state.engine
    client: ExecutorClient = request.app.state.executor_client
    return Dispatcher(EngineGrantStore(engine), client)


def get_read_store(request: Request) -> ReadStore:
    engine: Engine = request.app.state.engine
    return EngineReadStore(engine)


async def idempotency_key(request: Request) -> str:
    values = request.headers.getlist(IDEMPOTENCY_KEY_HEADER)
    if not values:
        raise _problem(
            400,
            "Bad Request",
            f"The {IDEMPOTENCY_KEY_HEADER} header is required.",
            "IDEMPOTENCY_KEY_MISSING",
        )
    if len(values) != 1 or _IDEMPOTENCY_KEY.fullmatch(values[0]) is None:
        raise _problem(
            400,
            "Bad Request",
            f"The {IDEMPOTENCY_KEY_HEADER} header must be 1-128 characters of [A-Za-z0-9_-].",
            "IDEMPOTENCY_KEY_INVALID",
        )
    return values[0]


async def correlation_id(request: Request) -> uuid.UUID:
    """The inbound id; if absent, the one the middleware generated (so the stored id and
    the response header agree), or a fresh one without the middleware."""
    values = request.headers.getlist(CORRELATION_ID_HEADER)
    if not values:
        generated = current_correlation()
        return generated if generated is not None else uuid.uuid4()
    if len(values) != 1 or _UUID_TEXT.fullmatch(values[0]) is None:
        raise _problem(
            400,
            "Bad Request",
            f"The {CORRELATION_ID_HEADER} header must be a hyphenated UUID.",
            "CORRELATION_ID_INVALID",
        )
    return uuid.UUID(values[0])


async def limited_body(request: Request) -> bytes:
    """The raw body, read only up to the limit (an oversized body is never buffered)."""
    too_large = malformed_body(StrictJsonErrorCode.TOO_LARGE)
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_ACTION_BODY_BYTES:
        raise too_large
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_ACTION_BODY_BYTES:
            raise too_large
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_uuid(value: str) -> uuid.UUID | None:
    return uuid.UUID(value) if _UUID_TEXT.fullmatch(value) else None


def _action_response(status: int, action: StoredAction) -> Response:
    return JSONResponse(
        status_code=status,
        content=action_body(action),
        headers={"Location": f"/v1/actions/{action.id}"},
    )


def _read_response(status: int, action: StoredAction, result: OrderView | None) -> Response:
    return JSONResponse(
        status_code=status,
        content=read_body(action, result),
        headers={"Location": f"/v1/actions/{action.id}"},
    )


def _read_only_response(
    principal: Principal, created: bool, action: StoredAction, reads: ReadStore
) -> Response:
    """A read-only tool's request after T1: never a grant, never the executor.

    New and AUTHORIZED: transaction R serves it (a database error there is a 503; the
    request then stays AUTHORIZED until the reconciler expires it). New in any other
    state (denied): `result` null. Replay, whatever the stored state: 200, the stored
    state only, `result` null, the read store untouched (H01, TASK-014).
    """
    if not created:
        return _read_response(200, action, None)
    if action.state is ActionState.AUTHORIZED:
        served = reads.serve(principal, action.id)
        return _read_response(201, dataclasses.replace(action, state=served.state), served.result)
    return _read_response(201, action, None)


# --- routes -------------------------------------------------------------------------------

# Dependencies resolve in parameter order: authentication first, then headers, then body.


@router.post("/actions", status_code=201, response_model=None)
def submit_action(
    principal: Annotated[Principal, Depends(require_agent)],
    key: Annotated[str, Depends(idempotency_key)],
    correlation: Annotated[uuid.UUID, Depends(correlation_id)],
    body: Annotated[bytes, Depends(limited_body)],
    store: Annotated[ActionStore, Depends(get_action_store)],
    dispatcher: Annotated[ActionDispatcher, Depends(get_dispatcher)],
    reads: Annotated[ReadStore, Depends(get_read_store)],
) -> Response:
    try:
        submission = parse_submission(body)
    except StrictJsonError as exc:
        raise malformed_body(exc.code) from None
    except SubmissionError as exc:
        raise _problem(
            422,
            "Unprocessable Content",
            "The request body does not have the required shape.",
            "INVALID_REQUEST",
            errors=_errors_member(exc.errors),
        ) from None

    try:
        call = validate_tool_call(submission.tool, submission.version, submission.arguments)
    except UnknownToolError:
        raise _problem(
            422, "Unprocessable Content", "The tool is not registered.", "UNKNOWN_TOOL"
        ) from None
    except ToolArgsError as exc:
        raise _problem(
            422,
            "Unprocessable Content",
            "The arguments are not valid for this tool.",
            "INVALID_ARGS",
            errors=_errors_member(exc.errors),
        ) from None

    try:
        result = store.submit(principal, call, key, correlation)
    except IdempotencyConflictError:
        raise _problem(
            409,
            "Conflict",
            f"This {IDEMPOTENCY_KEY_HEADER} was already used for a different request.",
            "IDEMPOTENCY_CONFLICT",
        ) from None
    # From here on, logs and the X-Correlation-Id response header name the request's
    # stored correlation id (a replay's may differ from this call's).
    bind_correlation(result.action.correlation_id)
    if is_read_only(call.tool_id, call.version):
        return _read_only_response(principal, result.created, result.action, reads)
    if not result.created:
        return _action_response(200, result.action)  # a replay never re-dispatches
    action = result.action
    if action.state is ActionState.AUTHORIZED:
        action = dispatcher.dispatch(principal.tenant_id, action)
    return _action_response(201, action)


@router.get("/actions/{action_id}", response_model=None)
def read_action(
    action_id: str,
    principal: Annotated[Principal, Depends(require_agent)],
    store: Annotated[ActionStore, Depends(get_action_store)],
) -> Response:
    # Other tenant, other agent, nonexistent and malformed ids: one identical 404.
    parsed = _parse_uuid(action_id)
    action = None if parsed is None else store.get(principal, parsed)
    if action is None:
        raise not_found()
    bind_correlation(action.correlation_id)
    return JSONResponse(status_code=200, content=action_body(action))
