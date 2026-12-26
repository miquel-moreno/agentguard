"""Reviewer API: list, read, approve and reject approvals (reviewer API keys only).

- `GET /v1/approvals?status=PENDING&limit=20&after=<approval id>`: the reviewer's tenant
  only, only tools the reviewer is permitted for, oldest first; keyset pagination by
  `(created_at, id)` (`next_cursor` is the `after` of the next page). A PENDING
  approval past its deadline is not listed.
- `GET /v1/approvals/{id}`: the approval and its request, with `arguments` parsed from
  the stored canonical text: exactly what the executor will read and fingerprint.
- `POST /v1/approvals/{id}/approve` | `/reject`: empty body or `{}`; transaction T2
  (`agentguard.persistence.approvals`). A successful approve then runs T3 and the
  executor (api.dispatch) before answering, so the response reports the final state.

Agent keys get 403, missing or invalid keys 401 (auth.dependencies). Another tenant's
approval, an unknown or malformed id, and an approval for a tool the reviewer may not
review all get one identical 404. Problem bodies never contain request input.
"""

import re
import uuid
from dataclasses import dataclass
from typing import Annotated, Protocol

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import Engine

from agentguard.api.actions import correlation_id
from agentguard.api.dispatch import Dispatched, Dispatcher
from agentguard.api.problems import ProblemError
from agentguard.auth.dependencies import require_reviewer
from agentguard.auth.principal import Principal
from agentguard.correlation import bind_correlation
from agentguard.domain.approvals import ApprovalStatus, ApprovalView, ReviewReason, Verdict
from agentguard.domain.canonical import JsonValue
from agentguard.domain.execution import MAX_STORED_ARGS_BYTES
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.executor.client import ExecutorClient
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.approvals import (
    ApprovalPage,
    ApprovalStore,
    EngineApprovalStore,
    ReviewOutcome,
)
from agentguard.persistence.grants import EngineGrantStore

router = APIRouter(prefix="/v1", tags=["approvals"])

DEFAULT_LIMIT = 20
MAX_LIMIT = 100
MAX_REVIEW_BODY_BYTES = 1024

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")
_LIMIT_TEXT = re.compile(r"[0-9]{1,3}")
_QUERY_PARAMS = frozenset({"status", "limit", "after"})


# --- problems -----------------------------------------------------------------------------


def _problem(status: int, title: str, detail: str, code: str, **extra: JsonValue) -> ProblemError:
    return ProblemError(status, title, detail, extensions={"code": code, **extra})


def not_found() -> ProblemError:
    return _problem(404, "Not Found", "No such approval.", "NOT_FOUND")


def _invalid_query() -> ProblemError:
    return _problem(
        400,
        "Bad Request",
        f"Query parameters: status (one of {', '.join(s.value for s in ApprovalStatus)}), "
        f"limit (1-{MAX_LIMIT}), after (an approval id); each at most once.",
        "INVALID_QUERY",
    )


def _invalid_body() -> ProblemError:
    return _problem(400, "Bad Request", "The body must be empty or {}.", "INVALID_REQUEST")


_CONFLICT_DETAILS = {
    ReviewReason.APPROVAL_NOT_PENDING: "The approval is no longer pending.",
    ReviewReason.APPROVAL_EXPIRED: "The approval deadline has passed; the request expired.",
    ReviewReason.POLICY_REVOKED: "The policy version is no longer published; the request "
    "was revoked.",
}


def _conflict(outcome: ReviewOutcome) -> ProblemError:
    return _problem(
        409,
        "Conflict",
        _CONFLICT_DETAILS[outcome.reason],
        outcome.reason.value,
        approval_status=outcome.approval_status.value,
        state=outcome.action.state.value,
    )


# --- parsing (pure) -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ListQuery:
    status: ApprovalStatus
    limit: int
    after: uuid.UUID | None


def parse_list_query(pairs: list[tuple[str, str]]) -> ListQuery:
    """Parse the query of GET /v1/approvals; raise ProblemError (400) on anything else."""
    seen: dict[str, str] = {}
    for name, value in pairs:
        if name not in _QUERY_PARAMS or name in seen:
            raise _invalid_query()
        seen[name] = value
    status = ApprovalStatus.PENDING
    if "status" in seen:
        if seen["status"] not in ApprovalStatus.__members__:
            raise _invalid_query()
        status = ApprovalStatus(seen["status"])
    limit = DEFAULT_LIMIT
    if "limit" in seen:
        if _LIMIT_TEXT.fullmatch(seen["limit"]) is None:
            raise _invalid_query()
        limit = int(seen["limit"])
        if not 1 <= limit <= MAX_LIMIT:
            raise _invalid_query()
    after: uuid.UUID | None = None
    if "after" in seen:
        if _UUID_TEXT.fullmatch(seen["after"]) is None:
            raise _invalid_query()
        after = uuid.UUID(seen["after"])
    return ListQuery(status, limit, after)


def check_review_body(raw: bytes) -> None:
    """Accept an empty body or exactly `{}`; raise ProblemError (400) otherwise."""
    if raw == b"":
        return
    try:
        document = parse_strict_json(raw, MAX_REVIEW_BODY_BYTES)
    except StrictJsonError:
        raise _invalid_body() from None
    if document != {}:
        raise _invalid_body()


def stored_arguments(args_canonical: str) -> JsonValue:
    """The stored canonical arguments as JSON; None if they are not valid strict JSON
    (then the executor would refuse them too)."""
    try:
        return parse_strict_json(args_canonical.encode("utf-8"), MAX_STORED_ARGS_BYTES)
    except (StrictJsonError, UnicodeEncodeError):
        return None


def approval_body(view: ApprovalView) -> dict[str, JsonValue]:
    return {
        "id": str(view.id),
        "status": view.status.value,
        "created_at": view.created_at.isoformat(),
        "expires_at": view.expires_at.isoformat(),
        "request": {
            "id": str(view.request_id),
            "state": view.request_state.value,
            "tool": view.tool_id,
            "version": view.tool_version,
            "arguments": stored_arguments(view.args_canonical),
            "agent": {"id": str(view.agent_id), "name": view.agent_name},
            "decision": {
                "reason_code": view.reason_code,
                "rule_id": view.rule_id,
                "policy_version_id": (
                    None if view.policy_version_id is None else str(view.policy_version_id)
                ),
            },
        },
    }


def page_body(page: ApprovalPage) -> dict[str, JsonValue]:
    return {
        "items": [approval_body(item) for item in page.items],
        "next_cursor": None if page.next_cursor is None else str(page.next_cursor),
    }


def review_body(
    approval_id: uuid.UUID, status: ApprovalStatus, action: StoredAction, reason_code: str
) -> dict[str, JsonValue]:
    return {
        "approval_id": str(approval_id),
        "approval_status": status.value,
        "request_id": str(action.id),
        "state": action.state.value,
        "reason_code": reason_code,
    }


# --- dependencies -------------------------------------------------------------------------


class ApprovalDispatcher(Protocol):
    def run(self, tenant_id: uuid.UUID, action: StoredAction) -> Dispatched:
        """T3 + executor call for an AUTHORIZED request; its resulting state and reason."""


def get_approval_store(request: Request) -> ApprovalStore:
    engine: Engine = request.app.state.engine
    return EngineApprovalStore(engine)


def get_approval_dispatcher(request: Request) -> ApprovalDispatcher:
    engine: Engine = request.app.state.engine
    client: ExecutorClient = request.app.state.executor_client
    return Dispatcher(EngineGrantStore(engine), client)


async def list_query(request: Request) -> ListQuery:
    return parse_list_query(request.query_params.multi_items())


async def review_body_checked(request: Request) -> None:
    """Read at most MAX_REVIEW_BODY_BYTES and accept only an empty body or `{}`."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_REVIEW_BODY_BYTES:
            raise _invalid_body()
        chunks.append(chunk)
    check_review_body(b"".join(chunks))


def _parse_uuid(value: str) -> uuid.UUID | None:
    return uuid.UUID(value) if _UUID_TEXT.fullmatch(value) else None


# --- routes -------------------------------------------------------------------------------

# Dependencies resolve in parameter order: authentication first, then headers and body.


@router.get("/approvals", response_model=None)
def list_approvals(
    reviewer: Annotated[Principal, Depends(require_reviewer)],
    query: Annotated[ListQuery, Depends(list_query)],
    store: Annotated[ApprovalStore, Depends(get_approval_store)],
) -> Response:
    page = store.list(reviewer, query.status, query.limit, query.after)
    return JSONResponse(status_code=200, content=page_body(page))


@router.get("/approvals/{approval_id}", response_model=None)
def read_approval(
    approval_id: str,
    reviewer: Annotated[Principal, Depends(require_reviewer)],
    store: Annotated[ApprovalStore, Depends(get_approval_store)],
) -> Response:
    parsed = _parse_uuid(approval_id)
    view = None if parsed is None else store.get(reviewer, parsed)
    if view is None:
        raise not_found()
    return JSONResponse(status_code=200, content=approval_body(view))


def _review(
    approval_id: str,
    reviewer: Principal,
    correlation: uuid.UUID,
    store: ApprovalStore,
    dispatcher: ApprovalDispatcher,
    verdict: Verdict,
) -> Response:
    parsed = _parse_uuid(approval_id)
    outcome = None if parsed is None else store.review(reviewer, parsed, verdict, correlation)
    return review_answer(outcome, reviewer, dispatcher)


def review_answer(
    outcome: ReviewOutcome | None, reviewer: Principal, dispatcher: ApprovalDispatcher
) -> Response:
    """What T2 did, and for a new approval the dispatch: the answer of both decision routes,
    this API's and the console's (`agentguard.api.console`, TASK-044)."""
    if outcome is None:
        raise not_found()
    # The decided request's chain: logs, dispatch and the X-Correlation-Id header.
    bind_correlation(outcome.action.correlation_id)
    if outcome.reason is ReviewReason.REJECTED:
        body = review_body(
            outcome.approval_id, outcome.approval_status, outcome.action, outcome.reason.value
        )
        return JSONResponse(status_code=200, content=body)
    if outcome.reason is not ReviewReason.APPROVED:
        raise _conflict(outcome)  # T2 committed EXPIRED / REVOKED, or changed nothing
    # T2 committed APPROVED + AUTHORIZED; execute it now (T3 re-checks the approval).
    dispatched = dispatcher.run(reviewer.tenant_id, outcome.action)
    body = review_body(
        outcome.approval_id, outcome.approval_status, dispatched.action, dispatched.reason_code
    )
    return JSONResponse(status_code=200, content=body)


@router.post("/approvals/{approval_id}/approve", response_model=None)
def approve(
    approval_id: str,
    reviewer: Annotated[Principal, Depends(require_reviewer)],
    correlation: Annotated[uuid.UUID, Depends(correlation_id)],
    _body: Annotated[None, Depends(review_body_checked)],
    store: Annotated[ApprovalStore, Depends(get_approval_store)],
    dispatcher: Annotated[ApprovalDispatcher, Depends(get_approval_dispatcher)],
) -> Response:
    return _review(approval_id, reviewer, correlation, store, dispatcher, Verdict.APPROVE)


@router.post("/approvals/{approval_id}/reject", response_model=None)
def reject(
    approval_id: str,
    reviewer: Annotated[Principal, Depends(require_reviewer)],
    correlation: Annotated[uuid.UUID, Depends(correlation_id)],
    _body: Annotated[None, Depends(review_body_checked)],
    store: Annotated[ApprovalStore, Depends(get_approval_store)],
    dispatcher: Annotated[ApprovalDispatcher, Depends(get_approval_dispatcher)],
) -> Response:
    return _review(approval_id, reviewer, correlation, store, dispatcher, Verdict.REJECT)
