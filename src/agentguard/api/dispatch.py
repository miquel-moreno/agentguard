"""Gateway dispatch of a freshly AUTHORIZED request: T3, then the executor call.

Used for a new `allow` request (POST /v1/actions) and for a request a reviewer has just
approved (POST /v1/approvals/{id}/approve); T3 checks the approval itself.

1. T3 (`GrantStore.issue`) in its own transaction. No grant (no longer AUTHORIZED,
   approval required, policy no longer published) -> report the request's state.
   Database error -> nothing was dispatched; the request stays AUTHORIZED (the
   reconciler, T-011, expires it).
2. Call the executor with only the grant id (and the request's correlation id, for the
   executor's logs). A result -> report its state.
3. Timeout, connection error, any non-200 or malformed answer -> the outcome is unknown:
   conditional EXECUTING -> UNKNOWN, which never overwrites a final state that T4 may
   already have committed; report whatever state the database then holds. No retry.

`run` also reports a reason code for the resulting state: the executor's (EXECUTED,
INSUFFICIENT_REFUNDABLE_BALANCE, ...), T3's refusal reason, the unavailability cause
(TIMEOUT, ...) or DISPATCH_FAILED when T3 itself could not run.

Logs carry fixed codes only, never request content.
"""

import dataclasses
import uuid
from typing import Protocol

from sqlalchemy.exc import SQLAlchemyError

from agentguard.correlation import get_logger
from agentguard.domain.actions import ActionState
from agentguard.executor.client import ExecutorClient, ExecutorUnavailableError, UnavailableCode
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.grants import GrantRefused, GrantStore

logger = get_logger(__name__)

DISPATCH_FAILED = "DISPATCH_FAILED"


@dataclasses.dataclass(frozen=True, slots=True)
class Dispatched:
    action: StoredAction  # with its resulting state
    reason_code: str


class ActionDispatcher(Protocol):
    def dispatch(self, tenant_id: uuid.UUID, action: StoredAction) -> StoredAction:
        """Execute an AUTHORIZED request once; return it with its resulting state."""


class Dispatcher:
    def __init__(self, grants: GrantStore, executor: ExecutorClient) -> None:
        self._grants = grants
        self._executor = executor

    def dispatch(self, tenant_id: uuid.UUID, action: StoredAction) -> StoredAction:
        """Execute an AUTHORIZED request once; return it with its resulting state."""
        return self.run(tenant_id, action).action

    def run(self, tenant_id: uuid.UUID, action: StoredAction) -> Dispatched:
        """Execute an AUTHORIZED request once; return its resulting state and reason."""
        try:
            issued = self._grants.issue(tenant_id, action.id)
        except SQLAlchemyError as exc:
            logger.error("grant issuance failed: %s", type(exc).__name__)
            return Dispatched(action, DISPATCH_FAILED)
        if isinstance(issued, GrantRefused):
            return Dispatched(dataclasses.replace(action, state=issued.state), issued.reason_code)

        try:
            result = self._executor.execute(issued.grant_id, action.correlation_id)
        except ExecutorUnavailableError as exc:
            logger.warning("executor outcome unknown: %s", exc.code.value)
            return self._unknown(tenant_id, action, exc.code)
        if result.request_id != action.id:
            logger.error("executor answered for another request")
            return self._unknown(tenant_id, action, UnavailableCode.INVALID_RESPONSE)
        return Dispatched(dataclasses.replace(action, state=result.state), result.reason_code)

    def _unknown(
        self, tenant_id: uuid.UUID, action: StoredAction, cause: UnavailableCode
    ) -> Dispatched:
        try:
            state = self._grants.mark_unknown(tenant_id, action.id, cause.value)
        except SQLAlchemyError as exc:
            # Could not even record UNKNOWN: the row still says EXECUTING.
            logger.error("recording unknown outcome failed: %s", type(exc).__name__)
            state = ActionState.EXECUTING
        return Dispatched(dataclasses.replace(action, state=state), cause.value)
