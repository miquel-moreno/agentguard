"""Action requests: state machine, normalized arguments, request hash and fingerprint.

Pure: no I/O. The state machine mirrors docs/ARCHITECTURE.md "State machine" and the
trigger installed by migration 0005 and replaced by 0006 and 0010 (a unit test keeps them
in sync). The one conditional transition, AUTHORIZED -> SUCCEEDED (read-only tools
without a grant, TASK-013), is listed in TRANSITIONS; its condition lives in migration
0010's trigger and, for audit chains, in `agentguard.domain.audit.verify_chain`.

- `normalized_args`: the validated arguments re-serialized by their model, e.g. a UUID
  in its lower-case hyphenated form. This is what is stored (`args_canonical`), what
  the executor will read, and what both hashes cover.
- `request_hash`: SHA-256 of JCS `{tool_id, tool_version, args}`. Compared on an
  idempotent replay: same key + same hash -> same request; different hash -> 409.
- `args_fingerprint` (ADR-002): SHA-256 of JCS `{tenant_id, principal_id, tool_id,
  tool_version, resource_id, args, request_id, policy_version_id}`. Binds the exact
  arguments to the request, the principal and the policy version that decided it.

UUIDs enter both hashes as lower-case hyphenated strings; absent values as JSON null.
"""

import uuid
from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType

from agentguard.domain.canonical import JsonValue, sha256_hex
from agentguard.domain.policy import Effect
from agentguard.domain.tools import OrderToolArgs, ToolCall


class ActionState(StrEnum):
    RECEIVED = "RECEIVED"
    DENIED = "DENIED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


_S = ActionState

TRANSITIONS: Mapping[ActionState, frozenset[ActionState]] = MappingProxyType(
    {
        _S.RECEIVED: frozenset({_S.DENIED, _S.PENDING_APPROVAL, _S.AUTHORIZED}),
        _S.PENDING_APPROVAL: frozenset({_S.AUTHORIZED, _S.REJECTED, _S.EXPIRED, _S.REVOKED}),
        # SUCCEEDED: only a read-only tool's request served by the gateway (transaction R,
        # TASK-013), and only without a grant; the 0010 trigger enforces both conditions.
        _S.AUTHORIZED: frozenset({_S.EXECUTING, _S.EXPIRED, _S.REVOKED, _S.SUCCEEDED}),
        # EXPIRED: the execution grant (or the approval) had expired at the authorization
        # instant, T4's single database clock reading after every lock is held
        # (`authorized_at`, PO decision C2 = A); not judged at commit time.
        _S.EXECUTING: frozenset({_S.SUCCEEDED, _S.FAILED, _S.EXPIRED, _S.REVOKED, _S.UNKNOWN}),
        _S.UNKNOWN: frozenset({_S.SUCCEEDED, _S.FAILED, _S.EXPIRED}),  # reconciliation only
    }
)

# States with no outgoing transition: nothing may ever change them again.
FINAL_STATES: frozenset[ActionState] = frozenset(
    state for state in ActionState if state not in TRANSITIONS
)

# The decision is stored with the request, so a request is never persisted in RECEIVED:
# it is inserted directly in the state its decision leads to.
INITIAL_STATE: Mapping[Effect, ActionState] = MappingProxyType(
    {
        "deny": _S.DENIED,
        "require_approval": _S.PENDING_APPROVAL,
        "allow": _S.AUTHORIZED,
    }
)


# The states a stored request can be in, hence exactly the states the API reports
# (`action_body` serializes the stored `ActionState`): every decision's initial state
# and every transition target. RECEIVED is internal: it is never stored or reported.
# The reference client accepts nothing else (TASK-022, second external review R02).
PUBLIC_STATES: frozenset[ActionState] = frozenset(INITIAL_STATE.values()) | frozenset(
    target for targets in TRANSITIONS.values() for target in targets
)


def can_transition(current: ActionState, target: ActionState) -> bool:
    return target in TRANSITIONS.get(current, frozenset())


def _uuid_or_null(value: uuid.UUID | None) -> str | None:
    return None if value is None else str(value)


def normalized_args(call: ToolCall) -> dict[str, JsonValue]:
    """The validated arguments in their model's JSON form (UUIDs lower-case, etc.)."""
    dumped: dict[str, JsonValue] = call.args.model_dump(mode="json")
    return dumped


def resource_id(call: ToolCall) -> uuid.UUID | None:
    """The resource the call acts on (the order), or None for tools without one."""
    return call.args.order_id if isinstance(call.args, OrderToolArgs) else None


def request_hash(tool_id: str, tool_version: int, args: JsonValue) -> str:
    return sha256_hex({"tool_id": tool_id, "tool_version": tool_version, "args": args})


def args_fingerprint(
    *,
    tenant_id: uuid.UUID,
    principal_id: uuid.UUID,
    tool_id: str,
    tool_version: int,
    resource_id: uuid.UUID | None,
    args: JsonValue,
    request_id: uuid.UUID,
    policy_version_id: uuid.UUID | None,
) -> str:
    return sha256_hex(
        {
            "tenant_id": str(tenant_id),
            "principal_id": str(principal_id),
            "tool_id": tool_id,
            "tool_version": tool_version,
            "resource_id": _uuid_or_null(resource_id),
            "args": args,
            "request_id": str(request_id),
            "policy_version_id": _uuid_or_null(policy_version_id),
        }
    )
