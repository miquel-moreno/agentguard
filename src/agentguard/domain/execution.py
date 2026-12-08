"""Executor decision logic for transaction T4 (ADR-002). Pure: no I/O.

The executor service locks the rows (policy lock -> request -> grant -> order), reads
them into the snapshots below with the grant's expiry evaluated by `clock_timestamp()`
after every lock is held, and asks `decide_execution` what to do. The checks run in
this order and the first failure wins:

1. the grant is `ISSUED` (else: refuse, change nothing) and unexpired (else: grant and
   request `EXPIRED`);
2. the request is `EXECUTING` (else: refuse, change nothing) with `effect = 'allow'`
   (else `FAILED`: approvals do not exist yet, so anything else fails closed);
3. the fingerprint recomputed from the stored row equals both the request's
   `args_fingerprint` and the grant's fingerprint (else `FAILED`, integrity error);
4. the policy version is still `published` (else `REVOKED`);
5. the tool has an executor handler, the order exists in the request's tenant, the
   currencies match and the refundable balance suffices (else `FAILED`).

Only when all pass does the service apply the effect. The executor never receives
arguments: everything here comes from the database rows.
"""

import hmac
import uuid
from dataclasses import dataclass
from enum import StrEnum

from agentguard.domain.actions import ActionState, args_fingerprint, normalized_args, resource_id
from agentguard.domain.canonical import NonCanonicalValueError, canonical_text
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.domain.tools import (
    RefundCreateArgsV1,
    ToolArgsError,
    ToolCall,
    UnknownToolError,
    validate_tool_call,
)

# Same bound as a POST /v1/actions body: stored arguments can never be longer.
MAX_STORED_ARGS_BYTES = 16 * 1024


class GrantStatus(StrEnum):
    ISSUED = "ISSUED"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"


class ReasonCode(StrEnum):
    EXECUTED = "EXECUTED"
    # Refusals: nothing changes.
    GRANT_NOT_USABLE = "GRANT_NOT_USABLE"
    REQUEST_NOT_EXECUTING = "REQUEST_NOT_EXECUTING"
    # Conclusions without an effect.
    GRANT_EXPIRED = "GRANT_EXPIRED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    INTEGRITY_ERROR = "INTEGRITY_ERROR"
    POLICY_NOT_PUBLISHED = "POLICY_NOT_PUBLISHED"
    UNSUPPORTED_TOOL = "UNSUPPORTED_TOOL"
    ORDER_NOT_FOUND = "ORDER_NOT_FOUND"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    INSUFFICIENT_REFUNDABLE_BALANCE = "INSUFFICIENT_REFUNDABLE_BALANCE"


@dataclass(frozen=True, slots=True)
class LockedGrant:
    id: uuid.UUID
    tenant_id: uuid.UUID
    action_request_id: uuid.UUID
    fingerprint: str
    status: GrantStatus
    unexpired: bool  # expires_at > clock_timestamp(), evaluated after all locks


@dataclass(frozen=True, slots=True)
class LockedRequest:
    id: uuid.UUID
    tenant_id: uuid.UUID
    agent_id: uuid.UUID
    tool_id: str
    tool_version: int
    resource_id: uuid.UUID | None
    args_canonical: str
    args_fingerprint: str
    state: ActionState
    effect: str
    policy_version_id: uuid.UUID | None


@dataclass(frozen=True, slots=True)
class LockedOrder:
    id: uuid.UUID
    currency: str
    total_minor: int
    refunded_minor: int


@dataclass(frozen=True, slots=True)
class Refuse:
    """Change nothing: the grant cannot be used (again) or the request is not executing."""

    reason: ReasonCode


@dataclass(frozen=True, slots=True)
class Conclude:
    """No effect: move the request to `state` and the grant to EXPIRED."""

    state: ActionState
    reason: ReasonCode


@dataclass(frozen=True, slots=True)
class ApplyRefund:
    """All checks passed: apply the refund, consume the grant, request SUCCEEDED."""

    order_id: uuid.UUID
    amount_minor: int
    currency: str


ExecutionDecision = Refuse | Conclude | ApplyRefund


def verified_call(request: LockedRequest, grant_fingerprint: str) -> ToolCall | None:
    """Rebuild the tool call from the stored row and verify both fingerprints.

    Returns None on any mismatch: arguments that are not strict JSON, not exactly their
    RFC 8785 form, not valid for the tool, not already normalized, naming a different
    resource, or hashing to a different fingerprint.
    """
    try:
        args = parse_strict_json(request.args_canonical.encode("utf-8"), MAX_STORED_ARGS_BYTES)
        if canonical_text(args) != request.args_canonical:
            return None
        call = validate_tool_call(request.tool_id, request.tool_version, args)
    except (StrictJsonError, UnicodeEncodeError, NonCanonicalValueError):
        return None
    except (UnknownToolError, ToolArgsError):
        return None
    if normalized_args(call) != args or resource_id(call) != request.resource_id:
        return None
    computed = args_fingerprint(
        tenant_id=request.tenant_id,
        principal_id=request.agent_id,
        tool_id=request.tool_id,
        tool_version=request.tool_version,
        resource_id=request.resource_id,
        args=args,
        request_id=request.id,
        policy_version_id=request.policy_version_id,
    )
    matches_request = hmac.compare_digest(computed, request.args_fingerprint)
    matches_grant = hmac.compare_digest(computed, grant_fingerprint)
    return call if matches_request and matches_grant else None


def decide_execution(
    grant: LockedGrant,
    request: LockedRequest,
    policy_status: str | None,
    order: LockedOrder | None,
) -> ExecutionDecision:
    """What T4 must do with these locked rows (see the module docstring)."""
    if grant.status is not GrantStatus.ISSUED:
        return Refuse(ReasonCode.GRANT_NOT_USABLE)
    if not grant.unexpired:
        return Conclude(ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
    if request.state is not ActionState.EXECUTING:
        return Refuse(ReasonCode.REQUEST_NOT_EXECUTING)
    if request.effect != "allow":
        return Conclude(ActionState.FAILED, ReasonCode.APPROVAL_REQUIRED)

    call = verified_call(request, grant.fingerprint)
    if call is None:
        return Conclude(ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)

    if policy_status != "published":
        return Conclude(ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED)

    args = call.args
    if not isinstance(args, RefundCreateArgsV1):
        return Conclude(ActionState.FAILED, ReasonCode.UNSUPPORTED_TOOL)
    if order is None or order.id != args.order_id:
        return Conclude(ActionState.FAILED, ReasonCode.ORDER_NOT_FOUND)
    if order.currency != args.currency:
        return Conclude(ActionState.FAILED, ReasonCode.CURRENCY_MISMATCH)
    if order.refunded_minor + args.amount_minor > order.total_minor:
        return Conclude(ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE)
    return ApplyRefund(args.order_id, args.amount_minor, args.currency)
