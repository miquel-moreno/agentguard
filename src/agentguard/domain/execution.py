"""Executor decision logic for transaction T4 (ADR-002). Pure: no I/O, no clock.

The executor service locks the rows (policy lock -> request -> grant -> order), then
reads the database clock **once** (`authorized_at`, `clock_timestamp()` after every
lock is held: the authorization's linearization point, TASK-016, PO decision C2 = A),
reads the rows into the snapshots below (deadlines as timestamps, never as booleans
computed elsewhere) and asks `decide_execution` what to do at that instant. Every time
check uses that one value and is strict: a deadline is met iff
`authorized_at < expires_at`; equality means expired. The checks run in this order and
the first failure wins:

1. the grant is `ISSUED` (else: refuse, change nothing);
2. the grant is unexpired at `authorized_at`; if not: an `EXECUTING` request concludes
   with grant and request `EXPIRED`, any other request (e.g. `UNKNOWN` after a gateway
   timeout) is refused and nothing changes (`GRANT_NOT_USABLE`; audit finding B04:
   T4 never expires an `UNKNOWN` request, the reconciler and its grace decide it);
3. the request is `EXECUTING` (else: refuse, change nothing), its tool is not read-only
   (else `FAILED`, integrity error: read-only tools are served by the gateway without a
   grant, TASK-013), and it is authorized by its effect:
   - `allow`: nothing more to check here;
   - `require_approval`: its approval exists and is `APPROVED` (else `FAILED`,
     integrity error: an EXECUTING request cannot legitimately lack one) and its
     deadline is unexpired at `authorized_at` (else `EXPIRED`; the approval itself
     stays `APPROVED` with a past deadline, the executor never changes approvals);
   - anything else: `FAILED` (fail closed);
4. the fingerprint recomputed from the stored row equals both the request's
   `args_fingerprint` and the grant's fingerprint (else `FAILED`, integrity error);
5. the policy version is still `published` (else `REVOKED POLICY_NOT_PUBLISHED`);
6. the resource still belongs to the request's tenant and its subject is still inside
   the requesting agent's **current** scope, re-read after every lock is held with the
   query the T1 facts use (else `REVOKED RESOURCE_OUT_OF_SCOPE`: the same terminal
   state and audit event as 5; TASK-015, contract C2 = A). T4 is the authorization's
   linearization point: a scope change committed before this read stops the effect,
   one committed after it does not;
7. the tool has an executor handler (an effectful tool without one: `FAILED
   UNSUPPORTED_TOOL`), the order exists in the request's tenant and the currencies
   match (else `FAILED`);
8. the cumulative amount per order (TASK-017, audit finding M01, PO decision C4 = B):
   the amount T1 serialized before this request, re-read under the order row lock
   (`cumulative_before_minor`, see `persistence.cumulative`), plus this request's
   verified amount, must not exceed the `cumulative_minor` T1 recorded and decided on.
   Greater, a recorded NULL (a pre-0012 `refund.create` row) or a current value that
   could not be computed: `FAILED CUMULATIVE_LIMIT_EXCEEDED`, no effect. Kept as a
   defence in depth before 10;
9. the refundable balance suffices (else `FAILED INSUFFICIENT_REFUNDABLE_BALANCE`);
10. the policy is re-evaluated (TASK-022, second external review R01, decision C4
    refined): the immutable version the request was decided under, read under its
    shared lock and verified against the hash T1 recorded, is evaluated at the
    **contractual cumulative** (the amount before this request in reservation order,
    `reservation_seq`, plus its own amount: exactly the value checked in 8). If that
    outcome is stricter than the one the request obtained (allow < require_approval <
    deny: `deny` after `allow` or an approved `require_approval`, or `require_approval`
    after `allow`), `FAILED POLICY_STRICTER_AT_EXECUTION`, no effect. The same or a less
    strict outcome never relaxes anything: the request continues under the effect it
    obtained. A missing row, a hash mismatch, an unparsable or invalid document or an
    evaluation error: `FAILED INTEGRITY_ERROR` (fail closed). See
    `reevaluate_for_execution`.

Why 10 exists: the policy model accepts thresholds in any direction, so a policy need
not be monotone in the amount (e.g. `deny` up to 1000, `require_approval` up to 2000,
`allow` above). A request authorized while an earlier reservation counted can see its
cumulative fall when that reservation is rejected or expires; check 8 (`<=`) passes,
yet the same policy would now deny it. 10 makes T4 enforce the policy itself at the
linearization point, whatever its shape.

Only when all pass does the service apply the effect, and it consumes the grant with a
conditional update bound to the same instant (`consumed_at = authorized_at`, only while
`expires_at > authorized_at`). The executor never receives arguments: everything here
comes from the database rows.
"""

import datetime
import hmac
import uuid
from dataclasses import dataclass
from enum import StrEnum

from agentguard.domain.actions import ActionState, args_fingerprint, normalized_args, resource_id
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import NonCanonicalValueError, canonical_text, sha256_hex
from agentguard.domain.evaluator import NO_MATCHING_RULE, Facts, PolicyMeta, evaluate
from agentguard.domain.policy import PolicyDocument, PolicyInvalidError, parse_policy
from agentguard.domain.strict_json import StrictJsonError, parse_strict_json
from agentguard.domain.tools import (
    RefundCreateArgsV1,
    ToolArgsError,
    ToolCall,
    UnknownToolError,
    is_read_only,
    validate_tool_call,
)

# Same bound as a POST /v1/actions body: stored arguments can never be longer.
MAX_STORED_ARGS_BYTES = 16 * 1024
# Same bound as T1's policy load (`persistence.policies.MAX_POLICY_DOCUMENT_BYTES`; the
# domain does not import persistence, a unit test keeps both equal).
MAX_POLICY_DOCUMENT_BYTES = 256 * 1024

# How restrictive an effect is (TASK-022): a re-evaluation may never rank above the
# effect the request obtained.
_RESTRICTIVENESS: dict[str, int] = {"allow": 0, "require_approval": 1, "deny": 2}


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
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_INTEGRITY_ERROR = "APPROVAL_INTEGRITY_ERROR"
    INTEGRITY_ERROR = "INTEGRITY_ERROR"
    POLICY_NOT_PUBLISHED = "POLICY_NOT_PUBLISHED"
    RESOURCE_OUT_OF_SCOPE = "RESOURCE_OUT_OF_SCOPE"
    UNSUPPORTED_TOOL = "UNSUPPORTED_TOOL"
    ORDER_NOT_FOUND = "ORDER_NOT_FOUND"
    CURRENCY_MISMATCH = "CURRENCY_MISMATCH"
    CUMULATIVE_LIMIT_EXCEEDED = "CUMULATIVE_LIMIT_EXCEEDED"  # TASK-017
    INSUFFICIENT_REFUNDABLE_BALANCE = "INSUFFICIENT_REFUNDABLE_BALANCE"
    # TASK-022 (R01): the policy re-evaluated at T4 is stricter than the obtained effect.
    POLICY_STRICTER_AT_EXECUTION = "POLICY_STRICTER_AT_EXECUTION"


@dataclass(frozen=True, slots=True)
class LockedGrant:
    id: uuid.UUID
    tenant_id: uuid.UUID
    action_request_id: uuid.UUID
    fingerprint: str
    status: GrantStatus
    expires_at: datetime.datetime  # judged against `authorized_at` only (grant_valid_at)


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
    # The cumulative amount T1 decided on (0012); None on rows from before 0012 and on
    # requests that are not `refund.create`.
    cumulative_minor: int | None
    # The hash of the policy version T1 decided under (TASK-022: T4 re-evaluates that
    # exact document); None only when no policy could be trusted (then never executing).
    policy_sha256: str | None


@dataclass(frozen=True, slots=True)
class LockedPolicy:
    """The request's policy version as T4 reads it, under the version's shared lock
    (TASK-022): its id, its document as stored (text, parsed strictly here) and the hash
    stored with it. Never trusted as is: `reevaluate_for_execution` verifies both hashes."""

    id: uuid.UUID
    document_text: str
    sha256: str


@dataclass(frozen=True, slots=True)
class LockedApproval:
    """The request's approval, read while the request row is locked (every writer of an
    approval locks its request first, so it cannot change during T4)."""

    id: uuid.UUID
    status: ApprovalStatus
    expires_at: datetime.datetime  # judged against `authorized_at` only (approval_valid_at)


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


def grant_valid_at(grant: LockedGrant, authorized_at: datetime.datetime) -> bool:
    """The grant's deadline is met at the authorization instant (strict: equal = expired)."""
    return authorized_at < grant.expires_at


def approval_valid_at(approval: LockedApproval, authorized_at: datetime.datetime) -> bool:
    """The approval's deadline is met at the authorization instant (strict: equal = expired)."""
    return authorized_at < approval.expires_at


def cumulative_within_recorded(
    recorded_minor: int | None, before_minor: int | None, amount_minor: int
) -> bool:
    """T4's cumulative re-check: the current cumulative amount (`before_minor` +
    `amount_minor`) is at most the one recorded in T1. Anything missing fails closed."""
    if type(recorded_minor) is not int or type(before_minor) is not int:
        return False
    return before_minor + amount_minor <= recorded_minor


def _obtained_failure(obtained_effect: str, approved: bool) -> ReasonCode | None:
    """The effect the request obtained does not authorize an execution at all."""
    if obtained_effect == "allow":
        return None
    if obtained_effect != "require_approval":
        return ReasonCode.APPROVAL_REQUIRED
    return None if approved is True else ReasonCode.APPROVAL_INTEGRITY_ERROR


def _verified_document(policy: LockedPolicy | None, meta: PolicyMeta) -> PolicyDocument | None:
    """The locked version's document, only if it is the version and the exact document
    (by hash) the request was decided under, and still a valid policy; else None."""
    if policy is None or policy.id != meta.policy_version_id:
        return None
    try:
        raw = parse_strict_json(policy.document_text.encode("utf-8"), MAX_POLICY_DOCUMENT_BYTES)
        computed = sha256_hex(raw)
    except (StrictJsonError, UnicodeEncodeError, NonCanonicalValueError):
        return None
    if computed != policy.sha256 or computed != meta.policy_sha256:
        return None
    try:
        return parse_policy(raw)
    except PolicyInvalidError:
        return None


def reevaluate_for_execution(
    policy: LockedPolicy | None,
    meta: PolicyMeta,
    call: ToolCall,
    cumulative_minor: int | None,
    obtained_effect: str,
    approved: bool,
) -> ReasonCode | None:
    """T4's policy re-evaluation (TASK-022, second external review R01). Pure.

    `policy` is the request's version read under its shared lock; `meta` names the
    version and hash the request was decided under (T1 recorded them); `call` is the
    verified stored call; `cumulative_minor` the contractual cumulative recomputed under
    the T4 locks (the amount before this request in reservation order plus its own);
    `obtained_effect` the effect T1 decided and `approved` whether a `require_approval`
    request holds a valid approval.

    Returns None when the execution may continue under the obtained effect (the
    re-evaluated outcome is the same or less strict: it never relaxes anything);
    `POLICY_STRICTER_AT_EXECUTION` when it is stricter (`deny` after `allow` or an
    approved `require_approval`, `require_approval` after `allow`). Fails closed: an
    obtained effect that authorizes nothing (`APPROVAL_REQUIRED`, or
    `APPROVAL_INTEGRITY_ERROR` for an unapproved `require_approval`), a read-only tool
    (never executed by T4), a missing or other version, a hash mismatch, an unparsable or
    invalid document, a missing cumulative or an evaluation error: `INTEGRITY_ERROR`.

    The facts are those of a request already in scope: T4 re-checked tenant and scope
    before (`subject_in_scope`), so the evaluator's guard passes and only the rules and
    the cumulative decide.
    """
    obtained = _obtained_failure(obtained_effect, approved)
    if obtained is not None:
        return obtained
    if is_read_only(call.tool_id, call.version):
        return ReasonCode.INTEGRITY_ERROR
    document = _verified_document(policy, meta)
    if document is None or type(cumulative_minor) is not int:
        return ReasonCode.INTEGRITY_ERROR
    facts = Facts(
        subject_in_scope=True, resource_tenant_matches=True, cumulative_minor=cumulative_minor
    )
    decision = evaluate(document, meta, call, facts)
    if decision.rule_id is None and decision.reason_code != NO_MATCHING_RULE:
        # A system decision (EVALUATION_ERROR, ...), not the policy's: fail closed.
        return ReasonCode.INTEGRITY_ERROR
    if _RESTRICTIVENESS[decision.effect] > _RESTRICTIVENESS[obtained_effect]:
        return ReasonCode.POLICY_STRICTER_AT_EXECUTION
    return None


def _authorization_failure(
    request: LockedRequest, approval: LockedApproval | None, authorized_at: datetime.datetime
) -> Conclude | None:
    """Why the request's effect does not (or no longer) authorize it, or None."""
    if request.effect == "allow":
        return None
    if request.effect != "require_approval":
        return Conclude(ActionState.FAILED, ReasonCode.APPROVAL_REQUIRED)
    if approval is None or approval.status is not ApprovalStatus.APPROVED:
        return Conclude(ActionState.FAILED, ReasonCode.APPROVAL_INTEGRITY_ERROR)
    if not approval_valid_at(approval, authorized_at):
        return Conclude(ActionState.EXPIRED, ReasonCode.APPROVAL_EXPIRED)
    return None


def decide_execution(
    grant: LockedGrant,
    request: LockedRequest,
    policy_status: str | None,
    order: LockedOrder | None,
    approval: LockedApproval | None = None,
    *,
    subject_in_scope: bool,
    authorized_at: datetime.datetime,
    cumulative_before_minor: int | None,
    policy: LockedPolicy | None,
) -> ExecutionDecision:
    """What T4 must do with these locked rows at `authorized_at` (see the module docstring).

    `approval` is the request's approval (None if it has none); it is only consulted for
    `require_approval` requests, for which None fails closed. `subject_in_scope` is the
    scope re-check read after the locks; `authorized_at` is the one database clock
    reading taken after every lock is held, and every deadline is judged against it;
    `cumulative_before_minor` is the order's cumulative amount before this request, read
    under the order row lock (None: not computable, fails closed); `policy` is the
    request's policy version read under its shared lock (None: not found, fails closed;
    TASK-022). All four are keyword-only without a default: never assumed.
    """
    if grant.status is not GrantStatus.ISSUED:
        return Refuse(ReasonCode.GRANT_NOT_USABLE)
    if not grant_valid_at(grant, authorized_at):
        if request.state is not ActionState.EXECUTING:
            # B04: never conclude a request T4 does not own (e.g. UNKNOWN after a gateway
            # timeout): the reconciler, after its grace, is the only writer for it.
            return Refuse(ReasonCode.GRANT_NOT_USABLE)
        return Conclude(ActionState.EXPIRED, ReasonCode.GRANT_EXPIRED)
    if request.state is not ActionState.EXECUTING:
        return Refuse(ReasonCode.REQUEST_NOT_EXECUTING)
    if is_read_only(request.tool_id, request.tool_version):
        # T3 never issues a grant for a read-only tool (the gateway serves it in R), so
        # one that exists was made outside the code paths (TASK-013, defence in depth).
        return Conclude(ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)
    failure = _authorization_failure(request, approval, authorized_at)
    if failure is not None:
        return failure

    call = verified_call(request, grant.fingerprint)
    if call is None:
        return Conclude(ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)

    if policy_status != "published":
        return Conclude(ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED)
    if subject_in_scope is not True:
        return Conclude(ActionState.REVOKED, ReasonCode.RESOURCE_OUT_OF_SCOPE)

    args = call.args
    if not isinstance(args, RefundCreateArgsV1):
        return Conclude(ActionState.FAILED, ReasonCode.UNSUPPORTED_TOOL)
    if order is None or order.id != args.order_id:
        return Conclude(ActionState.FAILED, ReasonCode.ORDER_NOT_FOUND)
    if order.currency != args.currency:
        return Conclude(ActionState.FAILED, ReasonCode.CURRENCY_MISMATCH)
    if not cumulative_within_recorded(
        request.cumulative_minor, cumulative_before_minor, args.amount_minor
    ):
        return Conclude(ActionState.FAILED, ReasonCode.CUMULATIVE_LIMIT_EXCEEDED)
    if order.refunded_minor + args.amount_minor > order.total_minor:
        return Conclude(ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE)

    # 10: the policy itself, at the contractual cumulative (TASK-022, R01).
    if request.policy_version_id is None or request.policy_sha256 is None:
        return Conclude(ActionState.FAILED, ReasonCode.INTEGRITY_ERROR)
    contractual = (
        None if cumulative_before_minor is None else cumulative_before_minor + args.amount_minor
    )
    approved = (
        approval is not None
        and approval.status is ApprovalStatus.APPROVED
        and approval_valid_at(approval, authorized_at)
    )
    stricter = reevaluate_for_execution(
        policy,
        PolicyMeta(request.policy_version_id, request.policy_sha256),
        call,
        contractual,
        request.effect,
        approved,
    )
    if stricter is not None:
        return Conclude(ActionState.FAILED, stricter)
    return ApplyRefund(args.order_id, args.amount_minor, args.currency)
