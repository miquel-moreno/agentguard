"""Audit trail: the event catalogue, the chain verifier and the evidence check
(TASK-010, completed in TASK-019). Pure: no I/O.

The catalogue is the single authoritative list of every `audit_events.event_type` the
code emits. For each event it records who may emit it (`actor_types`, and for a service
the fixed `service_actors` ids of the code paths that write it), the exact payload key
sets (`payload_shapes`, one per emitting code path) and what it does to the action
request's state (`leads_to`). Unit tests scan `src/` and keep the catalogue and the
emitters in sync in both directions.

The audit trail is an append-only record of what happened to each action request. In
the service's authorized transactions (T1-T4, R, the reconciler, revocation) every state
change of a request is written in the same transaction as exactly one audit event whose
`leads_to` is the new state, so the events of one request, replayed in id order from
RECEIVED through the state machine (`agentguard.domain.actions.TRANSITIONS`), must reach
the request's current state.

`verify_chain` checks one request's events against its row (`ChainContext`): the replay,
each event's shape, actor and values, the cardinality and order of the events, the
events each path requires (`action.approval_requested` for `require_approval`, an
earlier `action.grant_issued` for every T4 event) and the ids that link them.
`verify_request_evidence` checks the same events against the stored approval, grant and
refund rows. Both report every violation they find instead of stopping at the first.

What they prove is consistency, not authenticity (external audit M03/M04, see
docs/GUARANTEES.md): the trail is append-only against the normal roles, but a writer
with INSERT on `audit_events` can add a false event, and SHA-256 binds data without
authenticating its writer.

Payloads hold ids, reason codes and other fixed vocabulary only: never argument values,
API keys, key hashes, tokens or passwords (`FORBIDDEN_PAYLOAD_KEYS`). Key names alone do
not keep a value out (TASK-018, M02): `validate_payload_values` checks that every value
has its catalogued shape (`VALUE_SHAPES`); `verify_chain` runs it on every event.
Violation details are built from catalogue values, state names and key names, never
from payload values or actor ids.
"""

import datetime
import json
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Final, get_args

from agentguard.auth.keys import PREFIX_PATTERN
from agentguard.auth.principal import PRINCIPAL_NAME_PATTERN, PrincipalType
from agentguard.domain.actions import FINAL_STATES, INITIAL_STATE, ActionState, can_transition
from agentguard.domain.approvals import ApprovalStatus, GrantReason, ReviewReason
from agentguard.domain.execution import GrantStatus
from agentguard.domain.execution import ReasonCode as ExecutionReason
from agentguard.domain.policy import REASON_CODE_PATTERN, SYSTEM_REASON_CODES, Effect
from agentguard.domain.reads import ReadReason
from agentguard.domain.reconcile import ResolveReason
from agentguard.domain.revocation import RevocationReason, RevocationScope, valid_operator
from agentguard.domain.tools import TOOL_SPECS, is_read_only


class ActorType(StrEnum):
    AGENT = "agent"
    REVIEWER = "reviewer"
    SERVICE = "service"  # actor_id "gateway", "executor" or "reconciler"
    OPERATOR_CLI = "operator-cli"


class EventType(StrEnum):
    # Action requests (correlated: one correlation id per request chain).
    REQUESTED = "action.requested"
    APPROVAL_REQUESTED = "action.approval_requested"
    APPROVED = "action.approved"
    REJECTED = "action.rejected"
    APPROVAL_EXPIRED = "action.approval_expired"
    GRANT_ISSUED = "action.grant_issued"
    EXECUTED = "action.executed"
    EXPIRED = "action.expired"
    REVOKED = "action.revoked"
    FAILED = "action.failed"
    INTEGRITY_ERROR = "action.integrity_error"
    OUTCOME_UNKNOWN = "action.outcome_unknown"
    EXECUTION_REFUSED = "action.execution_refused"
    READ_SERVED = "action.read_served"
    # API credentials (operator CLI; no correlation id, not part of a request chain).
    CREDENTIAL_ISSUED = "api_credential.issued"
    CREDENTIAL_REVOKED = "api_credential.revoked"
    # Policy versions (revocation CLI; no correlation id, not part of a request chain).
    POLICY_REVOKED = "policy.revoked"
    # Reviewer console accounts (account CLI, TASK-041; no request, no correlation id).
    CONSOLE_ACCOUNT_CREATED = "console_account.created"
    CONSOLE_ACCOUNT_DISABLED = "console_account.disabled"
    CONSOLE_ACCOUNT_RESET = "console_account.reset"


class Initial(Enum):
    """`action.requested` leads to the initial state of its decision's effect
    (`INITIAL_STATE[payload["effect"]]`): DENIED, PENDING_APPROVAL or AUTHORIZED."""

    BY_EFFECT = "by_effect"


# Never allowed as a payload key, at any depth: argument values and secrets.
FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "arguments",
        "args",
        "args_canonical",
        "amount_minor",
        "currency",
        "order_id",
        "key",
        "key_hash",
        "token",
        "password",
    }
)


@dataclass(frozen=True, slots=True)
class EventSpec:
    event_type: EventType
    actor_types: frozenset[ActorType]
    payload_shapes: tuple[frozenset[str], ...]  # each one an exact key set
    leads_to: ActionState | Initial | None  # None: the request's state does not change
    request_scoped: bool = True  # False: not part of an action request's chain
    # States the event may be written in, on top of the state machine; None: any state
    # the transition to `leads_to` is legal from. Used to keep AUTHORIZED -> SUCCEEDED
    # (legal only for read-only tools) to `action.read_served`.
    from_states: frozenset[ActionState] | None = None
    # The `actor_id`s a SERVICE actor may write this event as: the fixed ids of the code
    # paths that emit it (TASK-019). Empty when no service writes the event. The other
    # actor types are checked against the request (agent), the payload's `reviewer_id`
    # (reviewer) or the revoke CLI's operator-name pattern (operator-cli).
    service_actors: frozenset[str] = frozenset()


def _keys(*names: str) -> frozenset[str]:
    return frozenset(names)


_SERVICE = frozenset({ActorType.SERVICE})

# Service actor ids, from the emitting modules (a unit test derives them from the source).
_GATEWAY = "gateway"  # T1, T2, T3, R and the dispatcher (agentguard.persistence.*)
_EXECUTOR = "executor"  # T4 (agentguard.executor.service)
_RECONCILER = "reconciler"  # agentguard.persistence.reconcile
SERVICE_ACTOR_IDS: Final = frozenset({_GATEWAY, _EXECUTOR, _RECONCILER})


def _by(*actor_ids: str) -> frozenset[str]:
    return frozenset(actor_ids)


class Channel(StrEnum):
    """The door a reviewer's decision came through (ADR-004 §5, DR-12; TASK-044). Only the
    console's is recorded: a decision taken with an API key has no `channel` key at all."""

    CONSOLE = "console"


# T2 (gateway, persistence.approvals): one shape for every reviewer decision outcome.
_T2 = _keys("request_id", "approval_id", "reason_code", "reviewer_id", "reviewer_correlation_id")
# T2 when the decision came through the console's routes (TASK-044): the same keys and
# `channel`, set by the gateway. On `action.approval_expired` and `action.revoked` it records
# the channel of the attempt, not an approval. Only the actors of `CONSOLE_SHAPE_ACTORS`.
_T2_CONSOLE = _T2 | {"channel"}
CONSOLE_SHAPE: Final = _T2_CONSOLE
# T3 (gateway, persistence.grants) ending without a grant, and the gateway's UNKNOWN.
_GATEWAY_END = _keys("request_id", "reason_code")
# T4 (executor, executor.service): `approval_id` is added on conclusions of a request
# that has an approval (effect require_approval).
_T4 = _keys("request_id", "grant_id", "reason_code")
_T4_APPROVAL = _T4 | {"approval_id"}
# Reconciler (gateway role, persistence.reconcile) expiring an overdue PENDING approval.
# Its other events reuse the T4 shape (stuck execution) and the gateway shape (abandoned
# dispatch) of `action.expired`.
_RECONCILER_APPROVAL = _keys("request_id", "approval_id", "reason_code")
# Revocation CLI (persistence.revocation): `revocation` is "policy" or "action".
_OPERATOR_REVOCATION = _keys("request_id", "reason_code", "revocation")

_SPECS = (
    EventSpec(
        EventType.REQUESTED,
        frozenset({ActorType.AGENT}),
        (_keys("request_id", "tool_id", "tool_version", "effect", "reason_code"),),
        Initial.BY_EFFECT,
    ),
    # T1 (gateway, persistence.actions), with the approval row.
    EventSpec(
        EventType.APPROVAL_REQUESTED,
        _SERVICE,
        (_keys("request_id", "approval_id", "expires_at"),),
        None,
        service_actors=_by(_GATEWAY),
    ),
    EventSpec(
        EventType.APPROVED,
        frozenset({ActorType.REVIEWER}),
        (_T2, _T2_CONSOLE),
        ActionState.AUTHORIZED,
    ),
    EventSpec(
        EventType.REJECTED,
        frozenset({ActorType.REVIEWER}),
        (_T2, _T2_CONSOLE),
        ActionState.REJECTED,
    ),
    # T2 (reviewer decided after the deadline) or the reconciler (deadline passed).
    EventSpec(
        EventType.APPROVAL_EXPIRED,
        _SERVICE,
        (_T2, _T2_CONSOLE, _RECONCILER_APPROVAL),
        ActionState.EXPIRED,
        service_actors=_by(_GATEWAY, _RECONCILER),
    ),
    # T3 (gateway, persistence.grants), with the grant row.
    EventSpec(
        EventType.GRANT_ISSUED,
        _SERVICE,
        (_keys("request_id", "grant_id"),),
        ActionState.EXECUTING,
        service_actors=_by(_GATEWAY),
    ),
    EventSpec(
        EventType.EXECUTED,
        _SERVICE,
        (_T4 | {"refund_id"},),
        ActionState.SUCCEEDED,
        from_states=frozenset({ActionState.EXECUTING, ActionState.UNKNOWN}),
        service_actors=_by(_EXECUTOR),
    ),
    # Transaction R (gateway, persistence.reads): a read-only tool's request served
    # without a grant or the executor (TASK-013). The payload never holds the result.
    EventSpec(
        EventType.READ_SERVED,
        _SERVICE,
        (_GATEWAY_END,),
        ActionState.SUCCEEDED,
        from_states=frozenset({ActionState.AUTHORIZED}),
        service_actors=_by(_GATEWAY),
    ),
    # T3 (approval not valid), T4 (grant or approval expired) or the reconciler (stuck
    # execution: T4 shape; abandoned dispatch: gateway shape).
    EventSpec(
        EventType.EXPIRED,
        _SERVICE,
        (_GATEWAY_END, _T4, _T4_APPROVAL),
        ActionState.EXPIRED,
        service_actors=_by(_GATEWAY, _EXECUTOR, _RECONCILER),
    ),
    # T2 (policy revoked before approve), T3 or R (policy no longer published), T4, or
    # the revocation CLI (operator-cli, actor id = the operator's name).
    EventSpec(
        EventType.REVOKED,
        frozenset({ActorType.SERVICE, ActorType.OPERATOR_CLI}),
        (_T2, _T2_CONSOLE, _GATEWAY_END, _T4, _T4_APPROVAL, _OPERATOR_REVOCATION),
        ActionState.REVOKED,
        service_actors=_by(_GATEWAY, _EXECUTOR),
    ),
    # T4 conclusions without an effect that are not expiry, revocation or integrity:
    # UNSUPPORTED_TOOL, ORDER_NOT_FOUND, CURRENCY_MISMATCH, CUMULATIVE_LIMIT_EXCEEDED
    # (TASK-017; the payload carries the reason code only, never an amount),
    # INSUFFICIENT_REFUNDABLE_BALANCE and POLICY_STRICTER_AT_EXECUTION (TASK-022: the
    # re-evaluated policy is stricter than the obtained effect; legitimate after
    # `action.grant_issued` on an `allow` request or after `action.approved`).
    EventSpec(
        EventType.FAILED,
        _SERVICE,
        (_T4, _T4_APPROVAL),
        ActionState.FAILED,
        service_actors=_by(_EXECUTOR),
    ),
    EventSpec(
        EventType.INTEGRITY_ERROR,
        _SERVICE,
        (_T4, _T4_APPROVAL),
        ActionState.FAILED,
        service_actors=_by(_EXECUTOR),
    ),
    # The dispatcher (gateway, persistence.grants) after a failed call to the executor.
    EventSpec(
        EventType.OUTCOME_UNKNOWN,
        _SERVICE,
        (_GATEWAY_END,),
        ActionState.UNKNOWN,
        service_actors=_by(_GATEWAY),
    ),
    # T4 refused a call (grant not usable, request not EXECUTING): nothing changed.
    EventSpec(EventType.EXECUTION_REFUSED, _SERVICE, (_T4,), None, service_actors=_by(_EXECUTOR)),
    EventSpec(
        EventType.CREDENTIAL_ISSUED,
        frozenset({ActorType.OPERATOR_CLI}),
        (_keys("credential_id", "key_prefix", "principal_type", "principal_id", "principal_name"),),
        None,
        request_scoped=False,
    ),
    EventSpec(
        EventType.CREDENTIAL_REVOKED,
        frozenset({ActorType.OPERATOR_CLI}),
        (_keys("credential_id", "key_prefix", "principal_type", "principal_id"),),
        None,
        request_scoped=False,
    ),
    EventSpec(
        EventType.POLICY_REVOKED,
        frozenset({ActorType.OPERATOR_CLI}),
        (_keys("policy_version_id", "reason_code", "requests_revoked"),),
        None,
        request_scoped=False,
    ),
    *(
        EventSpec(
            event_type,
            frozenset({ActorType.OPERATOR_CLI}),
            (_keys("account_id", "reviewer_id"),),
            None,
            request_scoped=False,
        )
        for event_type in (
            EventType.CONSOLE_ACCOUNT_CREATED,
            EventType.CONSOLE_ACCOUNT_DISABLED,
            EventType.CONSOLE_ACCOUNT_RESET,
        )
    ),
)

CATALOGUE: Mapping[str, EventSpec] = MappingProxyType(
    {spec.event_type.value: spec for spec in _SPECS}
)

# The console shape (`_T2` plus `channel`) belongs to T2's reviewer branch only, so each of its
# four events may carry it only as the actor T2 writes it as: the human reviewer for a
# decision, the service `gateway` for an expiry or a revocation found by the attempt (DR-12).
# The reconciler, the executor, the revocation CLI and an agent never write it. The second
# value is the service's actor id; None for a reviewer, whose id `_check_actor_id` checks.
CONSOLE_SHAPE_ACTORS: Mapping[str, tuple[ActorType, str | None]] = MappingProxyType(
    {
        EventType.APPROVED.value: (ActorType.REVIEWER, None),
        EventType.REJECTED.value: (ActorType.REVIEWER, None),
        EventType.APPROVAL_EXPIRED.value: (ActorType.SERVICE, _GATEWAY),
        EventType.REVOKED.value: (ActorType.SERVICE, _GATEWAY),
    }
)


# --- chain verifier -----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One stored audit event, as the verifier needs it."""

    id: int
    event_type: str
    actor_type: str
    actor_id: str
    correlation_id: uuid.UUID | None
    payload: Mapping[str, object]


class ViolationKind(StrEnum):
    FIRST_EVENT_NOT_REQUESTED = "FIRST_EVENT_NOT_REQUESTED"
    UNKNOWN_EVENT_TYPE = "UNKNOWN_EVENT_TYPE"  # not in the catalogue or not request-scoped
    ILLEGAL_TRANSITION = "ILLEGAL_TRANSITION"
    INVALID_EFFECT = "INVALID_EFFECT"  # action.requested with an effect it cannot have
    FINAL_STATE_MISMATCH = "FINAL_STATE_MISMATCH"
    MULTIPLE_CORRELATION_IDS = "MULTIPLE_CORRELATION_IDS"
    MISSING_CORRELATION_ID = "MISSING_CORRELATION_ID"
    MULTIPLE_REQUEST_IDS = "MULTIPLE_REQUEST_IDS"
    ACTOR_NOT_ALLOWED = "ACTOR_NOT_ALLOWED"
    PAYLOAD_KEYS_MISMATCH = "PAYLOAD_KEYS_MISMATCH"
    FORBIDDEN_PAYLOAD_KEY = "FORBIDDEN_PAYLOAD_KEY"
    # action.read_served for a tool that is not read-only, or action.grant_issued for
    # one that is (read-only tools never get a grant; TASK-013).
    TOOL_KIND_MISMATCH = "TOOL_KIND_MISMATCH"

    # --- TASK-019 (M03): cardinality and order -------------------------------------------
    DUPLICATE_REQUESTED = "DUPLICATE_REQUESTED"
    DUPLICATE_APPROVAL_REQUESTED = "DUPLICATE_APPROVAL_REQUESTED"
    DUPLICATE_GRANT_ISSUED = "DUPLICATE_GRANT_ISSUED"
    DUPLICATE_TERMINAL_EVENT = "DUPLICATE_TERMINAL_EVENT"  # a second event into a final state
    EVENT_AFTER_TERMINAL = "EVENT_AFTER_TERMINAL"  # anything but execution_refused
    # --- presence by path --------------------------------------------------------------
    # require_approval left PENDING_APPROVAL without an earlier action.approval_requested.
    MISSING_APPROVAL_REQUESTED = "MISSING_APPROVAL_REQUESTED"
    UNEXPECTED_APPROVAL_REQUESTED = "UNEXPECTED_APPROVAL_REQUESTED"  # effect is not approval
    MISSING_GRANT_ISSUED = "MISSING_GRANT_ISSUED"  # a T4 event without an earlier grant
    # --- identity links ----------------------------------------------------------------
    GRANT_ID_MISMATCH = "GRANT_ID_MISMATCH"  # differs from action.grant_issued's
    APPROVAL_ID_MISMATCH = "APPROVAL_ID_MISMATCH"  # differs from action.approval_requested's
    REQUEST_FACTS_MISMATCH = "REQUEST_FACTS_MISMATCH"  # action.requested vs the request row
    # --- actors ------------------------------------------------------------------------
    AGENT_ID_MISMATCH = "AGENT_ID_MISMATCH"  # agent actor id is not the request's agent
    REVIEWER_ID_MISMATCH = "REVIEWER_ID_MISMATCH"  # reviewer actor id is not reviewer_id
    SERVICE_ACTOR_NOT_ALLOWED = "SERVICE_ACTOR_NOT_ALLOWED"  # not in the event's set
    OPERATOR_ID_INVALID = "OPERATOR_ID_INVALID"  # not a revoke-CLI operator name
    # The console shape written by an actor that is not T2's for that event (TASK-044).
    CHANNEL_ACTOR_NOT_ALLOWED = "CHANNEL_ACTOR_NOT_ALLOWED"
    # --- values ------------------------------------------------------------------------
    PAYLOAD_VALUE_INVALID = "PAYLOAD_VALUE_INVALID"  # validate_payload_values (TASK-018)

    # --- verify_request_evidence: the chain against the stored rows --------------------
    # An approval_id is not the row's, or an approval row has no approval_requested.
    APPROVAL_ROW_MISMATCH = "APPROVAL_ROW_MISMATCH"
    # An event's correlation id is not the request row's `correlation_id` (TASK-020).
    CORRELATION_ID_MISMATCH = "CORRELATION_ID_MISMATCH"
    GRANT_ROW_MISMATCH = "GRANT_ROW_MISMATCH"  # a grant_id is not the row's, or no event
    REFUND_ROW_MISMATCH = "REFUND_ROW_MISMATCH"  # executed.refund_id is not the row's
    REFUND_ROW_MISSING = "REFUND_ROW_MISSING"  # SUCCEEDED refund.create without a refund
    REFUND_ROW_UNEXPECTED = "REFUND_ROW_UNEXPECTED"  # a refund for any other request
    REFUND_ARGUMENTS_MISMATCH = "REFUND_ARGUMENTS_MISMATCH"  # vs the request's arguments
    GRANT_STATUS_MISMATCH = "GRANT_STATUS_MISMATCH"  # effectful: CONSUMED <=> SUCCEEDED
    APPROVAL_STATUS_MISMATCH = "APPROVAL_STATUS_MISMATCH"  # approval SUCCEEDED, not APPROVED


@dataclass(frozen=True, slots=True)
class ChainContext:
    """The request row a chain belongs to: what its events are checked against."""

    request_id: uuid.UUID
    agent_id: uuid.UUID
    tool_id: str
    tool_version: int
    effect: str


@dataclass(frozen=True, slots=True)
class RequestSnapshot:
    """The `action_requests` columns the evidence check reads."""

    id: uuid.UUID
    agent_id: uuid.UUID
    tool_id: str
    tool_version: int
    effect: str
    state: ActionState
    args_canonical: str
    correlation_id: uuid.UUID  # every event of the request carries it (TASK-020)

    def chain_context(self) -> ChainContext:
        return ChainContext(self.id, self.agent_id, self.tool_id, self.tool_version, self.effect)


@dataclass(frozen=True, slots=True)
class ApprovalSnapshot:
    id: uuid.UUID
    status: str


@dataclass(frozen=True, slots=True)
class GrantSnapshot:
    id: uuid.UUID
    status: str


@dataclass(frozen=True, slots=True)
class RefundSnapshot:
    id: uuid.UUID
    order_id: uuid.UUID
    amount_minor: int
    currency: str


@dataclass(frozen=True, slots=True)
class ChainViolation:
    kind: ViolationKind
    event_id: int | None  # None: about the chain as a whole
    detail: str  # fixed text, state names and key names only

    def as_json(self) -> dict[str, str | int | None]:
        return {"kind": self.kind.value, "event_id": self.event_id, "detail": self.detail}


def forbidden_keys(payload: Mapping[str, object]) -> frozenset[str]:
    """Forbidden keys anywhere in `payload`, including nested objects and arrays."""
    found: set[str] = set()
    pending: list[object] = [payload]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            found.update(k for k in item if k in FORBIDDEN_PAYLOAD_KEYS)
            pending.extend(item.values())
        elif isinstance(item, list | tuple):
            pending.extend(item)
    return frozenset(found)


# --- payload value shapes (TASK-018) ------------------------------------------------------

# `action.outcome_unknown` causes: the values of `agentguard.executor.client.
# UnavailableCode` (kept here so the domain does not import the HTTP client; a unit test
# keeps both equal).
OUTCOME_UNKNOWN_CAUSES: Final = frozenset(
    {"TIMEOUT", "CONNECTION_ERROR", "HTTP_STATUS", "INVALID_RESPONSE"}
)

# Every reason code the code writes to an audit payload, from the enums that produce them.
KNOWN_REASON_CODES: Final = frozenset(
    {
        *SYSTEM_REASON_CODES,
        *(c.value for c in ExecutionReason),
        *(c.value for c in GrantReason),
        *(c.value for c in ReviewReason),
        *(c.value for c in ReadReason),
        *(c.value for c in ResolveReason),
        *(c.value for c in RevocationReason),
        *OUTCOME_UNKNOWN_CAUSES,
    }
)

_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")
_RULE_REASON_CODE = re.compile(REASON_CODE_PATTERN)
# Principal names as operators create them (`support-bot`, `reviewer-alice`): no spaces,
# no free text. The same pattern is the database's CHECK on both principal tables (0013).
_PRINCIPAL_NAME = re.compile(PRINCIPAL_NAME_PATTERN)
_EFFECTS: Final = frozenset(get_args(Effect))
_TOOL_IDS: Final = frozenset(tool_id for tool_id, _version in TOOL_SPECS)
_PRINCIPAL_TYPES: Final = frozenset(t.value for t in PrincipalType)
_REVOCATION_SCOPES: Final = frozenset(s.value for s in RevocationScope)

# (event_type, value) -> the fixed problem, or None when the value has its shape.
_Check = Callable[[str, object], str | None]


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _uuid(_event: str, value: object) -> str | None:
    text = _text(value)
    return None if text is not None and _UUID_TEXT.fullmatch(text) else "not a hyphenated UUID"


def _reason(event: str, value: object) -> str | None:
    text = _text(value)
    if text is not None and text in KNOWN_REASON_CODES:
        return None
    # A rule's own reason code (policy vocabulary, validated when the policy is loaded)
    # can only be the decision recorded by `action.requested`.
    if event == EventType.REQUESTED and text is not None and _RULE_REASON_CODE.fullmatch(text):
        return None
    return "not a known reason code"


def _member(allowed: frozenset[str], problem: str) -> _Check:
    def check(_event: str, value: object) -> str | None:
        text = _text(value)
        return None if text is not None and text in allowed else problem

    return check


def _pattern(pattern: re.Pattern[str], problem: str) -> _Check:
    def check(_event: str, value: object) -> str | None:
        text = _text(value)
        return None if text is not None and pattern.fullmatch(text) else problem

    return check


def _tool_version(_event: str, value: object) -> str | None:
    return None if type(value) is int and value >= 1 else "not a positive int"


def _count(_event: str, value: object) -> str | None:
    return None if type(value) is int and value >= 0 else "not a non-negative int"


def _timestamp(_event: str, value: object) -> str | None:
    text = _text(value)
    try:
        parsed = None if text is None else datetime.datetime.fromisoformat(text)
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        return "not an ISO 8601 timestamp with a UTC offset"
    return None


VALUE_SHAPES: Mapping[str, _Check] = MappingProxyType(
    {
        "request_id": _uuid,
        "approval_id": _uuid,
        "grant_id": _uuid,
        "refund_id": _uuid,
        "reviewer_id": _uuid,
        "reviewer_correlation_id": _uuid,
        "credential_id": _uuid,
        "principal_id": _uuid,
        "account_id": _uuid,
        "policy_version_id": _uuid,
        "tool_id": _member(_TOOL_IDS, "not a registered tool"),
        "tool_version": _tool_version,
        "effect": _member(_EFFECTS, "not a known effect"),
        "reason_code": _reason,
        "expires_at": _timestamp,
        "revocation": _member(_REVOCATION_SCOPES, "not a revocation scope"),
        "key_prefix": _pattern(PREFIX_PATTERN, "not a key prefix"),
        "principal_type": _member(_PRINCIPAL_TYPES, "not a principal type"),
        "principal_name": _pattern(_PRINCIPAL_NAME, "not a principal name"),
        "requests_revoked": _count,
        "channel": _member(frozenset(c.value for c in Channel), "not a known channel"),
    }
)


_UNCATALOGUED_KEY: Final = "not a catalogued payload key"


def validate_payload_values(event_type: str, payload: Mapping[str, object]) -> tuple[str, ...]:
    """Every value of `payload` against its catalogued shape. Pure.

    Returns one `"<key>: <fixed problem>"` per violation, sorted; `()` when the payload
    is valid. Never quotes a value. Checks values, not the key set (`verify_chain` does
    that for request chains): an uncatalogued event type or a key without a shape is a
    violation too. `tool_id` and `tool_version` must name a registered tool together.
    """
    if event_type not in CATALOGUE:
        return ("event_type: not catalogued",)
    found: list[str] = []
    for key, value in payload.items():
        check = VALUE_SHAPES.get(key)
        problem = _UNCATALOGUED_KEY if check is None else check(event_type, value)
        if problem is not None:
            found.append(f"{key}: {problem}")
    tool_id, version = payload.get("tool_id"), payload.get("tool_version")
    if (
        isinstance(tool_id, str)
        and type(version) is int
        and tool_id in _TOOL_IDS
        and (tool_id, version) not in TOOL_SPECS
    ):
        found.append("tool_version: not a registered version of the tool")
    return tuple(sorted(found))


def _target(spec: EventSpec, event: AuditRecord) -> ActionState | None:
    if isinstance(spec.leads_to, Initial):
        effect = event.payload.get("effect")
        return next((s for e, s in INITIAL_STATE.items() if e == effect), None)
    return spec.leads_to


def _check_event(event: AuditRecord, spec: EventSpec) -> list[ChainViolation]:
    found: list[ChainViolation] = []
    if event.correlation_id is None:
        found.append(
            ChainViolation(ViolationKind.MISSING_CORRELATION_ID, event.id, "no correlation id")
        )
    if event.actor_type not in {actor.value for actor in spec.actor_types}:
        allowed = ", ".join(sorted(actor.value for actor in spec.actor_types))
        found.append(
            ChainViolation(
                ViolationKind.ACTOR_NOT_ALLOWED, event.id, f"{spec.event_type}: allowed {allowed}"
            )
        )
    forbidden = forbidden_keys(event.payload)
    if forbidden:
        found.append(
            ChainViolation(
                ViolationKind.FORBIDDEN_PAYLOAD_KEY, event.id, ", ".join(sorted(forbidden))
            )
        )
    if frozenset(event.payload) not in spec.payload_shapes:
        found.append(
            ChainViolation(
                ViolationKind.PAYLOAD_KEYS_MISMATCH,
                event.id,
                f"{spec.event_type}: payload keys differ from the catalogue",
            )
        )
    return found


def _check_actor_id(
    event: AuditRecord, spec: EventSpec, context: ChainContext
) -> list[ChainViolation]:
    """The actor id against the request (agent), the payload (reviewer), the event's
    service set or the revoke CLI's pattern (operator-cli). Only for an actor type the
    event allows: a disallowed type is ACTOR_NOT_ALLOWED already. Never quotes the id."""
    if event.actor_type not in {actor.value for actor in spec.actor_types}:
        return []
    kind: ViolationKind | None = None
    detail = ""
    match ActorType(event.actor_type):
        case ActorType.AGENT:
            if event.actor_id != str(context.agent_id):
                kind, detail = ViolationKind.AGENT_ID_MISMATCH, "actor id is not the agent"
        case ActorType.REVIEWER:
            if event.actor_id != event.payload.get("reviewer_id"):
                kind, detail = ViolationKind.REVIEWER_ID_MISMATCH, "actor id is not reviewer_id"
        case ActorType.SERVICE:
            if event.actor_id not in spec.service_actors:
                allowed = ", ".join(sorted(spec.service_actors))
                kind, detail = ViolationKind.SERVICE_ACTOR_NOT_ALLOWED, f"allowed {allowed}"
        case ActorType.OPERATOR_CLI:
            if not valid_operator(event.actor_id):
                kind, detail = ViolationKind.OPERATOR_ID_INVALID, "not an operator name"
    return [] if kind is None else [ChainViolation(kind, event.id, f"{spec.event_type}: {detail}")]


def _check_channel(event: AuditRecord, spec: EventSpec) -> list[ChainViolation]:
    """The console shape only as T2 writes it (`CONSOLE_SHAPE_ACTORS`, DR-12). A `channel` key
    in any other key set is PAYLOAD_KEYS_MISMATCH already, and a wrong value is
    PAYLOAD_VALUE_INVALID. Never quotes the actor id."""
    if frozenset(event.payload) != CONSOLE_SHAPE:
        return []
    expected = CONSOLE_SHAPE_ACTORS.get(spec.event_type.value)
    if expected is not None:
        actor_type, actor_id = expected
        if event.actor_type == actor_type.value and actor_id in (None, event.actor_id):
            return []
    return [
        ChainViolation(
            ViolationKind.CHANNEL_ACTOR_NOT_ALLOWED,
            event.id,
            f"{spec.event_type}: the console shape is not T2's for this actor",
        )
    ]


def _check_values(event: AuditRecord, spec: EventSpec) -> list[ChainViolation]:
    """`validate_payload_values` on the event. A key outside the catalogue is a key-set
    problem (PAYLOAD_KEYS_MISMATCH), not reported again here, so the detail only ever
    names catalogued keys and fixed texts."""
    problems = [
        problem
        for problem in validate_payload_values(event.event_type, event.payload)
        if not problem.endswith(f": {_UNCATALOGUED_KEY}")
    ]
    if not problems:
        return []
    detail = f"{spec.event_type}: {'; '.join(problems)}"
    return [ChainViolation(ViolationKind.PAYLOAD_VALUE_INVALID, event.id, detail)]


_REQUEST_FACTS: Final = ("tool_id", "tool_version", "effect")


def _check_requested(events: Sequence[AuditRecord], context: ChainContext) -> list[ChainViolation]:
    """Exactly one `action.requested`, first, recording the request row's decision."""
    found: list[ChainViolation] = []
    if not events or events[0].event_type != EventType.REQUESTED.value:
        found.append(
            ChainViolation(
                ViolationKind.FIRST_EVENT_NOT_REQUESTED,
                events[0].id if events else None,
                f"the chain must start with {EventType.REQUESTED.value}",
            )
        )
    requested = [e for e in events if e.event_type == EventType.REQUESTED.value]
    found.extend(
        ChainViolation(
            ViolationKind.DUPLICATE_REQUESTED, e.id, f"more than one {EventType.REQUESTED.value}"
        )
        for e in requested[1:]
    )
    if requested:
        row = {
            "tool_id": context.tool_id,
            "tool_version": context.tool_version,
            "effect": context.effect,
        }
        differ = [k for k in _REQUEST_FACTS if requested[0].payload.get(k) != row[k]]
        if differ:
            found.append(
                ChainViolation(
                    ViolationKind.REQUEST_FACTS_MISMATCH,
                    requested[0].id,
                    f"{EventType.REQUESTED.value}: {', '.join(differ)} differ from the request",
                )
            )
    return found


def _check_ids(events: Sequence[AuditRecord], context: ChainContext) -> list[ChainViolation]:
    """One correlation id; one request id, and it is the request's own."""
    found: list[ChainViolation] = []
    correlation_ids = {e.correlation_id for e in events if e.correlation_id is not None}
    if len(correlation_ids) > 1:
        found.append(
            ChainViolation(
                ViolationKind.MULTIPLE_CORRELATION_IDS,
                None,
                f"{len(correlation_ids)} distinct correlation ids",
            )
        )
    request_ids = {str(e.payload.get("request_id")) for e in events} | {str(context.request_id)}
    if len(request_ids) > 1:
        found.append(
            ChainViolation(
                ViolationKind.MULTIPLE_REQUEST_IDS,
                None,
                f"{len(request_ids)} distinct request ids, the request's own included",
            )
        )
    return found


# Events T4 writes with the grant it was called with: each needs an earlier
# `action.grant_issued` with the same id (as does any other event carrying a grant_id:
# T4's or the reconciler's action.expired, T4's action.revoked).
_GRANT_BOUND: Final = frozenset(
    {
        EventType.EXECUTED,
        EventType.FAILED,
        EventType.INTEGRITY_ERROR,
        EventType.EXECUTION_REFUSED,
    }
)
_APPROVAL: Final = "require_approval"


@dataclass(slots=True)
class _Links:
    """What the walk has seen so far: the anchors the later events must match."""

    effect: str
    approval_requested: int = 0
    approval_id: object = None
    left_pending: bool = False
    grants_issued: int = 0
    grant_id: object = None


def _check_links(event: AuditRecord, spec: EventSpec, links: _Links) -> list[ChainViolation]:
    """Presence by path, at-most-once auxiliary events and the approval and grant ids
    that tie the events of one request together (TASK-019)."""
    found: list[ChainViolation] = []
    event_type = spec.event_type
    payload = event.payload

    def add(violation: ViolationKind, detail: str) -> None:
        found.append(ChainViolation(violation, event.id, f"{event_type}: {detail}"))

    if event_type is EventType.APPROVAL_REQUESTED:
        links.approval_requested += 1
        if links.effect != _APPROVAL:
            add(ViolationKind.UNEXPECTED_APPROVAL_REQUESTED, "the effect is not require_approval")
        elif links.approval_requested > 1:
            add(ViolationKind.DUPLICATE_APPROVAL_REQUESTED, "more than one")
        if links.approval_requested == 1:
            links.approval_id = payload.get("approval_id")
    elif event_type is not EventType.REQUESTED:
        if links.effect == _APPROVAL and not links.left_pending:
            links.left_pending = True
            if links.approval_requested == 0:
                add(
                    ViolationKind.MISSING_APPROVAL_REQUESTED,
                    f"no earlier {EventType.APPROVAL_REQUESTED.value}",
                )
        if "approval_id" in payload:
            if links.approval_requested and payload["approval_id"] != links.approval_id:
                add(ViolationKind.APPROVAL_ID_MISMATCH, "approval_id differs")
            elif not links.approval_requested and links.effect != _APPROVAL:
                add(ViolationKind.APPROVAL_ID_MISMATCH, "approval_id on a request without one")

    if event_type is EventType.GRANT_ISSUED:
        links.grants_issued += 1
        if links.grants_issued > 1:
            add(ViolationKind.DUPLICATE_GRANT_ISSUED, "more than one")
        else:
            links.grant_id = payload.get("grant_id")
    elif event_type in _GRANT_BOUND or "grant_id" in payload:
        if not links.grants_issued:
            add(ViolationKind.MISSING_GRANT_ISSUED, f"no earlier {EventType.GRANT_ISSUED.value}")
        elif "grant_id" in payload and payload["grant_id"] != links.grant_id:
            add(ViolationKind.GRANT_ID_MISMATCH, "grant_id differs")
    return found


def _tool_kind_mismatch(spec: EventSpec, read_only: bool) -> str | None:
    if spec.event_type is EventType.READ_SERVED and not read_only:
        return f"{spec.event_type}: the requested tool is not read-only"
    if spec.event_type is EventType.GRANT_ISSUED and read_only:
        return f"{spec.event_type}: the requested tool is read-only"
    return None


def verify_chain(
    events: Sequence[AuditRecord], current_state: ActionState, context: ChainContext
) -> list[ChainViolation]:
    """Violations in one request's audit events (in id order) against its row: the
    current state and `context` (request id, agent, tool and effect).

    An empty list means:

    - **events**: every event is a catalogued request event with an allowed actor type,
      an exact payload key set, no forbidden key and values of their catalogued shape
      (`validate_payload_values`);
    - **cardinality**: exactly one `action.requested`, first, recording the row's tool
      and effect; at most one `action.approval_requested` and one `action.grant_issued`;
      at most one event into a final state, and after it only `action.execution_refused`
      (which changes nothing) — so at most one T4 conclusion;
    - **presence by path**: a `require_approval` request has exactly one
      `action.approval_requested`, in every state (PENDING_APPROVAL included: T1 writes
      it with `action.requested`; TASK-020), before any reviewer, grant, T4 or other
      event that takes it out of PENDING_APPROVAL; any other effect has none; every T4
      event (and any event carrying a grant_id) has an earlier `action.grant_issued`;
    - **identity**: one correlation id; every request_id is the row's id; every later
      approval_id and grant_id equals the one in `action.approval_requested` /
      `action.grant_issued`;
    - **actors**: an agent event's actor id is the request's agent, a reviewer event's is
      the payload's `reviewer_id`, a service event's is in the event's `service_actors`,
      an operator-cli event's matches the revoke CLI's operator-name pattern; the console
      shape (`_T2` plus `channel: "console"`, TASK-044) only on the four T2 events and only
      as T2's actor for each (`CONSOLE_SHAPE_ACTORS`);
    - **replay**: the state changes from RECEIVED are a legal path through the state
      machine (and each event's `from_states`) that ends in `current_state`;
      `action.read_served` belongs to a read-only tool and `action.grant_issued` does
      not (`TOOL_KIND_MISMATCH`).

    Legitimate incomplete chains of open requests (PENDING_APPROVAL, AUTHORIZED,
    EXECUTING, UNKNOWN) verify. The rows themselves are `verify_request_evidence`'s.
    v0.1 is clean-install only (B05): a chain backfilled by migration 0007 has no
    `action.approval_requested` and does not verify.
    """
    violations = _check_requested(events, context)
    violations.extend(_check_ids(events, context))

    read_only = is_read_only(context.tool_id, context.tool_version)
    links = _Links(effect=context.effect)
    terminal_events = 0
    state = ActionState.RECEIVED
    for event in events:
        spec = CATALOGUE.get(event.event_type)
        if spec is None or not spec.request_scoped:
            violations.append(
                ChainViolation(
                    ViolationKind.UNKNOWN_EVENT_TYPE, event.id, "not a catalogued request event"
                )
            )
            continue
        violations.extend(_check_event(event, spec))
        violations.extend(_check_actor_id(event, spec, context))
        violations.extend(_check_channel(event, spec))
        violations.extend(_check_values(event, spec))
        violations.extend(_check_links(event, spec, links))
        mismatch = _tool_kind_mismatch(spec, read_only)
        if mismatch is not None:
            violations.append(ChainViolation(ViolationKind.TOOL_KIND_MISMATCH, event.id, mismatch))
        if terminal_events and spec.event_type is not EventType.EXECUTION_REFUSED:
            violations.append(
                ChainViolation(
                    ViolationKind.EVENT_AFTER_TERMINAL,
                    event.id,
                    f"{spec.event_type}: after the request reached a final state",
                )
            )
        if spec.leads_to is None:
            continue
        target = _target(spec, event)
        if target is None:
            violations.append(
                ChainViolation(ViolationKind.INVALID_EFFECT, event.id, "effect is not a decision")
            )
            continue
        if not can_transition(state, target) or (
            spec.from_states is not None and state not in spec.from_states
        ):
            violations.append(
                ChainViolation(
                    ViolationKind.ILLEGAL_TRANSITION,
                    event.id,
                    f"{spec.event_type}: {state.value} -> {target.value}",
                )
            )
        if target in FINAL_STATES:
            terminal_events += 1
            if terminal_events > 1:
                violations.append(
                    ChainViolation(
                        ViolationKind.DUPLICATE_TERMINAL_EVENT,
                        event.id,
                        f"{spec.event_type}: a second event into a final state",
                    )
                )
        state = target  # follow what the trail claims happened

    if links.effect == _APPROVAL and not links.approval_requested and not links.left_pending:
        # T1 writes action.requested and action.approval_requested in one transaction,
        # so even a chain still PENDING_APPROVAL has both (TASK-020). When a later event
        # took the request out of PENDING_APPROVAL, that event was reported already.
        violations.append(
            ChainViolation(
                ViolationKind.MISSING_APPROVAL_REQUESTED,
                None,
                f"require_approval without {EventType.APPROVAL_REQUESTED.value}",
            )
        )

    if state is not current_state:
        violations.append(
            ChainViolation(
                ViolationKind.FINAL_STATE_MISMATCH,
                None,
                f"replayed {state.value}, stored {current_state.value}",
            )
        )
    return violations


# --- evidence: the chain against the stored rows (TASK-019) -------------------------------

# The one effectful tool: its SUCCEEDED request has exactly one refund row.
REFUND_TOOL_ID: Final = "refund.create"
_REFUND_FIELDS: Final = ("order_id", "amount_minor", "currency")


def _refund_differs(request: RequestSnapshot, refund: RefundSnapshot) -> str | None:
    """Which of the refund's order, amount and currency differ from the request's stored
    canonical arguments (field names only), or None when all three are equal."""
    try:
        arguments = json.loads(request.args_canonical)
    except ValueError:
        arguments = None
    if not isinstance(arguments, dict):
        return "the request's arguments are not a JSON object"
    row = {
        "order_id": str(refund.order_id),
        "amount_minor": refund.amount_minor,
        "currency": refund.currency,
    }
    differ = [
        name
        for name in _REFUND_FIELDS
        if type(arguments.get(name)) is not type(row[name]) or arguments.get(name) != row[name]
    ]
    return None if not differ else f"the refund's {', '.join(differ)} differ from the arguments"


def _id_mismatches(
    events: Sequence[AuditRecord],
    key: str,
    row_id: uuid.UUID | None,
    kind: ViolationKind,
    event_types: frozenset[str] | None = None,
) -> list[ChainViolation]:
    """Every event carrying `key` (of `event_types`, if given) must name the row."""
    found: list[ChainViolation] = []
    for event in events:
        if key not in event.payload or (event_types and event.event_type not in event_types):
            continue
        if row_id is None:
            detail = f"{key} without a stored row"
        elif event.payload[key] != str(row_id):
            detail = f"{key} is not the stored row's id"
        else:
            continue
        # event_type is printed only when catalogued (fixed vocabulary).
        name = event.event_type if event.event_type in CATALOGUE else "event"
        found.append(ChainViolation(kind, event.id, f"{name}: {detail}"))
    return found


def _correlation_mismatches(
    events: Sequence[AuditRecord], correlation_id: uuid.UUID
) -> list[ChainViolation]:
    """Every event whose correlation id is set and is not the request row's."""
    found: list[ChainViolation] = []
    for event in events:
        if event.correlation_id is None or event.correlation_id == correlation_id:
            continue
        name = event.event_type if event.event_type in CATALOGUE else "event"
        found.append(
            ChainViolation(
                ViolationKind.CORRELATION_ID_MISMATCH,
                event.id,
                f"{name}: correlation id is not the request's",
            )
        )
    return found


def verify_request_evidence(
    request: RequestSnapshot,
    approval: ApprovalSnapshot | None,
    grant: GrantSnapshot | None,
    refund: RefundSnapshot | None,
    events: Sequence[AuditRecord],
) -> list[ChainViolation]:
    """Violations between one request's audit events and its stored rows. Pure.

    An empty list means:

    - every `approval_id` in the events is the approval row's id (no approval_id when
      there is no row), and an approval row has its `action.approval_requested`
      (TASK-020); every `grant_id` is the grant row's id, and a grant row has its
      `action.grant_issued`; `action.executed`'s `refund_id` is the refund row's id;
    - every event with a correlation id carries the request row's `correlation_id`
      (TASK-020; an event without one is `verify_chain`'s MISSING_CORRELATION_ID);
    - a refund row exists iff the request is a SUCCEEDED `refund.create`, and its
      order, amount and currency equal the request's stored canonical arguments;
    - effectful tools: the grant is CONSUMED iff the request is SUCCEEDED, and no
      SUCCEEDED request lacks a grant; read-only tools have no grant row;
    - a SUCCEEDED `require_approval` request has an APPROVED approval row.

    Details name keys, fields and states only, never a stored value.
    """
    found = _correlation_mismatches(events, request.correlation_id)
    found.extend(
        _id_mismatches(
            events,
            "approval_id",
            None if approval is None else approval.id,
            ViolationKind.APPROVAL_ROW_MISMATCH,
        )
    )
    if approval is not None and not any(
        e.event_type == EventType.APPROVAL_REQUESTED.value for e in events
    ):
        found.append(
            ChainViolation(
                ViolationKind.APPROVAL_ROW_MISMATCH,
                None,
                f"an approval row without {EventType.APPROVAL_REQUESTED.value}",
            )
        )
    found.extend(
        _id_mismatches(
            events,
            "grant_id",
            None if grant is None else grant.id,
            ViolationKind.GRANT_ROW_MISMATCH,
        )
    )
    if grant is not None and not any(e.event_type == EventType.GRANT_ISSUED.value for e in events):
        found.append(
            ChainViolation(
                ViolationKind.GRANT_ROW_MISMATCH,
                None,
                f"a grant row without {EventType.GRANT_ISSUED.value}",
            )
        )
    found.extend(
        _id_mismatches(
            events,
            "refund_id",
            None if refund is None else refund.id,
            ViolationKind.REFUND_ROW_MISMATCH,
            frozenset({EventType.EXECUTED.value}),
        )
    )

    def add(kind: ViolationKind, detail: str) -> None:
        found.append(ChainViolation(kind, None, detail))

    succeeded = request.state is ActionState.SUCCEEDED
    refund_tool = request.tool_id == REFUND_TOOL_ID
    if succeeded and refund_tool and refund is None:
        add(ViolationKind.REFUND_ROW_MISSING, f"SUCCEEDED {REFUND_TOOL_ID} without a refund row")
    if refund is not None:
        if not (succeeded and refund_tool):
            add(
                ViolationKind.REFUND_ROW_UNEXPECTED,
                f"a refund row on a {request.state.value} request that is not a SUCCEEDED "
                f"{REFUND_TOOL_ID}",
            )
        differs = _refund_differs(request, refund)
        if differs is not None:
            add(ViolationKind.REFUND_ARGUMENTS_MISMATCH, differs)

    if not is_read_only(request.tool_id, request.tool_version):
        consumed = grant is not None and grant.status == GrantStatus.CONSUMED.value
        if grant is None:
            if succeeded:
                add(ViolationKind.GRANT_STATUS_MISMATCH, "SUCCEEDED without a grant row")
        elif consumed != succeeded:
            add(
                ViolationKind.GRANT_STATUS_MISMATCH,
                f"a {_grant_status(grant.status)} grant on a {request.state.value} request",
            )
    elif grant is not None:
        add(ViolationKind.GRANT_STATUS_MISMATCH, "a grant row for a read-only tool")

    approved = approval is not None and approval.status == ApprovalStatus.APPROVED.value
    if request.effect == _APPROVAL and succeeded and not approved:
        add(
            ViolationKind.APPROVAL_STATUS_MISMATCH,
            "SUCCEEDED require_approval without an APPROVED approval row",
        )
    return found


def _grant_status(status: str) -> str:
    """A stored grant status for a detail: its catalogued name, else a fixed word."""
    return status if status in {s.value for s in GrantStatus} else "uncatalogued"
