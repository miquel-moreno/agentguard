"""Audit trail: the event catalogue and the chain verifier (TASK-010). Pure: no I/O.

The catalogue is the single authoritative list of every `audit_events.event_type` the
code emits. For each event it records who may emit it (`actor_types`), the exact payload
key sets (`payload_shapes`, one per emitting code path) and what it does to the action
request's state (`leads_to`). A unit test scans `src/` and keeps the catalogue and the
emitters in sync in both directions.

The audit trail is an append-only record of what happened to each action request. Every
state change of a request is written in the same transaction as exactly one audit event
whose `leads_to` is the new state, so the events of one request, replayed in id order
from RECEIVED through the state machine (`agentguard.domain.actions.TRANSITIONS`), must
reach the request's current state. `verify_chain` checks that and the shape of each
event, and reports every violation it finds instead of stopping at the first.

Payloads hold ids, reason codes and other fixed vocabulary only: never argument values,
API keys, key hashes, tokens or passwords (`FORBIDDEN_PAYLOAD_KEYS`). Violation details
are built from catalogue values, state names and key names, never from payload values.
"""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, StrEnum
from types import MappingProxyType

from agentguard.domain.actions import INITIAL_STATE, ActionState, can_transition
from agentguard.domain.tools import is_read_only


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


def _keys(*names: str) -> frozenset[str]:
    return frozenset(names)


_SERVICE = frozenset({ActorType.SERVICE})

# T2 (gateway, persistence.approvals): one shape for every reviewer decision outcome.
_T2 = _keys("request_id", "approval_id", "reason_code", "reviewer_id", "reviewer_correlation_id")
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
    EventSpec(
        EventType.APPROVAL_REQUESTED,
        _SERVICE,
        (_keys("request_id", "approval_id", "expires_at"),),
        None,
    ),
    EventSpec(EventType.APPROVED, frozenset({ActorType.REVIEWER}), (_T2,), ActionState.AUTHORIZED),
    EventSpec(EventType.REJECTED, frozenset({ActorType.REVIEWER}), (_T2,), ActionState.REJECTED),
    # T2 (reviewer decided after the deadline) or the reconciler (deadline passed).
    EventSpec(
        EventType.APPROVAL_EXPIRED, _SERVICE, (_T2, _RECONCILER_APPROVAL), ActionState.EXPIRED
    ),
    EventSpec(
        EventType.GRANT_ISSUED, _SERVICE, (_keys("request_id", "grant_id"),), ActionState.EXECUTING
    ),
    EventSpec(
        EventType.EXECUTED,
        _SERVICE,
        (_T4 | {"refund_id"},),
        ActionState.SUCCEEDED,
        from_states=frozenset({ActionState.EXECUTING, ActionState.UNKNOWN}),
    ),
    # Transaction R (gateway, persistence.reads): a read-only tool's request served
    # without a grant or the executor (TASK-013). The payload never holds the result.
    EventSpec(
        EventType.READ_SERVED,
        _SERVICE,
        (_GATEWAY_END,),
        ActionState.SUCCEEDED,
        from_states=frozenset({ActionState.AUTHORIZED}),
    ),
    # T3 (approval not valid), T4 (grant or approval expired) or the reconciler (stuck
    # execution: T4 shape; abandoned dispatch: gateway shape).
    EventSpec(EventType.EXPIRED, _SERVICE, (_GATEWAY_END, _T4, _T4_APPROVAL), ActionState.EXPIRED),
    # T2 (policy revoked before approve), T3 or T4 (policy no longer published), or the
    # revocation CLI (operator-cli, actor id = the operator's name).
    EventSpec(
        EventType.REVOKED,
        frozenset({ActorType.SERVICE, ActorType.OPERATOR_CLI}),
        (_T2, _GATEWAY_END, _T4, _T4_APPROVAL, _OPERATOR_REVOCATION),
        ActionState.REVOKED,
    ),
    # T4 conclusions without an effect that are not expiry, revocation or integrity:
    # UNSUPPORTED_TOOL, ORDER_NOT_FOUND, CURRENCY_MISMATCH, CUMULATIVE_LIMIT_EXCEEDED
    # (TASK-017; the payload carries the reason code only, never an amount) and
    # INSUFFICIENT_REFUNDABLE_BALANCE.
    EventSpec(EventType.FAILED, _SERVICE, (_T4, _T4_APPROVAL), ActionState.FAILED),
    EventSpec(EventType.INTEGRITY_ERROR, _SERVICE, (_T4, _T4_APPROVAL), ActionState.FAILED),
    EventSpec(EventType.OUTCOME_UNKNOWN, _SERVICE, (_GATEWAY_END,), ActionState.UNKNOWN),
    # T4 refused a call (grant not usable, request not EXECUTING): nothing changed.
    EventSpec(EventType.EXECUTION_REFUSED, _SERVICE, (_T4,), None),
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
)

CATALOGUE: Mapping[str, EventSpec] = MappingProxyType(
    {spec.event_type.value: spec for spec in _SPECS}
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


def _requested_tool_is_read_only(events: Sequence[AuditRecord]) -> bool:
    """Whether the chain's `action.requested` names a registered read-only tool version
    (False when there is none or it names anything else: fail closed)."""
    if not events or events[0].event_type != EventType.REQUESTED.value:
        return False
    tool_id = events[0].payload.get("tool_id")
    version = events[0].payload.get("tool_version")
    return isinstance(tool_id, str) and type(version) is int and is_read_only(tool_id, version)


def _tool_kind_mismatch(spec: EventSpec, read_only: bool) -> str | None:
    if spec.event_type is EventType.READ_SERVED and not read_only:
        return f"{spec.event_type}: the requested tool is not read-only"
    if spec.event_type is EventType.GRANT_ISSUED and read_only:
        return f"{spec.event_type}: the requested tool is read-only"
    return None


def verify_chain(events: Sequence[AuditRecord], current_state: ActionState) -> list[ChainViolation]:
    """Violations in one request's audit events (in id order) against its current state.

    An empty list means: the chain starts with `action.requested`, every event is a
    catalogued request event with an allowed actor and an exact payload shape and no
    forbidden key, all events carry the same correlation id and request id, and
    replaying their state changes from RECEIVED is a legal path through the state
    machine (and through each event's `from_states`) that ends in `current_state`.
    `action.read_served` must belong to a read-only tool and `action.grant_issued` must
    not (`TOOL_KIND_MISMATCH`).
    """
    violations: list[ChainViolation] = []
    if not events or events[0].event_type != EventType.REQUESTED.value:
        violations.append(
            ChainViolation(
                ViolationKind.FIRST_EVENT_NOT_REQUESTED,
                events[0].id if events else None,
                f"the chain must start with {EventType.REQUESTED.value}",
            )
        )
    correlation_ids = {e.correlation_id for e in events if e.correlation_id is not None}
    if len(correlation_ids) > 1:
        violations.append(
            ChainViolation(
                ViolationKind.MULTIPLE_CORRELATION_IDS,
                None,
                f"{len(correlation_ids)} distinct correlation ids",
            )
        )
    request_ids = {str(e.payload.get("request_id")) for e in events}
    if len(request_ids) > 1:
        violations.append(
            ChainViolation(
                ViolationKind.MULTIPLE_REQUEST_IDS, None, f"{len(request_ids)} distinct request ids"
            )
        )

    read_only = _requested_tool_is_read_only(events)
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
        mismatch = _tool_kind_mismatch(spec, read_only)
        if mismatch is not None:
            violations.append(ChainViolation(ViolationKind.TOOL_KIND_MISMATCH, event.id, mismatch))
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
        state = target  # follow what the trail claims happened

    if state is not current_state:
        violations.append(
            ChainViolation(
                ViolationKind.FINAL_STATE_MISMATCH,
                None,
                f"replayed {state.value}, stored {current_state.value}",
            )
        )
    return violations
