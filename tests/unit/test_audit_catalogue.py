"""The audit event catalogue against the source that emits events (TASK-010).

The source of `src/agentguard` is scanned with `ast`: every `event_type` literal it
can emit must be catalogued and every catalogued event must be emitted somewhere. An
emitted literal is a string assigned to an `EVENT_*` name, a `"event_type": "<literal>"`
dict entry or an `event_type="<literal>"` keyword. Every module that writes
`audit_events` must name its events that way, and every `EVENT_*` constant must be used.
"""

import ast
import uuid
from pathlib import Path

import pytest

import agentguard
from agentguard.domain.actions import TRANSITIONS, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.audit import (
    CATALOGUE,
    FORBIDDEN_PAYLOAD_KEYS,
    ActorType,
    EventType,
    Initial,
    forbidden_keys,
)
from agentguard.domain.reconcile import Resolve, ResolveReason
from agentguard.domain.revocation import RevocationReason, RevocationScope
from agentguard.persistence import accounts as accounts_module
from agentguard.persistence import approvals as approvals_module
from agentguard.persistence import grants as grants_module
from agentguard.persistence import reads as reads_module
from agentguard.persistence import reconcile as reconcile_module
from agentguard.persistence import revocation as revocation_module

SRC = Path(agentguard.__file__).resolve().parent
CATALOGUE_MODULE = SRC / "domain" / "audit.py"
SOURCES = sorted(p for p in SRC.rglob("*.py") if p != CATALOGUE_MODULE)


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _str_constant(node: ast.expr | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _assigned(node: ast.AST) -> list[tuple[str, ast.expr | None]]:
    """(target name, value) for simple `NAME = value` / `NAME: T = value` statements."""
    if isinstance(node, ast.Assign):
        return [(t.id, node.value) for t in node.targets if isinstance(t, ast.Name)]
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return [(node.target.id, node.value)]
    return []


def _event_literals(tree: ast.Module) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        for name, value in _assigned(node):
            literal = _str_constant(value)
            if name.startswith("EVENT_") and literal is not None:
                found.add(literal)
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                literal = _str_constant(value)
                if _str_constant(key) == "event_type" and literal is not None:
                    found.add(literal)
        if isinstance(node, ast.keyword) and node.arg == "event_type":
            literal = _str_constant(node.value)
            if literal is not None:
                found.add(literal)
    return found


def _emitted() -> dict[str, list[Path]]:
    emitted: dict[str, list[Path]] = {}
    for path in SOURCES:
        for literal in _event_literals(_tree(path)):
            emitted.setdefault(literal, []).append(path)
    return emitted


def _writers() -> list[Path]:
    return [p for p in SOURCES if "INSERT INTO audit_events" in p.read_text(encoding="utf-8")]


# --- coverage, both directions ------------------------------------------------------------


def test_the_scan_finds_the_known_emitters() -> None:
    names = {p.relative_to(SRC).as_posix() for p in _writers()}
    assert names == {
        "persistence/accounts.py",
        "persistence/actions.py",
        "persistence/approvals.py",
        "persistence/grants.py",
        "persistence/reads.py",
        "persistence/reconcile.py",
        "persistence/revocation.py",
        "executor/service.py",
        "cli/keys.py",
    }


def test_every_emitted_event_type_is_catalogued() -> None:
    uncatalogued = {
        event: [p.relative_to(SRC).as_posix() for p in paths]
        for event, paths in _emitted().items()
        if event not in CATALOGUE
    }
    assert uncatalogued == {}


def test_every_catalogued_event_type_is_emitted_somewhere() -> None:
    assert set(CATALOGUE) - set(_emitted()) == set()


def test_catalogue_keys_are_the_event_types() -> None:
    assert set(CATALOGUE) == {e.value for e in EventType}
    assert all(CATALOGUE[name].event_type.value == name for name in CATALOGUE)


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """One case per module that writes audit_events, found at collection (never at import)."""
    if "path" in metafunc.fixturenames:
        metafunc.parametrize("path", _writers(), ids=lambda p: p.relative_to(SRC).as_posix())


def test_audit_writers_name_their_events_with_used_event_constants(path: Path) -> None:
    tree = _tree(path)
    constants = {
        name
        for node in ast.walk(tree)
        for name, value in _assigned(node)
        if name.startswith("EVENT_") and _str_constant(value) is not None
    }
    assert constants, "a module that writes audit_events must define EVENT_* constants"
    used = {
        node.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }
    assert constants <= used, f"defined but never used: {sorted(constants - used)}"


def test_actor_type_literals_in_the_source_are_known_actor_types() -> None:
    literals: set[str] = set()
    for path in SOURCES:
        for node in ast.walk(_tree(path)):
            for name, value in _assigned(node):
                if name.endswith("ACTOR_TYPE") and (literal := _str_constant(value)):
                    literals.add(literal)
                if name.endswith("_ACTOR") and isinstance(value, ast.Tuple) and value.elts:
                    first = _str_constant(value.elts[0])
                    if first is not None:
                        literals.add(first)
    assert literals == {a.value for a in ActorType}


# --- catalogue content --------------------------------------------------------------------


def test_no_payload_shape_contains_a_forbidden_key() -> None:
    offending = {
        name: sorted(shape & FORBIDDEN_PAYLOAD_KEYS)
        for name, spec in CATALOGUE.items()
        for shape in spec.payload_shapes
        if shape & FORBIDDEN_PAYLOAD_KEYS
    }
    assert offending == {}


def test_forbidden_key_list_is_the_agreed_one() -> None:
    assert {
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
    } == FORBIDDEN_PAYLOAD_KEYS


def test_forbidden_keys_are_found_at_any_depth() -> None:
    payload = {"request_id": "x", "nested": {"list": [{"token": "t"}], "currency": "EUR"}}
    assert forbidden_keys(payload) == {"token", "currency"}
    assert forbidden_keys({"key_prefix": "abc", "keys": 1}) == frozenset()


@pytest.mark.parametrize("name", sorted(CATALOGUE))
def test_every_entry_is_well_formed(name: str) -> None:
    spec = CATALOGUE[name]
    assert spec.actor_types
    assert spec.payload_shapes
    assert len(set(spec.payload_shapes)) == len(spec.payload_shapes)
    if spec.request_scoped:
        assert all("request_id" in shape for shape in spec.payload_shapes)
        assert name.startswith("action.")
    else:
        assert spec.leads_to is None
    if isinstance(spec.leads_to, ActionState):
        reachable = {target for targets in TRANSITIONS.values() for target in targets}
        assert spec.leads_to in reachable


def test_state_changes_of_the_catalogue() -> None:
    leads_to = {name: spec.leads_to for name, spec in CATALOGUE.items()}
    assert leads_to == {
        "action.requested": Initial.BY_EFFECT,
        "action.approval_requested": None,
        "action.approved": ActionState.AUTHORIZED,
        "action.rejected": ActionState.REJECTED,
        "action.approval_expired": ActionState.EXPIRED,
        "action.grant_issued": ActionState.EXECUTING,
        "action.executed": ActionState.SUCCEEDED,
        "action.expired": ActionState.EXPIRED,
        "action.revoked": ActionState.REVOKED,
        "action.failed": ActionState.FAILED,
        "action.integrity_error": ActionState.FAILED,
        "action.outcome_unknown": ActionState.UNKNOWN,
        "action.execution_refused": None,
        "action.read_served": ActionState.SUCCEEDED,
        "api_credential.issued": None,
        "api_credential.revoked": None,
        "policy.revoked": None,
        "console_account.created": None,
        "console_account.disabled": None,
        "console_account.reset": None,
    }


def test_emitter_state_maps_agree_with_the_catalogue() -> None:
    # T3 ends without a grant: the request state it writes and the event it emits.
    for state, event in grants_module._END_EVENTS.items():
        assert CATALOGUE[event].leads_to is state
    # T2: the approval status it writes, the request state that goes with it, the event.
    request_state = {
        ApprovalStatus.APPROVED: ActionState.AUTHORIZED,
        ApprovalStatus.REJECTED: ActionState.REJECTED,
        ApprovalStatus.EXPIRED: ActionState.EXPIRED,
        ApprovalStatus.REVOKED: ActionState.REVOKED,
    }
    for status, event in approvals_module._EVENTS.items():
        assert CATALOGUE[event].leads_to is request_state[status]
    # Reconciler: every resolution expires the request.
    for event in reconcile_module.RESOLUTION_EVENTS.values():
        assert CATALOGUE[event].leads_to is ActionState.EXPIRED
    # Transaction R (TASK-013): served -> SUCCEEDED, policy or scope gone -> REVOKED.
    for state, event in reads_module._END_EVENTS.items():
        assert CATALOGUE[event].leads_to is state


def test_read_served_is_catalogued_for_the_gateway_without_result_data() -> None:
    spec = CATALOGUE["action.read_served"]
    assert spec.actor_types == {ActorType.SERVICE}
    assert spec.payload_shapes == (frozenset({"request_id", "reason_code"}),)
    assert spec.leads_to is ActionState.SUCCEEDED
    assert spec.from_states == {ActionState.AUTHORIZED}
    assert spec.request_scoped
    # The result fields can never be a payload key of any event.
    for shape in (s for entry in CATALOGUE.values() for s in entry.payload_shapes):
        assert shape.isdisjoint({"result", "status", "total_minor", "refunded_minor"})


def test_only_read_served_may_leave_authorized_for_succeeded() -> None:
    # AUTHORIZED -> SUCCEEDED is in the state machine for read-only tools only; every
    # other event leading to SUCCEEDED must come from EXECUTING (or UNKNOWN).
    into_succeeded = {
        name: spec.from_states
        for name, spec in CATALOGUE.items()
        if spec.leads_to is ActionState.SUCCEEDED
    }
    assert into_succeeded == {
        "action.read_served": {ActionState.AUTHORIZED},
        "action.executed": {ActionState.EXECUTING, ActionState.UNKNOWN},
    }
    assert ActionState.SUCCEEDED in TRANSITIONS[ActionState.AUTHORIZED]


def test_reconciler_payload_shapes_are_catalogued() -> None:
    request, grant, approval = (uuid.uuid4() for _ in range(3))
    shapes = {
        ResolveReason.RECONCILED_NO_EFFECT: Resolve(
            ResolveReason.RECONCILED_NO_EFFECT, grant_id=grant
        ),
        ResolveReason.DISPATCH_ABANDONED: Resolve(ResolveReason.DISPATCH_ABANDONED),
        ResolveReason.APPROVAL_DEADLINE_PASSED: Resolve(
            ResolveReason.APPROVAL_DEADLINE_PASSED, approval_id=approval
        ),
    }
    assert set(shapes) == set(reconcile_module.RESOLUTION_EVENTS) == set(ResolveReason)
    for reason, decision in shapes.items():
        payload = reconcile_module.audit_payload(request, decision)
        spec = CATALOGUE[reconcile_module.RESOLUTION_EVENTS[reason]]
        assert frozenset(payload) in spec.payload_shapes
        assert forbidden_keys(payload) == frozenset()
        assert ActorType(reconcile_module.ACTOR_TYPE) in spec.actor_types


def test_revocation_events_are_catalogued() -> None:
    request, version = uuid.uuid4(), uuid.uuid4()
    revoked = CATALOGUE["action.revoked"]
    assert ActorType(revocation_module.ACTOR_TYPE) is ActorType.OPERATOR_CLI
    assert ActorType.OPERATOR_CLI in revoked.actor_types
    assert ActorType.SERVICE in revoked.actor_types  # T2, T3, T4 unchanged
    for scope in RevocationScope:
        payload = revocation_module.action_payload(
            request, RevocationReason.SECURITY_INCIDENT, scope
        )
        assert payload["revocation"] in {"policy", "action"}
        assert frozenset(payload) in revoked.payload_shapes
        assert forbidden_keys(payload) == frozenset()
    assert frozenset({"request_id", "reason_code", "revocation"}) in revoked.payload_shapes
    assert revoked.leads_to is ActionState.REVOKED

    policy = CATALOGUE["policy.revoked"]
    assert policy.actor_types == {ActorType.OPERATOR_CLI}
    assert policy.request_scoped is False
    assert policy.leads_to is None
    payload = revocation_module.policy_payload(version, RevocationReason.POLICY_ERROR, 3)
    assert payload == {
        "policy_version_id": str(version),
        "reason_code": "POLICY_ERROR",
        "requests_revoked": 3,
    }
    assert policy.payload_shapes == (frozenset(payload),)
    assert forbidden_keys(payload) == frozenset()
    assert revocation_module.EVENT_POLICY_REVOKED == "policy.revoked"
    assert revocation_module.EVENT_ACTION_REVOKED == "action.revoked"


def test_the_console_account_events_are_catalogued_and_belong_to_no_request() -> None:
    """DR-12: ids only, an operator as the actor, and never part of a request's chain."""
    events = {
        accounts_module.EVENT_CREATED,
        accounts_module.EVENT_DISABLED,
        accounts_module.EVENT_RESET,
    }
    assert events == {name for name in CATALOGUE if name.startswith("console_account.")}
    account, reviewer = uuid.uuid4(), uuid.uuid4()
    payload = accounts_module.account_payload(account, reviewer)
    assert payload == {"account_id": str(account), "reviewer_id": str(reviewer)}
    for name in events:
        spec = CATALOGUE[name]
        assert spec.actor_types == {ActorType(accounts_module.ACTOR_TYPE)}
        assert spec.actor_types == {ActorType.OPERATOR_CLI}
        assert spec.payload_shapes == (frozenset(payload),)
        assert spec.request_scoped is False
        assert spec.leads_to is None


def test_reconciler_shapes_in_the_catalogue() -> None:
    # The new approval_expired shape; action.expired reuses the T4 and gateway shapes.
    assert frozenset({"request_id", "approval_id", "reason_code"}) in (
        CATALOGUE["action.approval_expired"].payload_shapes
    )
    expired = CATALOGUE["action.expired"].payload_shapes
    assert frozenset({"request_id", "grant_id", "reason_code"}) in expired
    assert frozenset({"request_id", "reason_code"}) in expired
