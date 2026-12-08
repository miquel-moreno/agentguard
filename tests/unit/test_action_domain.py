"""Pure action-request logic: normalization, request hash, fingerprint, state machine.

Also checks that migrations 0005, 0006 and 0010 (which may not import application code)
encode the same state machine and initial states as agentguard.domain.actions: 0005
created the table and its decision/state CHECK, 0006 and 0010 replaced the guard
function (0010 adds the conditional AUTHORIZED -> SUCCEEDED for read-only tools).
"""

import hashlib
import importlib.util
import re
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard.domain.actions import (
    FINAL_STATES,
    INITIAL_STATE,
    TRANSITIONS,
    ActionState,
    args_fingerprint,
    can_transition,
    normalized_args,
    request_hash,
    resource_id,
)
from agentguard.domain.canonical import JsonValue
from agentguard.domain.tools import validate_tool_call

ORDER = "3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
TENANT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
AGENT = uuid.UUID("00000000-0000-4000-8000-00000000000b")
REQUEST = uuid.UUID("00000000-0000-4000-8000-00000000000c")
POLICY = uuid.UUID("00000000-0000-4000-8000-00000000000d")

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"
MIGRATION = _VERSIONS / "0005_action_requests.py"
GUARD_MIGRATION = _VERSIONS / "0006_execution_grants.py"
LATEST_GUARD_MIGRATION = _VERSIONS / "0010_read_only_tools.py"


def _refund_args(**overrides: JsonValue) -> dict[str, JsonValue]:
    args: dict[str, JsonValue] = {"order_id": ORDER, "amount_minor": 4999, "currency": "EUR"}
    args.update(overrides)
    return args


def _fingerprint_inputs() -> dict[str, Any]:
    return {
        "tenant_id": TENANT,
        "principal_id": AGENT,
        "tool_id": "refund.create",
        "tool_version": 1,
        "resource_id": uuid.UUID(ORDER),
        "args": _refund_args(),
        "request_id": REQUEST,
        "policy_version_id": POLICY,
    }


# --- normalization ------------------------------------------------------------------------


def test_normalized_args_use_the_models_json_form() -> None:
    upper = validate_tool_call("refund.create", 1, _refund_args(order_id=ORDER.upper()))
    assert normalized_args(upper) == _refund_args()
    assert resource_id(upper) == uuid.UUID(ORDER)


def test_equivalent_submissions_have_the_same_request_hash() -> None:
    a = validate_tool_call("refund.create", 1, _refund_args())
    b = validate_tool_call("refund.create", 1, _refund_args(order_id=ORDER.upper()))
    assert request_hash("refund.create", 1, normalized_args(a)) == request_hash(
        "refund.create", 1, normalized_args(b)
    )


def test_orders_read_resource_is_the_order() -> None:
    call = validate_tool_call("orders.read", 1, {"order_id": ORDER})
    assert normalized_args(call) == {"order_id": ORDER}
    assert resource_id(call) == uuid.UUID(ORDER)


# --- request hash -------------------------------------------------------------------------


def test_request_hash_preimage_is_the_jcs_document() -> None:
    preimage = (
        '{"args":{"amount_minor":4999,"currency":"EUR","order_id":"' + ORDER + '"},'
        '"tool_id":"refund.create","tool_version":1}'
    ).encode()
    assert request_hash("refund.create", 1, _refund_args()) == hashlib.sha256(preimage).hexdigest()


def test_request_hash_is_stable_and_key_order_independent() -> None:
    reordered: dict[str, JsonValue] = dict(reversed(list(_refund_args().items())))
    first = request_hash("refund.create", 1, _refund_args())
    assert first == request_hash("refund.create", 1, _refund_args())
    assert first == request_hash("refund.create", 1, reordered)


@pytest.mark.parametrize(
    ("tool_id", "version", "args"),
    [
        ("orders.read", 1, _refund_args()),
        ("refund.create", 2, _refund_args()),
        ("refund.create", 1, _refund_args(amount_minor=5000)),
        ("refund.create", 1, _refund_args(currency="USD")),
        ("refund.create", 1, _refund_args(order_id=str(uuid.UUID(int=1)))),
        ("refund.create", 1, {"order_id": ORDER, "amount_minor": 4999}),
    ],
)
def test_request_hash_changes_with_any_field(tool_id: str, version: int, args: JsonValue) -> None:
    assert request_hash(tool_id, version, args) != request_hash("refund.create", 1, _refund_args())


# --- fingerprint --------------------------------------------------------------------------


def test_fingerprint_preimage_is_the_jcs_document() -> None:
    preimage = (
        '{"args":{"amount_minor":4999,"currency":"EUR","order_id":"' + ORDER + '"},'
        f'"policy_version_id":"{POLICY}","principal_id":"{AGENT}",'
        f'"request_id":"{REQUEST}","resource_id":"{ORDER}",'
        f'"tenant_id":"{TENANT}","tool_id":"refund.create","tool_version":1}}'
    ).encode()
    assert args_fingerprint(**_fingerprint_inputs()) == hashlib.sha256(preimage).hexdigest()


def test_fingerprint_encodes_absent_values_as_null() -> None:
    inputs = _fingerprint_inputs() | {"resource_id": None, "policy_version_id": None}
    preimage = (
        '{"args":{"amount_minor":4999,"currency":"EUR","order_id":"' + ORDER + '"},'
        f'"policy_version_id":null,"principal_id":"{AGENT}",'
        f'"request_id":"{REQUEST}","resource_id":null,'
        f'"tenant_id":"{TENANT}","tool_id":"refund.create","tool_version":1}}'
    ).encode()
    assert args_fingerprint(**inputs) == hashlib.sha256(preimage).hexdigest()


def test_fingerprint_is_stable() -> None:
    assert args_fingerprint(**_fingerprint_inputs()) == args_fingerprint(**_fingerprint_inputs())


_OTHER = uuid.UUID(int=99)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tenant_id", _OTHER),
        ("principal_id", _OTHER),
        ("tool_id", "orders.read"),
        ("tool_version", 2),
        ("resource_id", _OTHER),
        ("resource_id", None),
        ("args", _refund_args(amount_minor=5000)),
        ("args", _refund_args(currency="USD")),
        ("request_id", _OTHER),
        ("policy_version_id", _OTHER),
        ("policy_version_id", None),
    ],
)
def test_fingerprint_changes_with_any_field(field: str, value: object) -> None:
    changed = _fingerprint_inputs() | {field: value}
    assert args_fingerprint(**changed) != args_fingerprint(**_fingerprint_inputs())


def test_same_ids_in_different_fields_give_different_fingerprints() -> None:
    swapped = _fingerprint_inputs() | {"tenant_id": AGENT, "principal_id": TENANT}
    assert args_fingerprint(**swapped) != args_fingerprint(**_fingerprint_inputs())


# --- state machine ------------------------------------------------------------------------


def test_initial_states_follow_the_decision() -> None:
    assert dict(INITIAL_STATE) == {
        "deny": ActionState.DENIED,
        "require_approval": ActionState.PENDING_APPROVAL,
        "allow": ActionState.AUTHORIZED,
    }


@pytest.mark.parametrize(
    ("current", "target", "allowed"),
    [
        (ActionState.AUTHORIZED, ActionState.EXECUTING, True),
        # Read-only tools without a grant only (TASK-013): the 0010 trigger and
        # verify_chain enforce the condition; test_read_only.py covers both.
        (ActionState.AUTHORIZED, ActionState.SUCCEEDED, True),
        (ActionState.AUTHORIZED, ActionState.AUTHORIZED, False),
        (ActionState.EXECUTING, ActionState.UNKNOWN, True),
        (ActionState.EXECUTING, ActionState.EXPIRED, True),  # grant expired before T4
        (ActionState.EXECUTING, ActionState.AUTHORIZED, False),
        (ActionState.SUCCEEDED, ActionState.UNKNOWN, False),
        (ActionState.DENIED, ActionState.AUTHORIZED, False),
        (ActionState.UNKNOWN, ActionState.EXPIRED, True),
        (ActionState.PENDING_APPROVAL, ActionState.EXECUTING, False),
    ],
)
def test_transitions(current: ActionState, target: ActionState, allowed: bool) -> None:
    assert can_transition(current, target) is allowed


def test_final_states_have_no_transitions() -> None:
    final = {
        ActionState.DENIED,
        ActionState.REJECTED,
        ActionState.EXPIRED,
        ActionState.REVOKED,
        ActionState.SUCCEEDED,
        ActionState.FAILED,
    }
    assert final.isdisjoint(TRANSITIONS)
    assert final == FINAL_STATES
    for state in final:
        assert not any(can_transition(state, target) for target in ActionState)


def _load_migration(path: Path = MIGRATION) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _reachable(start: ActionState) -> set[ActionState]:
    seen = {start}
    frontier = [start]
    while frontier:
        for target in TRANSITIONS.get(frontier.pop(), frozenset()):
            if target not in seen:
                seen.add(target)
                frontier.append(target)
    return seen


def _transitions_with_read_only(module: ModuleType) -> dict[str, set[str]]:
    """The 0010 guard's unconditional transitions plus its one conditional one."""
    transitions = {k: set(v) for k, v in module.TRANSITIONS.items()}
    source, target = module.READ_ONLY_TRANSITION
    transitions[source].add(target)
    return transitions


def test_migration_encodes_the_domain_state_machine() -> None:
    migration = _load_migration()
    latest = _load_migration(LATEST_GUARD_MIGRATION)
    assert set(migration.STATES) == {state.value for state in ActionState}
    assert _transitions_with_read_only(latest) == {
        k.value: {t.value for t in v} for k, v in TRANSITIONS.items()
    }
    # 0010 keeps 0006's unconditional state machine and adds only the conditional pair.
    assert latest.TRANSITIONS == _load_migration(GUARD_MIGRATION).TRANSITIONS
    assert {k: v.value for k, v in INITIAL_STATE.items()} == migration.INITIAL_STATE
    assert latest.INITIAL_STATE == migration.INITIAL_STATE
    # The decision<->state CHECK allows exactly the states reachable from each start.
    assert {k: set(v) for k, v in migration.REACHABLE.items()} == {
        effect: {s.value for s in _reachable(state)} for effect, state in INITIAL_STATE.items()
    }


def test_0006_downgrade_restores_the_0005_state_machine() -> None:
    assert _load_migration(GUARD_MIGRATION).TRANSITIONS_0005 == _load_migration().TRANSITIONS


def _rendered_transitions(sql: str) -> dict[str, set[str]]:
    rendered: dict[str, set[str]] = {}
    for line in sql.splitlines():
        match = re.fullmatch(r"\s*WHEN '([A-Z_]+)' THEN NEW\.state IN \(([^)]*)\)", line)
        if match:
            rendered[match.group(1)] = {t.strip().strip("'") for t in match.group(2).split(",")}
    return rendered


def test_guard_function_sql_lists_exactly_the_domain_transitions() -> None:
    latest = _load_migration(LATEST_GUARD_MIGRATION)
    sql = latest._guard_function_sql()
    assert "CREATE OR REPLACE FUNCTION action_requests_guard()" in sql
    rendered = _rendered_transitions(sql)
    source, target = latest.READ_ONLY_TRANSITION
    rendered[source].add(target)  # rendered as its own rule (test_read_only.py)
    assert rendered == {k.value: {t.value for t in v} for k, v in TRANSITIONS.items()}
