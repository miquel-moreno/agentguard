"""The `channel` key of a console decision in the audit chain (TASK-044; ADR-004 Amendment 1
DR-12, Amendment 6): T2's payload plus `"channel": "console"`, accepted only on the four event
types T2 writes, only with the actor T2 writes it with, and only with that value. Chains
written before TASK-044, and every chain of the reviewer API, have no `channel` and stay valid.
"""

import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from agentguard.domain.actions import ActionState
from agentguard.domain.audit import (
    CATALOGUE,
    CONSOLE_SHAPE,
    CONSOLE_SHAPE_ACTORS,
    ActorType,
    Channel,
    EventType,
    ViolationKind,
)
from tests.unit.test_audit_chain import (
    APPROVAL_REQUESTED,
    APPROVED,
    EXECUTED,
    GRANT_ISSUED,
    REVIEWER,
    _chain,
    _gateway_end,
    _kinds,
    _requested,
    _t2,
    _verify,
)

S = ActionState
Spec = tuple[str, str, str, dict[str, Any]]


def _console(spec: Spec, channel: object = "console") -> Spec:
    event, actor_type, actor_id, payload = spec
    return (event, actor_type, actor_id, {**payload, "channel": channel})


def _as(spec: Spec, actor_type: str, actor_id: str) -> Spec:
    return (spec[0], actor_type, actor_id, spec[3])


REQUESTED = _requested("require_approval")
APPROVED_CONSOLE = _console(APPROVED)
REJECTED_CONSOLE = _console(_t2("action.rejected", "reviewer"))
EXPIRED_CONSOLE = _console(_t2("action.approval_expired"))
REVOKED_CONSOLE = _console(_t2("action.revoked"))

CONSOLE_CHAINS = {
    "approved-succeeded": (
        _chain(REQUESTED, APPROVAL_REQUESTED, APPROVED_CONSOLE, GRANT_ISSUED, EXECUTED),
        S.SUCCEEDED,
    ),
    "rejected": (_chain(REQUESTED, APPROVAL_REQUESTED, REJECTED_CONSOLE), S.REJECTED),
    "approval-expired": (_chain(REQUESTED, APPROVAL_REQUESTED, EXPIRED_CONSOLE), S.EXPIRED),
    "revoked": (_chain(REQUESTED, APPROVAL_REQUESTED, REVOKED_CONSOLE), S.REVOKED),
    # A console approval, then the policy revoked before T3: T3's event has no channel.
    "approved-then-revoked": (
        _chain(REQUESTED, APPROVAL_REQUESTED, APPROVED_CONSOLE, _gateway_end("action.revoked")),
        S.REVOKED,
    ),
}


def test_the_shape_and_its_actors_are_the_ones_written_here() -> None:
    """By hand, so that a change to the catalogue alone fails."""
    written = {"request_id", "approval_id", "reason_code", "reviewer_id", "reviewer_correlation_id"}
    assert frozenset(written | {"channel"}) == CONSOLE_SHAPE
    assert dict(CONSOLE_SHAPE_ACTORS) == {
        "action.approved": (ActorType.REVIEWER, None),
        "action.rejected": (ActorType.REVIEWER, None),
        "action.approval_expired": (ActorType.SERVICE, "gateway"),
        "action.revoked": (ActorType.SERVICE, "gateway"),
    }
    assert [channel.value for channel in Channel] == ["console"]


def test_only_the_four_event_types_have_the_console_shape() -> None:
    having = {
        event_type
        for event_type, spec in CATALOGUE.items()
        if CONSOLE_SHAPE in {frozenset(shape) for shape in spec.payload_shapes}
    }
    assert having == {
        EventType.APPROVED.value,
        EventType.REJECTED.value,
        EventType.APPROVAL_EXPIRED.value,
        EventType.REVOKED.value,
    }


@pytest.mark.parametrize("name", sorted(CONSOLE_CHAINS))
def test_console_chains_are_valid(name: str) -> None:
    events, state = CONSOLE_CHAINS[name]
    assert _verify(events, state) == []


@pytest.mark.parametrize(
    "chain",
    [
        (_chain(REQUESTED, APPROVAL_REQUESTED, APPROVED, GRANT_ISSUED, EXECUTED), S.SUCCEEDED),
        (_chain(REQUESTED, APPROVAL_REQUESTED, _t2("action.rejected", "reviewer")), S.REJECTED),
        (_chain(REQUESTED, APPROVAL_REQUESTED, _t2("action.approval_expired")), S.EXPIRED),
        (_chain(REQUESTED, APPROVAL_REQUESTED, _t2("action.revoked")), S.REVOKED),
    ],
)
def test_chains_without_a_channel_stay_valid(chain: tuple[list[Any], ActionState]) -> None:
    """Every chain before TASK-044, and every decision through the reviewer API."""
    events, state = chain
    assert _verify(events, state) == []


@pytest.mark.parametrize(
    "value", ["api", "CONSOLE", "console ", "", 1, True, None, ["console"], {"c": "console"}]
)
@pytest.mark.parametrize(
    "spec", [APPROVED, _t2("action.rejected", "reviewer"), _t2("action.approval_expired")]
)
def test_any_other_value_is_refused(spec: Spec, value: object) -> None:
    events = _chain(REQUESTED, APPROVAL_REQUESTED, _console(spec, value))
    state = {"action.approved": S.AUTHORIZED, "action.rejected": S.REJECTED}.get(spec[0], S.EXPIRED)
    violations = _verify(events, state)
    assert ViolationKind.PAYLOAD_VALUE_INVALID in _kinds(violations)
    assert all(str(value) not in v.detail for v in violations if str(value))


@pytest.mark.parametrize(
    ("spec", "state"),
    [
        # A reviewer's decision written as a service, or under another reviewer's id.
        (_as(APPROVED_CONSOLE, "service", "gateway"), S.AUTHORIZED),
        (_as(REJECTED_CONSOLE, "service", "gateway"), S.REJECTED),
        (_as(APPROVED_CONSOLE, "reviewer", str(uuid.uuid4())), S.AUTHORIZED),
        # T2's expiry and revocation: the gateway only, never the reconciler, the executor,
        # an operator or a reviewer.
        (_as(EXPIRED_CONSOLE, "service", "reconciler"), S.EXPIRED),
        (_as(EXPIRED_CONSOLE, "reviewer", REVIEWER), S.EXPIRED),
        (_as(REVOKED_CONSOLE, "service", "executor"), S.REVOKED),
        (_as(REVOKED_CONSOLE, "operator", "alice"), S.REVOKED),
    ],
)
def test_the_console_shape_with_another_actor_is_refused(spec: Spec, state: ActionState) -> None:
    violations = _verify(_chain(REQUESTED, APPROVAL_REQUESTED, spec), state)
    assert violations, spec
    kinds = _kinds(violations)
    assert kinds & {
        ViolationKind.CHANNEL_ACTOR_NOT_ALLOWED,
        ViolationKind.ACTOR_NOT_ALLOWED,
        ViolationKind.REVIEWER_ID_MISMATCH,
    }
    for violation in violations:
        assert REVIEWER not in violation.detail


def test_the_reconciler_may_expire_an_approval_but_never_with_a_channel() -> None:
    """The reconciler is an allowed actor of `action.approval_expired`: only the channel
    check refuses this one."""
    plain = _as(_t2("action.approval_expired"), "service", "reconciler")
    assert _verify(_chain(REQUESTED, APPROVAL_REQUESTED, plain), S.EXPIRED) == []
    violations = _verify(_chain(REQUESTED, APPROVAL_REQUESTED, _console(plain)), S.EXPIRED)
    assert _kinds(violations) == {ViolationKind.CHANNEL_ACTOR_NOT_ALLOWED}


@pytest.mark.parametrize(
    "spec",
    [
        _console(APPROVAL_REQUESTED),
        _console(GRANT_ISSUED),
        _console(EXECUTED),
        _console(_gateway_end("action.revoked")),  # T3's revocation, not T2's
        _console(_gateway_end("action.outcome_unknown")),
    ],
)
def test_a_channel_on_any_other_event_is_a_key_set_mismatch(spec: Spec) -> None:
    events = _chain(REQUESTED, APPROVAL_REQUESTED, APPROVED, spec)
    violations = _verify(events, S.SUCCEEDED)
    assert ViolationKind.PAYLOAD_KEYS_MISMATCH in _kinds(violations)


def test_the_committed_evidence_holds_no_audit_event() -> None:
    """The brief asks for the verifier on the committed `docs/evidence/*.jsonl`. They hold
    probe, scenario and oracle lines (names and counts), never an audit event, so there is no
    chain in them for `channel` to change; this pins that, so a file that starts to carry
    events must also be verified."""
    root = Path(__file__).resolve().parents[2] / "docs" / "evidence"
    files = sorted(root.glob("*.jsonl"))
    assert [path.name for path in files] == [
        "2026-12-11_P4-B1_isolation.jsonl",
        "2026-12-12_P4-B3_real_model_run.jsonl",
    ]
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            assert isinstance(record, dict) and "check" in record
            assert not {"event_type", "payload", "actor_type"} & set(record), path.name
