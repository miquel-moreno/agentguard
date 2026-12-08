"""H01 regression (external audit 2026-12-08, TASK-014): a read replay returns state only.

Expectations fixed by the Tech Lead before the fix. A replay of `orders.read` (same
tenant, agent, idempotency key and request hash) returns the stored request: status 200
(the replay indicator of POST /v1/actions), `result` null, and the read store is never
touched, whatever the stored state. Fresh data needs a new idempotency key (T1 + R).
"""

import json
import uuid
from typing import Any, NoReturn

import pytest

from agentguard.api.actions import _read_only_response
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.actions import ActionState
from agentguard.domain.policy import Effect
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.reads import ReadOutcome

PRINCIPAL = Principal(uuid.uuid4(), "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")


class ExplodingReads:
    """A read store none of whose members may be used: every access is recorded and
    raises, so a replay that reads anything fails the test."""

    def __init__(self) -> None:
        self.accessed: list[str] = []

    def serve(self, principal: Principal, request_id: uuid.UUID) -> ReadOutcome:
        self.accessed.append("serve")
        raise AssertionError("a replay must not run transaction R")

    def __getattr__(self, name: str) -> NoReturn:
        self.accessed.append(name)
        raise AssertionError(f"a replay must not use the read store ({name})")


def _stored(state: ActionState, effect: Effect) -> StoredAction:
    return StoredAction(
        uuid.uuid4(), state, effect, "SOME_REASON", None, uuid.uuid4(), uuid.uuid4(), "b" * 64
    )


def _replay(state: ActionState, effect: Effect) -> tuple[int, dict[str, Any], ExplodingReads]:
    reads = ExplodingReads()
    response = _read_only_response(PRINCIPAL, False, _stored(state, effect), reads)
    return response.status_code, json.loads(bytes(response.body)), reads


def test_u1_a_succeeded_read_replay_returns_state_only() -> None:
    status, body, reads = _replay(ActionState.SUCCEEDED, "allow")

    assert status == 200
    assert body["state"] == "SUCCEEDED"
    assert body["result"] is None
    assert reads.accessed == []


@pytest.mark.parametrize(
    ("state", "effect"),
    [(ActionState.DENIED, "deny"), (ActionState.AUTHORIZED, "allow")],
)
def test_u2_a_replay_in_any_other_state_returns_state_only(
    state: ActionState, effect: Effect
) -> None:
    status, body, reads = _replay(state, effect)

    assert status == 200
    assert body["state"] == state.value
    assert body["result"] is None
    assert reads.accessed == []
