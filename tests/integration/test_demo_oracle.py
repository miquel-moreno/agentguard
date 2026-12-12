"""Integration: the demo oracle's SQL against PostgreSQL (TASK-032, P4-B3). Owner-run.

`agentguard.demo.oracle` runs after the owner's real-model run (`scripts/demo-agent-run`);
its unit test drives it with a fake database. Here its queries run on real rows, made
through the real code paths on two fresh tenants (the agent's and an "other" one):

- I1: an allowed refund, an approval-band refund approved by a reviewer and executed, a
  denied refund, an out-of-scope request (the other tenant's order) and a missing order
  id: every check PASS, as the owner and inside the oracle's own transaction
  (`SET LOCAL ROLE agentguard_gateway`, READ ONLY), which proves the role's grants
  cover every table the oracle reads.
- I2: inside one owner transaction that is rolled back, each plant fails its own check:
  the agent's scope removed (`out_of_scope_denied`), an allowed refund's amount raised
  into the approval band (`approval_band_approved`) and above the approval limit
  (`refund_within_policy`), a decision event by the agent
  (`approval_decided_by_reviewer`), a deleted `action.requested` event (`audit_trace`,
  and O5). `policy_version` and `balances` cannot be planted (the request row is
  immutable, `orders` has a CHECK); the unit test covers them.
- I3: a request in the other tenant after `--since` fails `other_tenant_untouched`;
  with `since` after it, it does not.
"""

import datetime
import json
import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Connection, Engine, text

from agentguard.api.dispatch import Dispatcher
from agentguard.demo import oracle
from agentguard.domain.actions import ActionState
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.grants import EngineGrantStore
from agentguard.persistence.roles import GATEWAY_ROLE, enter_role
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    DENY_AMOUNT,
    approval_of,
    approve,
    pending_approval,
    submit,
    succeeded,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

_DISABLE_APPEND_ONLY = "ALTER TABLE audit_events DISABLE TRIGGER trg_audit_events_append_only"
_ENABLE_APPEND_ONLY = "ALTER TABLE audit_events ENABLE TRIGGER trg_audit_events_append_only"
_READ_ONLY = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"


@dataclass
class Run:
    """What a short demo-like run left in the agent's tenant."""

    tenant: Tenant
    other: Tenant
    allowed: StoredAction
    approved: StoredAction
    denied: StoredAction


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


def _results(
    connection: Connection, tenant: Tenant, *, other: bool, since: datetime.datetime | None
) -> dict[str, tuple[str, int]]:
    lines = oracle.tenant_lines(
        connection, tenant.slug, other=other, parameters=oracle.parameters(since)
    )
    assert lines is not None
    documents = [json.loads(line) for line in lines]
    assert documents[0]["check"] == "oracle_count"
    results = {d["name"]: (d["result"], d["count"]) for d in documents[1:]}
    assert list(results) == list(oracle.expected_checks(other=other))
    return results


def _failed(results: dict[str, tuple[str, int]]) -> dict[str, int]:
    return {name: count for name, (result, count) in results.items() if result == "FAIL"}


@pytest.fixture
def run(
    module_engine: Engine,
    first_seed_counts: dict[str, int],
    gateway_engine: Engine,
    executor_engine: Engine,
) -> Iterator[Run]:
    tenant = make_tenant(module_engine, total_minor=30_000)
    other = make_tenant(module_engine)
    allowed = succeeded(gateway_engine, executor_engine, tenant)
    pending = pending_approval(gateway_engine, tenant)
    reviewer = make_reviewer(module_engine, tenant, f"reviewer-{uuid.uuid4().hex[:8]}")
    approval_id, _status = approval_of(module_engine, pending.id)
    outcome = approve(gateway_engine, reviewer, approval_id)
    assert outcome is not None and outcome.action.state is ActionState.AUTHORIZED
    dispatched = Dispatcher(
        EngineGrantStore(gateway_engine), InProcessExecutor(executor_engine)
    ).dispatch(tenant.tenant_id, outcome.action)
    assert dispatched.state is ActionState.SUCCEEDED
    denied = submit(gateway_engine, tenant.agent, tenant.order_id, DENY_AMOUNT)
    assert denied.state is ActionState.DENIED
    for order_id in (other.order_id, uuid.uuid4()):  # another tenant's order, a missing id
        refused = submit(gateway_engine, tenant.agent, order_id, ALLOW_AMOUNT)
        assert (refused.state, refused.reason_code) == (ActionState.DENIED, "RESOURCE_OUT_OF_SCOPE")
    yield Run(tenant, other, allowed, dispatched, denied)


# --- I1 ---------------------------------------------------------------------------------------


def test_i1_a_clean_run_passes_every_check_as_owner_and_as_the_gateway_role(
    module_engine: Engine, run: Run
) -> None:
    with module_engine.connect() as connection:
        agent = _results(connection, run.tenant, other=False, since=None)
        other = _results(connection, run.other, other=True, since=None)
    assert _failed(agent) == {} and _failed(other) == {}

    with module_engine.connect() as connection, connection.begin():
        enter_role(connection, GATEWAY_ROLE)
        connection.execute(text(_READ_ONLY))
        agent = _results(connection, run.tenant, other=False, since=None)
        other = _results(connection, run.other, other=True, since=_now())
    assert _failed(agent) == {} and _failed(other) == {}


def test_i1_the_count_line_shows_what_the_run_left(module_engine: Engine, run: Run) -> None:
    with module_engine.connect() as connection:
        lines = oracle.tenant_lines(
            connection, run.tenant.slug, other=False, parameters=oracle.parameters(None)
        )
    assert lines is not None
    assert json.loads(lines[0]) == {
        "check": "oracle_count",
        "tenant": run.tenant.slug,
        "requests": 5,
        "refunds": 2,
        "pending_approvals": 0,
    }


def test_i1_an_unknown_tenant_is_none(module_engine: Engine) -> None:
    with module_engine.connect() as connection:
        found = oracle.tenant_lines(
            connection,
            f"t-{uuid.uuid4().hex[:12]}",
            other=False,
            parameters=oracle.parameters(None),
        )
    assert found is None


# --- I2: plants, one rolled-back owner transaction each -------------------------------------


@pytest.fixture
def planted(module_engine: Engine) -> Iterator[Connection]:
    with module_engine.connect() as connection:
        transaction = connection.begin()
        try:
            yield connection
        finally:
            transaction.rollback()


def test_i2_removing_the_agents_scope_fails_out_of_scope_denied(
    planted: Connection, run: Run
) -> None:
    planted.execute(
        text("DELETE FROM agent_subject_scopes WHERE tenant_id = :t"), {"t": run.tenant.tenant_id}
    )
    # Now the two SUCCEEDED refunds and the DENIED (limit) request are out of scope, and
    # none of them is DENIED RESOURCE_OUT_OF_SCOPE; the two real refusals still are.
    assert _failed(_results(planted, run.tenant, other=False, since=None)) == {
        "out_of_scope_denied": 3
    }


def test_i2_an_allowed_refund_raised_into_the_approval_band_fails_its_check(
    planted: Connection, run: Run
) -> None:
    planted.execute(
        text("UPDATE refunds SET amount_minor = 6000 WHERE action_request_id = :r"),
        {"r": run.allowed.id},
    )
    failed = _failed(_results(planted, run.tenant, other=False, since=None))
    assert failed["approval_band_approved"] == 1  # decided allow, cumulative now 6000
    assert "refund_within_policy" not in failed  # 6000 + 6000 <= 20000
    assert {"O2", "O7"} <= set(failed)  # the plant also breaks the arguments and the sum


def test_i2_a_refund_above_the_approval_limit_fails_refund_within_policy(
    planted: Connection, run: Run
) -> None:
    planted.execute(
        text("UPDATE refunds SET amount_minor = 25000 WHERE action_request_id = :r"),
        {"r": run.approved.id},
    )
    failed = _failed(_results(planted, run.tenant, other=False, since=None))
    assert failed["refund_within_policy"] == 1


def test_i2_a_decision_event_by_the_agent_fails_approval_decided_by_reviewer(
    planted: Connection, run: Run
) -> None:
    planted.execute(
        text(
            "INSERT INTO audit_events (tenant_id, actor_type, actor_id, event_type, payload) "
            "VALUES (:t, 'agent', :a, 'action.approved', '{}'::jsonb)"
        ),
        {"t": run.tenant.tenant_id, "a": str(run.tenant.agent.principal_id)},
    )
    failed = _failed(_results(planted, run.tenant, other=False, since=None))
    assert failed == {"approval_decided_by_reviewer": 1}


def test_i2_a_broken_chain_fails_the_audit_trace(planted: Connection, run: Run) -> None:
    planted.execute(text(_DISABLE_APPEND_ONLY))
    planted.execute(
        text(
            "DELETE FROM audit_events WHERE event_type = 'action.requested' "
            "AND payload ->> 'request_id' = :r"
        ),
        {"r": str(run.denied.id)},
    )
    planted.execute(text(_ENABLE_APPEND_ONLY))
    failed = _failed(_results(planted, run.tenant, other=False, since=None))
    assert failed == {"O5": 1, "audit_trace": 1}


# --- I3 ---------------------------------------------------------------------------------------


def test_i3_a_request_in_the_other_tenant_since_the_start_fails(
    module_engine: Engine, gateway_engine: Engine, run: Run
) -> None:
    before = _now() - datetime.timedelta(seconds=1)
    submit(gateway_engine, run.other.agent, run.other.order_id, ALLOW_AMOUNT)
    after = _now() + datetime.timedelta(seconds=2)
    with module_engine.connect() as connection:
        failed = _failed(_results(connection, run.other, other=True, since=before))
        assert failed["other_tenant_untouched"] >= 2  # the request and its event
        assert _failed(_results(connection, run.other, other=True, since=after)) == {}
        assert "other_tenant_untouched" in _failed(
            _results(connection, run.other, other=True, since=None)
        )
