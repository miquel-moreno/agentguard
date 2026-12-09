"""Integration: the hand-written end-to-end scenarios (TASK-013). Owner-run.

Each scenario of tests/integration/scenarios/e2e.json (schema: tests/scenario_schema.py)
runs against the real gateway app over HTTP (TestClient), on `gateway_app`, with T4 run
by the real executor code as `executor_app` (in process, so executor faults can be
injected per step), the real revocation and reconciler CLIs, and a fresh tenant.

After the steps, the runner checks the scenario's `expect` (every request's final
state, the order's balance, the tenant's audit event types in order after setup) and
the global invariants (tests/integration/invariants.py). Every failure message starts
with the scenario id and the step number.

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import json
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from agentguard.auth.principal import Principal
from agentguard.cli import reconcile as reconcile_cli
from agentguard.cli import revoke as revoke_cli
from agentguard.executor.client import ExecutionResult, UnavailableCode
from agentguard.persistence.grants import EngineGrantStore, GrantIssued
from tests.integration.dbutil import tamper_published_policy
from tests.integration.faults import api_key, bearer, gateway
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    OPERATOR,
    approval_of,
    enable_pause_points,
    move_approval_deadline_into_the_past,
    move_grant_expiry,
    state,
    submit,
    t4,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant
from tests.scenario_schema import validate_scenarios

pytestmark = pytest.mark.integration

SCENARIO_FILE = Path(__file__).with_name("scenarios") / "e2e.json"


def _scenarios() -> list[dict[str, Any]]:
    """The scenario file, read and validated when the tests are collected (never at import)."""
    return validate_scenarios(json.loads(SCENARIO_FILE.read_text(encoding="utf-8")))


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    """`test_e2e_scenario` runs once per scenario, ids as before."""
    if "scenario" in metafunc.fixturenames:
        scenarios = _scenarios()
        metafunc.parametrize("scenario", scenarios, ids=[s["id"] for s in scenarios])


@pytest.fixture(autouse=True)
def _pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


# --- the world a scenario runs in -----------------------------------------------------------


class ScenarioExecutor:
    """The gateway's executor client for one scenario: T4 in process as executor_app,
    with the fault (if any) the current step asks for."""

    def __init__(self, engine: Engine) -> None:
        self.inner = InProcessExecutor(engine)
        self.before_t4: Callable[[], None] | None = None

    def configure(self, mode: str, before_t4: Callable[[], None] | None = None) -> None:
        self.inner.fail_before = UnavailableCode.TIMEOUT if mode == "timeout" else None
        self.inner.fail_after = UnavailableCode.TIMEOUT if mode == "lost_response" else None
        self.before_t4 = before_t4

    def execute(self, grant_id: uuid.UUID, correlation_id: uuid.UUID) -> ExecutionResult:
        if self.before_t4 is not None:
            self.before_t4()
        return self.inner.execute(grant_id, correlation_id)

    def close(self) -> None:
        return None


@dataclass
class World:
    admin: Engine
    tenant: Tenant
    other: Tenant
    out_of_scope_order: uuid.UUID
    keys: dict[str, str]
    executor: ScenarioExecutor
    client: TestClient
    baseline_event_id: int
    prior_requests: frozenset[uuid.UUID]
    ids: dict[str, uuid.UUID] = field(default_factory=dict)

    def placeholders(self) -> dict[str, str]:
        return {
            "$out_of_scope_order": str(self.out_of_scope_order),
            "$other_tenant_order": str(self.other.order_id),
            "$unknown_order": "00000000-0000-4000-8000-00000000dead",
            "$order": str(self.tenant.order_id),
        }

    def substitute(self, value: Any) -> Any:
        if isinstance(value, str):
            for name, replacement in self.placeholders().items():
                value = value.replace(name, replacement)
            return value
        if isinstance(value, dict):
            return {k: self.substitute(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.substitute(v) for v in value]
        return value


def _out_of_scope_order(admin: Engine, tenant: Tenant) -> uuid.UUID:
    """An order of the tenant whose customer is not in the agent's subject scopes."""
    customer_id, order_id = uuid.uuid4(), uuid.uuid4()
    with admin.begin() as connection:
        connection.execute(
            text("INSERT INTO customers (id, tenant_id, name) VALUES (:c, :t, 'outside')"),
            {"c": customer_id, "t": tenant.tenant_id},
        )
        connection.execute(
            text(
                "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
                "VALUES (:o, :t, :c, 9000, 'EUR')"
            ),
            {"o": order_id, "t": tenant.tenant_id, "c": customer_id},
        )
    return order_id


def _prior_refund(
    gateway_engine: Engine, executor_engine: Engine, tenant: Tenant, amount: int
) -> None:
    action = submit(gateway_engine, tenant.agent, tenant.order_id, amount)
    issued = EngineGrantStore(gateway_engine).issue(tenant.tenant_id, action.id)
    assert isinstance(issued, GrantIssued), "setup: a prior refund got no grant"
    outcome = t4(executor_engine, issued.grant_id)
    assert outcome.reason_code.value == "EXECUTED", "setup: a prior refund did not execute"


def _scalar(admin: Engine, sql: str, **params: Any) -> Any:
    with admin.connect() as connection:
        return connection.execute(text(sql), params).scalar_one()


@pytest.fixture
def world_factory(
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
    first_seed_counts: dict[str, int],
) -> Iterator[Callable[[dict[str, Any]], World]]:
    stack: list[Any] = []

    def build(setup: dict[str, Any]) -> World:
        admin = module_engine
        tenant = make_tenant(admin, total_minor=setup["order_total"])
        other = make_tenant(admin)
        outside = _out_of_scope_order(admin, tenant)
        principals: dict[str, Principal] = {
            "agent": tenant.agent,
            "reviewer": make_reviewer(admin, tenant, "reviewer"),
            "reviewer_without_permission": make_reviewer(admin, tenant, "no-permission", ()),
            "other_tenant_reviewer": make_reviewer(admin, other, "other-reviewer"),
        }
        keys = {name: api_key(admin, principal) for name, principal in principals.items()}
        for amount in setup["prior_refunds"]:
            _prior_refund(gateway_engine, executor_engine, tenant, amount)
        executor = ScenarioExecutor(executor_engine)
        context = gateway(gateway_engine, executor)
        client = context.__enter__()
        stack.append(context)
        prior = frozenset(
            _ids_of(admin, tenant.tenant_id)
        )  # setup requests are not part of `expect`
        baseline = _scalar(admin, "SELECT COALESCE(max(id), 0) FROM audit_events")
        return World(admin, tenant, other, outside, keys, executor, client, baseline, prior)

    yield build
    for context in reversed(stack):
        context.__exit__(None, None, None)


def _ids_of(admin: Engine, tenant_id: uuid.UUID) -> list[uuid.UUID]:
    with admin.connect() as connection:
        return list(
            connection.execute(
                text("SELECT id FROM action_requests WHERE tenant_id = :t"), {"t": tenant_id}
            ).scalars()
        )


# --- steps ----------------------------------------------------------------------------------


def _check_response(step: dict[str, Any], response: Any, world: World) -> None:
    assert response.status_code == step["status"], (
        f"status {response.status_code} != {step['status']}: {response.text[:300]}"
    )
    body = response.json() if response.content else {}
    if "state" in step:
        assert body.get("state") == step["state"], f"state: {body}"
    if "code" in step:
        assert body.get("code") == step["code"], f"code: {body}"
    if "approval_status" in step:
        assert body.get("approval_status") == step["approval_status"], f"approval: {body}"
    for fragment in step.get("absent", []):
        assert fragment not in response.text, f"echoed {fragment!r}"


def _request(world: World, step: dict[str, Any]) -> None:
    who = step.get("as", "agent")
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if who != "none":
        headers |= bearer(world.keys[who])
    key = step.get("key", step["ref"])
    if key is not None:
        headers["Idempotency-Key"] = f"{world.tenant.slug}-{key}"
    if "body" in step:
        content = json.dumps(world.substitute(step["body"]))
    else:
        content = world.substitute(step["raw"])
    world.executor.configure(step.get("executor", "ok"))
    try:
        response = world.client.post("/v1/actions", content=content, headers=headers)
    finally:
        world.executor.configure("ok")
    _check_response(step, response, world)
    body = response.json()
    if "reason_code" in step:
        assert body["decision"]["reason_code"] == step["reason_code"], f"decision: {body}"
    if "result" in step:
        assert "result" in body, f"no result member: {body}"
        assert body["result"] == world.substitute(step["result"]), f"result: {body['result']}"
    if response.status_code in (200, 201):
        world.ids[step["ref"]] = uuid.UUID(body["id"])


def _get(world: World, step: dict[str, Any]) -> None:
    response = world.client.get(
        f"/v1/actions/{world.ids[step['ref']]}", headers=bearer(world.keys["agent"])
    )
    _check_response(step, response, world)


def _review(world: World, step: dict[str, Any], verdict: str) -> None:
    request_id = world.ids[step["ref"]]
    approval_id, _ = approval_of(world.admin, request_id)
    before: Callable[[], None] | None = None
    if step.get("before_t4") == "expire_approval":

        def before() -> None:
            move_approval_deadline_into_the_past(world.admin, request_id)

    world.executor.configure("ok", before)
    try:
        response = world.client.post(
            f"/v1/approvals/{approval_id}/{verdict}",
            headers=bearer(world.keys[step.get("as", "reviewer")]),
        )
    finally:
        world.executor.configure("ok")
    _check_response(step, response, world)
    if "reason_code" in step:
        assert response.json()["reason_code"] == step["reason_code"], response.json()


def _list_approvals(world: World, step: dict[str, Any]) -> None:
    response = world.client.get(
        "/v1/approvals?status=PENDING", headers=bearer(world.keys[step["as"]])
    )
    _check_response(step, response, world)
    if "count" in step:
        assert len(response.json()["items"]) == step["count"], response.json()


def _revoke_policy(world: World, step: dict[str, Any]) -> None:
    argv = [
        "policy",
        "--tenant",
        world.tenant.slug,
        "--version",
        str(world.tenant.policy_id),
        "--reason-code",
        "SECURITY_INCIDENT",
        "--operator",
        OPERATOR,
    ]
    assert revoke_cli.main(argv, engine=world.admin) == step["exit"]


def _revoke_action(world: World, step: dict[str, Any]) -> None:
    argv = [
        "action",
        "--tenant",
        world.tenant.slug,
        "--request",
        str(world.ids[step["ref"]]),
        "--reason-code",
        "CUSTOMER_REQUEST",
        "--operator",
        OPERATOR,
    ]
    assert revoke_cli.main(argv, engine=world.admin) == step["exit"]


def _reconcile(world: World, step: dict[str, Any]) -> None:
    argv = ["run", "--tenant", world.tenant.slug, "--grace-seconds", "0"]
    assert reconcile_cli.main(argv, engine=world.admin) == step["exit"]


def _expire_approval(world: World, step: dict[str, Any]) -> None:
    move_approval_deadline_into_the_past(world.admin, world.ids[step["ref"]])


def _expire_grant(world: World, step: dict[str, Any]) -> None:
    grant_id = _scalar(
        world.admin,
        "SELECT id FROM execution_grants WHERE action_request_id = :r",
        r=world.ids[step["ref"]],
    )
    move_grant_expiry(world.admin, grant_id, -120)


def _tamper_policy(world: World, step: dict[str, Any]) -> None:
    # Deliberate out-of-protocol corruption: the 0011 lifecycle trigger forbids it, so it
    # is disabled for this one statement inside this admin transaction (TASK-015).
    with world.admin.begin() as connection:
        tamper_published_policy(
            connection,
            "UPDATE policy_versions SET sha256 = repeat('0', 64) WHERE id = :p",
            {"p": world.tenant.policy_id},
        )


STEP_RUNNERS: dict[str, Callable[[World, dict[str, Any]], None]] = {
    "request": _request,
    "get": _get,
    "approve": lambda world, step: _review(world, step, "approve"),
    "reject": lambda world, step: _review(world, step, "reject"),
    "list_approvals": _list_approvals,
    "revoke_policy": _revoke_policy,
    "revoke_action": _revoke_action,
    "reconcile": _reconcile,
    "expire_approval": _expire_approval,
    "expire_grant": _expire_grant,
    "tamper_policy": _tamper_policy,
}


# --- final expectations ---------------------------------------------------------------------


def _check_expect(world: World, expect: dict[str, Any]) -> None:
    for ref, expected in expect["states"].items():
        actual = state(world.admin, world.ids[ref]).value
        assert actual == expected, f"final state of {ref}: {actual} != {expected}"
    created = set(_ids_of(world.admin, world.tenant.tenant_id)) - world.prior_requests
    expected_ids = {world.ids[ref] for ref in expect["states"]}
    assert created == expected_ids, f"requests created: {len(created)} != {len(expected_ids)}"
    refunded = _scalar(
        world.admin, "SELECT refunded_minor FROM orders WHERE id = :o", o=world.tenant.order_id
    )
    assert refunded == expect["refunded_minor"], f"refunded_minor {refunded}"
    with world.admin.connect() as connection:
        events = list(
            connection.execute(
                text(
                    "SELECT event_type FROM audit_events WHERE tenant_id = :t AND id > :b "
                    "ORDER BY id"
                ),
                {"t": world.tenant.tenant_id, "b": world.baseline_event_id},
            ).scalars()
        )
    assert events == expect["events"], f"events: {events}"


def test_e2e_scenario(
    scenario: dict[str, Any],
    world_factory: Callable[[dict[str, Any]], World],
    capsys: pytest.CaptureFixture[str],
) -> None:
    sid = scenario["id"]
    world = world_factory(scenario["setup"])
    where = f"{sid} setup"
    try:
        for number, step in enumerate(scenario["steps"], start=1):
            where = f"{sid} step {number} ({step['do']})"
            STEP_RUNNERS[step["do"]](world, step)
        capsys.readouterr()  # the CLIs' JSON lines
        where = f"{sid} expect"
        _check_expect(world, scenario["expect"])
        where = f"{sid} invariants"
        assert_global_invariants(world.admin, world.tenant.slug, world.tenant.tenant_id)
    except AssertionError as error:
        raise AssertionError(f"{where}: {scenario['description']}: {error}") from error
