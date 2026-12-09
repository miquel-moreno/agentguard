"""Read-only tools bypass the executor (TASK-013): DB-free tests.

- the registry's `read_only` flags, kept in sync with the seed and migration 0010;
- the pure decision of transaction R (`agentguard.domain.reads`) and the result view;
- `agentguard.persistence.reads.serve_read` against a scripted fake connection: what it
  locks, writes and audits (never the result), and that a crash before its commit
  rolls everything back;
- the 0010 trigger rule as rendered (static check) and its downgrade;
- `verify_chain` on read-only chains; T3 never grants a read-only tool;
- the HTTP contract of POST /v1/actions for a read-only tool, with fakes.

The SQL itself runs in the owner-run integration tests (tests/integration/test_reads.py).
"""

import dataclasses
import datetime
import importlib.util
import json
import re
import uuid
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, NoReturn, cast

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Connection, Engine
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError

from agentguard.api.actions import get_action_store, get_dispatcher, get_read_store, read_body
from agentguard.api.dispatch import ActionDispatcher
from agentguard.auth.dependencies import get_credential_store
from agentguard.auth.keys import ApiKey
from agentguard.auth.principal import Principal
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import GrantReason, RefuseGrant, decide_grant
from agentguard.domain.audit import (
    AuditRecord,
    ChainContext,
    ChainViolation,
    ViolationKind,
    verify_chain,
)
from agentguard.domain.reads import (
    NOT_VISIBLE,
    ORDER_READ_FIELDS,
    READ_ALLOWED,
    SERVED,
    EndRead,
    OrderStatus,
    OrderView,
    ReadReason,
    ReadSnapshot,
    Refuse,
    after_read,
    decide_read,
    order_result,
)
from agentguard.domain.tools import TOOL_SPECS, TOOLS, is_read_only
from agentguard.main import create_app
from agentguard.persistence.actions import ActionStore, StoredAction
from agentguard.persistence.credentials import CredentialStore
from agentguard.persistence.reads import EngineReadStore, ReadOutcome, ReadStore, serve_read
from agentguard.seed import TOOLS as SEEDED_TOOLS
from agentguard.testing import hooks
from agentguard.testing.hooks import Crash, InjectedCrashError
from tests.support import UnusedExecutor
from tests.unit.test_actions_api import (
    AGENT,
    MARKER,
    ORDER,
    FakeActions,
    FakeCredentials,
    _headers,
)

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"
TENANT = AGENT.tenant_id
REQUEST = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
POLICY = uuid.UUID("00000000-0000-4000-8000-0000000000d2")
CORRELATION = uuid.UUID("00000000-0000-4000-8000-0000000000d3")
ORDER_ID = uuid.UUID(ORDER)


def _load(name: str) -> ModuleType:
    path = _VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"migration_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- registry, seed, migration ------------------------------------------------------------


def test_each_tool_declares_read_only() -> None:
    assert set(TOOL_SPECS) == set(TOOLS)
    assert {key: spec.read_only for key, spec in TOOL_SPECS.items()} == {
        ("orders.read", 1): True,
        ("refund.create", 1): False,
    }
    assert all(TOOLS[key] is spec.model for key, spec in TOOL_SPECS.items())


@pytest.mark.parametrize(
    ("tool_id", "version", "expected"),
    [
        ("orders.read", 1, True),
        ("refund.create", 1, False),
        ("orders.read", 2, False),  # unknown version: never served without the executor
        ("orders.read", True, False),  # a bool is not a version
        ("payments.read", 1, False),
    ],
)
def test_is_read_only_fails_closed(tool_id: str, version: Any, expected: bool) -> None:
    assert is_read_only(tool_id, version) is expected


def test_registry_seed_and_migration_agree_on_read_only() -> None:
    registry = {key: spec.read_only for key, spec in TOOL_SPECS.items()}
    assert {(t.tool_id, t.version): t.read_only for t in SEEDED_TOOLS} == registry
    assert registry == _load("0010_read_only_tools.py").READ_ONLY_TOOLS


def test_backfill_renders_one_update_per_tool() -> None:
    migration = _load("0010_read_only_tools.py")
    rendered = [
        str(statement.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
        for statement in migration._backfill_statements()
    ]
    assert rendered == [
        "UPDATE tool_definitions SET read_only=true WHERE tool_definitions.tool_id = "
        "'orders.read' AND tool_definitions.version = 1",
        "UPDATE tool_definitions SET read_only=false WHERE tool_definitions.tool_id = "
        "'refund.create' AND tool_definitions.version = 1",
    ]


# --- the trigger rule (static) ------------------------------------------------------------


def _squash(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


def test_the_trigger_allows_authorized_to_succeeded_only_for_read_only_without_grant() -> None:
    migration = _load("0010_read_only_tools.py")
    assert migration.READ_ONLY_TRANSITION == ("AUTHORIZED", "SUCCEEDED")
    sql = _squash(migration._guard_function_sql())
    rule = (
        "IF OLD.state = 'AUTHORIZED' AND NEW.state = 'SUCCEEDED' THEN "
        "-- 0010: only a read-only tool's request, and only if it never got a grant. "
        "IF NOT EXISTS ( SELECT 1 FROM public.tool_definitions t "
        "WHERE t.tool_id = NEW.tool_id AND t.version = NEW.tool_version AND t.read_only) "
        "OR EXISTS ( SELECT 1 FROM public.execution_grants g "
        "WHERE g.tenant_id = NEW.tenant_id AND g.action_request_id = NEW.id) THEN "
        "RAISE EXCEPTION 'action_requests: only a read-only tool without a grant' "
        "USING DETAIL = OLD.state || ' -> ' || NEW.state, ERRCODE = 'check_violation', "
        "CONSTRAINT = 'action_requests_read_only_success'; END IF; "
        "ELSIF NOT COALESCE(CASE OLD.state"
    )
    assert rule in sql
    assert sql.count("NEW.state = 'SUCCEEDED'") == 1  # the only conditional transition
    # The generic machine is still the 0006 one: AUTHORIZED -> SUCCEEDED is not in it.
    assert "WHEN 'AUTHORIZED' THEN NEW.state IN ('EXECUTING', 'EXPIRED', 'REVOKED')" in sql
    assert "CONSTRAINT = 'action_requests_state_transition'" in sql
    # Immutability is still checked first, for every update.
    assert sql.index("action_requests_immutable") < sql.index("action_requests_read_only_success")


def test_the_downgrade_restores_the_0006_guard_function_verbatim() -> None:
    latest = _load("0010_read_only_tools.py")
    previous = _load("0006_execution_grants.py")
    assert latest._guard_function_sql(read_only_rule=False) == previous._guard_function_sql(
        previous.TRANSITIONS
    )
    assert latest.TRANSITIONS == previous.TRANSITIONS
    assert (latest.revision, latest.down_revision) == (
        "0010_read_only_tools",
        "0009_policy_admin_revocation",
    )


# --- the decision of R (pure) -------------------------------------------------------------


def _snapshot(**overrides: Any) -> ReadSnapshot:
    values: dict[str, Any] = {
        "request_state": ActionState.AUTHORIZED,
        "effect": "allow",
        "read_only": True,
        "grant_exists": False,
        "policy_status": "published",
    }
    values.update(overrides)
    return ReadSnapshot(**values)


def test_an_authorized_read_only_allow_is_read() -> None:
    assert decide_read(_snapshot()) is READ_ALLOWED
    assert after_read(order_visible=True) == SERVED
    assert SERVED.state is ActionState.SUCCEEDED and SERVED.reason is ReadReason.READ_SERVED


@pytest.mark.parametrize(
    "state", [s for s in ActionState if s is not ActionState.AUTHORIZED], ids=str
)
def test_a_request_that_moved_on_is_refused_without_change(state: ActionState) -> None:
    assert decide_read(_snapshot(request_state=state)) == Refuse(ReadReason.NOT_AUTHORIZED)


@pytest.mark.parametrize(
    "overrides",
    [
        {"read_only": False},
        {"effect": "require_approval"},
        {"effect": "deny"},
        {"grant_exists": True},
    ],
    ids=["effectful-tool", "approval", "deny", "has-grant"],
)
def test_anything_but_a_grantless_read_only_allow_fails_closed(overrides: dict[str, Any]) -> None:
    assert decide_read(_snapshot(**overrides)) == Refuse(ReadReason.NOT_READ_ONLY)


@pytest.mark.parametrize("status", ["revoked", "draft", None])
def test_a_policy_no_longer_published_revokes_without_reading(status: str | None) -> None:
    assert decide_read(_snapshot(policy_status=status)) == EndRead(
        ActionState.REVOKED, ReadReason.POLICY_NOT_PUBLISHED
    )


def test_the_state_is_checked_before_the_policy() -> None:
    snapshot = _snapshot(request_state=ActionState.EXPIRED, policy_status="revoked")
    assert decide_read(snapshot) == Refuse(ReadReason.NOT_AUTHORIZED)


def test_an_order_no_longer_visible_revokes() -> None:
    assert after_read(order_visible=False) == NOT_VISIBLE
    assert EndRead(ActionState.REVOKED, ReadReason.ORDER_NOT_VISIBLE) == NOT_VISIBLE


@pytest.mark.parametrize(
    ("refunded", "status"),
    [
        (0, OrderStatus.NOT_REFUNDED),
        (1, OrderStatus.PARTIALLY_REFUNDED),
        (2_999, OrderStatus.PARTIALLY_REFUNDED),
        (3_000, OrderStatus.FULLY_REFUNDED),
    ],
)
def test_the_result_has_exactly_the_tool_fields(refunded: int, status: OrderStatus) -> None:
    result = order_result(OrderView(ORDER_ID, "EUR", 3_000, refunded))
    assert tuple(result) == ORDER_READ_FIELDS
    assert result == {
        "id": ORDER,
        "status": status.value,
        "currency": "EUR",
        "total_minor": 3_000,
        "refunded_minor": refunded,
    }


# --- serve_read against a scripted connection ---------------------------------------------


@dataclass
class _Result:
    value: Any = None
    rowcount: int = 1

    def scalar_one(self) -> Any:
        return self.value

    def scalar_one_or_none(self) -> Any:
        return self.value

    def one(self) -> Any:
        assert self.value is not None
        return self.value

    def one_or_none(self) -> Any:
        return self.value


@dataclass
class FakeConnection:
    """Answers the statements of R by their SQL text and records every one."""

    state: str = "AUTHORIZED"
    effect: str = "allow"
    tool_id: str = "orders.read"
    policy_status: str | None = "published"
    grant_exists: bool = False
    order_visible: bool = True
    executed: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    committed: bool = False
    rolled_back: bool = False

    def execute(self, statement: Any, params: Mapping[str, Any] | None = None) -> _Result:
        sql = str(statement)
        self.executed.append((sql, dict(params or {})))
        if sql.startswith("SELECT policy_version_id FROM action_requests"):
            return _Result(POLICY)
        if "pg_advisory_xact_lock_shared" in sql:
            return _Result(None)
        if sql.startswith("SELECT state, effect, tool_id"):
            assert sql.endswith("FOR UPDATE")
            return _Result(
                SimpleNamespace(
                    state=self.state,
                    effect=self.effect,
                    tool_id=self.tool_id,
                    tool_version=1,
                    resource_id=ORDER_ID,
                    correlation_id=CORRELATION,
                )
            )
        if sql.startswith("SELECT status FROM policy_versions"):
            return _Result(self.policy_status)
        if sql.startswith("SELECT EXISTS (SELECT 1 FROM execution_grants"):
            return _Result(self.grant_exists)
        if "FROM orders o" in sql:
            assert "agent_subject_scopes" in sql  # always the agent-scoped query
            order = SimpleNamespace(
                id=ORDER_ID,
                tenant_id=TENANT,
                customer_id=uuid.uuid4(),
                total_minor=3_000,
                refunded_minor=1_000,
                currency="EUR",
            )
            return _Result(order if self.order_visible else None)
        if sql.startswith(("UPDATE action_requests", "INSERT INTO audit_events")):
            return _Result(None, rowcount=1)
        raise AssertionError(f"unexpected statement: {sql}")

    def writes(self) -> list[tuple[str, dict[str, Any]]]:
        return [(s, p) for s, p in self.executed if s.startswith(("UPDATE", "INSERT"))]


def _audit_payloads(connection: FakeConnection) -> list[tuple[str, dict[str, Any]]]:
    return [
        (p["event_type"], json.loads(p["payload"]))
        for s, p in connection.executed
        if s.startswith("INSERT INTO audit_events")
    ]


def test_serve_read_locks_reads_scoped_and_audits_without_the_result() -> None:
    connection = FakeConnection()
    outcome = serve_read(cast(Connection, connection), AGENT, REQUEST)

    assert outcome == ReadOutcome(
        ActionState.SUCCEEDED, "READ_SERVED", OrderView(ORDER_ID, "EUR", 3_000, 1_000)
    )
    statements = [s for s, _ in connection.executed]
    lock = next(i for i, s in enumerate(statements) if "pg_advisory_xact_lock_shared" in s)
    request_lock = next(i for i, s in enumerate(statements) if s.endswith("FOR UPDATE"))
    read = next(i for i, s in enumerate(statements) if "FROM orders o" in s)
    assert lock < request_lock < read  # policy lock -> request lock -> scoped read
    order_params = next(p for s, p in connection.executed if "FROM orders o" in s)
    assert order_params == {
        "tenant_id": TENANT,
        "order_id": ORDER_ID,
        "agent_id": AGENT.principal_id,
    }
    [(update, update_params), (_insert, _)] = connection.writes()
    assert "state = 'AUTHORIZED'" in update and update_params["target"] == "SUCCEEDED"
    assert _audit_payloads(connection) == [
        ("action.read_served", {"request_id": str(REQUEST), "reason_code": "READ_SERVED"})
    ]
    assert "3000" not in json.dumps(_audit_payloads(connection))  # no result data


def test_serve_read_revokes_when_the_policy_is_no_longer_published() -> None:
    connection = FakeConnection(policy_status="revoked")
    outcome = serve_read(cast(Connection, connection), AGENT, REQUEST)
    assert outcome == ReadOutcome(ActionState.REVOKED, "POLICY_NOT_PUBLISHED", None)
    assert not any("FROM orders o" in s for s, _ in connection.executed)  # nothing read
    assert _audit_payloads(connection) == [
        ("action.revoked", {"request_id": str(REQUEST), "reason_code": "POLICY_NOT_PUBLISHED"})
    ]


def test_serve_read_revokes_when_the_order_is_no_longer_visible() -> None:
    connection = FakeConnection(order_visible=False)
    outcome = serve_read(cast(Connection, connection), AGENT, REQUEST)
    assert outcome == ReadOutcome(ActionState.REVOKED, "ORDER_NOT_VISIBLE", None)
    assert [e for e, _ in _audit_payloads(connection)] == ["action.revoked"]


@pytest.mark.parametrize(
    "overrides",
    [{"state": "EXPIRED"}, {"grant_exists": True}, {"tool_id": "refund.create"}],
    ids=["expired", "has-grant", "effectful"],
)
def test_serve_read_writes_nothing_when_refused(overrides: dict[str, Any]) -> None:
    connection = FakeConnection(**overrides)
    outcome = serve_read(cast(Connection, connection), AGENT, REQUEST)
    assert outcome.result is None
    assert connection.writes() == []
    assert not any("FROM orders o" in s for s, _ in connection.executed)


class FakeEngine:
    """`begin()` like SQLAlchemy's: commit on success, roll back on any exception."""

    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    @contextmanager
    def begin(self) -> Iterator[FakeConnection]:
        try:
            yield self.connection
        except BaseException:
            self.connection.rolled_back = True
            raise
        self.connection.committed = True


@pytest.fixture
def pause_points(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("AGENTGUARD_ENV", "test")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")
    yield
    hooks.uninstall()


@pytest.mark.usefixtures("pause_points")
@pytest.mark.parametrize("point", [hooks.READ_AFTER_LOCKS, hooks.READ_BEFORE_COMMIT])
def test_a_crash_inside_r_rolls_back_and_returns_no_result(point: str) -> None:
    connection = FakeConnection()
    store = EngineReadStore(cast(Engine, FakeEngine(connection)))
    with hooks.installed({point: Crash()}), pytest.raises(InjectedCrashError):
        store.serve(AGENT, REQUEST)
    assert connection.rolled_back and not connection.committed


# --- verify_chain on read-only chains -----------------------------------------------------


# TASK-019: verify_chain takes the request row (ChainContext) and checks actor ids and
# payload values, so these fixtures carry UUIDs, catalogued reason codes, the agent's id
# as the agent actor id and "executor" for the executor's event.
CHAIN_AGENT = uuid.UUID("00000000-0000-4000-8000-0000000000d4")
CHAIN_GRANT = "00000000-0000-4000-8000-0000000000d5"
CHAIN_REFUND = "00000000-0000-4000-8000-0000000000d6"
_ACTOR_IDS = {"agent": str(CHAIN_AGENT), "action.executed": "executor"}


def _event(
    event_id: int, event_type: str, payload: dict[str, object], actor: str = "service"
) -> AuditRecord:
    actor_id = _ACTOR_IDS.get(actor, _ACTOR_IDS.get(event_type, "gateway"))
    body = {"request_id": str(REQUEST), **payload}
    return AuditRecord(event_id, event_type, actor, actor_id, CORRELATION, body)


def _requested(tool_id: str) -> AuditRecord:
    payload: dict[str, object] = {
        "tool_id": tool_id,
        "tool_version": 1,
        "effect": "allow",
        "reason_code": "RULE_REASON",
    }
    return _event(1, "action.requested", payload, actor="agent")


def _verify(events: list[AuditRecord], state: ActionState) -> list[ChainViolation]:
    tool_id = str(events[0].payload["tool_id"])
    return verify_chain(events, state, ChainContext(REQUEST, CHAIN_AGENT, tool_id, 1, "allow"))


_SERVED: dict[str, object] = {"reason_code": "READ_SERVED"}


def test_a_served_read_chain_verifies() -> None:
    events = [_requested("orders.read"), _event(2, "action.read_served", _SERVED)]
    assert _verify(events, ActionState.SUCCEEDED) == []


def test_read_served_for_an_effectful_tool_is_reported() -> None:
    events = [_requested("refund.create"), _event(2, "action.read_served", _SERVED)]
    kinds = [v.kind for v in _verify(events, ActionState.SUCCEEDED)]
    assert kinds == [ViolationKind.TOOL_KIND_MISMATCH]


def test_a_grant_for_a_read_only_tool_is_reported() -> None:
    events = [
        _requested("orders.read"),
        _event(2, "action.grant_issued", {"grant_id": CHAIN_GRANT}),
    ]
    kinds = [v.kind for v in _verify(events, ActionState.EXECUTING)]
    assert kinds == [ViolationKind.TOOL_KIND_MISMATCH]


def test_executed_straight_from_authorized_is_illegal() -> None:
    # AUTHORIZED -> SUCCEEDED exists for read-only tools only, via action.read_served.
    executed = _event(
        2,
        "action.executed",
        {"grant_id": CHAIN_GRANT, "reason_code": "EXECUTED", "refund_id": CHAIN_REFUND},
    )
    kinds = [
        v.kind for v in _verify([_requested("refund.create"), executed], ActionState.SUCCEEDED)
    ]
    # TASK-019 (approved extension of this exact list): executed also has no earlier
    # action.grant_issued.
    assert kinds == [ViolationKind.MISSING_GRANT_ISSUED, ViolationKind.ILLEGAL_TRANSITION]


def test_read_served_after_a_grant_is_illegal() -> None:
    events = [
        _requested("orders.read"),
        _event(2, "action.grant_issued", {"grant_id": CHAIN_GRANT}),
        _event(3, "action.read_served", _SERVED),
    ]
    kinds = [v.kind for v in _verify(events, ActionState.SUCCEEDED)]
    assert kinds == [ViolationKind.TOOL_KIND_MISMATCH, ViolationKind.ILLEGAL_TRANSITION]


# --- T3 never grants a read-only tool -----------------------------------------------------


@pytest.mark.parametrize("effect", ["allow", "require_approval"])
def test_t3_refuses_a_grant_for_a_read_only_tool(effect: str) -> None:
    decision = decide_grant(
        request_state=ActionState.AUTHORIZED,
        effect=effect,
        policy_status="published",
        approval=None,
        now=datetime.datetime.now(datetime.UTC),
        read_only=True,
    )
    assert decision == RefuseGrant(GrantReason.READ_ONLY_TOOL)


# --- HTTP contract with fakes -------------------------------------------------------------


class FakeReads:
    """Stands in for R; moves the stored request like R would. `serve` is its only
    member: any other use of the read store is recorded in `other_calls` and raises."""

    def __init__(self, actions: FakeActions) -> None:
        self.actions = actions
        self.served: list[uuid.UUID] = []
        self.other_calls: list[str] = []
        self.outcome = ReadOutcome(
            ActionState.SUCCEEDED, "READ_SERVED", OrderView(ORDER_ID, "EUR", 3_000, 0)
        )
        self.fail: Exception | None = None

    def __getattr__(self, name: str) -> NoReturn:
        self.other_calls.append(name)
        raise AssertionError(f"the read store has no {name} (H01: replays never read)")

    def serve(self, principal: Principal, request_id: uuid.UUID) -> ReadOutcome:
        self.served.append(request_id)
        if self.fail is not None:
            raise self.fail
        for slot, (owner, stored) in self.actions.rows.items():
            if stored.id == request_id:
                updated = dataclasses.replace(stored, state=self.outcome.state)
                self.actions.rows[slot] = (owner, updated)
        return self.outcome


class NeverDispatched:
    def dispatch(self, tenant_id: uuid.UUID, action: Any) -> Any:
        raise AssertionError("a read-only tool must never be dispatched")


@pytest.fixture
def actions() -> FakeActions:
    return FakeActions()


@pytest.fixture
def reads(actions: FakeActions) -> FakeReads:
    return FakeReads(actions)


@pytest.fixture
def http(actions: FakeActions, reads: FakeReads) -> Iterator[tuple[TestClient, ApiKey]]:
    credentials = FakeCredentials()
    key = credentials.add(AGENT)
    application: FastAPI = create_app(Settings(), executor_client=UnusedExecutor())

    def credential_store() -> CredentialStore:
        return credentials

    def action_store() -> ActionStore:
        return actions

    def dispatcher() -> ActionDispatcher:
        return NeverDispatched()

    def read_store() -> ReadStore:
        return reads

    application.dependency_overrides[get_credential_store] = credential_store
    application.dependency_overrides[get_action_store] = action_store
    application.dependency_overrides[get_dispatcher] = dispatcher
    application.dependency_overrides[get_read_store] = read_store
    with TestClient(application) as test_client:
        yield test_client, key


_READ = {"tool": "orders.read", "version": 1, "arguments": {"order_id": ORDER}}
Http = tuple[TestClient, ApiKey]


def _post(http: Http, idempotency_key: str = "read-1") -> Any:
    test_client, key = http
    return test_client.post(
        "/v1/actions", content=json.dumps(_READ), headers=_headers(key, idempotency_key)
    )


def test_a_new_read_is_served_by_r_with_its_result(http: Http, reads: FakeReads) -> None:
    response = _post(http)
    assert response.status_code == 201
    body = response.json()
    assert body["state"] == "SUCCEEDED"
    assert body["result"] == {
        "id": ORDER,
        "status": "NOT_REFUNDED",
        "currency": "EUR",
        "total_minor": 3_000,
        "refunded_minor": 0,
    }
    assert reads.served == [uuid.UUID(body["id"])]
    assert reads.other_calls == []


def test_a_replay_returns_the_stored_state_only(http: Http, reads: FakeReads) -> None:
    """H01 (TASK-014): replaces TASK-013's expectation of a fresh result on replay."""
    first = _post(http).json()
    assert first["result"] is not None
    replay = _post(http)
    assert replay.status_code == 200
    assert replay.json()["id"] == first["id"]
    assert replay.json()["state"] == "SUCCEEDED"
    assert replay.json()["result"] is None
    assert len(reads.served) == 1  # R ran once, for the new request only
    assert reads.other_calls == []


def test_a_denied_read_has_a_null_result_and_is_not_served(
    http: Http, actions: FakeActions, reads: FakeReads
) -> None:
    actions.decision = (ActionState.DENIED, "deny")
    response = _post(http)
    assert response.status_code == 201
    assert (response.json()["state"], response.json()["result"]) == ("DENIED", None)
    replay = _post(http)
    assert (replay.status_code, replay.json()["result"]) == (200, None)
    assert reads.served == [] and reads.other_calls == []


def test_a_revoked_read_has_a_null_result(http: Http, reads: FakeReads) -> None:
    reads.outcome = ReadOutcome(ActionState.REVOKED, "POLICY_NOT_PUBLISHED", None)
    response = _post(http)
    assert (response.status_code, response.json()["state"]) == (201, "REVOKED")
    assert response.json()["result"] is None
    replay = _post(http)
    assert replay.json()["result"] is None and reads.other_calls == []


def test_a_database_error_in_r_is_503_without_a_result(
    http: Http, actions: FakeActions, reads: FakeReads
) -> None:
    reads.fail = OperationalError("SELECT", {}, Exception(MARKER))
    response = _post(http)
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    assert response.json()["code"] == "DATABASE_UNAVAILABLE"
    assert "result" not in response.json()
    assert MARKER not in response.text
    # The stored request's correlation id (TASK-010), not its id.
    [(_, stored)] = actions.rows.values()
    assert response.headers["X-Correlation-Id"] == str(stored.correlation_id)


def test_read_body_adds_result_to_the_action_body() -> None:
    action = StoredAction(
        REQUEST, ActionState.SUCCEEDED, "allow", "R", "rule", POLICY, CORRELATION, "0" * 64
    )
    assert read_body(action, None)["result"] is None
    assert set(read_body(action, OrderView(ORDER_ID, "EUR", 1, 0))) == {
        "id",
        "state",
        "decision",
        "correlation_id",
        "result",
    }
