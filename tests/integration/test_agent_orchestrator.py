"""Integration: the demo agent's orchestrator against the real gateway (TASK-029, P4-A2).
Owner-run.

The orchestrator (`examples/agent`, package `agentguard_agent`) runs with the scripted
fake model and a journal in a temporary directory. Its intent client and read helper
reach the real gateway app (on `gateway_app`) through `GatewayBridge`, an httpx transport
that hands each request to the app in process; T4 runs in the real executor code as
`executor_app` (`InProcessExecutor`). Each test uses a fresh tenant with the demo policy
(`make_tenant`: allow up to 5000 cumulative, approval up to 20000) and the agent key the
harness issues; the reviewer of I2 has its own key, held by the test, never the agent.

- I1 allow band: RECORDED SUCCEEDED; one request, one refund.
- I2 approval band: PENDING_APPROVAL, no refund; the reviewer approves over HTTP;
  `recover()` replays the same key -> SUCCEEDED; one request, one refund.
- I3 lost first send: every attempt of the first `submit_bytes` fails with
  `httpx.ConnectError` before reaching the gateway -> NOT_CONFIRMED; a new orchestrator
  on the same journal file recovers with the same key and bytes -> SUCCEEDED.
- I4 lost answer: the requests reach the gateway but every answer is replaced by an
  F01-style body (`NaN`) -> NOT_CONFIRMED; recovery is a same-key replay -> SUCCEEDED.
- I5 (TASK-035, post-release review PR-01): the first send **commits** but its answer is
  lost (a read timeout) and the agent key is revoked meanwhile (`keys revoke`); the
  client's second attempt gets the gateway's 401 -> NEEDS_RECONCILIATION `HTTP_401`, not
  final. Restart with the revoked key: recovery gets 401 again, the intent stays
  unresolved and the same refund asked again is refused by the guard (nothing sent).
  Restart with a new key issued **for the same agent**: recovery replays the stored key
  and bytes -> the original request's stored outcome (SUCCEEDED). The gateway scopes
  idempotency to (tenant, agent, key), not to the credential
  (`agentguard.persistence.actions._SELECT_BY_KEY`, migration 0005
  `uq_action_requests_idempotency`), so the new credential replays the same request.

Every test ends with raw-SQL counts and the global invariants (audit chains with
`verify_chain`, and the SQL oracle O1-O8, tests/integration/invariants.py).

Owner-run only: `sudo docker compose --profile test run --rm tests`.
"""

import uuid
from collections.abc import Callable, Iterator
from pathlib import Path

import httpx
import pytest
from agentguard_agent.fake_model import ScriptedModel
from agentguard_agent.journal import Journal, JournalStatus
from agentguard_agent.model import ModelTurn, ToolCall
from agentguard_agent.orchestrator import Orchestrator
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, text

from agentguard.auth.principal import PrincipalType
from agentguard.cli.keys import IssuedKey, RevokeOutcome, issue_key, revoke_key
from agentguard.client import intent
from agentguard.client.intent import IntentClient
from agentguard.client.read import OrderReader
from agentguard.domain.actions import ActionState
from tests.integration.faults import api_key, bearer, gateway
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    ALLOW_AMOUNT,
    APPROVAL_AMOUNT,
    approval_of,
    assert_valid_chain,
)
from tests.integration.services import InProcessExecutor, Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

ORDER_TOTAL = 30_000
BASE_URL = "http://gateway.invalid"
JOURNAL_NAME = "agent-journal.sqlite3"
_HOP_HEADERS = frozenset({"host", "content-length", "connection", "accept-encoding"})


class GatewayBridge(httpx.BaseTransport):
    """Hands each agent -> gateway request to the gateway app in process."""

    def __init__(self, client: TestClient) -> None:
        self._client = client
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        headers = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_HEADERS}
        response = self._client.request(
            request.method, request.url.path, content=request.read(), headers=headers
        )
        return httpx.Response(
            response.status_code,
            headers={"content-type": response.headers.get("content-type", "")},
            content=response.content,
        )


class GatewayDown(httpx.BaseTransport):
    """The gateway cannot be reached: nothing arrives."""

    def __init__(self) -> None:
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        raise httpx.ConnectError("refused", request=request)


class AnswerLost(httpx.BaseTransport):
    """The request reaches the gateway; its answer is replaced by an F01-style body."""

    def __init__(self, inner: GatewayBridge) -> None:
        self._inner = inner
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        real = self._inner.handle_request(request)
        real.read()
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=b'{"id": "' + str(uuid.uuid4()).encode() + b'", "state": NaN}',
        )


class AnswerLostThenRevoked(httpx.BaseTransport):
    """The first request reaches the gateway and commits; its answer is lost (a read
    timeout) and the agent key is revoked before the client retries. Later requests
    reach the gateway with their answers."""

    def __init__(self, inner: GatewayBridge, revoke: Callable[[], None]) -> None:
        self._inner = inner
        self._revoke = revoke
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        real = self._inner.handle_request(request)
        if self.calls > 1:
            return real
        real.read()
        self._revoke()
        raise httpx.ReadTimeout("answer lost", request=request)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    return make_tenant(module_engine, total_minor=ORDER_TOTAL)


@pytest.fixture
def client(gateway_engine: Engine, executor_engine: Engine) -> Iterator[TestClient]:
    with gateway(gateway_engine, InProcessExecutor(executor_engine)) as test_client:
        yield test_client


@pytest.fixture
def agent_key(module_engine: Engine, tenant: Tenant) -> SecretStr:
    return SecretStr(api_key(module_engine, tenant.agent))


def _refund_turns(tenant: Tenant, amount: int) -> list[ModelTurn]:
    call = ToolCall(
        "toolu_i_000001",
        "request_refund",
        {
            "order_id": str(tenant.order_id),
            "amount_minor": amount,
            "currency": "EUR",
            "reason": "synthetic: the parcel arrived damaged",
        },
    )
    return [
        ModelTurn(text="", tool_calls=(call,), stop="tool_use"),
        ModelTurn(text="done", tool_calls=(), stop="end_turn"),
    ]


def _orchestrator(
    journal_path: Path,
    key: SecretStr,
    transport: httpx.BaseTransport,
    turns: list[ModelTurn],
) -> tuple[Orchestrator, Journal, Callable[[], None]]:
    intents = IntentClient(
        BASE_URL, key, transport=transport, backoff_seconds=0.0, sleep=lambda _s: None
    )
    reader = OrderReader(BASE_URL, key, transport=transport)
    journal = Journal(journal_path, gateway_url=BASE_URL)
    orchestrator = Orchestrator(ScriptedModel(turns), intents, reader, journal)

    def close() -> None:
        journal.close()
        intents.close()
        reader.close()

    return orchestrator, journal, close


def _requests_for_key(admin: Engine, tenant: Tenant, key: str) -> list[uuid.UUID]:
    with admin.connect() as connection:
        rows = connection.execute(
            text("SELECT id FROM action_requests WHERE tenant_id = :t AND idempotency_key = :k"),
            {"t": tenant.tenant_id, "k": key},
        ).all()
    return [row.id for row in rows]


def _refunds(admin: Engine, tenant: Tenant) -> list[tuple[uuid.UUID, int]]:
    with admin.connect() as connection:
        rows = connection.execute(
            text("SELECT action_request_id, amount_minor FROM refunds WHERE tenant_id = :t"),
            {"t": tenant.tenant_id},
        ).all()
    return [(row.action_request_id, row.amount_minor) for row in rows]


def _refunded_minor(admin: Engine, tenant: Tenant) -> int:
    with admin.connect() as connection:
        value: int = connection.execute(
            text("SELECT refunded_minor FROM orders WHERE id = :o"), {"o": tenant.order_id}
        ).scalar_one()
    return value


def _assert_one_effect(
    admin: Engine, tenant: Tenant, key: str, amount: int, state: ActionState
) -> uuid.UUID:
    [request_id] = _requests_for_key(admin, tenant, key)
    assert _refunds(admin, tenant) == [(request_id, amount)]
    assert _refunded_minor(admin, tenant) == amount
    assert_valid_chain(admin, tenant, request_id, state)
    assert_global_invariants(admin, tenant.slug, tenant.tenant_id)
    return request_id


def test_i1_allow_band(
    tmp_path: Path, module_engine: Engine, tenant: Tenant, client: TestClient, agent_key: SecretStr
) -> None:
    orchestrator, journal, close = _orchestrator(
        tmp_path / JOURNAL_NAME,
        agent_key,
        GatewayBridge(client),
        _refund_turns(tenant, ALLOW_AMOUNT),
    )
    try:
        assert orchestrator.handle_user_message("please refund my order") == "done"
        [stored] = journal.intents()
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "SUCCEEDED")
        assert event.reason_code == "REFUND_WITHIN_AUTO_LIMIT"
    finally:
        close()
    _assert_one_effect(
        module_engine, tenant, stored.idempotency_key, ALLOW_AMOUNT, ActionState.SUCCEEDED
    )


def test_i2_approval_band(
    tmp_path: Path, module_engine: Engine, tenant: Tenant, client: TestClient, agent_key: SecretStr
) -> None:
    orchestrator, journal, close = _orchestrator(
        tmp_path / JOURNAL_NAME,
        agent_key,
        GatewayBridge(client),
        _refund_turns(tenant, APPROVAL_AMOUNT),
    )
    try:
        orchestrator.handle_user_message("please refund my order")
        [stored] = journal.intents()
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "PENDING_APPROVAL")
        assert _refunds(module_engine, tenant) == []

        [request_id] = _requests_for_key(module_engine, tenant, stored.idempotency_key)
        approval_id, _status = approval_of(module_engine, request_id)
        reviewer = make_reviewer(module_engine, tenant, "reviewer-alice")
        reviewer_key = api_key(module_engine, reviewer)
        response = client.post(f"/v1/approvals/{approval_id}/approve", headers=bearer(reviewer_key))
        assert response.status_code == 200, response.content
        assert response.json()["state"] == "SUCCEEDED"

        summary = orchestrator.recover()
        assert (summary.attempted, summary.resolved) == (1, 1)
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "SUCCEEDED")
    finally:
        close()
    _assert_one_effect(
        module_engine, tenant, stored.idempotency_key, APPROVAL_AMOUNT, ActionState.SUCCEEDED
    )


def test_i3_lost_first_send(
    tmp_path: Path,
    module_engine: Engine,
    tenant: Tenant,
    client: TestClient,
    agent_key: SecretStr,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal_path = tmp_path / JOURNAL_NAME
    down = GatewayDown()
    first, journal, close = _orchestrator(
        journal_path, agent_key, down, _refund_turns(tenant, ALLOW_AMOUNT)
    )
    try:
        first.handle_user_message("please refund my order")
        [stored] = journal.intents()
        event = journal.current(stored.intent_id)
        assert (event.status, event.cause) == (JournalStatus.NOT_CONFIRMED, "CONNECTION_ERROR")
        assert down.calls == 3
    finally:
        close()
    assert _requests_for_key(module_engine, tenant, stored.idempotency_key) == []

    def forbidden() -> str:
        raise AssertionError("recovery generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)
    bridge = GatewayBridge(client)
    second, journal, close = _orchestrator(journal_path, agent_key, bridge, [])
    try:
        summary = second.recover()
        assert (summary.attempted, summary.resolved) == (1, 1)
        assert bridge.calls == 1
        [again] = journal.intents()
        assert (again.idempotency_key, again.body) == (stored.idempotency_key, stored.body)
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "SUCCEEDED")
    finally:
        close()
    _assert_one_effect(
        module_engine, tenant, stored.idempotency_key, ALLOW_AMOUNT, ActionState.SUCCEEDED
    )


def test_i4_lost_answer(
    tmp_path: Path,
    module_engine: Engine,
    tenant: Tenant,
    client: TestClient,
    agent_key: SecretStr,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal_path = tmp_path / JOURNAL_NAME
    lossy = AnswerLost(GatewayBridge(client))
    first, journal, close = _orchestrator(
        journal_path, agent_key, lossy, _refund_turns(tenant, ALLOW_AMOUNT)
    )
    try:
        first.handle_user_message("please refund my order")
        [stored] = journal.intents()
        event = journal.current(stored.intent_id)
        assert (event.status, event.cause) == (JournalStatus.NOT_CONFIRMED, "INVALID_RESPONSE")
        assert lossy.calls == 3  # one T1 and two same-key replays reached the gateway
    finally:
        close()
    # The effect already happened once; the answers were lost.
    _assert_one_effect(
        module_engine, tenant, stored.idempotency_key, ALLOW_AMOUNT, ActionState.SUCCEEDED
    )

    def forbidden() -> str:
        raise AssertionError("recovery generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)
    second, journal, close = _orchestrator(journal_path, agent_key, GatewayBridge(client), [])
    try:
        assert second.recover().resolved == 1
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "SUCCEEDED")
    finally:
        close()
    _assert_one_effect(
        module_engine, tenant, stored.idempotency_key, ALLOW_AMOUNT, ActionState.SUCCEEDED
    )


def _issue(admin: Engine, tenant: Tenant) -> IssuedKey:
    """A new credential for the tenant's (one) agent, as `keys issue --agent` makes it."""
    with admin.begin() as connection:
        return issue_key(connection, tenant.slug, PrincipalType.AGENT, tenant.agent.name)


def _revoke(admin: Engine, issued: IssuedKey) -> None:
    with admin.begin() as connection:
        assert revoke_key(connection, issued.key.prefix) is RevokeOutcome.REVOKED


def test_i5_lost_answer_then_revoked_key_then_a_new_key_for_the_same_agent(
    tmp_path: Path,
    module_engine: Engine,
    tenant: Tenant,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    journal_path = tmp_path / JOURNAL_NAME
    issued = _issue(module_engine, tenant)
    revoked = SecretStr(issued.key.value)
    lossy = AnswerLostThenRevoked(GatewayBridge(client), lambda: _revoke(module_engine, issued))
    first, journal, close = _orchestrator(
        journal_path, revoked, lossy, _refund_turns(tenant, ALLOW_AMOUNT)
    )
    try:
        first.handle_user_message("please refund my order")
        [stored] = journal.intents()
        event = journal.current(stored.intent_id)
        assert (event.status, event.cause) == (JournalStatus.NEEDS_RECONCILIATION, "HTTP_401")
        assert journal.is_unresolved(stored.intent_id)
        assert lossy.calls == 2  # the committed send, then the 401; no third attempt
    finally:
        close()
    # The first send committed once; its answer was lost.
    [request_id] = _requests_for_key(module_engine, tenant, stored.idempotency_key)
    assert _refunds(module_engine, tenant) == [(request_id, ALLOW_AMOUNT)]

    def forbidden() -> str:
        raise AssertionError("a new idempotency key was generated")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)

    # Restart, the key still revoked: unresolved; the same refund again is refused.
    bridge = GatewayBridge(client)
    second, journal, close = _orchestrator(
        journal_path, revoked, bridge, _refund_turns(tenant, ALLOW_AMOUNT)
    )
    try:
        assert second.handle_user_message("please refund my order again") == "done"
        assert bridge.calls == 1  # recovery's same-key resend (401); the repeat sent nothing
        assert len(journal.intents()) == 1
        event = journal.current(stored.intent_id)
        assert (event.status, event.cause) == (JournalStatus.NEEDS_RECONCILIATION, "HTTP_401")
    finally:
        close()

    # A new key for the same agent: recovery replays the stored key and bytes.
    reissued = SecretStr(_issue(module_engine, tenant).key.value)
    bridge = GatewayBridge(client)
    third, journal, close = _orchestrator(journal_path, reissued, bridge, [])
    try:
        summary = third.recover()
        assert (summary.attempted, summary.resolved) == (1, 1)
        assert bridge.calls == 1
        [again] = journal.intents()
        assert (again.idempotency_key, again.body) == (stored.idempotency_key, stored.body)
        event = journal.current(stored.intent_id)
        assert (event.status, event.state) == (JournalStatus.RECORDED, "SUCCEEDED")
    finally:
        close()
    assert (
        _assert_one_effect(
            module_engine, tenant, stored.idempotency_key, ALLOW_AMOUNT, ActionState.SUCCEEDED
        )
        == request_id
    )
